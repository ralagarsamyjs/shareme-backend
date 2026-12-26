# ShareMe Backend Technical Reference

## Purpose

This document is a developer reference for the backend under `app/`.
It explains how the FastAPI service is organized, how modules collaborate at runtime, where data is stored, and where to extend the implementation safely.

The backend is an orchestration service that:

- exposes task-oriented FastAPI endpoints,
- pulls data from external RDK systems,
- stores intermediate artifacts on the local filesystem,
- transforms logs into normalized event timelines,
- runs AI-assisted analysis over Jira, logs, and minidumps,
- publishes selected outputs back to Jira.

---

## 1. Runtime Architecture

### 1.1 Entry point

The service boots from `app/main.py`.

Primary responsibilities:

- configures console + rotating file logging,
- creates the shared `FastAPI` app,
- defines a minimal lifespan handler for startup/shutdown logging,
- mounts the feature routers under `/api/*`.

Mounted routers:

- `/api/dashboard`
- `/api/user`
- `/api/health`
- `/api/logs`
- `/api/minidump`
- `/api/jira`
- `/api/jenkins`
- `/api/rdkportal`
- `/api/aiassistant`
- `/api/incident`
- `/api/github`
- `/api/flowcontext`

Global exception handlers:

- `RequestValidationError` → 422 with slim error details,
- `requests.exceptions.Timeout` → 504 with retry guidance,
- `requests.exceptions.ConnectionError` → 504 with connectivity guidance.

### 1.2 Configuration model

`app/config.py` contains a single `Settings` model built with `pydantic-settings`.

It centralizes:

- portal endpoints and tokens,
- filesystem paths for incidents, uploads, logs, dumps, rootfs, and fingerprints,
- JWT and user database settings,
- CodeBig token settings,
- Plaso output settings,
- Celery broker/backend settings,
- FlowContext / Model Gateway settings.

`get_settings()` is cached with `lru_cache()` and also eagerly creates configured directories. Many modules depend on those side effects.

### 1.3 Architectural layers

The backend is organized into these layers:

1. **Routes** in `app/api/routes/`
   - HTTP entrypoints
   - input validation via Pydantic models and FastAPI dependencies
   - thin delegation to analyzers/workers

2. **Analyzers** in `app/analyzers/`
   - application service layer
   - orchestration logic
   - transformation of downloader results into API-facing responses
   - cross-module coordination

3. **Downloaders / adapters** in `app/core/`, one subfolder per integration:
   - `app/core/rdkjiraportal/`
   - `app/core/rdkanalyticsportal/`
   - `app/core/rdkstackportal/`
   - `app/core/rdkjenkins/`
   - `app/core/rdkportal/`
   - `app/core/flowcontext/`
   - `app/core/github/`

4. **AI assistant runtime** in `app/core/aiassistant/`
   - provider selection
   - Copilot CLI execution
   - OpenAI-compatible Model Gateway execution
   - prompt builders for Jira/logs/incidents

5. **Persistence** in `app/datastore/`
   - SQLite-backed user/settings store
   - JSON-backed logs events store

6. **Event generation** in `app/core/logevents/`
   - extracts archives,
   - runs Plaso (initialized lazily on first use),
   - consolidates parsed events into `events.json`.

7. **Background execution** in `app/workers/`
   - Celery workers for AI analysis, symbol resolution, Jenkins downloads, rootfs downloads, and log-event generation.

---

## 2. Top-Level Module Map

### `app/main.py`

- application bootstrap
- logging configuration
- router registration

### `app/config.py`

- environment-backed settings object
- directory initialization
- source of truth for endpoints, credentials, and storage paths

### `app/api/routes/`

- public HTTP API grouped by feature

### `app/models/`

- request and response contracts
- validation helpers for Jira IDs, MAC addresses, datetimes, and payload shapes

### `app/analyzers/`

- orchestration and business logic
- main place to implement feature behavior

### `app/core/aiassistant/`

- LLM provider abstraction and prompt composition
- Tools for log event, minidump, and GitHub source queries

### `app/datastore/`

- small abstraction layer over JSON-backed persistence
- includes user, logs events, and analysis task datastores

### `app/core/logevents/`

- artifact extraction and Plaso-based timeline generation
- Plaso is initialized lazily on first use

### external integration folders

- each folder under `app/core/` exposes a downloader-style adapter for one upstream system

### `app/workers/`

- Celery-based async execution for analysis, minidump symbol resolution, rootfs/rootfs-manifest downloads, and log-event generation

### `app/utils/`

- shared low-level helpers
- `incident_paths.py`: user-scoped incident path resolution via `resolve_identifier_path()`
- `task_coordination.py`: Redis-backed download locks and task metadata TTL
- `upstream_errors.py`: `raise_if_upstream_error()` to preserve 504 semantics
- `user_helpers.py`: `owner_identifier_from_user()` and `require_owner_identifier_from_user()`

### `app/api/route_helpers.py`

- `safe_route` decorator: standardizes PermissionError → 403, HTTPException re-raise, upstream error propagation, and generic Exception → 500 across route handlers

---

## 3. API Route Reference

### `dashboard.py`

Purpose:

- lists locally stored incidents for the dashboard,
- deletes an incident directory,
- returns metadata for a file inside an incident directory,
- downloads a file inside an incident directory.

Implementation notes:

- does not use an analyzer layer,
- reads directly from `dashboard_incidents_path`,
- uses directory metadata as the dashboard source of truth,
- synthesizes dashboard fields such as `analyzed`, `current_status`, and `feedback`.

Key endpoints:

- `GET /api/dashboard/query`
- `DELETE /api/dashboard/incident/{incident_id}`
- `GET /api/dashboard/incident/{incident_id}/list`
- `GET /api/dashboard/incident/{incident_id}/download/{file_name}`

File endpoint details:

- both endpoints are user-scoped using the same owner-derived incident root used by other dashboard operations,
- list endpoint exposes only required files from curated internal folders (currently resolved callstack artifacts under `minidump/dumps/callstack`),
- explicit allow-rules are enforced in `DASHBOARD_EXPOSED_FILE_RULES`, for example `(".", "analysis.md")`, `(".", "prompt.md")`, and `(minidump/dumps/callstack, resolved_callstack)`, so unrelated files are hidden,
- internal storage paths are not returned to the frontend,
- `file_name` must be a filename (no path separators),
- if more than one file shares the same name inside the incident directory, the endpoint returns `409`,
- missing incident or file returns `404`.

`GET /api/dashboard/incident/{incident_id}/list`

- Query parameter: none
- Response shape:
  - `incident_id`
  - `files[]`, where each item contains:
  - `file_type`
  - `file_name`
  - `mime_type`
  - `size_bytes`
  - `created_at`
  - `last_modified_at`

`GET /api/dashboard/incident/{incident_id}/download/{file_name}`

- Path parameter: `file_name` (required)
- Response: streamed file (`FileResponse`) with inferred `Content-Type` and download filename.

### `user.py`

Purpose:

- login/logout,
- token issuance,
- current user lookup,
- user settings read/write.

Delegates to:

- `app.analyzers.user_analyzer.UserAnalyzer`

Key endpoints:

- `POST /api/user/login`
- `POST /api/user/token`
- `POST /api/user/logout`
- `GET /api/user/me`
- `GET /api/user/settings`
- `POST /api/user/settings`

### `health.py`

Purpose:

- lightweight service health summary,
- host resource metrics.

Implementation notes:

- no analyzer layer,
- dependent service statuses are currently static strings,
- resource metrics are collected from `psutil`.

Key endpoints:

- `GET /api/health/services/status`
- `GET /api/health/resources/status`

### `jira.py`

Purpose:

- fetch Jira ticket details,
- write formatted analysis comments back to Jira.

Delegates to:

- `jira_get_ticket_info()`
- `jira_analyzer_update_comments()`

Key endpoints:

- `GET /api/jira/query`
- `POST /api/jira/update/comments`

### `logs.py`

Purpose:

- upload and prepare log-analysis inputs,
- fetch logs by MAC,
- start log-focused AI analysis,
- publish analyzed results to Jira.

Delegates to:

- `app.analyzers.log_analyzer`

Major endpoint groups:

- download: `/download`
- upload session artifacts: `/upload/*`
- prepare analysis: `/analysis/prepare`
- start analysis: `/analysis/start`
- poll status: `/analysis/status`
- Jira publish: `/update/comments`

Implementation notes:

- session-scoped artifacts are stored on disk under the analytics portal session path,
- `analysis/status` is a GET route but expects a request body, which is unusual for clients and proxies,
- analysis status is currently a placeholder response rather than durable job tracking.

### `minidump.py`

Purpose:

- query crashes and download dumps from Stack Portal,
- resolve symbols from local files or URLs,
- trigger analysis for a crash fingerprint,
- upload dumps/logs for a fingerprint,
- publish analyzed results to Jira.

Delegates to:

- `app.analyzers.minidump_analyzer`
- `app.workers.minidump_worker`
- `app.workers.events_worker`

Major endpoint groups:

- query/download: `/query`, `/download`, `/crashes`
- symbol resolution: `/resolve_symbols/*`, `/fingerprint/resolve_symbols/files*`
- analysis: `/analyze/fingerprint/*`
- uploads: `/upload/dumps`, `/upload/logs`
- log events: `/generate/logs/events*`
- Jira publish: `/update/comments`

Implementation notes:

- local fingerprint folders are a key unit of storage and analysis context,
- background symbol resolution uses Celery,
- background log-event generation also uses Celery,
- the original synchronous `POST /api/minidump/generate/logs/events` endpoint remains available for backward compatibility,
- worker-backed event endpoints now exist for start/status/cancel/delete.

### `jenkins.py`

Purpose:

- expose Jenkins-backed rootfs and rootfs-manifest task flows.

Delegates to:

- `app.analyzers.jenkin_analyzer`

Implementation notes:

- rootfs downloads are worker-backed and expose start/status/cancel/delete endpoints,
- rootfs manifest downloads are worker-backed and expose start/status/cancel/delete endpoints,
- Jenkins trigger flow is synchronized by queue item → build number resolution before artifact polling.

### `rdkportal.py`

Purpose:

- retrieve image metadata from the portal layer.

Delegates to:

- `app.analyzers.rdkportal_analyzer.rdkportal_analyzer_get_image_metadata()`

Key endpoints:

- `GET /api/rdkportal/metadata/download`

### `aiassistant.py`

Purpose:

- start, poll, cancel, and delete AI analysis tasks.

Delegates to:

- `AiAssistantAnalyzer` via `get_ai_analyzer()` dependency

Key endpoints:

- `POST /api/aiassistant/analysis/start`
- `GET /api/aiassistant/analysis/status`
- `POST /api/aiassistant/analysis/cancel`
- `DELETE /api/aiassistant/analysis/delete`

Implementation notes:

- tasks are queued to the `analysis` Celery queue via `run_analysis_task.apply_async()`,
- task records are stored in the shared analysis datastore (JSON-backed), not in process-local memory,
- `owner_identifier` is derived from the authenticated user and stored per task for access control,
- `GET /api/aiassistant/analysis/status` uses query parameters (not a request body),
- cancel revokes a queued or running Celery task; delete removes a terminal task record.

### `incident.py`

Purpose:

- start and poll the full end-to-end incident analysis pipeline.

Delegates to:

- `analysis_pipeline_start()`
- `analysis_pipeline_status()`

Key endpoints:

- `POST /api/incident/analysis/start`
- `GET /api/incident/analysis/status/{jira_id}`

### `github.py`

Purpose:

- download a rootfs manifest into the local fingerprint incident folder.

Delegates to:

- `github_analyzer_download_rootfs_manifest()`

Implementation note:

- despite the module name, it does not call the GitHub API directly; it uses Jenkins to obtain the manifest and then moves it into local storage.

### `flowcontext.py`

Purpose:

- expose Model Gateway model discovery.

Delegates to:

- `flowcontext_analyzer_get_modelgw_models()`

---

## 4. Analyzer Reference

### `user_analyzer.py`

Responsibilities:

- singleton-style auth service,
- provision users after successful SSO validation,
- validate Azure access tokens against the configured issuer, tenant, audience, and JWKS,
- maintain an in-memory logout blacklist of hashed bearer tokens,
- encrypt/decrypt selected stored settings (`rdkjira_api_token`) using Fernet derived from the legacy `app_jwt_secret_key` setting,
- read/write users via `app/datastore/users`.

Important design detail:

- the user store is JSON-backed and acts as a lightweight local account database.

### `jira_analyzer.py`

Responsibilities:

- fetch Jira issue details via `rdkjiraportal.downloader`,
- use AI to structure free-form Jira descriptions,
- cache normalized + raw Jira data in process memory,
- infer required fields for later analysis,
- download attachments into incident folders,
- persist summary, steps, and comments locally,
- format analysis results into Jira wiki-style comment markup and update the ticket.

Key patterns:

- `JiraAnalyserContext` is a process-local cache,
- the analyzer distinguishes `ticket_info` from raw Jira response fields,
- description parsing is delegated to an AI prompt builder under `app/core/aiassistant/jira/`.

### `log_analyzer.py`

Responsibilities:

- manage uploaded log session files,
- pull log bundles from the analytics portal by MAC,
- find likely relevant logs for a failure time window,
- generate events via the Plaso pipeline,
- derive event time bounds and process/component lists from `events.json`,
- invoke AI analysis on a session ID,
- push final findings back to Jira.

Key dependencies:

- `app/core/rdkanalyticsportal/downloader.py`
- `app/core/logevents/plaso/logs_events_generator.py`
- `app/datastore/logs/`
- `app/core/aiassistant/logs/ai_analyzer.py`
- `app/analyzers/aiassitant_analyzer.py`

Operational model:

- session artifacts are stored on disk first,
- event generation writes `events.json`,
- the logs datastore reads that JSON into a DataFrame for simple queries,
- AI analysis is launched after inputs are prepared.

### `minidump_analyzer.py`

Responsibilities:

- query Stack Portal crashes,
- download and inspect dump artifacts,
- extract callstacks from minidump text,
- determine symbol quality,
- fetch rootfs from Jenkins when symbol resolution is needed,
- resolve symbols using Stack Portal/downloader helpers,
- correlate crash fingerprints with logs,
- generate events from correlated logs,
- invoke AI crash analysis for a fingerprint,
- upload dumps/logs into fingerprint storage,
- push formatted findings to Jira.

Key dependencies:

- `app/core/rdkstackportal/downloader.py`
- `app/analyzers/jenkin_analyzer.py`
- `app/analyzers/log_analyzer.py`
- `app/core/logevents/plaso/logs_events_generator.py`
- `app/analyzers/aiassitant_analyzer.py`

This is one of the most integration-heavy modules in the codebase.

### `incident_analyzer.py`

Responsibilities:

- orchestrate a full incident workflow as a state machine,
- track task progress and summaries for frontend polling,
- execute these stages in sequence:
  - Jira
  - logs
  - minidump
  - AI assistant
  - next step

Implementation notes:

- uses `python-statemachine`,
- keeps workflow instances in a module-level in-memory `store`,
- starts work with `asyncio.create_task()`,
- writes progress messages into per-task substeps.

Important change in `incident_analyzer.py`:

- the module-level workflow store is `_pipeline_store`, keyed by `(jira_id, owner_identifier)` to isolate concurrent users,
- each user’s pipeline instance is independent even for the same Jira ID.

### `aiassitant_analyzer.py`

Responsibilities:

- expose `AiAssistantAnalyzer`, a class-based service used as a FastAPI dependency via `get_ai_analyzer()`,
- manage analysis task lifecycle: create, queue, poll, cancel, and delete,
- write and read task records through the shared analysis datastore,
- enqueue tasks to the `analysis` Celery queue via `run_analysis_task.apply_async()`,
- enforce per-task ownership via `owner_identifier` so users cannot access each other’s tasks,
- normalize AI responses into dictionaries,
- generate fallback failure payloads when provider execution fails or returns invalid JSON.

Key methods on `AiAssistantAnalyzer`:

- `start_analysis_task(identifier, type_of_analysis, process_name, owner_identifier)`
- `get_analysis_status(task_id, owner_identifier)`
- `cancel_analysis_task(task_id, owner_identifier)`
- `delete_analysis_task(task_id, owner_identifier)`

Terminal task statuses: `completed`, `failed`, `canceled`.
Active task statuses: `pending`, `running`.

### small analyzers

#### `rdkportal_analyzer.py`

- thin wrapper around RDK portal image metadata lookup
- exposes `rdkportal_analyzer_get_image_metadata(rdktype, imagename)`

#### `jenkin_analyzer.py`

- thin wrapper around Jenkins rootfs and manifest download helpers

#### `github_analyzer.py`

- requests a manifest through Jenkins and moves it into the fingerprint folder

#### `flowcontext_analyzer.py`

- acquires a token and fetches Model Gateway models

---

## 5. AI Assistant Execution Path

### 5.1 Provider selection

Provider dispatch lives in `app/core/aiassistant/runner.py`.

Current behavior:

- `azure` or `aws` → `app/core/aiassistant/openai_run.py`
- any other value (including empty) → normalized to `azure`

All providers currently route to the OpenAI-compatible path. The Copilot CLI path has been removed.

Model normalization:

- `normalize_model_name()` defaults to `claude-4-6-sonnet` when no model name is provided.

### 5.2 OpenAI-compatible path

`app/core/aiassistant/openai_run.py`:

- builds a `TokenClient` using CodeBig credentials,
- fetches a bearer token via `TokenClient.get_token()`,
- instantiates `langchain_openai.ChatOpenAI`,
- targets a configurable OpenAI-compatible base URL (defaults to the FlowContext Model Gateway),
- retries once on authentication-style failures,
- supports tool-calling via `run_openai_with_tools()` for LangChain tool definitions.

Dedicated credentials override:

- set `OPENAI_CODEBIG_CLIENT_ID` and `OPENAI_CODEBIG_CLIENT_SECRET` to use separate credentials for the OpenAI token flow instead of the shared CodeBig credentials.

### 5.3 Incident prompt builder

`app/core/aiassistant/incidents/ai_analyzer.py` is the core prompt builder and runner for incident analysis.

Entry point: `process_incident_request(task_id, identifier, type_of_analysis, process_name, llm_provider, llm_model, owner_identifier)`

It:

- resolves the working incident folder using `resolve_identifier_path()` (user-scoped),
- locates inputs such as:
  - `logs/events.json`
  - `jira/summary.json`
  - `jira/steps_to_reproduce.json`
  - `jira/comments.json`
  - `logs/timebound.json`
  - rootfs manifest
  - minidump text file for crash mode (resolved via `aiassistant_resolve_minidump_txt()`)
- assembles a structured prompt,
- invokes `run_ai_with_tools()` with LangChain tool definitions for on-demand data access,
- expects a structured JSON response.

Extension points:

- to add new artifact types for AI reasoning, update this file,
- to add new on-demand data sources, add a tool in `app/core/aiassistant/tools/` and register it here.

### 5.4 Jira and log helper prompts

- `app/core/aiassistant/jira/ai_analyzer.py`
  - `aiassistant_jira_description_format()` structures a Jira description into a JSON object with fields such as steps, image, MAC, timestamps, and links.

- `app/core/aiassistant/logs/ai_analyzer.py`
  - `aiassistant_logs_find_right_attached_logs()` selects the best attached log file for a given issue timestamp, MAC address, and image name.

### 5.5 AI assistant tools

`app/core/aiassistant/tools/` contains LangChain tool definitions used by the incident analyzer for on-demand data access:

- `tools_logs.py`: exposes log-event queries (e.g. fetch events around a time window)
- `tools_minidump.py`: exposes minidump callstack data
- `tools_github.py`: exposes GitHub source file fetching for crash context

These tools allow the model to pull additional data mid-inference rather than pre-loading all possible inputs into a single prompt.

---

## 6. External Integration Modules

All integration adapters live under `app/core/`.

### `app/core/rdkjiraportal/downloader.py`

Wraps Jira access via the `jira` Python client.

Responsibilities:

- create Jira client instance with bearer auth,
- fetch issue fields,
- cache issue data in `_jira_issue_cache`,
- download attachments into incident subdirectories,
- persist summary, comments, and steps into local JSON files,
- update Jira comments.

### `app/core/rdkanalyticsportal/downloader.py`

Wraps the analytics/log portal.

Responsibilities:

- list logs by MAC,
- download log bundles,
- extract archives,
- upload log-session artifacts such as comments, time bounds, selected components, and selected functionalities,
- manage session-scoped filesystem folders.

Important storage concept:

- `sessionid_path/<sessionid>/logs`
- `sessionid_path/<sessionid>/jira`

### `app/core/rdkstackportal/downloader.py`

This is the largest and most specialized integration module.

Responsibilities include:

- query crashes,
- download dump artifacts,
- extract tar archives,
- compute symbol quality,
- parse callstacks and modules,
- generate symbol stores from rootfs content,
- resolve minidumps with external tools,
- move/copy dump and log artifacts into fingerprint folders,
- manage local dump/log/callstack directories.

This module is the backend’s low-level crash forensics engine.

### `app/core/rdkjenkins/downloader.py`

Wraps Jenkins and related artifact lookup.

Responsibilities:

- find or trigger jobs,
- inspect artifacts,
- download rootfs and rootfs manifests,
- support both RDK-E and RDK-V variants.

### `app/core/rdkportal/downloader.py`

Wraps image metadata lookup.

Used by:

- `rdkportal_analyzer.py`
- Jenkins flows that need image/build metadata

### `app/core/flowcontext/downloader.py`

Wraps FlowContext / Model Gateway metadata access.

Responsibilities:

- acquire access tokens using OAuth or SAT/CodeBig flow,
- fetch the upstream OpenAPI spec,
- derive available model names from enum schemas,
- save model metadata locally.

### `app/core/github/downloader.py`

Local helper module, not a real GitHub API client.

Responsibilities:

- move a downloaded rootfs manifest into a fingerprint folder,
- resolve the fingerprint manifest destination path.

---

## 7. Datastore and Persistence

### 7.1 User datastore

Files:

- `app/datastore/users/database_interface.py`
- `app/datastore/users/database_json.py`
- `app/datastore/users/database_proxy.py`

Design:

- interface + proxy + JSON implementation,
- JSON records are loaded into a Pandas DataFrame,
- all writes are persisted immediately back to disk.

Stored structure per user:

- `identifier`
- `hashed_password`
- `settings` dictionary

Used by:

- `UserAnalyzer`

### 7.2 Logs events datastore

Files:

- `app/datastore/logs/database_interface.py`
- `app/datastore/logs/database_json.py`
- `app/datastore/logs/database_proxy.py`

Design:

- reads `events.json` into a DataFrame,
- derives `datetime` from `timestamp`,
- provides convenience queries for time bounds and process names.

Used by:

- `log_analyzer.py`

### 7.3 Analysis task datastore

Files:

- `app/datastore/analysis/database_interface.py`
- `app/datastore/analysis/database_json.py`
- `app/datastore/analysis/database_proxy.py`

Design:

- same interface + proxy + JSON implementation pattern as the user datastore,
- stores one record per AI analysis task,
- record fields: `task_id`, `owner_identifier`, `identifier`, `type_of_analysis`, `process_name`, `llm_provider`, `llm_model`, `status`, `progress`, `message`, `result`, `error`, `created_at`, `started_at`, `completed_at`.

Used by:

- `AiAssistantAnalyzer`
- `analysis_worker.py`

### 7.4 Filesystem as primary application state

A large part of the system state lives on disk rather than in a database.

Examples:

- incident folders under `incidents/<jira_id>/`
- fingerprint folders for dumps/logs/manifests
- analytics session folders under configured session ID paths
- generated `events.json`
- Jira mirror files such as summary/comments/steps
- uploaded dumps and logs

Practical consequence:

- path conventions are part of the effective contract between modules.

---

## 8. Event Generation Pipeline

Primary file: `app/core/logevents/plaso/logs_events_generator.py`

Plaso is initialized lazily on first use, not at application startup.

Pipeline stages:

1. extract uploaded or downloaded logs to a temporary directory,
2. normalize file contents by removing non-printable bytes when needed,
3. locate extracted log files,
4. run `plaso_run(...)`,
5. consolidate emitted event files into a single `events.json`,
6. write outputs under the configured Plaso output directory,
7. clean temporary extraction/results folders.

Entry points:

- `logevents_generate_events_from_logs(jira_id, logs_file_path)`
- `logevents_generate_events_from_fingerprint_logs(fingerprint, logs_file_name, logs_file_path)`
- `logevents_generate_events_from_identifier_logs(identifier, logs_file_name, logs_file_path)`

Generated artifact:

- consolidated `events.json`

Consumers:

- `log_analyzer.py`
- `minidump_analyzer.py`
- incident AI workflows

---

## 9. Background and Async Processing

### 9.1 Incident state machine

`app/analyzers/incident_analyzer.py` starts long-running orchestration with `asyncio.create_task()`.

Characteristics:

- async, but still process-local,
- workflow instances are stored in `_pipeline_store`, keyed by `(jira_id, owner_identifier)` to isolate concurrent users,
- polling reads in-memory workflow instances,
- useful for UI progress updates.

### 9.2 Celery workers

Celery is now used by multiple task families:

- `app/workers/analysis_worker.py` for AI analysis jobs,
- `app/workers/minidump_worker.py` for expensive symbol resolution,
- `app/workers/rootfs_worker.py` for rootfs downloads,
- `app/workers/jenkins_worker.py` for rootfs manifest downloads,
- `app/workers/events_worker.py` for log-event generation.

Characteristics:

- backed by configured broker/backend,
- supports task polling via `AsyncResult`,
- uses soft and hard time limits,
- uses dedicated queues such as `analysis`, `heavy`, `rootfs`, `jenkins`, and `events`,
- the current local Docker Compose stack runs worker services for those queues and does not include a separate `default` queue worker.

Use Celery when:

- work is expensive,
- task durability matters more,
- status polling must survive request boundaries better than in-memory job maps.

---

## 10. Data Flow by Feature

### 10.1 Jira-driven full incident analysis

1. client calls `/api/incident/analysis/start`
2. `incident_analyzer` enters Jira state
3. Jira details are fetched and structured
4. Jira attachments, steps, summary, and comments are mirrored locally
5. logs stage chooses or generates relevant log inputs
6. Plaso event generation produces `events.json`
7. minidump stage extracts callstack and optionally resolves symbols
8. AI assistant consumes incident folder artifacts
9. next-step summary is generated
10. client polls `/api/incident/analysis/status/{jira_id}`

### 10.2 Session-based log analysis

1. client uploads logs/comments/steps/components/time bounds to `/api/logs/upload/*`
2. files are written into the session folder
3. `/api/logs/analysis/prepare` generates `events.json`
4. logs datastore reads that event file for start/end/component metadata
5. `/api/logs/analysis/start` invokes AI analysis on the session ID
6. optional Jira update publishes analysis comments

### 10.3 Crash fingerprint analysis

1. client downloads or uploads dump artifacts into a fingerprint folder
2. symbol resolution is performed inline or through Celery
3. correlated logs are copied/downloaded if needed
4. Plaso generates `events.json` for the fingerprint logs
5. AI assistant analyzes crash callstack + events + Jira mirror data + rootfs manifest
6. optional Jira update publishes the findings

---

## 11. Storage Layout and Naming Conventions

The code assumes several path conventions.

Typical examples:

- `incidents/<jira_id>/jira/summary.json`
- `incidents/<jira_id>/jira/comments.json`
- `incidents/<jira_id>/jira/steps_to_reproduce.json`
- `incidents/<jira_id>/logs/events.json`
- `incidents/<jira_id>/logs/timebound.json`
- `incidents/<jira_id>/minidumps/*.txt`
- `<sessionid_path>/<sessionid>/logs/...`
- `<sessionid_path>/<sessionid>/jira/...`
- `<fingerprint_path>/<fingerprint>/...`

When extending the system, preserve these folder contracts unless you update every consumer.

---

## 12. Known Design Constraints and Caveats

These are current implementation characteristics a developer should know before extending the codebase.

### In-memory state

The following are process-local and not shared across replicas:

- `_pipeline_store` in `analyzers/incident_analyzer.py` (keyed by `(jira_id, owner_identifier)`)
- Jira cache in `core/rdkjiraportal/downloader.py`
- token blacklist in `user_analyzer.py`

Impact:

- multi-worker or multi-pod deployments will have inconsistent state unless these are externalized.

### GET endpoints with request bodies

At least these routes use GET while expecting body payloads:

- log analysis status
- minidump background task status

Impact:

- some clients, API gateways, and caches may not support this pattern well.

### Jenkins route status

This section is no longer current.

Impact:

- Jenkins rootfs and rootfs-manifest endpoints are now worker-backed and return task-oriented responses.

### User persistence backend

User persistence no longer relies on a mutable in-memory JSON DataFrame as the primary backend.

Impact:

- user records/settings are now backed by SQLite to reduce concurrent write races,
- logs/events storage remains JSON/DataFrame-backed because it is generated artifact data rather than user/session state.

### AI provider naming

Provider normalization recognizes only `azure` and `aws`; everything else (including empty string) resolves to `azure`.

Impact:

- callers passing `copilot`, `custom`, or `openai` will receive the `azure` / OpenAI-compatible path.

### Hard-coded AI settings in incident pipeline

`analysis_worker.py` calls `process_incident_request()` which uses the `llm_provider` and `llm_model` values stored in the task record at queue time. The default model in `runner.py` is `claude-4-6-sonnet`.

Impact:

- per-task model selection is possible by passing values in the `start_analysis_task()` call, but the default is fixed in the runner.

### User-scoped incident paths

`app/utils/incident_paths.py` always returns user-scoped paths of the form `<base>/users/<owner>/<identifier>/`. There is no legacy root-level path fallback.

Impact:

- incident artifacts are isolated per user; cross-user access requires explicit shared path configuration.

### Filesystem-heavy architecture

A large part of the workflow depends on local folders and generated files.

Impact:

- path correctness, cleanup, and volume persistence matter operationally.

---

## 13. How to Extend the Backend Safely

### Add a new API capability

Recommended flow:

1. add request/response models in `app/models/`
2. add a route in `app/api/routes/`
3. implement orchestration in an analyzer
4. call downloader or datastore helpers from the analyzer
5. reuse `get_settings()` for new paths/config
6. document any new filesystem contract or environment variable

### Add a new external integration

Recommended structure:

1. create a dedicated adapter folder like existing `*portal/downloader.py`
2. keep HTTP/auth/retry behavior in that adapter
3. keep FastAPI routes thin
4. perform cross-system coordination in an analyzer

### Add new AI input artifacts

Primary extension points:

- `app/core/aiassistant/incidents/ai_analyzer.py`
- `app/core/aiassistant/tools/` (add a new tool module here)
- `app/analyzers/aiassitant_analyzer.py`
- `app/core/aiassistant/runner.py`

Recommended approach:

- keep provider execution generic,
- keep prompt building feature-specific,
- continue returning strict JSON payloads.

### Add a new persistence backend

The datastore packages already define interfaces and proxy modules.

Recommended approach:

1. implement a new concrete database class beside `database_json.py`
2. update the proxy factory to select it
3. keep analyzer code unchanged

---

## 14. Suggested Refactoring Priorities

If the backend will continue to grow, these changes would improve maintainability.

1. move all process-local state to durable/shared storage
2. normalize async job handling around one mechanism instead of mixed BackgroundTasks + in-memory jobs + Celery
3. replace GET-with-body endpoints with query/path/POST patterns
4. extract filesystem path conventions into dedicated helper modules
5. make AI provider/model selection configuration-driven
6. complete or remove partially implemented route paths such as Jenkins download
7. reduce duplicated analyzer logic between session, Jira, and fingerprint analysis paths

---

## 15. Quick Reference by Package

| Package                        | Role                                              |
| ------------------------------ | ------------------------------------------------- |
| `app/main.py`                  | FastAPI bootstrap and router registration         |
| `app/config.py`                | Global settings and path initialization           |
| `app/api/routes/`              | HTTP surface area                                 |
| `app/models/`                  | Pydantic contracts                                |
| `app/analyzers/`               | Feature orchestration and business logic          |
| `app/core/aiassistant/`        | AI provider execution, prompt builders, and tools |
| `app/datastore/users/`         | Local user persistence                            |
| `app/datastore/logs/`          | Event JSON query helpers                          |
| `app/datastore/analysis/`      | AI analysis task persistence                      |
| `app/core/logevents/`          | Log extraction and event generation               |
| `app/core/rdkjiraportal/`      | Jira integration                                  |
| `app/core/rdkanalyticsportal/` | Logs portal integration                           |
| `app/core/rdkstackportal/`     | Crash/minidump integration and symbol work        |
| `app/core/rdkjenkins/`         | Rootfs/manifest download integration              |
| `app/core/rdkportal/`          | Image metadata lookup                             |
| `app/core/flowcontext/`        | Model Gateway model discovery                     |
| `app/core/github/`             | Local manifest relocation helper                  |
| `app/workers/`                 | Celery tasks                                      |
| `app/utils/`                   | Shared helpers such as CodeBig token management   |

---

## 16. Summary

This backend is best understood as a workflow engine around RDK troubleshooting artifacts rather than a classic data API.

The most important implementation ideas are:

- routes are mostly thin,
- analyzers own orchestration,
- downloader modules isolate upstream systems,
- local filesystem structure is part of the application contract,
- Plaso-generated `events.json` is the normalization bridge into AI analysis,
- background execution is currently split across in-memory tasks and Celery.

For new feature work, start in the analyzer layer, keep routes small, preserve the existing storage conventions, and treat path/layout changes as cross-cutting changes.
