# ShareMe Architecture

This document describes the runtime architecture, component responsibilities, and data flows for the ShareMe backend.

---

## 1. System Overview

ShareMe is an orchestration service that automates RDK incident investigation. It pulls artifacts from multiple upstream RDK portals, feeds them through a Plaso-based log-event pipeline, runs AI-assisted analysis, and publishes structured findings back to Jira.

```
+---------------------+  +-------------------+  +-----------------------------+  +------------------+  +-------------------+
|   RDKStackPortal    |  |    RDKPortal      |  |   RDKAnalytics Portal       |  |   RDKJenkins     |  |    RDKJira        |
|  (crash dumps /     |  | (image metadata)  |  |  (log bundles / metadata)   |  | (rootfs / CI)    |  | (ticket metadata) |
|   fingerprints)     |  |                   |  |                              |  |                   |  |                   |
+----------+----------+  +---------+---------+  +--------------+--------------+  +--------+---------+  +--------+----------+
           |                       |                           |                           |                      |
           |                       |                           |                           |                      |
           +---------------------------------------------------------------------------------------------------------------------------+
                                                               |
                                              +----------------+----------------+
                                              |       shareme-backend        |
                                              |  (FastAPI / uvicorn)             |
                                              |                                  |
                                              |  Layers:                         |
                                              |   Routes  → app/api/routes/      |
                                              |   Analyzers → app/analyzers/     |
                                              |   Adapters  → app/core/          |
                                              |   Datastore → app/datastore/     |
                                              +------+------------------+--------+
                                                     |                  |
                          +--------------------------+                  +------------------------+
                          |                                                                      |
               +----------+-----------+                                            +------------+----------+
               |   shareme-redis   |                                            |      AI Provider      |
               |  (Celery broker +     |                                            | (OpenAI-compatible    |
               |   result backend)     |                                            |  Model Gateway /      |
               +----------+-----------+                                            |  CodeBig token flow)  |
                          |                                                         +-----------------------+
          +---------------+-------------------+------------------+------------------+
          |               |                   |                  |                  |
+---------+--------+ +----+----------+ +------+-------+ +--------+------+ +---------+-------+
| celery-analysis  | |celery-minidump| |celery-rootfs  | |celery-jenkins | |  celery-events  |
| (AI analysis     | |(symbol        | |(rootfs        | |(Jenkins       | |(Plaso log-event |
|  tasks)          | | resolution)   | | downloads)    | | downloads)    | | generation)     |
+------------------+ +---------------+ +---------------+ +---------------+ +-----------------+
```

---

## 2. Runtime Components

### 2.1 shareme-backend (FastAPI / uvicorn)

Entry point: `app/main.py`

- Boots uvicorn, configures rotating file + console logging.
- Mounts twelve feature routers under `/api/*`.
- Registers global exception handlers for validation errors, upstream timeouts, and connection failures.
- Initializes all configured directories via `get_settings()` on startup.

### 2.2 shareme-redis

- Redis instance used as the Celery broker and result backend.
- Also used by `app/utils/task_coordination.py` for distributed download locks and task metadata TTL.

### 2.3 Celery Workers

| Service           | Queue      | Worker module                 | Responsibility                              |
| ----------------- | ---------- | ----------------------------- | ------------------------------------------- |
| `celery-analysis` | `analysis` | `app.workers.analysis_worker` | AI-assisted incident and log analysis tasks |
| `celery-minidump` | `minidump` | `app.workers.minidump_worker` | Minidump symbol resolution                  |
| `celery-rootfs`   | `rootfs`   | `app.workers.rootfs_worker`   | Rootfs and rootfs-manifest downloads        |
| `celery-jenkins`  | `jenkins`  | `app.workers.jenkins_worker`  | Jenkins artifact downloads                  |
| `celery-events`   | `events`   | `app.workers.events_worker`   | Plaso log-event generation                  |

Workers write logs to `/data/workerlogs/`. All workers share the same Redis broker and load credentials from `.env-backend` and `.env-backend.secret`.

---

## 3. Internal Layer Architecture

```
HTTP Request
     │
     ▼
┌──────────────────────────────┐
│   app/api/routes/            │  Input validation (Pydantic), auth, safe_route decorator
│   (route handlers)           │  → 403 on PermissionError, 504 on upstream timeout/connection
└──────────────┬───────────────┘
               │ delegates to
               ▼
┌──────────────────────────────┐
│   app/analyzers/             │  Orchestration & business logic
│   (analyzer layer)           │  Cross-module coordination, result shaping
└──────────────┬───────────────┘
               │ calls
               ▼
┌──────────────────────────────┐
│   app/core/<integration>/    │  Downloader-style adapters, one folder per upstream
│   (adapter layer)            │  rdkjiraportal, rdkanalyticsportal, rdkstackportal,
│                              │  rdkjenkins, rdkportal, flowcontext, github, logevents
└──────────────┬───────────────┘
               │ persists to
               ▼
┌──────────────────────────────┐
│   app/datastore/             │  JSON-backed stores: users, logs events, analysis tasks
│   (persistence layer)        │  SQLite-backed user/settings store
└──────────────────────────────┘
```

---

## 4. API Route Reference (summary)

| Router           | Mount              | Purpose                                                                    |
| ---------------- | ------------------ | -------------------------------------------------------------------------- |
| `dashboard.py`   | `/api/dashboard`   | List/delete incidents, get incident file metadata, download incident files |
| `user.py`        | `/api/user`        | Login, token issuance, user settings                                       |
| `health.py`      | `/api/health`      | Service health summary, host resource metrics                              |
| `jira.py`        | `/api/jira`        | Fetch Jira ticket details, write analysis comments                         |
| `logs.py`        | `/api/logs`        | Upload logs, fetch by MAC, AI log analysis, publish to Jira                |
| `minidump.py`    | `/api/minidump`    | Query crashes, symbol resolution, AI crash analysis, publish to Jira       |
| `jenkins.py`     | `/api/jenkins`     | Worker-backed rootfs and rootfs-manifest task flows                        |
| `rdkportal.py`   | `/api/rdkportal`   | Image metadata from RDK portal                                             |
| `aiassistant.py` | `/api/aiassistant` | Start/poll/cancel/delete AI analysis tasks                                 |
| `incident.py`    | `/api/incident`    | Full end-to-end incident analysis pipeline                                 |
| `github.py`      | `/api/github`      | Rootfs manifest download via Jenkins                                       |
| `flowcontext.py` | `/api/flowcontext` | Model Gateway model discovery                                              |

---

## 5. Incident Analysis Pipeline

The `incident_analyzer.py` runs a full workflow as a state machine (using `python-statemachine`). Stages execute in sequence:

```
POST /api/incident/analysis/start
          │
          ▼ asyncio.create_task()
   ┌──────────────────┐
   │  Jira stage       │  Fetch ticket metadata, parse description via AI, download attachments
   └──────┬───────────┘
          │
   ┌──────▼───────────┐
   │  Logs stage       │  Pull log bundles from analytics portal, run Plaso, build events.json
   └──────┬───────────┘
          │
   ┌──────▼───────────┐
   │  Minidump stage   │  Fetch crashes from Stack Portal, resolve symbols, correlate with logs
   └──────┬───────────┘
          │
   ┌──────▼───────────┐
   │  AI analysis      │  Enqueue analysis task → celery-analysis → AI Provider
   └──────┬───────────┘
          │
   ┌──────▼───────────┐
   │  Next step        │  Summarize, publish findings to Jira
   └──────────────────┘

GET /api/incident/analysis/status/{jira_id}  ← polled by frontend
```

Each pipeline instance is keyed by `(jira_id, owner_identifier)` so concurrent users are fully isolated.

---

## 6. AI Assistant Execution Path

```
AiAssistantAnalyzer.start_analysis_task()
          │
          ▼ apply_async() → celery-analysis queue
   analysis_worker.run_analysis_task()
          │
          ▼
   app/core/aiassistant/runner.py
          │
          ▼ provider selection (azure / aws → OpenAI-compatible)
   app/core/aiassistant/openai_run.py
          │  CodeBig token flow → bearer token
          │  langchain_openai.ChatOpenAI → Model Gateway base URL
          ▼
   Prompt builder (per analysis type)
          │
          ├── incidents/ai_analyzer.py  ← logs/events.json + jira/*.json + minidump callstacks
          ├── logs/ai_analyzer.py       ← log session events
          └── jira/                     ← Jira description parsing
```

Model default: `claude-4-6-sonnet` (via `normalize_model_name()`).

---

## 7. Incident Storage Layout

All artifacts are stored under a per-user scoped path:

```
<base>/
└── users/
    └── <owner_identifier>/
        └── <ticket_id>/
            ├── jira/
            │   ├── summary.json
            │   ├── steps_to_reproduce.json
            │   └── comments.json
            ├── logs/
            │   └── events.json          ← Plaso output
            └── <fingerprint>/
                ├── dumps/
                ├── logs/
                └── rootfs/
```

To reset incident data during development, delete the configured base directories and restart the services.

---

## 8. External Integrations

| System                      | Purpose                                               | Adapter location                                 |
| --------------------------- | ----------------------------------------------------- | ------------------------------------------------ |
| RDKJira Portal              | Ticket metadata, attachment download, comment publish | `app/core/rdkjiraportal/`                        |
| RDKAnalytics Portal         | Log bundle metadata and download by MAC               | `app/core/rdkanalyticsportal/`                   |
| RDKStack Portal             | Crash fingerprints, dump downloads, symbol resolution | `app/core/rdkstackportal/`                       |
| RDKJenkins                  | Rootfs image and manifest downloads, CI job metadata  | `app/core/rdkjenkins/`                           |
| RDKPortal                   | Device image metadata                                 | `app/core/rdkportal/`                            |
| Plaso (logevents)           | Log artifact extraction and timeline event generation | `app/core/logevents/`                            |
| FlowContext / Model Gateway | LLM model discovery and AI inference endpoint         | `app/core/flowcontext/`, `app/core/aiassistant/` |
| GitHub                      | Rootfs manifest retrieval (via Jenkins)               | `app/core/github/`                               |

---

## 9. Configuration

All runtime settings are centralized in `app/config.py` via a `pydantic-settings` `Settings` model loaded from environment variables. Key categories:

- Portal endpoints and API tokens
- Filesystem paths (incidents, uploads, logs, dumps, rootfs, fingerprints)
- JWT and user database settings
- CodeBig token settings (shared + optional OpenAI-specific override)
- Plaso output settings
- Celery broker/backend URLs
- FlowContext / Model Gateway base URL and model name
- Logging path, level, rotation settings

`get_settings()` is cached via `lru_cache()` and eagerly creates all configured directories on first call.
