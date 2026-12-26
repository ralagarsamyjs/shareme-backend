# ClearTicket

## Local Docker setup

### 1. Prepare environment files

- Base non-secret settings live in [.env-backend](.env-backend)
- Secret values should live in `.env-backend.secret`
- Start from the checked-in template:

```bash
cp .env-backend.secret.example .env-backend.secret
```

Fill in the real local values in `.env-backend.secret` and do not commit that file.

For GitHub source download tasks that clone private or restricted repositories, set:

- github_token_rdke=<PAT with read access to rdk-e/org repos>
- github_token_rdkcentral=<PAT with read access to rdkcentral/org repos>

Optional if you prefer explicit username+PAT authentication:

- rdke_repos_access_username=<your GitHub username>
- rdkcentral_repos_access_username=<your GitHub username>

These are read by backend and Celery worker containers through compose env_file settings.

### 2. Start the backend stack

This repository uses [compose.yaml](compose.yaml) to run:

- `clearticket-backend`
- `clearticket-redis`
- `celery-worker-analysis`
- `celery-worker-heavy`
- `celery-worker-rootfs`
- `celery-worker-jenkins`
- `celery-worker-events`

Run:

```bash
docker compose up --build
```

### 3. Verify the backend

```text
API docs: http://127.0.0.1:8000/docs
Health: GET /healthz
```

Useful commands:

```bash
docker logs -f clearticket-backend
docker logs -f celery-worker-analysis
docker logs -f celery-worker-heavy
docker compose down
```

## RDK Gateway incident analysis

Set `rdk_llm_gateway_base_url` to the gateway's OpenAI-compatible base URL
(ending in `/rdk_llm_gateway/openai/v1`) in both the API and analysis worker
environments. Both processes must share the users datastore and encryption
secret so the worker can retrieve the owner's cached API token.

`POST /api/aiassistant/analysis/start` accepts:

```json
{
  "identifier": "PROJ-123",
  "type_of_analysis": "crash",
  "process_name": "example-process",
  "llm_account": "rdk-llm-gateway",
  "llm_provider": "openai",
  "llm_model": "gpt-5-mini"
}
```

These are the default model selection values for this endpoint. For
logs/minidump analysis endpoints with model selection fields, select the same
account and an exact model ID from `/models`. Legacy accounts remain available.
For compatibility with older UI versions, an empty/`default` account with
provider `openai`, or provider label `RDK LLM Gateway`, also selects the gateway.
Unsupported routing and missing/invalid analysis output fail the task; an error
description is not treated as a successful analysis report.
The authenticated owner must have an NTID; tokens are retrieved server-side,
not placed in Celery task arguments.

Analysis uses non-streaming Chat Completions inside the existing Celery task;
poll the existing status endpoint for completion. Models advertising tool
support use local evidence tools in a bounded multi-turn conversation. Other
models receive inline evidence. Gateway prompts are rebuilt to match the
selected model's capabilities. Failed requests, empty/truncated responses, and
tool-loop exhaustion fail the task rather than produce a successful report.

For `copilot-*` model IDs, complete the gateway's GitHub Copilot authentication
first. Selecting such a model does not initiate device authentication. Use the
exact ID returned by the authenticated model catalog; unavailable and embedding
models are rejected. No particular model's analysis quality is guaranteed.

## Native Python setup

If you want to run without Docker:

### Prerequisites

- Python 3.12.8
- [uv](https://docs.astral.sh/uv/) 0.14.0 or newer
- Debian/Ubuntu host (for automatic Redis installation via `run_worker.sh`)
- `sudo` access (required to install systemd services and configure Redis)

### Create and synchronize the environment

```bash
uv sync --locked --python 3.12.8
```

This creates `.venv` and installs dependencies from `pyproject.toml` using `uv.lock`.

### Environment files

- Base non-secret settings: [.env-backend](.env-backend)
- Secret values: `.env-backend.secret`

For minidump/rootfs analysis, configure temporary extraction on `/data` (EFS) to avoid filling container `/tmp`:

```env
rdkstack_temp_path=/data/tmp/rdkstackportal_rootfs
```

Rootfs extraction uses `TemporaryDirectory`, so this workspace is removed automatically after each task.

### Start the API

`run_app.sh` calls `setup.sh`, synchronizes the uv environment, loads `.env-backend`, and starts the uvicorn server:

```bash
./run_app.sh
```

For direct uv execution:

```bash
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Install and start the Celery workers

`run_worker.sh` performs the following steps:

1. Installs Redis (`apt-get`) if not present, then starts and verifies it.
2. Creates the worker log directory at `/data/workerlogs`.
3. Installs and enables the following systemd services from templates in `tools/celery-worker/`, substituting `PROJECT_DIR`, `VENV_DIR`, and `SERVICE_USER` at install time:
   - `celery-minidump.service`
   - `celery-analysis.service`
   - `celery-rootfs.service`
   - `celery-jenkins.service`
   - `celery-events.service`

```bash
./run_worker.sh
```

The worker systemd units load `.env-backend` and `.env-backend.secret` when present, but they do not fail if one of those files is missing.

Useful checks:

```bash
systemctl status celery-minidump.service --no-pager
journalctl -u celery-minidump.service -n 50 --no-pager
systemctl status celery-analysis.service --no-pager
journalctl -u celery-analysis.service -n 50 --no-pager
```

## Incident storage layout

All incident artifacts are stored under a per-user scoped path:

```
<base>/users/<owner_identifier>/<ticket_id>/
```

To reset incident data during development, simply delete the configured base directories and restart the services.

# Example Requests

Log Analysis

Core Dump Analysis

##########################################################################

# RDK stack Portal

```
US: https://rdkstacktrace.stb.r53.xcal.tv/
Sky: https://rdkstacktrace.r53.xcal.sky
Foxtel: https://rdkstacktrace.foxtel.r53.xcal.tv/
```

# RDK Jenkin portal

```
RDK-V :
RDK-E : https://rdkjenkins-e.stb.r53.xcal.tv/jenkins/
```

# RDK Log Analysis Portal

```
US: https://rdkanalyticsportal.stb.r53.xcal.tv/home/#/logs
Sky: https://rdkanalyticsportal.r53.xcal.sky/#/logs
Foxtel: https://rdkanalyticsportal.foxtel.r53.xcal.tv/#/logs/file
```

# RDK Jira portal

# RDK github repo

# github copilot installation

To upgrade GitHub CLI and Copilot CLI extension:

Upgrade GitHub CLI:

Download the latest .deb from: https://github.com/cli/cli/releases/tag/v2.86.0
Run:
sudo dpkg -i gh\_\*\_linux_amd64.deb
Upgrade Copilot CLI extension:

Run:
gh extension upgrade github/gh-copilot
Verify versions:

gh --version
gh copilot --version

# application version

v1.0.28
