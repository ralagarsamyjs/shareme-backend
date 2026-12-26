# ShareMe Local Deployment Guide (Ubuntu 24.04)

This guide describes how to build, configure, and run the **ShareMe** backend stack locally using **Docker** and **Docker Compose** on **Ubuntu 24.04 LTS**. It is intended for development, testing, and internal demos.

---

## 📋 Prerequisites

Ensure the following are available before you begin:

- **Operating System:** Ubuntu 24.04 LTS
- **Credentials:**
  - Comcast LDAP credentials **or**
  - A valid Robot Account token
- **Docker:** Docker Engine & Docker Compose Plugin installed
- **Configuration:** A valid `.env` file placed in your deployment directory

> ✅ Tip: Verify Docker installation with `docker --version` and `docker compose version`

---

## 📥 1. Source Preparation

Clone or open the ShareMe repository locally. This compose setup builds images from the local source tree, so no registry login or image pull is required.

```bash
# Example
git clone <your-shareme-repo-url>
cd shareme-backend
```

---

## 🚀 2. Local Setup (Docker Compose)

### 2.1 Create `compose.yaml`

Create a file named `compose.yaml` in your working directory and add the following configuration:

```yaml
services:
  shareme-redis:
    build:
      context: .
      dockerfile: Dockerfile.redis
    container_name: shareme-redis
    ports:
      - '6379:6379'

  shareme-backend:
    build:
      context: .
      dockerfile: Dockerfile.app
    container_name: shareme-backend
    ports:
      - '8000:8000' # Host:Container
    env_file:
      - .env-backend
    depends_on:
      - shareme-redis

  celery-worker-analysis:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: celery-worker-analysis
    env_file:
      - .env-backend
    environment:
      CELERY_APP: app.workers.analysis_worker.celery_app
      CELERY_QUEUES: analysis
      CELERY_CONCURRENCY: '4'
      CELERY_BROKER_URL: redis://shareme-redis:6379/0
      CELERY_BACKEND_URL: redis://shareme-redis:6379/0
    depends_on:
      - shareme-redis

  celery-worker-heavy:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: celery-worker-heavy
    env_file:
      - .env-backend
    environment:
      CELERY_APP: app.workers.minidump_worker.celery_app
      CELERY_QUEUES: heavy
      CELERY_CONCURRENCY: '1'
      CELERY_BROKER_URL: redis://shareme-redis:6379/0
      CELERY_BACKEND_URL: redis://shareme-redis:6379/0
    depends_on:
      - shareme-redis

  celery-worker-rootfs:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: celery-worker-rootfs
    env_file:
      - .env-backend
    environment:
      CELERY_APP: app.workers.rootfs_worker.celery_app
      CELERY_QUEUES: rootfs
      CELERY_CONCURRENCY: '2'
      CELERY_BROKER_URL: redis://shareme-redis:6379/0
      CELERY_BACKEND_URL: redis://shareme-redis:6379/0
    depends_on:
      - shareme-redis

  celery-worker-jenkins:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: celery-worker-jenkins
    env_file:
      - .env-backend
    environment:
      CELERY_APP: app.workers.jenkins_worker.celery_app
      CELERY_QUEUES: jenkins
      CELERY_CONCURRENCY: '2'
      CELERY_BROKER_URL: redis://shareme-redis:6379/0
      CELERY_BACKEND_URL: redis://shareme-redis:6379/0
    depends_on:
      - shareme-redis

  celery-worker-events:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: celery-worker-events
    env_file:
      - .env-backend
    environment:
      CELERY_APP: app.workers.events_worker.celery_app
      CELERY_QUEUES: events
      CELERY_CONCURRENCY: '2'
      CELERY_BROKER_URL: redis://shareme-redis:6379/0
      CELERY_BACKEND_URL: redis://shareme-redis:6379/0
    depends_on:
      - shareme-redis
```

### 2.2 Start the Application Stack

Run the following command from the directory containing `compose.yaml`:

```bash
sudo docker compose up --build -d
```

✅ Once started, the backend API will be available at:

```
http://localhost:8000
```

---

## 🔄 3. Updating to New Versions

When the local source changes:

1. Rebuild the images.
2. Restart the stack:

```bash
sudo docker compose up --build -d
```

---

## 🛠️ 4. Common Operations & Troubleshooting

### Native backend worker setup

For non-Docker local development, run `./run_worker.sh`. It synchronizes the uv environment and provisions and starts the following systemd-managed Celery workers in addition to Redis:

- `celery-analysis.service`
- `celery-heavy.service`
- `celery-rootfs.service`
- `celery-jenkins.service`
- `celery-events.service`

These map to the `analysis`, `heavy`, `rootfs`, `jenkins`, and `events` queues used by the backend.

Environment files for native backend and worker runs:

- `.env-backend` contains the base non-secret deployment settings.
- `.env-backend.secret` contains secrets for local development.
- `.env` is optional and may be used for local defaults.

Recommended additional variable in `.env-backend` for rootfs extraction workspace:

```env
rdkstack_temp_path=/data/tmp/rdkstackportal_rootfs
```

This keeps large temporary extraction data on `/data` (EFS) instead of container `/tmp`. Extraction uses a temporary directory per task and removes it automatically when the task completes.

The worker unit files load all three files with optional `EnvironmentFile=-...` entries, so a missing file does not prevent the service from starting.

Useful commands:

```bash
./run_worker.sh

sudo systemctl status celery-analysis.service
sudo systemctl status celery-heavy.service
sudo systemctl status celery-rootfs.service
sudo systemctl status celery-jenkins.service
sudo systemctl status celery-events.service

sudo journalctl -u celery-events.service -f
sudo journalctl -u celery-heavy.service -n 50 --no-pager
```

### Useful Commands

```bash
# Monitor Backend logs
sudo docker logs -f shareme-backend

# Monitor worker logs
sudo docker logs -f celery-worker-analysis
sudo docker logs -f celery-worker-heavy
sudo docker logs -f celery-worker-rootfs
sudo docker logs -f celery-worker-jenkins
sudo docker logs -f celery-worker-events

# Enter Backend container shell
sudo docker exec -it shareme-backend /bin/bash

# Check running containers
sudo docker ps

# Stop and remove the stack
sudo docker compose down
```

---

## ✅ 5. Verification Checklist

- [ ] Docker services are running without errors
- [ ] Backend is accessible internally on port `8000`
- [ ] Redis and required Celery workers are running
- [ ] Backend logs show successful startup

---

## ❗ Common Issues

| Issue                                    | Resolution                                                                                                   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `docker compose build` fails             | Verify the repo contains `Dockerfile.app`, `Dockerfile.worker`, `Dockerfile.redis`, and required local files |
| Workers are up but tasks do not progress | Verify Redis is healthy and the worker containers are running                                                |
| Port already in use                      | Change host port mapping in `compose.yaml`                                                                   |

---

## 📎 Notes

- Do **not** commit `.env` files to source control.
- Use `docker compose down -v` if a clean reset is required.
- Keep `.env-backend` aligned with the backend and worker requirements.

---

**Document Version:** 1.0  
**Last Updated:** April 2026
