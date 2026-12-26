#!/usr/bin/bash

set -e


# Resolve the directory of this script (works even if called via symlink)
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VENV_DIR="$SCRIPT_DIR/.venv"

if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install uv before starting the workers." >&2
  exit 1
fi

echo "Synchronizing the uv environment"
uv sync --locked --no-dev --project "$SCRIPT_DIR"

# --- Celery worker setup ---
# install redis server if not already installed (assumes Debian/Ubuntu)
if ! command -v redis-server >/dev/null 2>&1; then
  echo "Redis server not found. Installing Redis server..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y redis-server
    sudo systemctl enable redis-server
    sudo systemctl start redis-server
  else
    echo "Error: Package manager not found. Please install Redis server manually." >&2
    exit 1
  fi
else
  echo "Redis server is already installed: $(which redis-server)"
  if ! systemctl is-active --quiet redis-server; then
    echo "Redis server is not running. Starting Redis server..."
    sudo systemctl start redis-server
  fi
fi

# Verify Redis is reachable
if ! redis-cli ping 2>/dev/null | grep -q PONG; then
  echo "Error: Redis server is not responding. Please check the Redis service." >&2
  exit 1
fi
echo "Redis server is running and reachable."

# install celery worker systemd services
# Uses envsubst to substitute PROJECT_DIR, VENV_DIR, SERVICE_USER into the templates at install time
CELERY_ANALYSIS_TEMPLATE="$SCRIPT_DIR/tools/celery-worker/celery-analysis.service"
CELERY_ANALYSIS_SERVICE="celery-analysis.service"
CELERY_LOGS_DIR="/data/workerlogs"

# Export substitution variables once (shared by both services)
export PROJECT_DIR="$SCRIPT_DIR"
export VENV_DIR="$VENV_DIR"
export SERVICE_USER="$(whoami)"

# Ensure the log directory exists before any service starts
mkdir -p "$CELERY_LOGS_DIR"
sudo mkdir -p "$CELERY_LOGS_DIR"
sudo chown "$SERVICE_USER":"$SERVICE_USER" "$CELERY_LOGS_DIR"

install_celery_service() {
  local template="$1"
  local service_name="$2"

  if [ -z "$template" ] || [ -z "$service_name" ]; then
    echo "Error: Celery service template path or service name is empty. Check the run_worker.sh configuration." >&2
    return 1
  fi

  if [ ! -f "$template" ]; then
    echo "Warning: Celery service template not found at $template. Skipping."
    return
  fi

  echo "(Re)installing $service_name from current directory..."
  # Stop and disable the service if it exists
  sudo systemctl stop "$service_name" 2>/dev/null || true
  sudo systemctl disable "$service_name" 2>/dev/null || true
  # Remove the old service file if it exists
  sudo rm -f "/etc/systemd/system/$service_name"
  # Install the service from the current template
  envsubst < "$template" | sudo tee /etc/systemd/system/$service_name > /dev/null
  sudo systemctl daemon-reload
  sudo systemctl enable "$service_name"
  sudo systemctl start "$service_name"
  echo "$service_name installed and started."
}

install_celery_service "$CELERY_ANALYSIS_TEMPLATE" "$CELERY_ANALYSIS_SERVICE"