#!/usr/bin/env bash

# Redirect all output to a log file for debugging systemd ExecStartPre
# exec > /tmp/setup.log 2>&1
# set -x

# Create (if needed) and activate a uv-managed virtual environment.
set -e

# Resolve the directory of this script (works even if called via symlink or sourced)
SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
VENV_DIR="$SCRIPT_DIR/.venv"

PYTHON_VERSION="3.12.8"

if [ -f "/.dockerenv" ] || grep -qaE '(docker|containerd|kubepods)' /proc/1/cgroup 2>/dev/null; then
  RUNNING_IN_CONTAINER=1
else
  RUNNING_IN_CONTAINER=0
fi

SKIP_REQUIREMENTS_INSTALL="${SKIP_REQUIREMENTS_INSTALL:-0}"
SKIP_SYSTEM_PROVISIONING="${SKIP_SYSTEM_PROVISIONING:-$RUNNING_IN_CONTAINER}"

if ! command -v uv >/dev/null 2>&1; then
  echo "Error: uv is required. Install it from https://docs.astral.sh/uv/" >&2
  return 1 2>/dev/null || exit 1
fi

UV_DEFAULT_TIMEOUT_SECONDS="${UV_DEFAULT_TIMEOUT_SECONDS:-180}"
UV_RETRIES_COUNT="${UV_RETRIES_COUNT:-12}"

uv_sync_with_retry() {
  local max_attempts=3
  local attempt=1

  while [ "$attempt" -le "$max_attempts" ]; do
    if UV_HTTP_TIMEOUT="$UV_DEFAULT_TIMEOUT_SECONDS" uv sync --locked --no-dev "$@"; then
      return 0
    fi

    echo "uv sync attempt $attempt/$max_attempts failed." >&2
    attempt=$((attempt + 1))
  done

  echo "uv sync failed after $max_attempts attempts." >&2
  return 1
}

REQUIREMENTS_FILE="$SCRIPT_DIR/requirements.txt"
REQUIREMENTS_MARKER="$VENV_DIR/.requirements-installed"

uv_sync_with_retry --project "$SCRIPT_DIR"
source "$VENV_DIR/bin/activate"

pip_install_with_retry() {
  # uv has already installed the project dependencies; retain this compatibility
  # shim for the legacy setup section below.
  return 0
}

# Optional: show where we are
echo "Activated: $(python -V) @ $VENV_DIR"

# Install dependencies if needed using a requirements.txt file
if [ -f "$REQUIREMENTS_FILE" ]; then
  if [ "$SKIP_REQUIREMENTS_INSTALL" = "1" ] && [ -f "$REQUIREMENTS_MARKER" ]; then
    echo "Dependencies already prepared. Skipping pip install."
  else
    echo "Installing dependencies from $REQUIREMENTS_FILE"
    pip_install_with_retry -r "$REQUIREMENTS_FILE"
    touch "$REQUIREMENTS_MARKER"
  fi
fi

# Finished setup
echo "Setup complete. Virtual environment is ready."
