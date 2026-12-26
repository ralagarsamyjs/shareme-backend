#!/usr/bin/env bash

# Redirect all output to a log file for debugging systemd ExecStartPre
# exec > /tmp/setup.log 2>&1
# set -x

# Create (if needed) and activate a .venv alongside this script.
set -e

# Resolve the directory of this script (works even if called via symlink or sourced)
# Use BASH_SOURCE[0] when sourced, $0 when executed
SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
VENV_DIR="$SCRIPT_DIR/.venv"

PYTHON_VERSION="3.12.8"
REQUIREMENTS_FILE="$SCRIPT_DIR/requirements.txt"
REQUIREMENTS_MARKER="$VENV_DIR/.requirements-installed"

if [ -f "/.dockerenv" ] || grep -qaE '(docker|containerd|kubepods)' /proc/1/cgroup 2>/dev/null; then
  RUNNING_IN_CONTAINER=1
else
  RUNNING_IN_CONTAINER=0
fi

SKIP_REQUIREMENTS_INSTALL="${SKIP_REQUIREMENTS_INSTALL:-0}"
SKIP_SYSTEM_PROVISIONING="${SKIP_SYSTEM_PROVISIONING:-$RUNNING_IN_CONTAINER}"
PIP_DEFAULT_TIMEOUT_SECONDS="${PIP_DEFAULT_TIMEOUT_SECONDS:-180}"
PIP_RETRIES_COUNT="${PIP_RETRIES_COUNT:-12}"

pip_install_with_retry() {
  local max_attempts=3
  local attempt=1

  while [ "$attempt" -le "$max_attempts" ]; do
    if pip install --timeout "$PIP_DEFAULT_TIMEOUT_SECONDS" --retries "$PIP_RETRIES_COUNT" --progress-bar off "$@"; then
      return 0
    fi

    echo "pip install attempt $attempt/$max_attempts failed."
    attempt=$((attempt + 1))
  done

  echo "pip install failed after $max_attempts attempts: $*" >&2
  return 1
}

if command -v pyenv >/dev/null 2>&1; then
  pyenv install -s "$PYTHON_VERSION"
  pyenv local "$PYTHON_VERSION"
else
  echo "pyenv not found. Using existing Python interpreter."
fi

# Prefer $PYTHON if provided, else use python3
PY_BIN="${PYTHON:-python}"

# Ensure python 3.12.8 is available
if ! command -v "$PY_BIN" >/dev/null 2>&1; then
  echo "Error: '$PY_BIN' not found. Install Python 3.12.8 or set the PYTHON env var to a Python 3.12.8 executable." >&2
  # Return if sourced, else exit
  return 1 2>/dev/null || exit 1
fi

# Create the venv if missing or incomplete
if [ ! -d "$VENV_DIR" ] || [ ! -f "$VENV_DIR/bin/activate" ]; then
  echo "Creating virtual environment at: $VENV_DIR"
  "$PY_BIN" -m venv "$VENV_DIR"

  # Ensure pip is present and reasonably up to date (best-effort)
  "$VENV_DIR/bin/python" -m ensurepip --upgrade >/dev/null 2>&1 || true
  "$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel >/dev/null 2>&1 || true
fi

# Activate the venv in the current shell
# (POSIX sh uses '.' instead of 'source')
source "$VENV_DIR/bin/activate"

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

# --- plaso setup ---
# Check if plaso is installed, if not, install it in the venv
if ! command -v log2timeline >/dev/null 2>&1; then
  echo "Plaso not found. Installing plaso in the virtual environment..."
  pip_install_with_retry plaso
else
  echo "Plaso is already installed: $(which log2timeline)"
fi
list_parsers=()
list_formatters=()
# check custom parser are in place
CUSTOM_PARSERS_DIR="$SCRIPT_DIR/app/core/logevents/parsers"
if [ -d "$CUSTOM_PARSERS_DIR" ] && [ "$(ls -A $CUSTOM_PARSERS_DIR)" ]; then
  echo "Custom Plaso parsers found in $CUSTOM_PARSERS_DIR"

  list_files() {
    for file in "$1"/*; do
      if [ -d "$file" ]; then
        if [ "$(basename "$file")" != "__pycache__" ]; then
          list_files "$file"
        fi
      else
        echo "$(basename "$file")"
      fi
    done
  }
  # Capture the function output into the variable
  list_parsers=$(list_files "$CUSTOM_PARSERS_DIR")
  echo "$list_parsers"
else
  echo "Warning: No custom Plaso parsers found in $CUSTOM_PARSERS_DIR. Ensure your custom parsers are in place if needed."
fi


CUSTOM_FORMATTERS_DIR="$SCRIPT_DIR/app/core/logevents/formatters"
if [ -d "$CUSTOM_FORMATTERS_DIR" ] && [ "$(ls -A $CUSTOM_FORMATTERS_DIR)" ]; then
  echo "Custom Plaso formatters found in $CUSTOM_FORMATTERS_DIR"

  list_files() {
    for file in "$1"/*; do
      if [ -d "$file" ]; then
        if [ "$(basename "$file")" != "__pycache__" ]; then
          list_files "$file"
        fi
      else
        echo "$(basename "$file")"
      fi
    done
  }
  # Capture the function output into the variable
  list_formatters=$(list_files "$CUSTOM_FORMATTERS_DIR")
  echo "$list_formatters"
else
  echo "Warning: No custom Plaso formatters found in $CUSTOM_FORMATTERS_DIR. Ensure your custom formatters are in place if needed."
fi

# Get the site-packages path from pip
SITE_PACKAGES=$(pip show plaso | grep "Location:" | cut -d' ' -f2)
PLASO_PARSERS_DIR="$SITE_PACKAGES/plaso/parsers"
PLASO_DATA_DIR="$SITE_PACKAGES/plaso/data"
PLASO_FORMATTERS_DIR="$SITE_PACKAGES/plaso/data/formatters"
CUSTOM_DATA_DIR="$SCRIPT_DIR/app/core/logevents/data"

if [ -d "$PLASO_PARSERS_DIR" ] && [ -n "$list_parsers" ]; then
    # check custom parser is already in the plaso parsers directory
    for parser in $list_parsers; do
      if [ -f "$PLASO_PARSERS_DIR/$parser" ]; then
        echo "Custom parser $parser already exists in Plaso parsers directory."
      else
        echo "Custom parser $parser not found in Plaso parsers directory. It will be copied."
        cp -rf "$CUSTOM_PARSERS_DIR/$parser" "$PLASO_PARSERS_DIR/"
        # register the custom parsers with plaso (if needed)
        # Note: Plaso should automatically detect parsers in the parsers directory, 
        # but if registration is needed, it would typically involve adding them to the plaso configuration 
        # or ensuring they are in the correct directory structure. 
        # Check Plaso documentation for any specific registration steps if required.
        # Path to the Plaso parsers' __init__.py
        INIT_FILE="$PLASO_PARSERS_DIR/__init__.py"

        if [ -f "$INIT_FILE" ]; then
          echo "Registering custom parsers in $INIT_FILE..."
          
          # Get the module name (filename without .py extension)
          parser_file_name=$PLASO_PARSERS_DIR/$parser
          module_name=$(basename "$parser_file_name" .py)
          
          # Check if the import already exists to avoid duplicates
          if ! grep -q "from plaso.parsers import $module_name" "$INIT_FILE"; then
            echo "from plaso.parsers import $module_name" >> "$INIT_FILE"
            echo "  - Registered: $module_name"
          else
            echo "  - $module_name already registered."
          fi
        else
          echo "Error: $INIT_FILE not found. Cannot register parsers."
        fi
      fi
    done
else
  echo "Warning: Plaso parsers directory not found. Custom parsers will not be copied. Check your Plaso installation."
fi  

if [ -d "$PLASO_FORMATTERS_DIR" ] && [ -n "$list_formatters" ]; then
    # check custom formatters are already in the plaso formatters directory
    for formatter in $list_formatters; do
      if [ -f "$PLASO_FORMATTERS_DIR/$formatter" ]; then
        echo "Custom formatter $formatter already exists in Plaso formatters directory."
      else
        echo "Custom formatter $formatter not found in Plaso formatters directory. It will be copied."
        cp -rf "$CUSTOM_FORMATTERS_DIR/$formatter" "$PLASO_FORMATTERS_DIR/"
      fi
    done
else
  echo "Warning: Plaso formatters directory not found. Custom formatters will not be copied. Check your Plaso installation."
fi

# upate the recorded_time in timeliner.yaml to use the recorded_time from the custom parsers
CUSTOM_DATA_DIR_FILE="$CUSTOM_DATA_DIR/timeliner.yaml"
TIMELINE_FILE="$PLASO_DATA_DIR/timeliner.yaml"
if [ -f "$TIMELINE_FILE" ] && [ -f "$CUSTOM_DATA_DIR_FILE" ]; then
  echo "Updating timeline formatter to use recorded_time from custom parsers..."
  cp -rf "$CUSTOM_DATA_DIR_FILE" "$TIMELINE_FILE"
fi

# Finished setup
echo "Setup complete. Virtual environment is ready."
