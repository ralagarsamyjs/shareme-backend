#!/usr/bin/bash
# Create (if needed) and activate a .venv alongside this script.

. ./setup.sh

# Load environment variables from .env if it exists
[ -f .env-backend ] && export $(grep -v '^#' .env-backend | xargs)

echo "Now run the uvicorn app"

# Now run the uvicorn app
# Allow HOST and PORT to be set via environment variables, with defaults
uvicorn app.main:app --host "$app_backend_host_ip" --port "$app_backend_host_port" --reload
