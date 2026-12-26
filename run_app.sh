#!/usr/bin/bash
# Sync the uv environment, activate it, and start the API.

. ./setup.sh

# Load environment variables from .env if it exists
[ -f .env-backend ] && export $(grep -v '^#' .env-backend | xargs)

echo "Now run the uvicorn app"

uv run uvicorn app.main:app --host "$app_backend_host_ip" --port "$app_backend_host_port" --reload
