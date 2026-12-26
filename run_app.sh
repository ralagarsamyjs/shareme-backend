#!/usr/bin/bash

# Load environment variables from .env-backend if it exists
[ -f .env-backend ] && export $(grep -v '^#' .env-backend | xargs)

echo "Starting the uvicorn app"

if [ -f "/.dockerenv" ]; then
  uv run --no-sync uvicorn app.main:app --host "$app_backend_host_ip" --port "$app_backend_host_port"
else
  uv run --locked uvicorn app.main:app --host "$app_backend_host_ip" --port "$app_backend_host_port" --reload
fi
