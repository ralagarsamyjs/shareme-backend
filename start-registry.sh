#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Start ClearTicket from registry images.
# Usage:
#   ./start-registry.sh              # defaults to arm64
#   ./start-registry.sh amd64        # use amd64 compose
# ---------------------------------------------------------------------------
set -e

ARCH="${1:-arm64}"
COMPOSE_FILE="compose-from-registry-${ARCH}.yaml"

if [ ! -f "$COMPOSE_FILE" ]; then
  echo "Error: $COMPOSE_FILE not found." >&2
  exit 1
fi

echo "==> Stopping and removing any existing ClearTicket containers..."
docker rm -f \
  clearticket-redis \
  clearticket-backend \
  clearticket-frontend \
  celery-worker-analysis \
  celery-worker-minidump \
  celery-worker-rootfs \
  celery-worker-jenkins \
  celery-worker-events \
  2>/dev/null || true

echo "==> Starting stack from $COMPOSE_FILE..."
docker compose -f "$COMPOSE_FILE" up -d

echo "==> Done. Running containers:"
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
