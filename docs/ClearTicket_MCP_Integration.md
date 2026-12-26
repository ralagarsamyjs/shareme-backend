# ClearTicket MCP Integration

This project now includes an MCP server that exposes your existing ClearTicket FastAPI endpoints as MCP tools.

## What it provides

- Tool to list all API operations from OpenAPI: `listApiEndpoints`
- Tool to call any API path/method: `callApi`
- Tool to call by OpenAPI operation id: `callApiOperation`
- Token management tools for protected routes:
  - `setAccessToken`
  - `clearAccessToken`
  - `getMcpConfig`

## Files

- MCP server: `app/mcp/server.py`
- MCP settings: `app/config.py` (MCP fields)
- Launcher script: `run_mcp.sh`
- MCP image: `Dockerfile.mcp`
- MCP dependencies: `requirements-mcp.txt`
- MCP env file: `.env-backend-mcp`

## Prerequisites

1. Start the ClearTicket backend first.
2. Ensure Python dependencies are installed via `setup.sh` or your existing runtime setup.

## Run the MCP server

```bash
chmod +x run_mcp.sh
./run_mcp.sh
```

The script loads `.env-backend-mcp` and `.env-backend-mcp.secret`, then starts MCP in stdio mode.

To run HTTP transport for production instead of stdio:

```bash
./run_mcp.sh --http
```

Equivalent explicit form:

```bash
./run_mcp.sh --transport streamable-http --mount-path /mcp
```

## Run MCP as a compose service

This repository now includes a dedicated MCP service in `compose.yaml`:

- Service name: `clearticket-mcp`
- Transport: `streamable-http`
- Mount path: `/mcp`
- Host port mapping: `8002:8000`
- Healthcheck: TCP probe on MCP container port `8000`

Start only backend + MCP:

```bash
docker compose up --build clearticket-backend clearticket-mcp
```

In-container MCP uses this backend URL:

- `http://clearticket-backend:8000`

The MCP compose service uses:

- build file: `Dockerfile.mcp`
- env file: `.env-backend-mcp`

Backend service healthcheck is also configured using:

- `GET http://127.0.0.1:8000/api/version`

## Client specific MCP settings

Use one of the following configs depending on your client.

### MCP Inspector

Use the repo root [mcp.json](mcp.json):

```json
{
  "mcpServers": {
    "clearticket-mcp": {
      "command": "/bin/bash",
      "args": [
        "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket/run_mcp.sh"
      ],
      "cwd": "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket",
      "env": {
        "MCP_BACKEND_BASE_URL": "http://127.0.0.1:8000",
        "MCP_TRANSPORT": "stdio",
        "MCP_HTTP_TIMEOUT_SECONDS": "60",
        "MCP_VERIFY_TLS": "true"
      }
    }
  }
}
```

### VS Code MCP

Use [ .vscode/mcp.json ](.vscode/mcp.json) in this workspace:

```json
{
  "servers": {
    "clearticket-mcp": {
      "type": "stdio",
      "command": "/bin/bash",
      "args": [
        "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket/run_mcp.sh"
      ],
      "cwd": "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket",
      "env": {
        "MCP_BACKEND_BASE_URL": "http://127.0.0.1:8000",
        "MCP_TRANSPORT": "stdio",
        "MCP_HTTP_TIMEOUT_SECONDS": "60",
        "MCP_VERIFY_TLS": "true"
      }
    }
  }
}
```

### Cursor

Cursor uses `mcpServers` style config. Add this server block in your Cursor MCP settings file:

```json
{
  "mcpServers": {
    "clearticket-mcp": {
      "command": "/bin/bash",
      "args": [
        "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket/run_mcp.sh"
      ],
      "cwd": "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket",
      "env": {
        "MCP_BACKEND_BASE_URL": "http://127.0.0.1:8000",
        "MCP_TRANSPORT": "stdio",
        "MCP_HTTP_TIMEOUT_SECONDS": "60",
        "MCP_VERIFY_TLS": "true"
      }
    }
  }
}
```

### Claude Desktop

Claude Desktop config also uses `mcpServers`. Add this server block in Claude desktop config:

```json
{
  "mcpServers": {
    "clearticket-mcp": {
      "command": "/bin/bash",
      "args": [
        "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket/run_mcp.sh"
      ],
      "cwd": "/home/parallels/workspace/projects/opensource/poc/rdke/clearTicket",
      "env": {
        "MCP_BACKEND_BASE_URL": "http://127.0.0.1:8000",
        "MCP_TRANSPORT": "stdio",
        "MCP_HTTP_TIMEOUT_SECONDS": "60",
        "MCP_VERIFY_TLS": "true"
      }
    }
  }
}
```

## Environment variables

- `MCP_SERVER_HOST`: Listener bind host for the MCP process itself (use `0.0.0.0` in containers)
- `MCP_BACKEND_BASE_URL`: Base URL for backend API (default computed from app host/port)
- `MCP_ACCESS_TOKEN`: Optional bearer token for protected endpoints
- `MCP_HTTP_TIMEOUT_SECONDS`: Request timeout (default: `60`)
- `MCP_VERIFY_TLS`: TLS verify flag (`true`/`false`, default: `true`)
- `MCP_SERVER_PORT`: MCP bind port (default: `8000`)
- `MCP_TRANSPORT`: MCP transport (`stdio`, `sse`, `streamable-http`, default: `stdio`)
- `MCP_MOUNT_PATH`: HTTP mount path for non-stdio transports (default: `/mcp`)

For MCP clients (VS Code MCP/Claude Desktop over HTTP), use the MCP endpoint URL for your environment, for example:

- In-cluster: `http://hosting-crash-mcp-service:8002/mcp`
- External ingress: `https://<your-mcp-hostname>/mcp`

Do not set `MCP_SERVER_HOST` to a Kubernetes service DNS name for listener binding.

## Runtime behavior notes (FastMCP)

- Host and port are configured on `FastMCP(...)` construction, not in `run(...)`.
- `FastMCP.run(...)` accepts:
  - `transport` for `stdio`, `sse`, or `streamable-http`
  - optional `mount_path` for `sse`
- `streamable-http` uses `streamable_http_path` configured on `FastMCP(...)` (mapped from `MCP_MOUNT_PATH`).

## Production transport guidance

For production, prefer `streamable-http` behind TLS/ingress.

Example:

```bash
MCP_BACKEND_BASE_URL=https://clearticket-backend.example.com \
MCP_TRANSPORT=streamable-http \
MCP_MOUNT_PATH=/mcp \
MCP_VERIFY_TLS=true \
./run_mcp.sh
```

Minimal Nginx TLS reverse proxy example:

- `docs/nginx-mcp-streamable-http.conf`

## Typical flow for LLM clients

1. Connect MCP client to this server process.
2. Call `listApiEndpoints` to discover operations.
3. For authenticated APIs:
   - Obtain token from `/api/user/login` (or your normal auth flow).
  - Call `setAccessToken`.
4. Invoke APIs with `callApi` or `callApiOperation`.

## Example MCP tool calls

Use operation id:

```json
{
  "operationId": "api_version_api_version__get"
}
```

Use direct path/method:

```json
{
  "path": "/api/version",
  "method": "GET"
}
```
