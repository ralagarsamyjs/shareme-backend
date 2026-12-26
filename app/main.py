import logging
import logging.config
from pathlib import Path

import requests
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from app.config import get_settings
from app.api.routes.logs import router as logs_router
from app.api.routes.minidump import router as minidump_router
from app.api.routes.jira import router as jira_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.jenkins import router as jenkins_router
from app.api.routes.rdkportal import router as rdkportal_router
from app.api.routes.aiassistant import router as ai_incident_router
from app.api.routes.incident import router as incident_router
from app.api.routes.health import router as health_router
from app.api.routes.user import router as user_router
from app.api.routes.github import router as github_router
from app.api.routes.flowcontext import router as flowcontext_router
from app.api.routes.version import router as version_router
from app.api.routes.feedback import router as feedback_router

import logging
logger = logging.getLogger(__name__)

def configure_logging() -> None:
    """Configure root logger with console + rotating file handlers.

    Also propagates uvicorn loggers so all output lands in the same file.
    """
    settings = get_settings()
    log_dir = Path(settings.app_logging_path)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / settings.app_logging_filename
    log_level = settings.app_logging_level.upper()

    logging.config.dictConfig({
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "format": "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S",
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "default",
                "stream": "ext://sys.stdout",
            },
            "file": {
                "class": "logging.handlers.RotatingFileHandler",
                "formatter": "default",
                "filename": str(log_file),
                "maxBytes": settings.app_logging_max_bytes,
                "backupCount": settings.app_logging_backup_count,
                "encoding": "utf-8",
            },
        },
        "root": {
            "level": log_level,
            "handlers": ["console", "file"],
        },
        # Propagate uvicorn loggers to root so they also go to the file
        "loggers": {
            "uvicorn":        {"propagate": True},
            "uvicorn.access": {"propagate": True},
            "uvicorn.error":  {"propagate": True},
        },
    })


configure_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager - runs on startup and shutdown."""
    # Startup
    logger.info("\n🚀 Starting application...")
    # Note: Plaso parsers are now initialized lazily in logs_events_generator.py
    
    yield  # Application runs here
    
    # Shutdown
    logger.info("\n👋 Shutting down application...")


app = FastAPI(
    title="Core & Log Analyzer",
    version="0.1.0",
    description="FastAPI service with separate modules for log and core dump analysis",
    lifespan=lifespan
)

# TODO: Restrict origins before deploying to production
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().app_cors_origin,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    slim = [{"type": e.get("type"), "loc": list(e.get("loc", [])), "msg": e.get("msg")} for e in exc.errors()]
    logger.warning("Request validation error on %s %s with status 422: %s", request.method, request.url, slim)
    return JSONResponse(status_code=422, content={"detail": exc.errors()})


@app.exception_handler(requests.exceptions.Timeout)
async def requests_timeout_handler(request: Request, exc: requests.exceptions.Timeout):
    logger.warning("Upstream request timed out: %s %s — %s", request.method, request.url, exc)
    return JSONResponse(
        status_code=504,
        content={"detail": "Upstream service did not respond in time. Please retry or narrow your query range."},
    )


@app.exception_handler(requests.exceptions.ConnectionError)
async def requests_connection_error_handler(request: Request, exc: requests.exceptions.ConnectionError):
    logger.warning("Upstream connection error: %s %s — %s", request.method, request.url, exc)
    return JSONResponse(
        status_code=504,
        content={"detail": "Could not reach the upstream service. Check connectivity or retry later."},
    )


# Mount Dashboard feature routers
app.include_router(dashboard_router, prefix="/api/dashboard")

# Mount login router
app.include_router(user_router, prefix="/api/user")

# Mount Health Check router
app.include_router(health_router, prefix="/api/health")

# Mount logs downloader router
app.include_router(logs_router, prefix="/api/logs")
# Mount minidump downloader router
app.include_router(minidump_router, prefix="/api/minidump")
# Mount jiraportal downloader router
app.include_router(jira_router, prefix="/api/jira")
# Mount jenkins downloader router
app.include_router(jenkins_router, prefix="/api/jenkins")
# Mount rdkportal downloader router
app.include_router(rdkportal_router, prefix="/api/rdkportal")
# Mount copilot Incident Analysis router
app.include_router(ai_incident_router, prefix="/api/aiassistant")

# Mount incident Analysis router
app.include_router(incident_router, prefix="/api/incident")

# Mount github downloader router
app.include_router(github_router, prefix="/api/github")

# Mount flowcontext downloader router
app.include_router(flowcontext_router, prefix="/api/flowcontext")

# Mount version router
app.include_router(version_router, prefix="/api/version")


#Mount Feedback router
app.include_router(feedback_router, prefix="/api/feedback")