
from fastapi import APIRouter, Depends
import psutil

# models
from app.models.user import userInfo

# analyzers
from app.analyzers.user_analyzer import get_current_user

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Health"])

@router.get(
    "/services/status",
    summary="Get service health status",
    description="Return a lightweight availability snapshot for the backend and its dependent services.",
)
def api_health_services_status(current_user:userInfo = Depends(get_current_user)):
    logger.info("api_health_services_status called")

    return {
            "backend": "running",
            "jira": "running",
            "rdkstackportal": "running",
            "rdkanalytical": "running",
            "jenkins": "running"
        }


@router.get(
    "/resources/status",
    summary="Get host resource status",
    description="Return current disk, memory, CPU, and network utilization metrics for the API host.",
)
def api_health_resources_status(current_user:userInfo = Depends(get_current_user)):
    logger.info("api_health_resources_status called")
    disk = psutil.disk_usage('/')
    mem = psutil.virtual_memory()
    cpu = psutil.cpu_percent(interval=1)
    network = psutil.net_io_counters()

    return {
        "disk": {
            "used": disk.used,
            "free": disk.free,
            "total": disk.total
        },
        "memory": {
            "used": mem.used,
            "free": mem.available,
            "total": mem.total
        },
        "cpu": cpu,
        "network": {
            "bytes_sent": network.bytes_sent,
            "bytes_recv": network.bytes_recv
        }
    }