from pathlib import Path
from typing import Any, Protocol, cast

from celery import Celery, Task
from celery.exceptions import SoftTimeLimitExceeded
from celery.result import AsyncResult
from celery.utils.log import get_task_logger

from app.config import get_settings
from app.core.logevents.plaso.logs_events_generator import logevents_generate_events_from_logs
from app.core.rdkanalyticsportal.downloader import portal_downloader_logs_details
from app.workers.task_progress import (
	build_task_status_response,
	cancel_task_response,
	delete_task_response,
	queued_task_response,
)
from app.utils.task_coordination import (
	delete_task_metadata,
	remember_task_metadata,
	require_task_owner,
)

logger = get_task_logger(__name__)

_settings = get_settings()
_broker_url = _settings.celery_broker_url or "redis://localhost:6379/0"
_backend_url = _settings.celery_backend_url or "redis://localhost:6379/0"

celery_app = Celery(
	"events_tasks",
	broker=_broker_url,
	backend=_backend_url,
)


class EventsGenerationTask(Task):
	def on_failure(self, exc, task_id, args, kwargs, einfo):
		logger.error("Events generation task %s failed: %s", task_id, exc)

	def on_success(self, retval, task_id, args, kwargs):
		logger.info("Events generation task %s completed successfully", task_id)


class GenerateEventsTask(Protocol):
	def __call__(
		self,
		identifier: str,
		logs_tar_file: str,
		logs_set: str,
		owner_identifier: str | None = None,
	) -> dict[str, Any]:
		...

	def apply_async(self, args: list[Any] | None = None, kwargs: dict[str, Any] | None = None, queue: str = "events") -> Any:
		...


@celery_app.task(
	base=EventsGenerationTask,
	bind=True,
	name="run_generate_events_task",
	soft_time_limit=_settings.celery_task_soft_time_limit,
	time_limit=_settings.celery_task_time_limit,
)
def run_generate_events_task(self, identifier: str, logs_tar_file: str, logs_set: str, owner_identifier: str | None = None, process_name: str | None = None) -> dict[str, Any]:
	self.update_state(
		state="PROGRESS",
		meta={
			"step": "initializing",
			"progress": 5,
			"message": f"Events generation started for {identifier}",
		},
	)
	logger.info(
		"Starting events generation task_id=%s identifier=%s owner=%s logs_tar_file=%s logs_set=%s process_name=%s",
		self.request.id,
		identifier,
		owner_identifier,
		logs_tar_file,
		logs_set,
		process_name,
	)

	try:
		self.update_state(
			state="PROGRESS",
			meta={
				"step": "fetching_logs",
				"progress": 15,
				"message": f"Fetching log details for {identifier}",
			},
		)
		logger.info("run_generate_events_task progress 15%%: task_id=%s", self.request.id)
		logs_details = portal_downloader_logs_details(identifier, owner_identifier)
		if not logs_details:
			error_msg = f"No logs found for identifier {identifier} to generate events."
			logger.warning(error_msg)
			return {
				"status": "failed",
				"message": error_msg,
				"events_file": "",
				"events_path": "",
			}

		resolved_logs_tar_file = logs_tar_file.strip()
		logs_path = logs_details.get("logs_path", "")
		if not resolved_logs_tar_file:
			error_msg = f"No log archive found for identifier {identifier}."
			logger.warning(error_msg)
			return {
				"status": "failed",
				"message": error_msg,
				"events_file": "",
				"events_path": "",
			}

		self.update_state(
			state="PROGRESS",
			meta={
				"step": "generating_events",
				"progress": 40,
				"message": f"Generating events from logs for {identifier}",
			},
		)
		logger.info("run_generate_events_task progress 40%%: task_id=%s", self.request.id)

		def _progress_callback(progress: int, message: str) -> None:
			self.update_state(
				state="PROGRESS",
				meta={
					"step": "generating_events",
					"progress": progress,
					"message": message,
				},
			)
			logger.info("run_generate_events_task progress %d%%: task_id=%s", progress, self.request.id)

		selected_logs_path = Path(logs_set) if logs_set else None
		logger.info("Selected log file for events generation: %s", selected_logs_path)

		events_details = logevents_generate_events_from_logs(
			identifier,
			resolved_logs_tar_file,
			logs_path,
			selected_logs_path=selected_logs_path,
			process_name=process_name,
			owner_identifier=owner_identifier,
			progress_callback=_progress_callback,
		)
		if not events_details:
			error_msg = f"Failed to generate log events for identifier {identifier}."
			logger.warning(error_msg)
			return {
				"status": "failed",
				"message": "Failed to generate log events. This may be due to an error during processing or no events being generated from the logs.",
				"events_file": "",
				"events_path": "",
			}

		self.update_state(
			state="PROGRESS",
			meta={
				"step": "processing_results",
				"progress": 75,
				"message": f"Processing event generation results for {identifier}",
			},
		)
		logger.info("run_generate_events_task progress 75%%: task_id=%s", self.request.id)

		events_file = str(events_details.get("events_file", ""))
		events_path = str(events_details.get("events_path", ""))
		if isinstance(events_file, Path):
			events_file = str(events_file)
		if isinstance(events_path, Path):
			events_path = str(events_path)

		payload = {
			"status": "success",
			"message": "Log events generated successfully",
			"progress": 100,
			"events_file": events_file,
			"events_path": events_path,
		}
		self.update_state(state="COMPLETE", meta={"result": payload})
		logger.info("Completed events generation task_id=%s result=%s", self.request.id, payload)
		return payload
	
	except SoftTimeLimitExceeded:
		logger.error(
			"Events generation task %s exceeded time limit for %s",
			self.request.id,
			identifier,
		)
		raise
	except Exception as exc:
		logger.error(
			"Events generation task %s failed for %s with %s",
			self.request.id,
			identifier,
			exc,
		)
		error_payload = {
			"status": "failed",
			"message": f"Events generation failed for {identifier}: {exc}",
			"progress": 100,
			"step": "error",
			"error": str(exc),
			"events_file": "",
			"events_path": "",
		}
		self.update_state(state="COMPLETE", meta={"result": error_payload})
		return error_payload


generate_events_task = cast(GenerateEventsTask, run_generate_events_task)


def events_worker_generate_start(
	identifier: str,
	owner_identifier: str,
	logs_tar_file: str,
	logs_set: str,
	process_name: str | None = None,
) -> dict[str, Any]:
	logger.info("Queueing events generation task for identifier=%s", identifier)
	task = generate_events_task.apply_async(
		kwargs={
			"identifier": identifier,
			"owner_identifier": owner_identifier,
			"logs_tar_file": logs_tar_file,
			"logs_set": logs_set,
			"process_name": process_name,
		},
		queue="events",
	)
	remember_task_metadata(task.id, owner_identifier, "events_generation")
	return queued_task_response(task.id, "Events generation has been queued.")


def events_worker_generate_status(task_id: str, owner_identifier: str) -> dict[str, Any]:
	require_task_owner(task_id, owner_identifier)
	return build_task_status_response(
		celery_app=celery_app,
		task_id=task_id,
		subject="Events generation",
		success_message="Log events generated successfully",
	)


def events_worker_generate_cancel(task_id: str, owner_identifier: str) -> dict[str, Any]:
	require_task_owner(task_id, owner_identifier)
	return cancel_task_response(
		celery_app=celery_app,
		task_id=task_id,
		subject="Events generation",
		status_getter=lambda tid: events_worker_generate_status(tid, owner_identifier),
		cleanup_callback=None,
		logger=logger,
		cleanup_warning_message="",
	)


def events_worker_generate_delete(task_id: str, owner_identifier: str) -> dict[str, Any]:
	require_task_owner(task_id, owner_identifier)
	result = delete_task_response(
		celery_app=celery_app,
		task_id=task_id,
		subject="Events generation",
		status_getter=lambda tid: events_worker_generate_status(tid, owner_identifier),
	)
	if result.get("status") == "deleted":
		delete_task_metadata(task_id)
	return result
