from pathlib import Path
from statemachine import StateMachine, State # type: ignore
import json, os, asyncio
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

from app.models.incident import (
    AnalysisStatusResponse,
    TaskProgress,
    AllTasksProgress,
    JiraFetchResponse,
    JiraValidation,
)

from app.analyzers.jira_analyzer import (
    jira_analyzer_download_comments,
    jira_analyzer_download_logs,
    jira_analyzer_download_minidumps, 
    jira_analyzer_get_ticket_details, 
    jira_analyzer_get_required_fields,
    jira_analyzer_update_steps_to_reproduce,
    jira_analyzer_update_summary
)

from app.analyzers.logs_analyzer import (
    logs_analyzer_find_build_type,
    logs_analyzer_find_right_attached_logs,
    logs_analyzer_generate_events,
    logs_analyzer_generated_events_details,
    logs_analyzer_upload_timebound,
)

from app.analyzers.minidump_analyzer import (
    minidump_analyzer_get_threads_callstack, 
    minidump_analyzer_is_symbols_resolved, 
    minidump_analyzer_resolve_symbols_start,
    minidump_analyzer_resolve_symbols_status,
    minidump_analyzer_stackwalk_dmp,
    minidump_analyzer_generate_symbols,
    minidump_analyzer_impacted_components,
    minidump_analyzer_generate_prompts,
)

from app.analyzers.rdkportal_analyzer import (
    rdkportal_analyzer_download_rootfs_start,
    rdkportal_analyzer_download_rootfs_status,
    rdkportal_analyzer_download_rootfsmanifest_start,
    rdkportal_analyzer_download_rootfsmanifest_status,
)

from app.analyzers.github_analyzer import (
    github_analyzer_download_sourcecode_start,
    github_analyzer_download_sourcecode_status,
    github_analyzer_indexing_sourcecode_start,
    github_analyzer_indexing_sourcecode_status,
)

from app.analyzers.flowcontext_analyzer import (
    flowcontext_analyzer_get_modelgw_models,
)


from app.analyzers.aiassitant_analyzer import get_ai_analyzer
from app.models.user import userInfo
from app.utils.user_helpers import owner_identifier_from_user

# User-scoped store: keyed by (jira_id, owner_identifier) to isolate concurrent users
_pipeline_store: Dict[tuple, Any] = {}

import logging
logger = logging.getLogger(__name__)


def parse_crash_timestamp(value) -> datetime:
    if isinstance(value, datetime):
        return value

    if not isinstance(value, str):
        raise ValueError(
            f"Invalid crash timestamp type: {type(value).__name__}"
        )

    value = value.strip()

    if not value:
        raise ValueError("Crash timestamp is empty")

    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"Invalid crash timestamp format: {value}"
        ) from exc
    
class AnalysisFlow(StateMachine):
    # States
    idle = State(initial=True)
    collect_resources = State()
    logs_state = State()
    minidump_state = State()
    aiassistant_state = State()
    completed = State(final=True)
    failed = State(final=True)

    # Transitions (Events)
    start = idle.to(collect_resources)
    logs = collect_resources.to(logs_state)
    minidump = logs_state.to(minidump_state)
    aiassistant = (
    minidump_state.to(aiassistant_state) | logs_state.to(aiassistant_state)
    )
    complete = aiassistant_state.to(completed)
    
    # Global error transition
    error = (
        collect_resources.to(failed) | logs_state.to(failed) | minidump_state.to(failed) | aiassistant_state.to(failed)
    )

    def __init__(self):
        super().__init__()
        # Initialize task progress for each main task
        self.tasks = {
            "jira": {
                "status": "queued",
                "substeps": [
                    {"name": "fetch_jira_detail", "status": "queued", "message": []},
                    {"name": "analyze_jira_detail", "status": "queued", "message": []},
                ],
                "summary": None
            },
            "logs": {
                "status": "queued",
                "substeps": [
                    {"name": "analyze_logs", "status": "queued", "message": []},                    
                    {"name": "generate_events", "status": "queued", "message": []},
                    {"name": "upload_timebound", "status": "queued", "message": []},
                ],
                "summary": None
            },
            "minidump": {
                "status": "queued",
                "substeps": [
                    {"name": "analyze", "status": "queued", "message": []},
                    {"name": "download_rootfs", "status": "queued", "message": []},
                    {"name": "resolve_symbols", "status": "queued", "message": []},
                    {"name": "download_rootfs_manifest", "status": "queued", "message": []},
                    {"name": "generate_components", "status": "queued", "message": []},
                    {"name": "download_sourcecode", "status": "queued", "message": []},
                    {"name": "index_sourcecode", "status": "queued", "message": []},
                ],
                "summary": None
            },
            "aiassistant": {
                "status": "queued",
                "substeps": [
                    {"name": "thinking", "status": "queued", "message": []},
                    {"name": "working", "status": "queued", "message": []},
                    {"name": "analyzing", "status": "queued", "message": []},
                ],
                "summary": None
            }
        }
        self.jira_data = None
        self.jira_id = None
        self.current_user: Optional[userInfo] = None
        self.owner_identifier: Optional[str] = None
        self.jira_summary = None
        self.logs_summary = None
        self.minidump_summary = None
        self.aiassistant_summary = None
    
    def update_task_status(self, task_name: str, status: str):
        """Update task status: queued, running, succeeded, failed"""
        if task_name not in self.tasks:
            raise ValueError(f"Unknown task: {task_name}")

        valid_status = {
            "queued",
            "running",
            "succeeded",
            "failed",
            "skipped",
        }
        if status not in valid_status:
            raise ValueError(f"Invalid status: {status} for task: {task_name}")

        self.tasks[task_name]["status"] = status
    
    def update_substep(self, task_name: str, substep_name: str, status: Optional[str] = None, message: Optional[str] = None):
        """Update substep state within a task"""
        if task_name not in self.tasks:
            raise ValueError(f"Unknown task: {task_name}")
        valid_status = {
            "queued",
            "running",
            "succeeded",
            "failed",
            "skipped",
        }
        if status is not None and status not in valid_status:
            raise ValueError(f"Invalid status: {status} for {task_name}.{substep_name}")
        for substep in self.tasks[task_name]["substeps"]:
            if substep["name"] == substep_name:
                if status is not None:
                    substep["status"] = status
                if message is not None:
                    substep["message"] = [message]
                return
        raise ValueError(f"Unknown substep: {substep_name} for task: {task_name}")

    def start_substep(self, task_name: str, substep_name: str, message: str,):
        self.update_substep(task_name,substep_name,status="running",message=message,)

    def complete_substep(self, task_name: str, substep_name: str, message: str):
        self.update_substep(task_name, substep_name, status="succeeded", message=message)

    def fail_substep(self, task_name: str, substep_name: str, message: str):
        self.update_substep(task_name, substep_name, status="failed", message=message) 

    def skip_substep(self, task_name: str, substep_name: str, message: str):
        self.update_substep(task_name, substep_name, status="skipped", message=message)
    
    def update_task_summary(self, task_name: str, summary: Dict[str, Any]):
        """Update task summary for frontend display"""
        if task_name in self.tasks:
            self.tasks[task_name]["summary"] = summary
    
    def get_task_status(self, task_name: str) -> Optional[Dict[str, Any]]:
        """Get the status of a specific task"""
        return self.tasks.get(task_name)
    

    
    def get_overall_status(self) -> str:
        """Determine overall status based on state machine and tasks"""
        state = self.current_state
        # If current_state is a set, get the id of the first state
        if isinstance(state, set):
            state = next(iter(state)) if state else None
        status = getattr(state, 'id', None)
        if status == "failed":
            return "failed"
        elif status == "completed":
            return "succeeded"
        elif status == "idle":
            return "queued"
        else:
            return "running"


    # Callbacks for entering states for JIRA analysis
    async def on_enter_collect_resources(self, jira_id, current_user: userInfo,verification_data: Optional[Dict[str, Any]] = None):
        logger.info(f"Triggering JIRA resource collection for {jira_id}...")
        verification_data = verification_data or {}
        try:
            self.update_task_status("jira", "running")
            self.start_substep("jira","fetch_jira_detail","Fetching JIRA ticket details")
            jira_ticket_info = await jira_analyzer_get_ticket_details(jira_id,current_user)
            if not jira_ticket_info:
                raise Exception(f"Unable to get JIRA ticket information for {jira_id}")
            self.jira_data = jira_ticket_info
            self.jira_id = jira_id
            self.current_user = current_user
            logger.info(f"JIRA ticket information loaded for {jira_id}")
            self.complete_substep("jira", "fetch_jira_detail", "JIRA ticket details fetched successfully.")
            self.start_substep("jira","analyze_jira_detail","Analyzing JIRA ticket details")
            jira_verify_result = await jira_analyzer_get_required_fields(jira_id,current_user)
            self.update_substep("jira","analyze_jira_detail",status="running", message="JIRA information validation completed.")

            # Extract validation information
            crash_timestamp_info = jira_verify_result.get("crash_timestamp_info") or {}
            steps_to_reproduce_info = jira_verify_result.get("steps_to_reproduce_info") or {}
            logs_info = jira_verify_result.get("logs_info") or {}
            minidumps_info = jira_verify_result.get("minidumps_info") or {}

            # Extract information from JIRA ticket
            crash_timestamp = jira_ticket_info.get("crash_timestamp")
            device_mac = jira_ticket_info.get("device_mac")
            image_name = jira_ticket_info.get("image_name")
            summary = jira_ticket_info.get("summary")
            steps_to_reproduce = jira_ticket_info.get("steps_to_reproduce")
            comments = jira_ticket_info.get("comments")

            # Extract the ticket type info 
            ticket_type = jira_ticket_info.get("ticket_type")
            ticket_type_confidence = jira_ticket_info.get("ticket_type_confidence")
            ticket_type_reason = jira_ticket_info.get("ticket_type_reason")
            has_logs = logs_info.get("is_logs_attached",False)
            has_minidumps = minidumps_info.get("is_minidump_attached",False)

            logger.info(
                f"JIRA {jira_id} resources - "
                f"logs={has_logs}, minidumps={has_minidumps}, "
                f"crash_timestamp={bool(crash_timestamp)}, "
                f"steps_to_reproduce={bool(steps_to_reproduce)}"
            )

            #Handle crash timestamp
            final_crash_timestamp = None
            if ticket_type == "crash":
                user_timestamp = verification_data.get("crash_timestamp")
                if crash_timestamp:
                    final_crash_timestamp = crash_timestamp
                    logger.info(f"JIRA {jira_id} crash timestamp: {crash_timestamp}")
                    self.update_substep("jira","analyze_jira_detail",status = "running" , message="Crash timestamp is available.")
                elif user_timestamp:
                    final_crash_timestamp = user_timestamp
                    logger.info(f"Using user-provided crash timestamp for JIRA {jira_id}: {user_timestamp}")
                    self.update_substep("jira","analyze_jira_detail",status = "running" , message="Using user-provided crash timestamp for analysis.")
                else:
                    final_crash_timestamp = None
                    logger.info(f"JIRA {jira_id} has no crash timestamp.")
                    self.update_substep("jira","analyze_jira_detail",status = "running" , message="Crash timestamp is not available.")

            
            #Resolve log artifact
            selected_log = verification_data.get("selected_log")
            uploaded_log = verification_data.get("uploaded_log")

            logs_out_info = []
            if uploaded_log:
                logger.info(f"Using user-uploaded log for JIRA {jira_id}: {uploaded_log}")

                logs_out_info.append({
                    "downloaded": False,
                    "source": "user_upload",
                    "file_name": uploaded_log.get("filename")
                        if isinstance(uploaded_log, dict)
                        else str(uploaded_log),
                    "file_size": uploaded_log.get("file_size")
                        if isinstance(uploaded_log, dict)
                        else None,
                    "downloaded_path": uploaded_log.get("file_path")
                        if isinstance(uploaded_log, dict)
                        else str(uploaded_log),
                })

                self.update_substep("jira","analyze_jira_detail",status="running", message="Using user-uploaded log artifact.")

            elif selected_log:
                logger.info(f"Using selected JIRA log for {jira_id}: {selected_log}")
                for log_repo in logs_info.get("logs_in") or []:
                    if isinstance(log_repo, dict):
                        file_name = log_repo.get("file_name")
                        log_url = log_repo.get("repo_url")
                    else:
                        file_name = getattr(log_repo,"file_name",None)
                        log_url = getattr(log_repo,"repo_url",None)

                    if file_name != selected_log:
                        continue

                    if not log_url:
                        continue

                    result = await jira_analyzer_download_logs(jira_id,log_url,current_user)

                    if result:
                        logs_out_info.append({
                            "downloaded": True,
                            "source": "jira",
                            "file_name": result.get("file_name"),
                            "file_size": result.get("file_size"),
                            "downloaded_path": result.get("downloaded_path"),
                            "repo_url": result.get("repo_url"),
                        })
                    break

                self.update_substep("jira","analyze_jira_detail",status="running", message="Selected JIRA log downloaded.")

            else:
                self.update_substep("jira","analyze_jira_detail",status="running", message="No log artifact selected.")

            # Resolve minidump artifact
            selected_minidump = verification_data.get("selected_minidump")
            uploaded_minidump = verification_data.get("uploaded_minidump")

            minidump_out_info = []
            if ticket_type == "crash":
                if uploaded_minidump:
                    logger.info(f"Using user-uploaded minidump for JIRA {jira_id}: "f"{uploaded_minidump}")
                    minidump_out_info.append({
                        "downloaded": False,
                        "source": "user_upload",
                        "file_name": uploaded_minidump.get("filename")
                            if isinstance(uploaded_minidump, dict)
                            else str(uploaded_minidump),
                        "file_size": uploaded_minidump.get("file_size")
                            if isinstance(uploaded_minidump, dict)
                            else None,
                        "downloaded_path": uploaded_minidump.get("file_path")
                            if isinstance(uploaded_minidump, dict)
                            else str(uploaded_minidump),
                    })

                    self.update_substep("jira","analyze_jira_detail",status="running", message="Using user-uploaded minidump artifact.")

                elif selected_minidump:
                    logger.info(f"Using selected JIRA minidump for {jira_id}: {selected_minidump}")

                    for minidump_repo in ( minidumps_info.get("minidump_in") or [] ):

                        if isinstance(minidump_repo, dict):
                            file_name = minidump_repo.get("file_name")
                            dump_url = minidump_repo.get("repo_url")
                        else:
                            file_name = getattr(minidump_repo,"file_name",None)
                            dump_url = getattr(minidump_repo,"repo_url", None)

                        if file_name != selected_minidump:
                            continue

                        if not dump_url:
                            continue

                        result = await jira_analyzer_download_minidumps( jira_id, dump_url,current_user)

                        if result:
                            minidump_out_info.append({
                                "downloaded": True,
                                "source": "jira",
                                "file_name": result.get("file_name"),
                                "file_size": result.get("file_size"),
                                "downloaded_path": result.get("downloaded_path"),
                                "repo_url": result.get("repo_url"),
                            })

                        break

                    self.update_substep("jira","analyze_jira_detail",status="running", message="Selected JIRA minidump downloaded.")
                else:
                    self.update_substep("jira","analyze_jira_detail",status="running", message="No minidump artifact selected.")
            else:
                logger.info("Skipping minidump resource resolution for JIRA %s because ticket_type=%s",jira_id, ticket_type,)
            # steps to reproduce
            if steps_to_reproduce:
                await jira_analyzer_update_steps_to_reproduce(jira_id,steps_to_reproduce,current_user)
                self.update_substep("jira","analyze_jira_detail",status="running", message="Steps to reproduce stored for analysis.")
            else:
                self.update_substep("jira","analyze_jira_detail",status="running", message="Steps to reproduce are not available.")

            # Store JIRA summary
            if summary:
                await jira_analyzer_update_summary(jira_id,summary,current_user)
                self.update_substep("jira","analyze_jira_detail",status="running", message="JIRA summary stored for analysis.")
            else:
                self.update_substep("jira","analyze_jira_detail",status="running", message="JIRA summary is not available.")

            # Store JIRA comments
            if comments:
                await jira_analyzer_download_comments(jira_id,comments,current_user)
                self.update_substep("jira","analyze_jira_detail",status="running", message=f"Stored {len(comments)} JIRA comments for analysis.")
            else:
                self.update_substep("jira","analyze_jira_detail",status="running", message="No JIRA comments are available.")

            # Build JIRA summary
            self.jira_summary = {
                "jira_id": jira_id,
                "device_mac": device_mac,
                "image_name": image_name,
                "build_type": "rdke",
                "ticket_type": ticket_type,
                "ticket_type_confidence": ticket_type_confidence,
                "ticket_type_reason": ticket_type_reason,
                "is_crash_timestamp_updated": final_crash_timestamp is not None,
                "is_steps_to_reproduce_updated": steps_to_reproduce_info.get("is_steps_to_reproduce_updated",False),
                "is_logs_attached": len(logs_out_info) > 0,
                "is_minidump_attached": len(minidump_out_info) > 0,
                "logs_out": logs_out_info,
                "minidump_out": minidump_out_info,
                "crash_timestamp": final_crash_timestamp,
                "analysis_timestamp": verification_data.get("analysis_timestamp", None),
                "steps_to_reproduce":steps_to_reproduce_info.get("steps_to_reproduce", None),
                "comments":comments or None,
                "summary":summary or None,
            }

            #Complete JIRA resource collection
            self.complete_substep("jira","analyze_jira_detail","JIRA resource collection completed.")
            self.update_task_summary("jira",self.jira_summary)
            self.update_task_status("jira","succeeded")
            logger.info(f"JIRA resource collection completed successfully for {jira_id}")

        except Exception as e:

            logger.error(f"JIRA resource collection failed for {jira_id}: {e}")
            self.jira_summary = {
                "jira_id": jira_id,
                "device_mac": None,
                "image_name": None,
                "build_type": None,
                "ticket_type": None,
                "ticket_type_confidence": None,
                "ticket_type_reason": None,
                "is_crash_timestamp_updated": None,
                "is_steps_to_reproduce_updated": None,
                "is_logs_attached": None,
                "is_minidump_attached": None,
                "logs_out": None,
                "minidump_out": None,
                "crash_timestamp": None,
                "analysis_timestamp": None,
                "steps_to_reproduce": None,
                "comments": None,
                "summary": str(e),
            }
            self.update_task_summary("jira",self.jira_summary)
            self.fail_substep("jira","analyze_jira_detail",f"JIRA resource collection failed: {e}")
            self.update_task_status("jira","failed")
            raise
    
    async def on_exit_collect_resources(self):
        logger.info("Finished collecting resources.")

    # Callbacks for entering states for logs analysis
    async def on_enter_logs_state(self):
        logger.info("Triggering logs analysis...")
        self.update_task_status("logs", "running")
        jira_task = self.get_task_status("jira")
        logs_out_info = None  # Initialize to prevent unbound variable
        right_attached_log_file = None  # Initialize to prevent unbound variable
        events_file_path = None  # Initialize to prevent unbound variable
        crash_timestamp = None   # Initialize crash timestamp for logs analysis context
        analysis_timestamp = None   # Initialize analysis timestamp for logs analysis context
        logs_starttime = None    # Initialize logs start time for analysis context
        logs_endtime = None      # Initialize logs end time for analysis context
        upload_timebound_result = None     # Initialize upload result for logs analysis context
        ticket_type = None  #Initalize the ticket type for logs analysis context
        if jira_task and jira_task.get("summary"):
            jira_summary = jira_task["summary"]

            if jira_summary.get("is_logs_attached"):
                logger.info("Log artifact is available, performing logs analysis...")

                self.start_substep("logs", "analyze_logs", "Analyzing the available log artifact...")

                # get device mac and image name from jira summary for logs analysis context
                device_mac = jira_summary.get("device_mac")
                image_name = jira_summary.get("image_name")
                ticket_type = jira_summary.get("ticket_type")
                crash_timestamp = None
                # perform logs analysis based on crash timestamp if available
                if ticket_type == "crash" and jira_summary.get("is_crash_timestamp_updated") and jira_summary.get("crash_timestamp"):
                    logger.info(f"JIRA crash timestamp for logs analysis: {jira_summary['crash_timestamp']}")
                    crash_timestamp = jira_summary.get("crash_timestamp")

                self.update_substep("logs", "analyze_logs", status = "running", message = f"retrieved MAC address: {device_mac}, crash timestamp: {crash_timestamp}, and image name: {image_name} from JIRA summary")

                # check if logs are attached for analysis, if not, skip logs analysis and move to next step
                if jira_summary.get("is_logs_attached"):
                    if jira_summary.get("logs_out"):
                        # extract logs_out information for summary
                        logs_out_info = jira_summary["logs_out"]
                        for log_out in logs_out_info:
                            logger.info(f"Log file downloaded: {log_out['file_name']} ({log_out['file_size']} bytes) at {log_out['downloaded_path']}")
                        

                    if logs_out_info:
                        right_attached_log_file = logs_out_info[0]
                    else:
                        right_attached_log_file = None
                    # generate events from logs files
                    if right_attached_log_file:
                        self.complete_substep("logs", "analyze_logs", "logs are attached in JIRA ticket, performing detailed logs analysis")
                        self.start_substep("logs", "generate_events", "Generating events file...")

                        # Extract the selected log file path from the result dictionary
                        selected_log_path = right_attached_log_file.get("downloaded_path")
                        if selected_log_path and self.jira_id:
                            logger.info(f"Selected log file: {selected_log_path}")

                            # update the build_type from version.txt
                            build_type = await logs_analyzer_find_build_type(selected_log_path)
                            if build_type is None:
                                build_type = "rdke"  # Default to "rdke" if not found
                            logger.info(f"Extracted build type from logs: {build_type}")
                            jira_summary["build_type"] = build_type
                            self.update_task_summary("jira", jira_summary)

                            selected_log = Path(selected_log_path)
                            logger.info(f"Selected log file for event generation:{selected_log} {selected_log.name} at {selected_log.parent}")
                            events_file_path = await logs_analyzer_generate_events(
                                self.jira_id,
                                selected_log.name,
                                selected_log.parent,
                                current_user=self.current_user,
                            )
                            if events_file_path:
                                self.complete_substep("logs", "generate_events", "successfully generated events file from the selected log file for AI assistant analysis")
                                logger.info(f"Generated events file from logs analysis: {events_file_path}")
                                if ticket_type == "crash" and crash_timestamp:
                                    crash_dt = parse_crash_timestamp(crash_timestamp)
                                    logs_starttime = crash_dt - timedelta(seconds=9)
                                    logs_endtime = crash_dt + timedelta(seconds=5) 
                                elif ticket_type == "non_crash":  
                                    if isinstance(events_file_path, dict):
                                        events_file = events_file_path.get("events_file") or "events.json"
                                        events_path_value = events_file_path.get("events_path")
                                    else:
                                        events_file = "events.json"
                                        events_path_value = None

                                    if not events_path_value:
                                        logger.warning("Cannot retrieve generated event details because events_path is missing: %s", events_file_path,)
                                        events_details = None
                                    else:
                                        events_path = Path(events_path_value)
                                        events_details = await logs_analyzer_generated_events_details(identifier=self.jira_id, events_file=events_file, events_path=events_path, current_user=self.current_user,)

                                    if events_details.get("status") == "success":
                                        event_starttime = events_details.get("logs_starttime")
                                        event_endtime = events_details.get("logs_endtime")

                                        analysis_timestamp = jira_summary.get("analysis_timestamp")
                                        logger.info("Retrieved analysis timestamp: %s", analysis_timestamp)
                                        analysis_dt = None

                                        if analysis_timestamp:
                                            try:
                                                analysis_dt = parse_crash_timestamp(analysis_timestamp)
                                            except Exception as e:
                                                logger.error(f"Failed to parse analysis timestamp: {analysis_timestamp}, error: {e}")

                                        if (analysis_dt is not None and event_starttime is not None and event_endtime is not None and event_starttime <= analysis_dt <= event_endtime):
                                            logs_starttime = analysis_dt - timedelta(minutes=7)
                                            logs_endtime = analysis_dt + timedelta(minutes=7)
                                            if logs_starttime <= event_starttime:
                                                logs_starttime = event_starttime
                                            if logs_endtime >= event_endtime:
                                                logs_endtime = event_endtime
                                            logger.info("Using user-provided analysis timestamp: %s (timebound: %s - %s)", analysis_dt, logs_starttime, logs_endtime)
                                        else:
                                            logs_starttime = event_starttime
                                            logs_endtime = event_endtime
                                            if analysis_timestamp:
                                                logger.warning("Analysis timestamp %s is outside the event timebound or invalid: %s - %s", analysis_timestamp, event_starttime, event_endtime)
                                            else:
                                                logger.info("No analysis timestamp provided, using event timebound: %s - %s", logs_starttime, logs_endtime)
                                    else:
                                        logs_starttime = None
                                        logs_endtime = None
                                self.start_substep("logs", "upload_timebound", "Uploading timebound information to JIRA...")
                                upload_timebound_result = await logs_analyzer_upload_timebound(identifier=self.jira_id, logs_starttime=logs_starttime, logs_endtime=logs_endtime, current_user=self.current_user)
                                if upload_timebound_result:
                                    logger.info(f"Successfully uploaded timebound information to JIRA for {self.jira_id}: starttime={logs_starttime}, endtime={logs_endtime}")
                                    self.complete_substep("logs", "upload_timebound", f"successfully uploaded timebound information to JIRA for {self.jira_id}: starttime={logs_starttime}, endtime={logs_endtime}")
                                else:
                                    logger.error(f"Failed to upload timebound information to JIRA for {self.jira_id}: starttime={logs_starttime}, endtime={logs_endtime}")
                                    self.fail_substep("logs", "upload_timebound", f"Failed to upload timebound information to JIRA for {self.jira_id}: starttime={logs_starttime}, endtime={logs_endtime}")
                            else:
                                logger.info("No events file generated from logs analysis.")
                                self.fail_substep("logs", "generate_events", "failed to generate events file from the selected log file for AI assistant analysis...")
                        else:
                            logger.info("No events generated from logs analysis.")
                            self.fail_substep("logs", "generate_events", "No events generated from logs analysis.")
                else:
                    logger.info("No right attached log file found for detailed analysis, skipping event generation.")
                    self.fail_substep("logs", "analyze_logs", "No log artifact available for analysis.")       
            else:
                logger.info("No log artifact available for analysis.")
                self.fail_substep("logs","analyze_logs","No log artifact available for analysis.")           
        else:
            self.update_task_status("logs", "failed")
            logger.error("JIRA information is missing, cannot perform logs analysis.")
            raise Exception("JIRA information is missing, cannot perform logs analysis.")

        self.update_task_status("logs", "succeeded")
        logger.info("Logs analysis completed.")

        # Update task summary for frontend display with logs_out information, selected log file information, and events generation information for AI assistant analysis
        self.logs_summary = {
            "logs_out": logs_out_info,
            "selected_log":{
                "file_name": right_attached_log_file.get("downloaded_path") if right_attached_log_file else None,
            },
            "events":{
                "generated": True if right_attached_log_file and events_file_path else False,
                "file_path": events_file_path if right_attached_log_file and events_file_path else None
            },
            "timebound": {
                "seconds_before": 9 if ticket_type == "crash" else None,
                "seconds_after": 5 if ticket_type == "crash" else None,
                "start": logs_starttime.isoformat() if logs_starttime else None,
                "end": logs_endtime.isoformat() if logs_endtime else None,
                "uploaded": bool(upload_timebound_result),
                "uploaded_path": (
                    upload_timebound_result.get("uploaded_path")
                    if isinstance(upload_timebound_result, dict)
                    else None
                ),
            },   
        }
        self.update_task_summary("logs", self.logs_summary)

    async def on_exit_logs_state(self):
        logger.info("Finished processing logs.")

    # Callbacks for entering states for minidump analysis
    async def on_enter_minidump_state(self):
        ticket_type = self.jira_data.get("ticket_type") if hasattr(self, "jira_data") else None
        if ticket_type != "crash":
            logger.info(f"Skipping minidump analysis as ticket type is {ticket_type}.")
            self.update_task_status("minidump", "skipped")
            self.update_task_summary(
                "minidump",
                {
                    "skipped": True,
                    "reason": "Ticket classified as non-crash",
                },
            )
            for substep in self.tasks["minidump"]["substeps"]:
                self.skip_substep("minidump",substep["name"],"Skipped because this is a non-crash ticket.",)
            return
        logger.info("Triggering minidump analysis...")
        self.update_task_status("minidump", "running")

        minidump_out_info = None
        stackwalk_result = None
        image_name = None
        build_type = None
        is_minidump_attached = False

        callstack_info: List[str] = []
        symbols_resolved = False
        resolved_callstack = []

        rootfs_task_id = None
        rootfs_file_downloaded = False
        rootfs_file_path = None
        symbols_path = None
        rootfs_file = None

        rootfs_manifest_task_id = None
        rootfs_manifest_file_downloaded = False
        rootfs_manifest_file_path = None
        rootfs_manifest_file = None

        impacted_components = None
        generate_impacted_components_result = {}

        github_task_id = None
        github_sourcecode_downloaded = False

        github_indexing_task_id = None
        github_indexing_completed = False

        try:
            jira_task = self.get_task_status("jira") or {}
            jira_summary = jira_task.get("summary") or {}

            image_name = jira_summary.get("image_name")
            build_type = jira_summary.get("build_type")
            is_minidump_attached = jira_summary.get("is_minidump_attached",False,)

            if not is_minidump_attached:
                logger.info("No minidump available for analysis.")

                self.fail_substep("minidump","analyze","No minidump is available for analysis.",)

                self.minidump_summary = {
                    "is_minidump_attached": False,
                    "minidump_out": None,
                    "callstack_info": [],
                    "symbols_resolved": False,
                }

                self.update_task_summary("minidump",self.minidump_summary,)

                self.update_task_status("minidump", "failed")
                return

            minidump_out_info = jira_summary.get("minidump_out") or []


            dmp_tar_file = None
            dmp_dir = None

            for minidump in minidump_out_info:
                downloaded_path = minidump.get("downloaded_path")

                if not downloaded_path:
                    continue

                path = Path(downloaded_path)

                if path.name.endswith(".dmp.tgz"):
                    dmp_tar_file = path.name
                    dmp_dir = path.parent
                    break

            if not dmp_tar_file or not dmp_dir:
                raise FileNotFoundError(
                    "No .dmp.tgz file found in minidump artifacts."
                )

            logger.info("Using minidump: %s at %s", dmp_tar_file,dmp_dir,)
            self.start_substep("minidump", "analyze", "Running minidump stackwalk...", )

            stackwalk_result = await minidump_analyzer_stackwalk_dmp(identifier=self.jira_id, current_user=self.current_user,)
            
            if not isinstance(stackwalk_result, dict):
                raise RuntimeError(
                    "Invalid response from minidump stackwalk."
                )

            if stackwalk_result.get("status") != "success":
                self.fail_substep("minidump", "analyze", "Minidump stackwalk failed.",)
                raise RuntimeError(
                    stackwalk_result.get("message","Minidump stackwalk failed.",)
                )

            callstack_info = stackwalk_result.get("callstack") or []

            logger.info("Initial callstack extracted: %d frames", len(callstack_info), )

            if callstack_info:
                symbols_resolved = await minidump_analyzer_is_symbols_resolved(callstack_info)

            self.complete_substep("minidump", "analyze","Initial minidump analysis completed.")
            logger.info("Initial symbols resolved: %s", symbols_resolved,)

            if symbols_resolved:
                self.skip_substep("minidump","download_rootfs","Skipped because symbols are already resolved.")
                self.skip_substep("minidump","resolve_symbols","Skipped because symbols are already resolved.")

            if not symbols_resolved:
                self.start_substep("minidump", "download_rootfs", "Symbols are not fully resolved. Starting symbol resolution...",)
                max_rootfs_retries = 3

                for attempt in range(1,max_rootfs_retries+1):
                    logger.info("Attempt %d/%d to download rootfs for symbol resolution...", attempt, max_rootfs_retries,)
                    rootfs_file_downloaded = False
                    rootfs_file_path = None
                    rootfs_file_download_start_result = await rdkportal_analyzer_download_rootfs_start(rdktype=build_type, imagename=image_name, current_user=self.current_user,)
                    logger.info("Rootfs download started: %s", rootfs_file_download_start_result,)
                    rootfs_task_id = rootfs_file_download_start_result.get("task_id") if isinstance(rootfs_file_download_start_result, dict) else None

                    if not rootfs_task_id:
                        logger.warning("Rootfs download could not be started: %s", rootfs_file_download_start_result,)
                        self.fail_substep("minidump", "download_rootfs", "Rootfs file download could not be started",)

                        if attempt < max_rootfs_retries:
                            await asyncio.sleep(3)
                            continue

                        break

                    poll_started_at = asyncio.get_running_loop().time()
                    while True:
                        if asyncio.get_running_loop().time() - poll_started_at >= 1200:
                            logger.warning("RootFS download polling timed out after 20 minutes.")
                            self.fail_substep("minidump", "download_rootfs", "RootFS download timed out after 10 minutes.",)
                            break
                        rootfs_download_status_result = await rdkportal_analyzer_download_rootfs_status(task_id=rootfs_task_id, current_user=self.current_user,)
                        status = rootfs_download_status_result.get("status")
                        status = status.lower() if isinstance(status, str) else status
                        logger.info("\nRootFS download status (attempt %d/%d): %s", attempt, max_rootfs_retries, rootfs_download_status_result,)

                        if status == "success":
                            rootfs_file_downloaded = True
                            rootfs_file = rootfs_download_status_result.get("rootfs_file") if isinstance(rootfs_download_status_result, dict) else None
                            rootfs_file_path = Path(rootfs_file) if rootfs_file else None
                            logger.info("RootFS downloaded successfully: %s", rootfs_file_path,)
                            self.complete_substep("minidump", "download_rootfs", "Rootfs file downloaded successfully.",)
                            break

                        if status in ("pending", "progress", "in_progress"):
                            self.update_substep("minidump", "download_rootfs", status = "running", message = f"Rootfs file download is {status}. Waiting for completion...",)
                            await asyncio.sleep(2)
                            continue

                        if status in ("failed", "error"):
                            logger.warning("Rootfs download failed: %s", rootfs_download_status_result,)
                            self.fail_substep("minidump", "download_rootfs", "Rootfs file download failed. Continuing with symbol resolution.",)
                            break

                        logger.warning("Unexpected rootfs download status: %s", rootfs_download_status_result,)
                        break

                    if rootfs_file_downloaded and rootfs_file_path:
                        break 

                    if attempt < max_rootfs_retries:
                        logger.info("Retrying rootfs download after 3 seconds...")
                        await asyncio.sleep(3)

                if rootfs_file_downloaded and rootfs_file_path:
                    logger.info("RootFS downloaded successfully. Starting symbol generation: %s",rootfs_file_path,)
                    self.start_substep("minidump", "resolve_symbols", "Starting symbol generation.",)
                    symbols_result = await minidump_analyzer_generate_symbols(identifier=self.jira_id, rootfs_file=rootfs_file_path.name, rootfs_path=rootfs_file_path, current_user=self.current_user,)
                    logger.info("Symbol generation result: %s", symbols_result)

                    if symbols_result.get("status") and symbols_result.get("status").lower() != "success":
                        logger.warning("Symbol generation failed: %s", symbols_result)
                        self.fail_substep("minidump", "resolve_symbols", "Symbol generation failed. Continuing with available callstack.",)
                    else:
                        symbols_path = symbols_result.get("symbols_path")
                        logger.info("Symbols generated successfully. symbols_path=%s",symbols_path,)
                        self.update_substep("minidump", "resolve_symbols", status = "running", message =  "Symbol generation completed successfully.",)
                else:
                    logger.warning("RootFS was not downloaded successfully. ""Skipping symbol generation.")
                    self.skip_substep("minidump","resolve_symbols","Debug RootFS download failed. Skipping symbol generation and continuing with available callstack.",)

                if symbols_path:
                    resolve_start_result = await minidump_analyzer_resolve_symbols_start(identifier=self.jira_id, symbols_path=symbols_path, current_user=self.current_user,)
                    logger.info("Symbol resolution started: %s", resolve_start_result,)
                    resolve_task_id = resolve_start_result.get("task_id") if isinstance(resolve_start_result, dict) else None

                    if resolve_task_id:
                        poll_started_at = asyncio.get_running_loop().time()
                        while True:
                            if asyncio.get_running_loop().time() - poll_started_at >= 600:
                                logger.warning("Symbol resolution polling timed out after 10 minutes.")
                                self.fail_substep("minidump", "resolve_symbols", "Symbol resolution timed out after 10 minutes.",)
                                break
                            resolve_result = await minidump_analyzer_resolve_symbols_status(task_id=resolve_task_id, current_user=self.current_user, )
                            status = resolve_result.get("status")
                            status = status.lower() if isinstance(status, str) else status
                            logger.info("Symbol resolution status: %s",status,)

                            if status == "success":
                                resolved_callstack = resolve_result.get("callstack")or []

                                if resolved_callstack:
                                    callstack_info = resolved_callstack

                                symbols_resolved = True

                                self.complete_substep("minidump","resolve_symbols","Symbols successfully resolved.",)

                                break

                            if status in ("failed", "error"):
                                logger.warning("Symbol resolution failed: %s", resolve_result,)

                                self.fail_substep("minidump", "resolve_symbols", "Symbol resolution failed. Continuing with the available callstack.",)
                                break

                            await asyncio.sleep(2)

                    else:
                        logger.warning("Symbol resolution could not be started: %s", resolve_start_result,)
                        self.fail_substep("minidump", "resolve_symbols", "Symbol resolution could not be started.",)

                if resolved_callstack:
                    max_rootfs_manifest_retries = 3
                    self.start_substep("minidump", "download_rootfs_manifest", "Starting rootfs manifest download",)
                    for attempt in range(1, max_rootfs_manifest_retries + 1):
                        logger.info("Attempt %d/%d to download rootfs manifest ...", attempt, max_rootfs_manifest_retries,)
                        rootfs_manifest_file_downloaded = False
                        rootfs_manifest_file_path = None
                        rootfs_manifest_download_start_result = await rdkportal_analyzer_download_rootfsmanifest_start(rdktype=build_type, imagename=image_name, current_user=self.current_user,)
                        logger.info("Rootfs manifest download started: %s", rootfs_manifest_download_start_result,)
                        rootfs_manifest_task_id = rootfs_manifest_download_start_result.get("task_id") if isinstance(rootfs_manifest_download_start_result, dict) else None

                        if not rootfs_manifest_task_id:
                            logger.warning("Rootfs manifest download could not be started: %s", rootfs_manifest_download_start_result,)
                            self.fail_substep("minidump", "download_rootfs_manifest", "Rootfs manifest file download could not be started",)

                            if attempt < max_rootfs_manifest_retries:
                                await asyncio.sleep(3)
                                continue

                            break
                        poll_started_at = asyncio.get_running_loop().time()
                        while True:
                            if asyncio.get_running_loop().time() - poll_started_at > 1200:  # 20 minutes
                                logger.warning("Rootfs manifest download polling timed out after 20 minutes.")
                                self.fail_substep("minidump", "download_rootfs_manifest", "Rootfs manifest download timed out.",)
                                break
                            rootfs_manifest_download_status_result = await rdkportal_analyzer_download_rootfsmanifest_status(task_id=rootfs_manifest_task_id, current_user=self.current_user,)
                            status = rootfs_manifest_download_status_result.get("status")
                            status = status.lower() if isinstance(status, str) else status
                            logger.info("\nRootFS manifest download status (attempt %d/%d): %s", attempt, max_rootfs_manifest_retries, rootfs_manifest_download_status_result,)

                            if status == "success":
                                rootfs_manifest_file_downloaded = True
                                rootfs_manifest_file = rootfs_manifest_download_status_result.get("rootfs_manifest_file") if isinstance(rootfs_manifest_download_status_result, dict) else None
                                rootfs_manifest_file_path = Path(rootfs_manifest_file) if rootfs_manifest_file else None
                                logger.info("RootFS manifest downloaded successfully: %s", rootfs_manifest_file_path,)
                                self.complete_substep("minidump", "download_rootfs_manifest", "Rootfs manifest file downloaded successfully.",)
                                break

                            if status in ("pending", "progress", "in_progress"):
                                self.update_substep("minidump", "download_rootfs_manifest", status = "running" , message= f"Rootfs manifest file download is {status}. Waiting for completion...",)
                                await asyncio.sleep(2)
                                continue

                            if status in ("failed", "error"):
                                logger.warning("Rootfs manifest download failed: %s", rootfs_manifest_download_status_result,)
                                self.fail_substep("minidump", "download_rootfs_manifest", "Rootfs manifest file download failed. Continuing with symbol resolution.",)
                                break

                            logger.warning("Unexpected rootfs manifest download status: %s", rootfs_manifest_download_status_result,)
                            break 
                        if rootfs_manifest_file_downloaded and rootfs_manifest_file_path:
                            break 
                        if attempt < max_rootfs_manifest_retries:
                            logger.info("Retrying rootfs manifest download after 3 seconds...")
                            await asyncio.sleep(3)

                if rootfs_manifest_file_downloaded and rootfs_manifest_file_path:
                    logger.info("RootFS manifest downloaded successfully. Starting impacted components generation: %s", rootfs_manifest_file_path,)
                    self.start_substep("minidump", "generate_components", "Generating impacted components from rootfs manifest...",)
                    generate_impacted_components_result = await minidump_analyzer_impacted_components(identifier=self.jira_id, current_user=self.current_user,)

                if generate_impacted_components_result.get("status") == "success" and generate_impacted_components_result.get("components"):
                    impacted_components = generate_impacted_components_result.get("components")
                    logger.info("Impacted components generated successfully: %s", impacted_components,)
                    self.complete_substep("minidump", "generate_components", "Impacted components generated successfully.",) 
                else:
                    logger.warning("Impacted components generation failed: %s", generate_impacted_components_result,)
                    self.fail_substep("minidump", "generate_components", "Impacted components generation failed.",) 

                if impacted_components:
                    if not isinstance(rootfs_manifest_file_path, Path):
                        logger.warning("Cannot download GitHub source code because the rootfs manifest file is unavailable: %s", rootfs_manifest_file_path,)
                        self.fail_substep("minidump", "download_sourcecode", "Cannot download GitHub source code because the rootfs manifest file is unavailable.",)
                        return
                    max_github_retries = 2
                    self.start_substep("minidump", "download_sourcecode", "Starting source code download from GitHub...",)
                    for attempt in range(1, max_github_retries + 1):
                        logger.info("Attempt %d/%d to download source code from GitHub for impacted components...", attempt, max_github_retries,)
                        github_download_start_result = await github_analyzer_download_sourcecode_start(identifier=self.jira_id, components=impacted_components, rdktype=build_type, rootfs_manifest_file=rootfs_manifest_file_path.name, current_user=self.current_user,)
                        logger.info("GitHub source code download started: %s", github_download_start_result,)
                        github_task_id = github_download_start_result.get("task_id") if isinstance(github_download_start_result, dict) else None

                        if not github_task_id:
                            logger.warning("GitHub source code download could not be started: %s", github_download_start_result,)
                            self.fail_substep("minidump", "download_sourcecode", "GitHub source code download could not be started",)

                            if attempt < max_github_retries:
                                await asyncio.sleep(3)
                                continue

                            break
                        poll_started_at = asyncio.get_running_loop().time()
                        while True:
                            if asyncio.get_running_loop().time() - poll_started_at > 1200:  # 20 minutes
                                logger.warning("GitHub source code download polling timed out after 20 minutes.")
                                self.fail_substep("minidump", "download_sourcecode", "GitHub source code download timed out.",)
                                break
                            github_download_status_result = await github_analyzer_download_sourcecode_status(task_id=github_task_id, current_user=self.current_user,)
                            status = github_download_status_result.get("status")
                            status = status.lower() if isinstance(status, str) else status
                            logger.info("\nGitHub source code download status (attempt %d/%d): %s", attempt, max_github_retries, status,)

                            if status == "success":
                                github_sourcecode_downloaded = True
                                logger.info("GitHub source code downloaded successfully.")
                                self.complete_substep("minidump", "download_sourcecode", "GitHub source code downloaded successfully.",)
                                break

                            if status in ("pending", "progress", "in_progress"):
                                self.update_substep("minidump", "download_sourcecode", status="running", message=f"GitHub source code download is {status}. Waiting for completion...",)
                                await asyncio.sleep(2)
                                continue

                            if status in ("failed", "error"):
                                logger.warning("GitHub source code download failed: %s", status,)
                                self.fail_substep("minidump", "download_sourcecode", f"GitHub source code download failed: {github_download_status_result.get('message')}",)
                                break

                            logger.warning("Unexpected GitHub source code download status: %s", github_download_status_result,)
                            break

                if github_sourcecode_downloaded:
                    self.start_substep("minidump", "index_sourcecode", "Starting source code indexing for AI assistant analysis...",)
                    github_indexing_start_result = await github_analyzer_indexing_sourcecode_start(identifier=self.jira_id,components=impacted_components, current_user=self.current_user,)
                    logger.info("GitHub source code indexing started: %s", github_indexing_start_result,)
                    github_indexing_task_id = github_indexing_start_result.get("task_id") if isinstance(github_indexing_start_result, dict) else None

                    if not github_indexing_task_id:
                        logger.warning("GitHub source code indexing could not be started: %s", github_indexing_start_result,)
                        self.fail_substep("minidump", "index_sourcecode", "GitHub source code indexing could not be started.",)
                    else:
                        poll_started_at = asyncio.get_running_loop().time()
                        while True:
                            if asyncio.get_running_loop().time() - poll_started_at > 1200:  # 20 minutes
                                logger.warning("GitHub source code indexing polling timed out after 20 minutes.")
                                self.fail_substep("minidump", "index_sourcecode", "GitHub source code indexing timed out.",)
                                break
                            github_indexing_status_result = await github_analyzer_indexing_sourcecode_status(task_id=github_indexing_task_id, current_user=self.current_user,)
                            status = github_indexing_status_result.get("status")
                            status = status.lower() if isinstance(status, str) else status
                            logger.info("\nGitHub source code indexing status: %s", github_indexing_status_result,)

                            if status == "success":
                                github_indexing_completed = True
                                logger.info("GitHub source code indexed successfully.")
                                self.complete_substep("minidump", "index_sourcecode", "GitHub source code indexed successfully.",)
                                break

                            if status in ("pending", "progress", "in_progress"):
                                self.update_substep("minidump", "index_sourcecode", status="running", message=f"GitHub source code indexing is {status}. Waiting for completion...",)
                                await asyncio.sleep(2)
                                continue

                            if status in ("failed", "error"):
                                logger.warning("GitHub source code indexing failed: %s", status,)
                                self.fail_substep("minidump", "index_sourcecode", "GitHub source code indexing failed. Continuing with symbol resolution.",)
                                break

                            self.fail_substep("minidump", "index_sourcecode", f"Unexpected GitHub source code indexing status: {status}",)
                            logger.warning("Unexpected GitHub source code indexing status: %s", status,)
                            break

            self.minidump_summary = {
                "is_minidump_attached": True,
                "minidump_out": minidump_out_info,
                "stackwalk": stackwalk_result,
                "callstack_info": callstack_info,
                "symbols_resolved": symbols_resolved,
                "rootfs_file": rootfs_file_path.name if rootfs_file_path else None,
                "rootfs_manifest_file": rootfs_manifest_file_path.name if rootfs_manifest_file_path else None,
                "source_code_downloaded": github_sourcecode_downloaded,
                "source_code_indexed": github_indexing_completed,
            }

            self.update_task_summary("minidump",self.minidump_summary,)
            self.update_task_status("minidump","succeeded",)
            logger.info("Minidump analysis completed. ""frames=%d symbols_resolved=%s",len(callstack_info),symbols_resolved,)

        except Exception as e:
            logger.error("Minidump analysis failed: %s",e,exc_info=True,)
            self.update_task_status("minidump","failed",)
            raise
        

    async def on_exit_minidump_state(self):
        logger.info("Finished minidump analysis.")
    

    # Callbacks for entering states for AI assistant analysis
    async def on_enter_aiassistant_state(self):
        logger.info("Triggering AI assistant Analysis...")
        try:
            if not self.jira_id:
                raise ValueError("JIRA ID is unavailable for AI assistant analysis")

            jira_task = self.get_task_status("jira") or {}
            jira_summary = jira_task.get("summary") or {}
            ticket_type = (jira_summary.get("ticket_type") or "").strip().lower()
            if ticket_type == "crash":
                analysis_mode = "crash"
                prompt_name = "02-minidumps_logs"
            elif ticket_type == "non_crash":
                analysis_mode = "non_crash"
                prompt_name = "03-logs_only"
            else:
                raise ValueError(f"Invalid ticket type for AI assistant analysis: {ticket_type}")
            llm_account = "rdk-llm-gateway"
            llm_provider = "openai"
            llm_model = "gpt-5-nano"
            prompts_list_result = await flowcontext_analyzer_get_modelgw_models()
            if prompts_list_result.get("status") != "success":
                logger.info(f"Failed to retrieve prompts list for AI assistant analysis: {prompts_list_result}")
                prompt_details = await minidump_analyzer_generate_prompts(identifier=self.jira_id, mode=analysis_mode,component_name=None, llm_provider=llm_provider, llm_model=llm_model, prompt_name= None, current_user=self.current_user)
            else:
                logger.info(f"Retrieved prompts list for AI assistant analysis:")
                prompt_details = await minidump_analyzer_generate_prompts(identifier=self.jira_id, mode=analysis_mode,component_name=None, llm_provider=llm_provider, llm_model=llm_model, prompt_name=prompt_name, current_user=self.current_user)
            prompt_details_status = prompt_details.get("status") if isinstance(prompt_details, dict) else None
            prompt_details_status = prompt_details_status.lower() if isinstance(prompt_details_status, str) else None
            self.update_task_status("aiassistant", "running")
            self.start_substep("aiassistant", "thinking", "providing analysis context and thinking about the analysis approach for the issue...")

            if prompt_details_status != "success":
                raise RuntimeError(f"Failed to generate prompts for AI assistant analysis: {prompt_details}")
            owner_identifier = owner_identifier_from_user(self.current_user)
            analysis_start_result = None
            analysis_status_result = None
            result = None
            analysis_start_result = await get_ai_analyzer().start_analysis_task(
                identifier=self.jira_id,
                type_of_analysis=analysis_mode,
                process_name=None,
                llm_account=llm_account,
                llm_provider=llm_provider,
                llm_model=llm_model,
                prompt_name=prompt_name,
                owner_identifier=owner_identifier,
            )
            self.complete_substep("aiassistant", "thinking","Completed providing analysis context and thinking about the analysis approach for the issue.")
            self.start_substep("aiassistant","working","Starting AI assistant analysis task.")

            if not isinstance(analysis_start_result, dict):
                raise ValueError("AI assistant analyzer returned invalid payload")

            analysis_task_id = analysis_start_result.get("task_id")

            if not analysis_task_id:
                raise ValueError("AI assistant analyzer did not return a valid task_id")

            self.complete_substep("aiassistant","working","AI assistant analysis task started successfully.")

            self.start_substep("aiassistant","analyzing","AI assistant is analyzing the issue.")
            while True:
                analysis_status_result = await get_ai_analyzer().get_analysis_status(task_id = analysis_task_id, owner_identifier=owner_identifier)
                if not isinstance(analysis_status_result, dict):
                    raise ValueError("AI assistant analyzer returned invalid analysis status")
                
                analysis_status = analysis_status_result.get("status")
                analysis_status = analysis_status.lower() if isinstance(analysis_status, str) else None

                if analysis_status in ("succeeded","success","completed"):
                    result = analysis_status_result.get("analysis_result")
                    logger.info(f"AI assistant analysis completed successfully: {result}")
                    self.complete_substep("aiassistant", "analyzing", "AI assistant has completed analyzing the issue.")
                    self.update_task_status("aiassistant","succeeded",)
                    break
                elif analysis_status in ("pending", "progress", "in_progress","running"):
                    logger.info(f"AI assistant analysis is still in progress: {analysis_status_result}")
                    self.update_substep("aiassistant", "analyzing", status = "running", message= "AI assistant analysis is still in progress:")
                    await asyncio.sleep(2)
                    continue
                elif analysis_status in ("failed", "failure","error"):
                    self.fail_substep("aiassistant", "analyzing", "AI assistant analysis failed")
                    raise RuntimeError("AI assistant analysis failed")
                logger.warning(f"Unexpected AI assistant analysis status: {analysis_status_result}")
                await asyncio.sleep(2)
                break

            ai_summary = {
                "llm_account": llm_account,
                "llm_provider": llm_provider,
                "llm_model": llm_model,
                "prompt_name": prompt_name,
                "analysis_mode": analysis_mode,
                "result": result,
            }
            self.update_task_summary("aiassistant", ai_summary)
            self.update_task_status("aiassistant","succeeded",)
            logger.info(f"AI assistant analysis summary: {result}")
        except Exception as e:
            self.update_task_status("aiassistant", "failed")
            for substep in self.tasks["aiassistant"]["substeps"]:
                if substep["status"] == "running":
                    self.fail_substep("aiassistant",substep["name"],f"Failed: {e}",)
            raise

    async def on_exit_aiassistant_state(self):
        logger.info("Finished AI assistant analysis.")
    

    # Callbacks for entering completed state
    async def on_enter_completed(self):
        logger.info("Analysis pipeline completed successfully.")

    async def on_enter_failed(self):
        """Called when entering failed state."""
        logger.info("Analysis has failed")

        for task_name, task_data in self.tasks.items():
            if task_data["status"] in ["queued", "running"]:
                task_data["status"] = "failed"

            for substep in task_data["substeps"]:
                if substep["status"] == "running":
                    substep["status"] = "failed"
                    substep["message"] = ["Pipeline execution failed."]

async def run(jira_id: str, flow: AnalysisFlow, current_user: userInfo, verification_data: Optional[Dict[str, Any]] = None):
    """Background task that runs the actual analysis pipeline"""
    try:
        # Module 1: JIRA analysis
        await flow.start(jira_id, current_user,verification_data=verification_data)
        # Module 2: Logs analysis
        await flow.logs()

        ticket_type = (flow.jira_data or {}).get("ticket_type")

        if ticket_type == "crash":
            # Module 3: Minidump analysis
            logger.info(f"Ticket type is 'crash', initiating minidump analysis.")
            await flow.minidump()
        else:
            logger.info(f"Skipping minidump analysis as ticket type is {ticket_type} for JIRA {jira_id}")
            flow.update_task_status("minidump", "skipped")
            for substep in flow.tasks["minidump"]["substeps"]:
                flow.skip_substep("minidump",substep["name"],"Skipped because ticket is classified as non-crash.",)
            flow.update_task_summary(
                "minidump",
                {
                    "skipped": True,
                    "reason": "Ticket classified as non-crash",
                },
            )
        # Module 4: AI assistant analysis
        await flow.aiassistant()

        # Finalize
        await flow.complete()
        logger.info("Analysis completed successfully.")
    except Exception as e:
        await flow.error()  # Make error transition async
        logger.error(f"Analysis {jira_id} failed: {e}")


async def analysis_pipeline_start(jira_id: str, current_user,verification_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Start analysis pipeline in background and return immediately"""
    owner_id = owner_identifier_from_user(current_user)
    store_key = (jira_id, owner_id)

    flow = AnalysisFlow()
    await flow.activate_initial_state()  # Activate initial state in async context
    _pipeline_store[store_key] = flow  # Store with user-scoped key
    
    # Start the pipeline in the background
    asyncio.create_task(run(jira_id, flow, current_user, verification_data=verification_data))
    
    # Return immediately with initial status
    return {
        "jira_id": jira_id,
        "status": "running",
        "message": "Analysis started successfully"
    }

def analysis_pipeline_status(jira_id: str, current_user: userInfo) -> AnalysisStatusResponse:
    logger.info(f"Checking analysis status for jira_id: {jira_id}")
    owner_id = owner_identifier_from_user(current_user)
    store_key = (jira_id, owner_id)

    # Retrieve the flow instance from user-scoped store
    flow = _pipeline_store.get(store_key)
    
    if flow is None:
        # Return default structure when flow not found
        return AnalysisStatusResponse(
            jira_id=jira_id,
            overall_status="failed",
            tasks=AllTasksProgress(),
        )
    
    # Build tasks progress
    tasks_progress = AllTasksProgress(
        jira=TaskProgress(**flow.tasks["jira"]) if flow.tasks.get("jira") else None,
        logs=TaskProgress(**flow.tasks["logs"]) if flow.tasks.get("logs") else None,
        minidump=TaskProgress(**flow.tasks["minidump"]) if flow.tasks.get("minidump") else None,
        aiassistant=TaskProgress(**flow.tasks["aiassistant"]) if flow.tasks.get("aiassistant") else None,
    )
    
    # Determine overall status
    overall_status = flow.get_overall_status()
    
    return AnalysisStatusResponse(
        jira_id=jira_id,
        overall_status=overall_status,
        tasks=tasks_progress,
    )

async def fetch_jira_ticket(jira_id: str, current_User: userInfo) -> JiraFetchResponse:
    """
    Fetch JIRA ticket details and validate the information required
    for the subsequent analysis stages.
    This function is intentionally limited to the JIRA fetch/validation
    stage. It does not download attachments or start any analysis.

    """
    logger.info(f"Fetching JIRA ticket details for jira_id: {jira_id}")

    # Fetch JIRA ticket details
    try:
        jira_ticket_info = await jira_analyzer_get_ticket_details(jira_id, current_User)

        if not jira_ticket_info:
            logger.warning(f"No JIRA ticket details found for jira_id: {jira_id}")

            return JiraFetchResponse(
                jira_id=jira_id,
                status="not_found",
                validation=JiraValidation(
                    missing_fields=[],
                    missing_artifacts=[],
                ),
                jira={},
            )

        logger.info(f"JIRA ticket details fetched successfully for jira_id: {jira_id}") 

    except Exception as e:
        logger.error(f"Error fetching JIRA ticket details for jira_id: {jira_id}: {e}")
        raise 

    #validate the jira information and attachments 

    try: 
        jira_verify_result = await jira_analyzer_get_required_fields(jira_id, current_User)

        jira_verify_result = jira_verify_result or {} 

        logger.info(f"JIRA ticket validation result for jira_id: {jira_id}")

    except Exception as e:
        logger.error(f"Error validating JIRA ticket details for jira_id: {jira_id}: {e}")
        raise

    #extract the validation information 
    logs_info = jira_verify_result.get("logs_info", {})
    minidumps_info = jira_verify_result.get("minidumps_info", {})

    #extract the ticket information 

    crash_timestamp = jira_ticket_info.get("crash_timestamp")
    steps_to_reproduce = jira_ticket_info.get("steps_to_reproduce") 
    summary = jira_ticket_info.get("summary")
    device_mac = jira_ticket_info.get("device_mac")
    image_name = jira_ticket_info.get("image_name") 
    ticket_type = jira_ticket_info.get("ticket_type")

    missing_fields: List[str] = [] 

    if ticket_type == "crash" and not crash_timestamp:
        missing_fields.append("crash_timestamp")

    if not steps_to_reproduce:
        missing_fields.append("steps_to_reproduce")

    if not summary:
        missing_fields.append("summary")

    if not device_mac:
        missing_fields.append("device_mac")

    if not image_name:
        missing_fields.append("image_name") 

    missing_artifacts: List[str] = []

    has_logs = logs_info.get("is_logs_attached", False)
    has_minidumps = minidumps_info.get("is_minidump_attached", False)

    if not has_logs:
        missing_artifacts.append("logs")

    if ticket_type == "crash" and not has_minidumps:
        missing_artifacts.append("minidumps") 

    if missing_fields or missing_artifacts:
        status = "missing_info"
    else:
        status = "ready"

    logger.info(f"JIRA ticket validation completed for jira_id: {jira_id}. Status: {status} missing_fields: {missing_fields}, missing_artifacts: {missing_artifacts}")

    validation = JiraValidation(
        missing_fields=missing_fields,
        missing_artifacts=missing_artifacts,
    ) 

    response = JiraFetchResponse(
        jira_id=jira_id,
        status=status,
        validation=validation,
        jira = jira_ticket_info,
    ) 

    return response