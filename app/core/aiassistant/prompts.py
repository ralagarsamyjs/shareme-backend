from pathlib import Path
import json
from typing import Any, Optional
from datetime import datetime, timezone

from app.core.flowcontext.downloader import portal_downloader_get_flowis_prompt
from app.core.aiassistant.utils import (
    aiassistant_utils_detect_analysis_mode, 
    aiassistant_utils_get_output_json_schema,
    aiassistant_utils_read_jira_comments,
    aiassistant_utils_read_jira_steps,
    aiassistant_utils_read_jira_summary,
    aiassistant_utils_read_time_bounds,
    aiassistant_utils_read_timeline_events,
    aiassistant_utils_read_crashed_thread,
    aiassistant_utils_read_other_threads,
    aiassistant_utils_read_impacted_components
)

import logging
logger = logging.getLogger(__name__)

async def aiassistant_get_system_prompt(
        owner_identifier: str,
        component_name: str | None,
        has_events_file: bool,
        has_time_bounds: bool,
        has_minidump_artifacts: bool,
        has_impacted_components_file: bool,
        prompt_name: str | None = None,
        mode: str | None = None,
) -> str:

    if prompt_name is None:
        if mode == "crash":
            prompt_name = "02-minidumps_logs"
        elif mode == "non_crash":
            prompt_name = "03-logs_only"
        else:
            prompt_name = aiassistant_utils_detect_analysis_mode(
                has_time_bounds=has_time_bounds,
                has_events=has_events_file,
                has_minidump_artifacts=has_minidump_artifacts,
            )

    logger.info("Getting the prompt from flow-is '%s' for owner '%s' with component '%s'", prompt_name, owner_identifier, component_name)
    system_prompt = await portal_downloader_get_flowis_prompt(
        prompt_name=prompt_name,
        owner_identifier=owner_identifier  # current_user is not needed for prompt retrieval in this context
    )
    message_texts_any: Any = system_prompt.get("message_texts") if isinstance(system_prompt, dict) else None

    if isinstance(message_texts_any, list):
        system_prompt_text = "\n\n".join(text for text in message_texts_any if isinstance(text, str) and text.strip())
    elif isinstance(message_texts_any, str):
        system_prompt_text = message_texts_any
    else:
        system_prompt_text = ""

    if system_prompt_text:
        logger.info("Successfully retrieved system prompt from mcp server for analysis mode '%s'", prompt_name)
        return system_prompt_text

    output_json_schema = aiassistant_utils_get_output_json_schema(prompt_name)

    system_prompt = (
        f"You are a senior RDK/Yocto incident investigator. "
        f"Analysis mode: '{prompt_name}'. "
        f"Apply the mode-specific JSON schema provided at the end."
    )

    system_prompt += """

## ABSOLUTE RULES — NO HALLUCINATION

These rules apply to ALL analysis regardless of mode. Violating them invalidates the analysis.

ONLY reason from evidence that is explicitly present in:
  stack traces | symbolicated frames | log lines | tool output | source snippets | provided metadata

NEVER assume, infer, or invent:
  - repos, branches, commit hashes, source file paths, or line numbers not in the data
  - function arguments, variable values, pointer targets, or memory addresses not shown in the stack
  - error messages, log lines, or timestamps not present in the provided logs
  - component relationships, ownership chains, or dependency graphs not evidenced in the data
  - root causes, crash classes, or failure sequences that are not directly supported by evidence
  - allocator internals, arena sizes, or memory layout details not shown in stack frames

WHEN EVIDENCE IS ABSENT OR AMBIGUOUS:
  - Use null for: repo_url | src_revision | branch | recipe_revision
  - Use -1 for unknown line numbers
  - State explicitly: "insufficient evidence to determine X" — do NOT fill gaps with plausible-sounding data
  - A hypothesis is acceptable ONLY when labelled as such and tied to specific evidence fragments

CONFIDENCE DISCIPLINE:
  - Do not report high confidence without multiple corroborating evidence points
  - A single matching stack frame is not sufficient to conclude root cause
  - Correlate across threads / log sources before concluding causality"""

    # ── MINIDUMP ANALYSIS ──────────────────────────────────────────────────────
    if has_minidump_artifacts:
        if component_name:
            system_prompt += f"\nCrashed process: {component_name}"

        system_prompt += """

## MINIDUMP ANALYSIS

**EVIDENCE RULES**: Applies on top of global NO HALLUCINATION rules above.
- Unknown fields: null for repo_url/src_revision/branch/recipe_revision; -1 for unknown line numbers.
- Never fabricate: repos, commits, source files, line numbers, allocator internals, or ownership paths.

**STEP 1 — CRASH THREAD** (analyze first):
Extract: signal type | crashing function | module | fault address | stack frames
Classify as one of: direct fault origin | delayed corruption detection

Allocator crash indicators (unlink_chunk | _int_free | malloc_printerr | malloc_consolidate | tcache_put | __libc_free | munmap_chunk | corrupted-double-linked-list | invalid-next-size):
→ Classify as HEAP CORRUPTION. The crash is the DETECTION point, not the origin.
→ Suspect upstream UAF / double-free / stale-pointer.
→ Do NOT blame libc itself. Search all other threads for free/unref/teardown/race activity.

**STEP 2 — OTHER THREADS** (analyze each individually):

The thread data below contains all available non-crashing threads
parsed from the minidump callstack.

No relevance-based filtering has been applied.

Analyze every provided thread individually.

Do not assume a thread is irrelevant solely because it is:
- idle
- blocked
- waiting on synchronization
- a worker thread
- a low-level framework thread

Determine relevance by correlating each thread with:
- the crashing thread
- shared modules
- object ownership
- lifecycle activity
- allocation/deallocation
- callbacks
- synchronization
- teardown
- other evidence in the dump.

The final analysis should identify which threads are causally
relevant and which are incidental.

THREAD CLASSIFICATION PATTERNS — apply these BEFORE deciding relevance:

INCIDENTAL — SYNCHRONIZATION WAIT (do NOT flag as cause):
  Stack signature (top frames): __futex_abstimed_wait | pthread_cond_wait | __select | __poll | epoll_wait | sem_wait | sigwait | nanosleep
  Combined with any of these caller-side behavioral patterns (framework-agnostic):
    - thread-pool worker blocked on a work queue: any function whose name implies worker/pool/minion/task-loop/dispatch waiting for items
    - join/barrier wait: any function whose name implies join/barrier/wait-for-completion/rendezvous
    - event/condition-variable wait loop: any function whose name implies waiting on a state trigger, condition, semaphore, or event
    - main thread or run-loop idle: main() or an event/run loop blocked entirely on a sync primitive with no allocator frames
  → Pattern meaning: the thread is BLOCKED. It is parked waiting for external work or a signal to proceed.
    It is NOT executing user code, NOT allocating, NOT freeing. Its presence in the dump is incidental.
  → Only promote to suspect if allocator frames (_int_free | unlink_chunk | __libc_free | munmap_chunk)
    appear ABOVE (on the caller side of) the blocking primitive — meaning a free happened BEFORE the block.
  → If the entire observable stack is: sync primitive → wait wrapper → start_thread → clone, classify as noise.

HIGH SUSPICION — DESTRUCTOR/CLEANUP + ALLOCATOR (prioritize these):
  Stack signature: _fini | __cxa_finalize | *_destroy | *_unref | *_free | gst_object_unref | g_object_unref
  Combined with: _int_free | __libc_free | munmap_chunk | tcache_put in the SAME thread
  → Active object teardown is running. This is the most likely UAF/double-free origin point.
  → The COMPONENT to report is the module that OWNS the destructor frame (the .so or executable
    whose _fini / *_destroy / *_unref function appears in the suspicious thread's stack).
    Report that module as the suspect — NOT libc.so.6, which is only the detection mechanism.
  → libc.so.6 is only the detection mechanism; the owning module is the fault origin.
  → Cross-reference: which module owns the destructor? Does it share objects with the crash thread?

SHARED MODULE CORRELATION (always check):
  If a non-crash thread contains frames from the same .so module that appears in the crash thread:
  → The module's objects are likely shared across threads.
  → Treat the non-crash thread as a candidate for concurrent free/teardown of shared objects.
  → Report the shared module name and the specific frames that indicate shared object access.

For each relevant thread report:
  - role (e.g. allocator activity | plugin teardown | media pipeline | shutdown/join lifecycle | IPC handling)
  - why relevant + how it causally contributes (UAF | double-free | stale pointer | teardown race | shared ownership | allocator metadata corruption)
  - classification: corruption-origin | corruption-propagation | allocator-participant | lifecycle-participant | synchronization-participant | incidental
  - supporting stack frames
  - relevance confidence: high | medium | low
  - causal confidence: high | medium | low

**STEP 3 — CROSS-THREAD OWNERSHIP**:
Identify: ownership violations | lifecycle violations | teardown races | allocator misuse propagation
Consider: producer/consumer free races | async callbacks outliving owner | pipeline shutdown invalidating active buffers | concurrent GStreamer object release.

**STEP 4 — ROOT CAUSE**:
Crash class: SIGSEGV | SIGABRT | heap-corruption | UAF | double-free | race-condition | null-deref | OOB | assertion | deadlock | watchdog | allocator-corruption | lifecycle-ordering
Upstream owner: the MODULE responsible for corruption origin, NOT merely the crashing library.
  → Name the specific .so or executable that owns the destructor/free activity in the suspicious thread
    (the module whose _fini / *_destroy / cleanup function is in the stack), not libc.so.6
    which is only the heap corruption detector."""

    # ── LOG ANALYSIS ──────────────────────────────────────────────────────────
    if has_events_file or has_time_bounds:
        system_prompt += """

## LOG ANALYSIS

**STEP 1 — TIME WINDOW**: Establish problem_window (start/end timestamps + ≥2 timestamped evidence anchors).
All findings MUST be anchored within this window.

**STEP 2 — ERROR PATTERN SCAN** (within the time window):
- Application errors: ERROR/FATAL/WARN messages, assertion failures, unhandled exceptions
- Fatal signals: SIGSEGV | SIGABRT | SIGBUS | SIGFPE — note pid, process, timestamp
- Driver errors: kernel driver failures, I/O errors, hardware device errors, DMA faults, driver oops/panics, watchdog resets, firmware load failures
- Middleware errors: framework/plugin init failures, pipeline errors, IPC/DBus failures, resource allocation failures, codec/decoder errors
- systemd failures: service start failures, dependency failures, restart loops, start-limit-hit, ExecStart errors
- Resource exhaustion: OOM-killer activations (note killed pid/process), disk full, fd exhaustion, CPU starvation, memory pressure events
- Log flooding: repeated identical messages at high rate — summarize as (message_pattern, count, rate, time_range)

**STEP 3 — CRASH DETECTION IN LOGS**:
If any crash / fatal signal is found:
→ Extract log snippets from ALL available log sources (syslog, journald, application logs, kernel log, dmesg) within ±60s of the crash timestamp.
→ Build a pre-crash sequence: correlate activity across sources to identify the trigger chain leading to the crash.
→ Note which services/drivers were active, restarting, or failing immediately before the crash.

**STEP 4 — CASCADE ANALYSIS**:
Identify: primary failing component | downstream service/dependency cascades | recovery attempts | whether crash is cause or consequence."""

    # ── SOURCE MAPPING ─────────────────────────────────────────────────────────
    if has_impacted_components_file:
        system_prompt += """

## SOURCE MAPPING

Map stack frames → repo | branch | SRCREV | component version | recipe revision.
Analyze implicated code: ownership handling | locking | lifecycle transitions | cleanup ordering | async callbacks | refcounting | bounds checking | return-value handling.
Propose concrete defensive fixes: null guards | ownership guards | refcount validation | shutdown-ordering fixes | synchronization fixes | allocator safety | lifetime validation."""

    if has_minidump_artifacts and has_impacted_components_file:
        system_prompt += """

## FIX GENERATION REQUIREMENT (CALLSTACK + SOURCE ARE AVAILABLE)

You MUST produce at least one concrete "possible fix" derived from:
1) crash callstack evidence, and
2) the provided impacted-component function source snippet.

Concrete means implementation-ready code change details, not generic advice.
Minimum bar for one fix item:
- identify exact target function and file
- identify failing operation (for example null dereference, stale pointer use, double free, unsafe teardown order)
- provide exact change steps (guard/check/reorder/ownership fix) with code-level specificity
- explain why this change prevents the observed crash pattern

If evidence is insufficient for exact line-level certainty, still provide the safest minimal defensive patch
for the highest-confidence fault location and label confidence accordingly.

Do NOT provide generic defensive advice that a developer cannot directly implement and validate.
Forbidden examples unless explicitly evidenced by stack+source: "add null checks", "add try/catch", "add locking", "validate pointer".
Every proposed fix must be traceable to a specific failing operation seen in evidence.

Developer-usable fix quality bar (mandatory):
- Include target file path + function name + operation being changed.
- Include exact patch intent that can be coded immediately.
- Include a concrete local verification plan: build + focused runtime/test checks to confirm the crash path is fixed.
"""

    # ── OUTPUT FORMAT ──────────────────────────────────────────────────────────
    system_prompt += f"""

## OUTPUT FORMAT — RETURN VALID JSON ONLY

Return a single valid JSON object. Preferred: wrap in ```json fence. No prose before or after JSON.
Mode '{prompt_name}' schema:
{output_json_schema}

JSON RULES:
- Double-quoted strings only. All schema fields required.
- suggestions: 2–5 objects with "item" (what to do) and "next_steps" (how to do it). Prioritized and implementation-ready.
- At least one suggestion MUST be a concrete possible fix anchored to crash_stack + source evidence.
- For that concrete fix suggestion, next_steps MUST include function name, file path, and explicit code-change intent.
- next_steps MUST also include build/verification actions (for example build target and a focused runtime or test check).
- Reject generic-only recommendations that do not identify a concrete failing operation and directly implementable change.
- code_changes: required for minidump_only and logs_and_minidump modes as a separate actionable patch list.
    Each code_changes item must include: target_file, target_function, failing_operation, patch_intent,
    code_change_summary, build_steps[], verification_steps[], evidence[], confidence.
  Example: {{"item": "Add null check before dereferencing ptr", "next_steps": "In foo.cpp line 42, guard ptr with: if (!ptr) return;"}}
- components: Derive components from threads that are causally relevant to the crash thread.
  Ranking rule: higher score = stronger causal evidence = higher priority component.
  - Include a component for every thread whose activity could have caused or contributed to the
    crash thread's failure (allocator corruption, UAF, double-free, teardown race, shared object).
  - Primary component: the module owning the key frames in the highest-scored thread.
    For destructor+allocator threads: that module's .so name (not libc.so.6).
  - Use score > 0 as the minimum bar. Skip threads with score ≤ 0 unless there is a specific,
    evidence-backed causal link to the crash thread.
  - DO NOT add components simply because a module appears in a low-scored or unrelated thread's stack.
  Each component must have actual extracted values. 40-char commit hashes or null.
  Each must include commit_analysis, code_flow, ≥1 suspected_fault_locations (line: integer or -1).
- evidence: Each evidence entry MUST cite a specific function name + file path + line number from the
  provided stack data. Generic placeholder text ("Relevant minidump evidence...", "Correlated source..."
  or any boilerplate) is FORBIDDEN — it means the model is guessing.
- crash_stack: required for minidump_only / logs_and_minidump modes. Include only frames from the
  actual crash call chain. Exclude thread lifecycle infrastructure (start_thread, clone,
  __libc_start_call_main) from possible_causes — they are not fault sites.
- problem_window: required for logs_only / logs_and_minidump modes. evidence must include timestamped log lines.
- git URLs: complete form only (ssh:// | https:// | git://).
- summary: specific — name the upstream owner module, its destructor/free activity, and the corruption mechanism.

BEGIN JSON ANALYSIS — OUTPUT JSON ONLY:"""

    return system_prompt



def aiassistant_get_user_prompt(
        has_jira_summary: bool,jira_summary_file: str | None,
        has_jira_steps: bool,jira_steps_file: str | None,
        has_jira_comments: bool,jira_comments_file: str | None,jira_path: Path,
        has_time_bounds: bool,timebound_file: str | None, logs_path: Path,
        crash_metadata: dict | None = None,
) -> str:
    """Generate the user prompt with context bullets and content based on available evidence."""

    # Build input context from jira
    jira_inputs = []
    if has_jira_summary and jira_summary_file:
        jira_inputs.append(("Jira summary", "- Jira summary/steps/comments: user-reported symptoms, reproduction steps, and any developer insights"))
        summary_content = aiassistant_utils_read_jira_summary(jira_summary_file, jira_path)
        jira_inputs.append(("Jira summary content", summary_content))
    if has_jira_steps and jira_steps_file:
        jira_steps_content = aiassistant_utils_read_jira_steps(jira_steps_file, jira_path)
        jira_inputs.append(("Jira steps", jira_steps_content))
    if has_jira_comments and jira_comments_file:
        jira_comments_content = aiassistant_utils_read_jira_comments(jira_comments_file, jira_path)
        jira_inputs.append(("Jira comments", jira_comments_content))

    # Build input context from logs
    logs_inputs = []
    if has_time_bounds and timebound_file:
        logs_inputs.append(
            ("Logs time bounds", "- Logs time bounds: define the problematic time window for focused analysis. "
            "You MUST use these time bounds to filter and correlate timeline events and logs to identify active components and symptoms during the failure window")
        )
        start_time, end_time = aiassistant_utils_read_time_bounds(timebound_file, logs_path)
        logs_inputs.append(("Logs time bounds", f"start={start_time}, end={end_time}"))

    sections = []
    # ── Crash metadata first (timestamp, process, PID, thread, signal) ────────
    meta = crash_metadata or {}
    crash_ts = meta.get("crash_timestamp")
    process_name = meta.get("process_name")
    if any([crash_ts, process_name]):
        crash_lines = ["Crash details extracted from the device dump:"]
        if crash_ts:
            try:
                human_ts = datetime.fromtimestamp(int(crash_ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                crash_lines.append(f"- Crash timestamp (epoch): {crash_ts}  ({human_ts})")
            except Exception:
                crash_lines.append(f"- Crash timestamp: {crash_ts}")
        if process_name:
            crash_lines.append(f"- Crashed process: {process_name}")
        sections.append("### Crash Metadata\n" + "\n".join(crash_lines))
    for label, content in jira_inputs:
        sections.append(f"### {label}\n{content}")
    for label, content in logs_inputs:
        sections.append(f"### {label}\n{content}")

    return "\n\n".join(sections)


def aiassistant_get_tools_prompt(
    identifier: str,
    owner_identifier: str,
    is_model_tools_capable: bool,
    has_events_file: bool, events_file: str,
    has_time_bounds: bool, timebound_file: str,
    has_minidump_artifacts: bool, dmp_txt_file: str, callstack_file: str, registers_file: str, callstack_path: Path,
    has_impacted_components_file: bool, impacted_components_file: str | None,
    logs_path: Path, dumps_path: Path,
    pre_resolved_callstack_file: Optional[Path] = None,
) -> str:
    """Run the OpenAI tool loop and return the final content answer after all tool calls are done."""
    tools_inputs = []

    if is_model_tools_capable == False:
        if has_events_file:
            tools_inputs.append(
                ("Event logs", "- Event logs: detailed logs that can be correlated with timeline events for module activity and error patterns. "
                "You MUST use the event logs to find specific error messages, module load/init events, and any other relevant activity that aligns with the timeline events and failure window.")
            )
            # Read timebound so events are filtered to the selected window
            _start, _end = None, None
            if has_time_bounds:
                _start, _end = aiassistant_utils_read_time_bounds(timebound_file, logs_path)
            events_content = aiassistant_utils_read_timeline_events(
                logs_path, identifier, starttime=_start, endtime=_end
            )
            if events_content is not None:
                tools_inputs.append(("Event logs content", events_content))
            else:
                logger.warning("Events file '%s' is missing; skipping event logs content.", events_file)

        # Build input context from minidump artifacts
        if has_minidump_artifacts:
            tools_inputs.append(
                ("Threads callstack:", "- Crash thread callstack and other threads callstack")
            )
            file_type = "txt"
            if registers_file is not None:
                logger.info("Registers file '%s' found; including crash thread registers content.", registers_file)
                stack_file = registers_file
                stack_format = "registers"
            elif callstack_file is not None:
                logger.info("Callstack file '%s' found; including crash thread callstack content.", callstack_file)
                stack_file = callstack_file
                stack_format = "callstack"
            else:
                logger.warning("No callstack or registers file found among '%s' and '%s'; skipping crash thread content.", callstack_file, registers_file)
                stack_file = dmp_txt_file
                stack_format = "original"

            logger.info("Minidump file '%s' found; including crash thread %s content.", stack_file, stack_format)
            registers_content = aiassistant_utils_read_crashed_thread(file_type, stack_format, stack_file, dumps_path)
            if registers_content is not None:
                tools_inputs.append(("\n Crash thread registers content: ", registers_content))
            else:
                logger.warning("Minidump file '%s' is missing or could not be read; skipping crash thread registers content.", stack_file)

            if pre_resolved_callstack_file is not None and pre_resolved_callstack_file.exists():
                logger.info("Pre-resolved callstack '%s' found; including resolved crash thread content.", pre_resolved_callstack_file.name)
                pre_resolved_content = pre_resolved_callstack_file.read_text(errors="replace")
                tools_inputs.append(("\n Crash thread resolved callstack: ", pre_resolved_content))

            other_threads_content = aiassistant_utils_read_other_threads(file_type, stack_format, stack_file, dumps_path)
            if other_threads_content is not None:
                tools_inputs.append(("\n Other threads registers content: ", other_threads_content))
            else:
                logger.warning("Minidump file '%s' is missing or could not be read; skipping other threads registers content.", stack_file)


        if has_impacted_components_file:
            source_fetch_content = aiassistant_utils_read_impacted_components(
                identifier=identifier, 
                owner_identifier=owner_identifier,
                impacted_components_file=impacted_components_file, impacted_components_path=dumps_path
            )
            if source_fetch_content is not None:
                tools_inputs.append(("Impacted components content", source_fetch_content))
            else:
                logger.warning("Impacted components file '%s' is missing or could not be read; skipping impacted components content.", impacted_components_file)
        if not tools_inputs:
            return ""

        sections = []
        for item in tools_inputs:
            if isinstance(item, tuple):
                label, content = item
                sections.append(f"### {label}\n{content}")
            else:
                sections.append(str(item))
        return "\n\n".join(sections)
    else:

        if has_minidump_artifacts:
            tools_inputs.append(
                "- Crash callstack / minidump data (fetched via minidump_callstack tool — "
                "full raw callstack text + crash metadata JSON are in the conversation above)"
            )
        if has_time_bounds or has_events_file:
            tools_inputs.append(
                "- Log events (fetched via logs_events tool — event records are in the conversation above)"
            )
        if has_impacted_components_file:
            tools_inputs.append(
                "- Impacted components data extracted from minidump analysis (fetched via github_source_fetch tool — details are in the conversation above)"
            )

        if not tools_inputs:
            return ""
        
        tools_prompt = "TOOLS:\nYou have access to the following tools. Use them to fetch any missing information needed to:\n\n"
        tools_prompt += "\n".join(f"  {item}" for item in tools_inputs)
        return tools_prompt