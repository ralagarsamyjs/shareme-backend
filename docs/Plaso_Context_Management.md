# Plaso Event Generation Pipeline

## Overview

This document describes the Plaso-based event generation pipeline used by the ClearTicket backend to convert raw device log archives into normalized timeline events.

The pipeline lives in `app/core/logevents/plaso/` and is called by both the log analyzer and minidump analyzer when timeline events are needed for AI analysis.

---

## Module Layout

| File | Purpose |
|------|---------|
| `logs_events_generator.py` | Main entry points for callers |
| `run.py` | Low-level `log2timeline` and `psort` execution |
| `runner.py` | Orchestration: extract → clean → run plaso → consolidate |
| `consolidate_events.py` | Merge per-file event outputs into a single `events.json` |
| `config.py` | Plaso configuration constants |
| `utils.py` | Tool-path resolution helpers |

Custom parsers and formatters are in `app/core/logevents/parsers/` and `app/core/logevents/formatters/`.

---

## Initialization

Plaso is initialized **lazily** — there is no startup registration call in `app/main.py`. Custom parsers register themselves when their modules are first imported, which happens on the first call to `plaso_run()`.

---

## Entry Points

`app/core/logevents/plaso/logs_events_generator.py` exposes three entry points depending on what path context is available:

```python
# For a Jira-based session (jira_id scopes the output directory)
logevents_generate_events_from_logs(jira_id, logs_file_path)

# For a crash fingerprint (fingerprint scopes the output directory)
logevents_generate_events_from_fingerprint_logs(fingerprint, logs_file_name, logs_file_path)

# For a generic identifier (e.g., analytics session ID)
logevents_generate_events_from_identifier_logs(identifier, logs_file_name, logs_file_path)
```

All three share the same underlying pipeline; only the output directory derivation differs.

---

## Pipeline Stages

1. **Extract** — decompress the log archive (`.tar.gz`, `.tgz`, `.tar`) into a temporary directory, or copy a single plain log file.
2. **Clean** — strip non-printable bytes from extracted files via `filter_printable_log_bytes()`.
3. **Locate** — enumerate all extracted files with `iter_extracted_log_files()`.
4. **Run Plaso** — call `plaso_run(...)` for each file, writing per-file `.plaso` storage files to a temporary results directory.
5. **Consolidate** — merge all per-file outputs into a single `events.json` via `logevents_consolidate_all_events()`.
6. **Write output** — write `events.json` under the configured Plaso output directory for the given identifier.
7. **Clean up** — remove temporary extraction and results directories.

---

## Output Artifact

The pipeline produces a single consolidated file:

```
<plasolog2timeline_output_dir>/<identifier>/logs/events.json
```

This file is consumed by:

- `log_analyzer.py` — loads events into a DataFrame via the logs datastore for time-bound and component queries.
- `minidump_analyzer.py` — uses event data as AI analysis context alongside crash callstack data.
- `app/core/aiassistant/incidents/ai_analyzer.py` — reads `events.json` as part of the incident prompt.
- `app/core/aiassistant/tools/tools_logs.py` — exposes log event queries as a LangChain tool for on-demand access during AI inference.

---

## Configuration

Relevant settings in `app/config.py`:

| Setting | Description |
|---------|-------------|
| `plasolog2timeline_output_dir` | Root directory for Plaso outputs |
| `plasolog2timeline_debuglog_dir` | Directory for log2timeline diagnostic logs |
| `plasolog2timeline_events_filename` | Filename for the consolidated events file (default: `events.json`) |

---

## Storage Layout

```
<plasolog2timeline_output_dir>/
  <identifier>/
    logs/
      events.json          ← consolidated events for this identifier
```

When extending the pipeline, preserve this output path convention as it is relied upon by multiple consumers.
