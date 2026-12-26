
# evvo-backend Architecture

This document provides a consolidated technical write‑up based on the system interactions and architecture shown in the uploaded diagram. All details reflect integrations between RDK portals, JIRA, Jenkins, Timesketch (OpenSearch + Plaso), events‑generator, evvo‑frontend, and the evvo‑backend.


```
+-------------------+           +-------------------+          +----------------------------+             +-------------------+         +-------------------+ 
|   RDKStackPortal  |           |     RDKPortal     |          |     RDKAnalytics Portal    |             |     RDKJenkins    |         |     RDKJira       |
+---------+---------+           +----------+--------+          +--------------+-------------+             +----------+--------+         +----------+--------+
          |                                |                                  |                                      |                             |
          |                                |                                  |                                      |                             |
          v                                v                                  v                                      v                             v
   ( crash dumps)                   (image metadata)                       (logs metadata)                    (rootfs metadata)               (tickets metadata)
          \                                \                                  |
           \                                \                                 |                                      /                             /
            \                                \                                v                                     /                             /
             \                                \         +-------------------------------------+                    /                             / 
              \                                \        |             evvo-backend            |                   /                             /
               \                                \       |  - Artifact collectors              |                  /                             /
         ------+----------+---------------------+-------|  - JIRA client                      |------------------------------------------------
                          /                             |  - Jenkins client                   |
                         /                              |  - Timesketch ingestor              |
                        /                               |  - Analysis summarizer              |
                       /                                +--+--------------+-------------------+
                      /                                                   |          |
                     /                                                    |          |
   +--------------+ /                                                     |          |-----------------------|
   | events-gen   |                                                       |                                  |
   | (log events) |                                                       |                                  |
   +------+-------+                                                       |                                  |
         |                                                                |                                  |
         |                                                                |                                  |
   +--------------------------------------+                               |                                  |
   | Timesketch [OpenSearch + Plaso]      |                               |                                  |
   | (timeline, forensics, summaries)     |                               |                                  |
   +--------------------------------------+                               |                                  |
                                                                          |                             +-------------------+
                                                                          |                             |     co-pilot      |
                                                                          |                             | (assist/summarize)|
                                                                          |                             +---------+---------+
                                                           +----+-------------------------+----+
                                                           |           evvo-frontend (UI)      |
                                                           +-----------------------------------+
                                                                               
                                                                       
 
```


## 1. System Overview
The **evvo-backend** acts as an orchestration layer connecting various systems:
- RDKStackPortal / RDKPortal — source of logs, rootfs images, dumps. 
- JIRA — used for retrieving ticket metadata and updating analysis summaries. 
- Jenkins — provides CI build/job metadata and logs. 
- Timesketch (OpenSearch + Plaso) — performs forensic indexing and timeline analysis.
- events-generator — transforms raw artifacts into structured log events.
- co-pilot — assists in summarization and insight generation.
- evvo-frontend — user-facing UI consuming backend services.

## 2. Core Backend Responsibilities
1. **Ticket Retrieval**: Obtain ticket details such as RDKEMW-XXXX from JIRA.
2. **Artifact Acquisition**:
   - Get logs.
   - Get callstack & instruction traces.
   - Retrieve rootfs files.
   - Retrieve dump files.
3. **CI Data Collection**:
   - Query Jenkins jobs.
4. **Event Processing**:
   - Feed artifacts into events-generator.
   - Normalize logs into structured event formats.
5. **Forensic Analysis**:
   - Send events to Timesketch (OpenSearch + Plaso).
   - Generate timeline and analysis output.
6. **Summary Update**:
   - Create and refine analysis summary.
   - Push the summary back to JIRA.
7. **Frontend Delivery**:
   - Provide UI with computed summaries and event data.

## 3. Data Flow Summary
### Step-by-step:
1. UI triggers backend workflow via evvo-frontend.
2. Backend fetches ticket information from JIRA.
3. Backend pulls logs, dumps, and rootfs from RDKStackPortal/RDKPortal.
4. Jenkins job information is fetched when required.
5. events-generator transforms raw logs into structured representations.
6. events are shipped into Timesketch creating searchable timelines.
7. co-pilot generates human-readable summary insights.
8. Backend updates JIRA with summary and returns results to UI.

## 4. Timesketch Integration
Timesketch setup includes:
- **OpenSearch** for indexing events.
- **Plaso** for parsing artifacts and extracting signals.

Structured logs fed into Timesketch include:
- Parsed log events
- Timed callstack information
- Instruction-level data when applicable

## 5. API-Level Interactions (High-Level)
### Fetching Data
- `GET ticket info`
- `GET logs file`
- `GET rootfs file`
- `GET dump file`
- `GET Jenkins job`

### Writing Data
- `UPDATE analysis summary`

## 6. Event Types Processed
- Log events (severity, timestamp, module)
- Callstacks
- Instruction traces
- Debug artifact metadata

## 7. Summary Generation Workflow
1. Timesketch results are evaluated.
2. co-pilot ingests logs, patterns, and anomalies.
3. Backend compiles the final summary.
4. Summary is posted back to JIRA and returned to the UI.

## 8. Architectural Role Mapping
- **evvo-backend**: Main orchestrator.
- **RDKStackPortal/RDKPortal**: Device/platform artifact source.
- **Jenkins**: CI build/job source.
- **Timesketch**: Timeline and forensic engine.
- **events-generator**: Log/event normalizer.
- **co-pilot**: AI-driven summarizer.
- **evvo-frontend**: Visualization/UI component.

## 9. Notes from the Diagram
The uploaded diagram includes references to:
- "log events, callstack, instructions" (input to Timesketch)
- "get ticket info", "get logs file", "get rootfs file", "get dump file", "get Jenkins job" (backend capabilities)
- "update analysis summary" (JIRA integration)
- Timesketch block labeled: `[opensearch + plaso]`
- evvo-frontend UI as consumer
- co-pilot as AI assistant
- events-generator for event normalization

