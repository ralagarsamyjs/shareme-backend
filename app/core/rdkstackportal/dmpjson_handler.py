from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class stackFrame:
    call_stack: int
    app_name: Optional[str]
    function_name: str
    source_code: Optional[str]
    source_line: Optional[int]
    source_address: str

@dataclass
class threadInfo:
    thread_id: str
    frames: List[stackFrame]


class dmpjsonHandler:

    def handler_extract_crashed_threads(self, raw: Dict[str, Any]) -> List[threadInfo]:
        """
        Extract frames from either attributes.function[] (strings),
        or from threads.*.stackWalk[] (objects).
        Returns a normalized list: [{functionName, appName, sourceCode, sourceLine}, ...]
        """
        crashed_thread_callstack: List[threadInfo] = []

        threads = (raw or {}).get("threads")
        if threads is None:
            return crashed_thread_callstack
        
        if isinstance(threads, dict):
            for tid, tinfo in threads.items():
                sw = (tinfo or {}).get("stackWalk")
                if isinstance(sw, list):
                    crashed_thread_callstack = [threadInfo(thread_id=tid, frames=sw)]
                    break  # only process the first thread with stackWalk

        return crashed_thread_callstack