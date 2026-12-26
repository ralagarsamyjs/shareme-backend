from abc import ABC, abstractmethod
from typing import Any, List, Optional



class DBProxyInterface(ABC):
    @abstractmethod
    def connect(self, source: str):
        pass

    @abstractmethod
    def get_logs_events(self) -> Any:
        pass

    @abstractmethod
    def get_logs_events_by_timestamp(self, starttime: Any = None, endtime: Any = None) -> Any:
        pass

    @abstractmethod
    def get_logs_events_by_process(self, process_name: str) -> Any:
        pass

    @abstractmethod
    def get_logs_events_processes(self) -> List[str]:
        pass

    @abstractmethod
    def get_logs_events_starttime(self):
        pass

    @abstractmethod
    def get_logs_events_endtime(self):
        pass

    @abstractmethod
    def get_logs_events_per_hour(self) -> List[dict]:
        pass