from abc import ABC, abstractmethod
from typing import Optional
import pandas as pd

class DBProxyInterface(ABC):
    @abstractmethod
    def connect(self, source: str):
        pass

    @abstractmethod
    def get_user(self, identifier: str) -> pd.DataFrame:
        pass
    @abstractmethod
    def get_target_user(self, identifier: str) -> pd.DataFrame:
        pass
    @abstractmethod
    def get_users(self) -> pd.DataFrame:
        pass
    @abstractmethod
    def add_user(self, identifier: str, hashed_password: str, role: str, onpremisessamaccountname: str = None) -> None:
        pass
    @abstractmethod
    def delete_user(self, identifier: str) -> None:
        pass
    @abstractmethod
    def update_user_password(self, identifier: str, hashed_password: str) -> None:
        pass
    @abstractmethod
    def update_user_role(self, identifier: str, role: str) -> None:
        pass
    @abstractmethod
    def update_user_onpremisessamaccountname(self, identifier: str, onpremisessamaccountname: str) -> None:
        pass
    @abstractmethod
    def add_user_setting(self, identifier: str, key: str, value: str) -> Optional[str]:
        pass
    @abstractmethod
    def get_user_setting(self, identifier: str, key: str) -> Optional[str]:
        pass
    @abstractmethod
    def delete_user_setting(self, identifier: str, key: str) -> None:
        pass
    @abstractmethod
    def get_user_settings(self, identifier: str) -> dict[str, str]:
        pass
    @abstractmethod
    def update_user_settings(self, identifier: str, settings: dict[str, str]) -> dict[str, str]:
        pass