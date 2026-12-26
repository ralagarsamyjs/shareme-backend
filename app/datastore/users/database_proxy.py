import os
from pathlib import Path

from app.datastore.users.database_interface import DBProxyInterface
from app.datastore.users.database_json import JSONDatabase
from app.datastore.users.database_sqlite import SQLiteDatabase

import logging
logger = logging.getLogger(__name__)

def database_get_user_instance(
        source_type: str,
        users_db_name: str, 
        users_db_path: Path):

    users_db_file = users_db_path / users_db_name
    if not users_db_file.exists():
        # create an empty file if it doesn't exist
        os.makedirs(users_db_path, exist_ok=True)
        users_db_file.touch()

    # 1. connect to the database and read the data
    if source_type == 'json':
        db_instance = JSONDatabase()
        db_instance.connect(str(users_db_file))
    elif source_type == 'sqlite':
        # Derive the SQLite filename from the JSON name (e.g. users.json → users.db)
        sqlite_name = Path(users_db_name).stem + ".db"
        sqlite_file = users_db_path / sqlite_name
        db_instance = SQLiteDatabase()
        db_instance.connect(str(sqlite_file))
    else:
        raise ValueError(f"Unsupported source type: {source_type}")
    return db_instance


# User operations that delegate to the DBProxyInterface implementation
def database_get_user(db_instance: DBProxyInterface, identifier: str):
    logger.info(f"Proxy get_user called for identifier: {identifier}")
    user_df = db_instance.get_user(identifier)
    if user_df.empty:
        return None
    user_record = user_df.iloc[0].to_dict()
    return user_record

def database_get_target_user(db_instance: DBProxyInterface, identifier: str):
    logger.info(f"Proxy get_target_user called for identifier: {identifier}")
    user_df = db_instance.get_target_user(identifier)
    if user_df.empty:
        return None
    user_record = user_df.iloc[0].to_dict()
    return user_record

def database_add_user(db_instance: DBProxyInterface, identifier: str, hashed_password: str, role: str, onpremisessamaccountname: str = None):
    logger.info(f"Proxy add_user called for identifier: {identifier}")
    db_instance.add_user(identifier, hashed_password, role, onpremisessamaccountname)

def database_delete_user(db_instance: DBProxyInterface, identifier: str):
    logger.info(f"Proxy delete_user called for identifier: {identifier}")
    db_instance.delete_user(identifier)

def database_update_user_password(db_instance: DBProxyInterface, identifier: str, hashed_password: str):
    logger.info(f"Proxy update_user_password called for identifier: {identifier}")
    db_instance.update_user_password(identifier, hashed_password)

def database_update_user_role(db_instance: DBProxyInterface, identifier: str, role: str):
    logger.info(f"Proxy update_user_role called for identifier: {identifier}")
    db_instance.update_user_role(identifier, role)


# User setting operations that delegate to the DBProxyInterface implementation

def database_get_user_setting(db_instance: DBProxyInterface, identifier: str, key: str) -> str | None:
    logger.info(f"Proxy get_user_setting called for identifier: {identifier}, key: {key}")
    return db_instance.get_user_setting(identifier, key)

def database_add_user_setting(db_instance: DBProxyInterface, identifier: str, key: str, value: str) -> str | None:
    logger.info(f"Proxy add_user_setting called for identifier: {identifier}, key: {key}")
    previous = db_instance.add_user_setting(identifier, key, value)
    return previous

# User settings operations that delegate to the DBProxyInterface implementation
def database_get_user_settings(db_instance: DBProxyInterface, identifier: str):
    logger.info(f"Proxy get_user_settings called for identifier: {identifier}")
    user_settings_record = db_instance.get_user_settings(identifier)
    if user_settings_record is None:
        logger.warning(f"User settings for {identifier} are not a dict: {user_settings_record}")
        return None
    return user_settings_record

def database_update_user_settings(db_instance: DBProxyInterface, identifier: str, settings: dict[str, str]):
    logger.info(f"Proxy update_user_settings called for identifier: {identifier}")
    user_settings_record = db_instance.update_user_settings(identifier, settings)
    if user_settings_record is None:
        logger.warning(f"User settings for {identifier} are not a dict: {user_settings_record}")
        return None
    return user_settings_record

def database_update_user_onpremisessamaccountname(db_instance: DBProxyInterface, identifier: str, onpremisessamaccountname: str):
    logger.info(f"Proxy update_user_onpremisessamaccountname called for identifier: {identifier}")
    db_instance.update_user_onpremisessamaccountname(identifier, onpremisessamaccountname)

def database_delete_user_setting(db_instance: DBProxyInterface, identifier: str, key: str):
    logger.info(f"Proxy delete_user_setting called for identifier: {identifier}, key: {key}")
    db_instance.delete_user_setting(identifier, key)