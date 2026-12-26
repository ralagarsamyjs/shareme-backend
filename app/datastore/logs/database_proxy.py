from pathlib import Path
from typing import List

import pandas as pd

from app.datastore.logs.database_interface import DBProxyInterface
from app.datastore.logs.database_json import JSONDatabase



def logs_events_get_db_instance(
        source_type: str,
        logs_events_db_name: str, 
        logs_events_db_path: Path):

    events_db_file = logs_events_db_path / logs_events_db_name
    if not events_db_file.exists():
        raise FileNotFoundError(f"Database file not found: {events_db_file}")

    # 1. connect to the database and read the data
    if source_type == 'json':
        db_instance = JSONDatabase()
        db_instance.connect(str(events_db_file))
    else:
        raise ValueError(f"Unsupported source type: {source_type}")
    return db_instance

def logs_events_get_starttime(db_instance: DBProxyInterface):
    return db_instance.get_logs_events_starttime()
def logs_events_get_endtime(db_instance: DBProxyInterface):
    return db_instance.get_logs_events_endtime()
def logs_events_get_component_list(db_instance: DBProxyInterface) -> List[str]:
    return db_instance.get_logs_events_processes()


def normalise_events_df(df: pd.DataFrame) -> List[str]:
    """Convert a log-events DataFrame to a clean list of strings.

    Applies all format-agnostic business rules in one place:
    - Drop NTP housekeeping events
    - Prefer 'raw' column over 'message'; fall back gracefully
    - Apply NTP timestamp correction where flagged
    - Strip nulls and empty strings
    """
    if '_source_file' in df.columns:
        df = df[df['_source_file'] != 'ntp_log']
    if 'data_type' in df.columns:
        df = df[df['data_type'] != 'ntp:log:entry']

    if 'raw' not in df.columns:
        return df['message'].dropna().tolist() if 'message' in df.columns else []

    # Use 'raw' as the log line fed to the AI so the full formatted line
    # (including its leading timestamp) is visible.
    has_ntp_cols = '_ntp_corrected' in df.columns and '_pre_ntp_datetime' in df.columns

    raw_series = df['raw']
    message_series = (
        df['message']
        if 'message' in df.columns
        else pd.Series(index=df.index, dtype=object)
    )

    raw_present = raw_series.notna() & raw_series.ne('')
    message_present = message_series.notna() & message_series.ne('')
    result_series = raw_series.where(raw_present, message_series.where(message_present))
    result_series = result_series.astype(object)

    if has_ntp_cols:
        ntp_mask = (
            raw_present
            & df['_ntp_corrected'].eq(True)
            & df['_pre_ntp_datetime'].notna()
            & df['_pre_ntp_datetime'].ne('')
        )
        if ntp_mask.any():
            ntp_rows = df.loc[ntp_mask, ['raw', '_pre_ntp_datetime', 'datetime']]
            result_series.loc[ntp_mask] = [
                str(raw).replace(
                    str(pre_ntp_dt),
                    dt.strftime('%Y-%m-%dT%H:%M:%S.%f')[:23] + 'Z',
                    1,
                )
                for raw, pre_ntp_dt, dt in zip(
                    ntp_rows['raw'],
                    ntp_rows['_pre_ntp_datetime'],
                    ntp_rows['datetime'],
                )
            ]

    return [str(r) for r in result_series.dropna().tolist() if r]


def logs_events_get_all_events(db_instance: DBProxyInterface) -> List[str]:
    """Return all events from the store as clean strings (no time filter)."""
    df = db_instance.get_logs_events()
    return normalise_events_df(df)


def logs_events_get_events(db_instance: DBProxyInterface, starttime, endtime) -> List[str]:
    """Return events within [starttime, endtime] as clean strings."""
    df = db_instance.get_logs_events_by_timestamp(starttime, endtime)
    return normalise_events_df(df)


def logs_events_get_events_per_hour(db_instance: DBProxyInterface) -> List[dict]:
    return db_instance.get_logs_events_per_hour()