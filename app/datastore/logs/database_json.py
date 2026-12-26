import json
from typing import List, Optional

import pandas as pd

from app.datastore.logs.database_interface import DBProxyInterface

class JSONDatabase(DBProxyInterface):
    def connect(self, source: str):
        with open(source, 'r') as f:
            self.data = pd.DataFrame(json.load(f))
            self.data['datetime'] = pd.to_datetime(self.data['timestamp'], unit='us')

    def get_logs_events(self) -> pd.DataFrame:
        return self.data

    def get_logs_events_by_timestamp(
        self,
        starttime: Optional[pd.Timestamp] = None,
        endtime: Optional[pd.Timestamp] = None,
    ) -> pd.DataFrame:
        df = self.data
        if starttime is not None:
            df = df[df['datetime'] >= pd.Timestamp(starttime).tz_localize(None)]
        if endtime is not None:
            df = df[df['datetime'] <= pd.Timestamp(endtime).tz_localize(None)]

        return df

    def get_logs_events_by_process(self, process_name: str) -> pd.DataFrame:
        return self.data[self.data['process_name'] == process_name]

    def get_logs_events_processes(self) -> list[str]:
        raw = self.data['process_name'].drop_duplicates().tolist()
        return [str(x) for x in raw if pd.notna(x)]

    def get_logs_events_starttime(self):
        return self.data['datetime'].min().to_pydatetime()

    def get_logs_events_endtime(self):
        return self.data['datetime'].max().to_pydatetime()

    def get_logs_events_per_hour(self) -> List[dict]:
        """Return event count per UTC hour bucket, sorted chronologically."""
        hour_col = self.data['datetime'].dt.floor('h')
        counts = hour_col.value_counts().sort_index()
        return [
            {
                "hour": counts.index[i].strftime('%Y-%m-%dT%H:00:00Z'),
                "count": int(counts.iloc[i]),
            }
            for i in range(len(counts))
        ]
