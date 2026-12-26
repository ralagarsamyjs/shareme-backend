import unittest
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.datastore.users.database_json import JSONDatabase
from app.datastore.users.database_proxy import (
    database_get_user_settings,
    database_update_user_settings,
)


class JSONDatabaseEmptyFileTests(unittest.TestCase):
    def test_connect_empty_file_initializes_empty_dataframe(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_file = Path(tmp_dir) / "users.json"
            db_file.touch()

            database = JSONDatabase()
            database.connect(str(db_file))

            self.assertTrue(database.get_users().empty)
            self.assertEqual(
                list(database.get_users().columns),
                ["email", "hashed_password", "settings"],
            )

    def test_connect_whitespace_only_file_initializes_empty_dataframe(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_file = Path(tmp_dir) / "users.json"
            db_file.write_text("   \n\t", encoding="utf-8")

            database = JSONDatabase()
            database.connect(str(db_file))

            self.assertTrue(database.get_users().empty)


class JSONDatabaseSettingsUpdateTests(unittest.TestCase):
    def test_update_user_settings_merges_and_persists_only_changed_values(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_file = Path(tmp_dir) / "users.json"
            db_file.write_text(
                json.dumps(
                    [
                        {
                            "identifier": "alice@example.com",
                            "hashed_password": "hash",
                            "settings": {
                                "rdkjira_api_token": "old-token",
                                "rdkjenkins_username": "alice",
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )

            database = JSONDatabase()
            database.connect(str(db_file))

            stored_settings = database.update_user_settings(
                "alice@example.com",
                {
                    "rdkjira_api_token": "new-token",
                    "rdkportal_rdke_api_token": "portal-token",
                },
            )

            persisted = json.loads(db_file.read_text(encoding="utf-8"))
            self.assertEqual(
                persisted[0]["settings"],
                {
                    "rdkjira_api_token": "new-token",
                    "rdkjenkins_username": "alice",
                    "rdkportal_rdke_api_token": "portal-token",
                },
            )
            self.assertEqual(
                stored_settings,
                {
                    "rdkjira_api_token": "new-token",
                    "rdkjenkins_username": "alice",
                    "rdkportal_rdke_api_token": "portal-token",
                },
            )

    def test_proxy_returns_full_settings_mapping(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_file = Path(tmp_dir) / "users.json"
            db_file.write_text(
                json.dumps(
                    [
                        {
                            "identifier": "alice@example.com",
                            "hashed_password": "hash",
                            "settings": {
                                "rdkjira_api_token": "jira-token",
                                "rdkjenkins_username": "alice",
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )

            database = JSONDatabase()
            database.connect(str(db_file))

            self.assertEqual(
                database_get_user_settings(database, "alice@example.com"),
                {
                    "rdkjira_api_token": "jira-token",
                    "rdkjenkins_username": "alice",
                },
            )

            self.assertEqual(
                database_update_user_settings(
                    database,
                    "alice@example.com",
                    {"rdkportal_rdke_api_token": "portal-token"},
                ),
                {
                    "rdkjira_api_token": "jira-token",
                    "rdkjenkins_username": "alice",
                    "rdkportal_rdke_api_token": "portal-token",
                },
            )


if __name__ == "__main__":
    unittest.main()