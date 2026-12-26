import json
import unittest
from unittest.mock import patch

from app.utils.sso import consume_sso_code, store_sso_code


class FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def set(self, key: str, value: str, *, ex: int, nx: bool) -> bool:
        if nx and key in self.values:
            return False
        self.values[key] = value
        return True

    def getdel(self, key: str) -> str | None:
        return self.values.pop(key, None)


class SSOHandoffTests(unittest.TestCase):
    def test_handoff_returns_upstream_token_once(self) -> None:
        redis = FakeRedis()
        with patch("app.utils.sso.get_redis_client", return_value=redis):
            code = store_sso_code(
                {
                    "identifier": "alice@example.com",
                    "access_token": "azure-access-token",
                    "expires_in": 3600,
                }
            )

            self.assertEqual(
                consume_sso_code(code),
                {
                    "identifier": "alice@example.com",
                    "access_token": "azure-access-token",
                    "expires_in": 3600,
                },
            )
            self.assertIsNone(consume_sso_code(code))

    def test_consume_rejects_malformed_handoff(self) -> None:
        redis = FakeRedis()
        redis.values["clearticket:sso:invalid"] = json.dumps(
            {"identifier": "alice@example.com"}
        )
        with patch("app.utils.sso.get_redis_client", return_value=redis):
            self.assertIsNone(consume_sso_code("invalid"))


if __name__ == "__main__":
    unittest.main()
