import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.core.rdkstackportal import downloader
from app.models.minidump import minidumpListDumpsQuery


class MinidumpListDumpsTests(unittest.IsolatedAsyncioTestCase):
    def test_query_requires_only_mac_and_date_range(self) -> None:
        query = minidumpListDumpsQuery.model_validate(
            {
                "mac": "aa:bb:cc:dd:ee:ff",
                "startDateTime": "2026-11-24T00:00:00Z",
                "endDateTime": "2026-11-25T23:59:59Z",
            }
        )

        self.assertEqual(query.mac, "AABBCCDDEEFF")
        self.assertEqual(set(query.model_fields_set), {"mac", "startDateTime", "endDateTime"})

    async def test_queries_both_regions_without_image_or_process_filters(self) -> None:
        config = SimpleNamespace(
            na_endpoint="https://na.example/index",
            na_base_url="https://na.example/",
            eu_endpoint="https://eu.example/index",
            eu_base_url="https://eu.example/",
            retries=1,
            basic="",
            bearer="",
            timeout=10,
            verify=True,
            proxies=None,
            save_metadata=None,
            emit_modules_path=None,
        )
        responses = [self._response(), self._response()]
        session = Mock()
        session.get.side_effect = responses
        parsed_results = [
            {
                "status": 200,
                "message": "NA results",
                "items": [{"fingerprint": "same", "appName": "process-na"}],
            },
            {
                "status": 200,
                "message": "EU results",
                "items": [
                    {"fingerprint": "same", "appName": "process-eu"},
                    {"fingerprint": "eu-only", "appName": "another-process"},
                ],
            },
        ]

        with (
            patch.object(downloader.PortalConfig, "from_settings", return_value=config),
            patch.object(downloader, "downloader_build_session", return_value=session),
            patch.object(downloader, "downloader_parse_basic_auth", return_value=None),
            patch.object(downloader, "downloader_headers_with_auth", return_value={}),
            patch.object(
                downloader,
                "downloader_parse_server_response",
                side_effect=parsed_results,
            ) as parse_response,
        ):
            result = await downloader.portal_downloader_get_crashes(
                authtoken="token",
                mac="AABBCCDDEEFF",
                startDateTime="2026-11-24T00:00:00+00:00",
                endDateTime="2026-11-25T23:59:59+00:00",
            )

        self.assertEqual(session.get.call_count, 2)
        expected_params = {
            "mac": "AABBCCDDEEFF",
            "startDateTime": "2026-11-24T00:00:00+00:00",
            "endDateTime": "2026-11-25T23:59:59+00:00",
        }
        self.assertEqual(
            [call.kwargs["params"] for call in session.get.call_args_list],
            [expected_params, expected_params],
        )
        self.assertEqual(parse_response.call_count, 2)
        self.assertTrue(all("processname" not in call.kwargs for call in parse_response.call_args_list))
        self.assertTrue(all("imagename" not in call.kwargs for call in parse_response.call_args_list))
        self.assertEqual(result["status"], 200)
        self.assertEqual([item["fingerprint"] for item in result["items"]], ["same", "eu-only"])

    async def test_unavailable_region_does_not_hide_other_region_results(self) -> None:
        config = SimpleNamespace(
            na_endpoint="https://na.example/index",
            na_base_url="https://na.example/",
            eu_endpoint="https://eu.example/index",
            eu_base_url="https://eu.example/",
            retries=1,
            basic="",
            bearer="",
            timeout=10,
            verify=True,
            proxies=None,
            save_metadata=None,
            emit_modules_path=None,
        )
        session = Mock()
        session.get.side_effect = [
            self._response(),
            self._response(content_type="text/html"),
        ]
        parsed_results = [
            {"status": 200, "message": "NA results", "items": [{"fingerprint": "na-only"}]},
        ]

        with (
            patch.object(downloader.PortalConfig, "from_settings", return_value=config),
            patch.object(downloader, "downloader_build_session", return_value=session),
            patch.object(downloader, "downloader_parse_basic_auth", return_value=None),
            patch.object(downloader, "downloader_headers_with_auth", return_value={}),
            patch.object(
                downloader,
                "downloader_parse_server_response",
                side_effect=parsed_results,
            ),
        ):
            result = await downloader.portal_downloader_get_crashes(
                authtoken="token",
                mac="AABBCCDDEEFF",
                startDateTime="2026-11-24T00:00:00+00:00",
                endDateTime="2026-11-25T23:59:59+00:00",
            )

        self.assertEqual(result["status"], 200)
        self.assertEqual([item["fingerprint"] for item in result["items"]], ["na-only"])
        self.assertIn("EU: expected JSON, got Content-Type=text/html (HTTP 200", result["message"])

    async def test_all_regions_failing_returns_error_status(self) -> None:
        config = SimpleNamespace(
            na_endpoint="https://na.example/index",
            na_base_url="https://na.example/",
            eu_endpoint="https://eu.example/index",
            eu_base_url="https://eu.example/",
            retries=1,
            basic="",
            bearer="",
            timeout=10,
            verify=True,
            proxies=None,
            save_metadata=None,
            emit_modules_path=None,
        )
        session = Mock()
        session.get.side_effect = [
            self._response(content_type="text/html"),
            self._response(content_type="text/html"),
        ]

        with (
            patch.object(downloader.PortalConfig, "from_settings", return_value=config),
            patch.object(downloader, "downloader_build_session", return_value=session),
            patch.object(downloader, "downloader_parse_basic_auth", return_value=None),
            patch.object(downloader, "downloader_headers_with_auth", return_value={}),
        ):
            result = await downloader.portal_downloader_get_crashes(
                authtoken="token",
                mac="AABBCCDDEEFF",
                startDateTime="2026-11-24T00:00:00+00:00",
                endDateTime="2026-11-25T23:59:59+00:00",
            )

        self.assertEqual(result["status"], 502)
        self.assertEqual(result["items"], [])

    @staticmethod
    def _response(content_type: str = "application/json") -> SimpleNamespace:
        return SimpleNamespace(
            status_code=200,
            url="https://example/index",
            history=[],
            text="<html></html>",
            headers={"Content-Type": content_type},
            raise_for_status=lambda: None,
            json=lambda: {},
        )


if __name__ == "__main__":
    unittest.main()
