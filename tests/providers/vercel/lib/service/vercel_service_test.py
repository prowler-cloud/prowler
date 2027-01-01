from unittest import mock

import pytest

from prowler.providers.vercel.exceptions.exceptions import (
    VercelAPIError,
    VercelRateLimitError,
)
from prowler.providers.vercel.lib.service.service import VercelService


class TestVercelService:
    def test_get_returns_none_and_logs_info_on_expected_403(self):
        service = VercelService.__new__(VercelService)
        service.audit_config = {"max_retries": 0}
        service.service = "security"
        service._team_id = None
        service._base_url = "https://api.vercel.com"

        response = mock.MagicMock()
        response.status_code = 403

        service._http_session = mock.MagicMock()
        service._http_session.get.return_value = response

        with mock.patch(
            "prowler.providers.vercel.lib.service.service.logger"
        ) as logger_mock:
            result = service._get("/v1/security/firewall/config/active")

        assert result is None
        logger_mock.info.assert_called_once_with(
            "security - Access denied for /v1/security/firewall/config/active (403). "
            "This may be caused by plan or permission restrictions."
        )

    @pytest.mark.parametrize(
        "error", [VercelAPIError(message="boom"), VercelRateLimitError(message="slow")]
    )
    def test_paginate_attaches_partial_items_when_later_page_fails(self, error):
        service = VercelService.__new__(VercelService)
        service._get = mock.MagicMock(
            side_effect=[
                {"items": [{"id": "one"}], "pagination": {"next": 111}},
                error,
            ]
        )

        with pytest.raises(type(error)) as raised:
            service._paginate("/v1/items", "items")

        assert raised.value.partial_items == [{"id": "one"}]

    def test_paginate_returns_items_when_cursor_is_exhausted(self):
        service = VercelService.__new__(VercelService)
        service._get = mock.MagicMock(
            side_effect=[
                {"items": [{"id": "one"}], "pagination": {"next": 111}},
                {"items": [{"id": "two"}], "pagination": {"next": None}},
            ]
        )

        assert service._paginate("/v1/items", "items") == [
            {"id": "one"},
            {"id": "two"},
        ]

    def test_paginate_raises_with_partial_items_on_repeated_cursor(self):
        service = VercelService.__new__(VercelService)
        service._get = mock.MagicMock(
            side_effect=[
                {"items": [{"id": "one"}], "pagination": {"next": 111}},
                {"items": [{"id": "two"}], "pagination": {"next": 111}},
            ]
        )

        with pytest.raises(VercelAPIError) as raised:
            service._paginate("/v1/items", "items")

        # Both pages read before the repetition are retained, but the fetch
        # is incomplete, so callers must not treat it as a full listing.
        assert raised.value.partial_items == [{"id": "one"}, {"id": "two"}]
        assert service._get.call_count == 2

    def test_paginate_scopes_explicit_team_keeps_items_before_repeated_cursor(self):
        service = VercelService.__new__(VercelService)
        service.service = "project"
        service._team_id = "team_1"
        service._get = mock.MagicMock(
            side_effect=[
                {"items": [{"id": "one"}], "pagination": {"next": 111}},
                {"items": [{"id": "two"}], "pagination": {"next": 111}},
            ]
        )

        # The explicit-team branch must keep the pages read before the
        # failure, like the auto-scope branch, instead of dropping them.
        assert service._paginate_scopes("/v1/items", "items") == [
            ("team_1", {"id": "one"}),
            ("team_1", {"id": "two"}),
        ]
