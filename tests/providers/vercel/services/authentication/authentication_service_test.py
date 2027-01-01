from unittest import mock

from prowler.providers.vercel.exceptions.exceptions import VercelAPIError
from prowler.providers.vercel.services.authentication.authentication_service import (
    Authentication,
)
from tests.providers.vercel.vercel_fixtures import set_mocked_vercel_provider


class TestAuthenticationService:
    def test_list_tokens_paginates_through_next_cursor(self):
        provider = set_mocked_vercel_provider(team_id=None)
        provider.identity.teams = []

        calls = []

        def fake_get(path, params=None):
            params = params or {}
            calls.append((path, dict(params)))
            if params.get("until") == 111:
                return {
                    "tokens": [{"id": "tok_page2", "name": "stale-ci-token"}],
                    "pagination": {"count": 1, "next": None},
                }
            return {
                "tokens": [{"id": "tok_page1", "name": "fresh-token"}],
                "pagination": {"count": 1, "next": 111},
            }

        with mock.patch.object(Authentication, "_get", side_effect=fake_get):
            authentication = Authentication(provider)

        assert set(authentication.tokens) == {"tok_page1", "tok_page2"}
        assert calls == [
            ("/v5/user/tokens", {"teamId": None, "limit": 100}),
            ("/v5/user/tokens", {"teamId": None, "limit": 100, "until": 111}),
        ]

    def test_list_tokens_stops_on_repeated_cursor(self):
        provider = set_mocked_vercel_provider(team_id=None)
        provider.identity.teams = []

        def fake_get(path, params=None):
            return {
                "tokens": [{"id": "tok_page1", "name": "fresh-token"}],
                "pagination": {"count": 1, "next": 111},
            }

        with mock.patch.object(Authentication, "_get", side_effect=fake_get) as get:
            authentication = Authentication(provider)

        assert set(authentication.tokens) == {"tok_page1"}
        assert get.call_count == 2

    def test_list_tokens_keeps_first_page_when_later_page_fails(self):
        provider = set_mocked_vercel_provider(team_id=None)
        provider.identity.teams = []

        def fake_get(path, params=None):
            if (params or {}).get("until") == 111:
                raise VercelAPIError(message="page two failed")
            return {
                "tokens": [{"id": "tok_page1", "name": "fresh-token"}],
                "pagination": {"count": 1, "next": 111},
            }

        with mock.patch.object(Authentication, "_get", side_effect=fake_get):
            authentication = Authentication(provider)

        assert set(authentication.tokens) == {"tok_page1"}
