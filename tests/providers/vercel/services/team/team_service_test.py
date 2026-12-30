import importlib
from unittest import mock

import pytest
from requests.exceptions import HTTPError

from prowler.providers.vercel.services.team.team_service import Team, VercelTeam
from tests.providers.vercel.vercel_fixtures import (
    TEAM_ID,
    TEAM_NAME,
    TEAM_SLUG,
    set_mocked_vercel_provider,
)

OWNER = {"uid": "1", "email": "owner@example.com", "role": "OWNER"}
STALE_INVITATION = {
    "uid": "2",
    "email": "invited@example.com",
    "role": "MEMBER",
    "confirmed": False,
    "createdAt": 1577836800000,
}


def _response(status_code, members=(), next_cursor=None):
    response = mock.MagicMock(status_code=status_code, headers={})
    response.json.return_value = {
        "members": list(members),
        "pagination": {"next": next_cursor},
    }
    if status_code >= 400:
        response.raise_for_status.side_effect = HTTPError(f"{status_code} error")
    return response


def _fetch(*responses):
    """Read the members of a team from the given API responses."""
    service = Team.__new__(Team)
    service.service = "team"
    service.audit_config = {"max_retries": 0}
    service._team_id = TEAM_ID
    service._base_url = "https://api.vercel.com"
    service._http_session = mock.MagicMock()
    service._http_session.get.side_effect = responses
    team = VercelTeam(id=TEAM_ID, name=TEAM_NAME, slug=TEAM_SLUG)
    service._fetch_members(team)
    service.teams = {TEAM_ID: team}
    return service, team


def _statuses(service, check_name):
    """Run a check with the given service and return the status of its findings."""
    # importing the check builds a Team, which would call the Vercel API
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_vercel_provider(),
        ),
        mock.patch.object(Team, "_fetch_team"),
    ):
        check = importlib.import_module(
            f"prowler.providers.vercel.services.team.{check_name}.{check_name}"
        )
        with mock.patch.object(check, "team_client", new=service):
            return [
                finding.status for finding in getattr(check, check_name)().execute()
            ]


class Test_Team_FetchMembers:
    def test_all_members_read(self):
        service, team = _fetch(_response(200, [OWNER]))

        assert team.members_fetched is True
        assert _statuses(service, "team_member_role_least_privilege") == ["PASS"]
        assert _statuses(service, "team_no_stale_invitations") == ["PASS"]

    @pytest.mark.parametrize("status_code", [403, 429, 500])
    def test_unreadable_members_are_not_a_finding(self, status_code):
        service, team = _fetch(_response(status_code))

        assert team.members_fetched is False
        assert _statuses(service, "team_member_role_least_privilege") == []
        assert _statuses(service, "team_no_stale_invitations") == []

    def test_stale_invitation_read_before_a_denied_page_still_fails(self):
        service, team = _fetch(
            _response(200, [OWNER, STALE_INVITATION], next_cursor=1), _response(403)
        )

        assert team.members_fetched is False
        assert _statuses(service, "team_member_role_least_privilege") == []
        assert _statuses(service, "team_no_stale_invitations") == ["FAIL"]

    def test_too_many_owners_read_before_a_denied_page_still_fail(self):
        service, team = _fetch(
            _response(200, [OWNER] * 4, next_cursor=1), _response(403)
        )

        assert team.members_fetched is False
        assert _statuses(service, "team_member_role_least_privilege") == ["FAIL"]
        assert _statuses(service, "team_no_stale_invitations") == []
