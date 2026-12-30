from unittest import mock

import pytest

from prowler.providers.vercel.models import VercelIdentityInfo, VercelTeamInfo
from prowler.providers.vercel.services.deployment.deployment_service import Deployment
from prowler.providers.vercel.services.domain.domain_service import Domain
from prowler.providers.vercel.services.project.project_service import Project
from tests.providers.vercel.vercel_fixtures import (
    TEAM_ID,
    USER_ID,
    set_mocked_vercel_provider,
)

TEAM_A = "team_a"
TEAM_B = "team_b"


class FakeVercelAPI:
    """Answer list requests per team; no teamId means the default team, A."""

    def __init__(self, failing_team=None):
        self.requests = []
        self.failing_team = failing_team

    def get(self, service, path, params=None):
        team_id = (params or {}).get("teamId") or service._team_id
        self.requests.append((path, team_id))
        if team_id and team_id == self.failing_team:
            raise Exception("Team unavailable")
        owner = team_id or TEAM_A
        return {
            "/v9/projects": {
                "projects": [{"id": f"prj_{owner}", "name": "p", "accountId": owner}]
            },
            "/v6/deployments": {"deployments": [{"uid": f"dpl_{owner}", "name": "d"}]},
            "/v5/domains": {"domains": [{"name": f"{owner}.com"}]},
        }.get(path, {})


def scan(service_class, api, team_id=None):
    teams = [VercelTeamInfo(id=t, name=t, slug=t) for t in (TEAM_A, TEAM_B)]
    provider = set_mocked_vercel_provider(
        team_id=team_id, identity=VercelIdentityInfo(user_id=USER_ID, teams=teams)
    )
    with mock.patch(
        "prowler.providers.vercel.lib.service.service.VercelService._get",
        autospec=True,
        side_effect=api.get,
    ):
        return service_class(provider)


class TestVercelScopes:
    @pytest.mark.parametrize(
        "service_class, resources, expected",
        [
            (Project, "projects", {"prj_team_a": TEAM_A, "prj_team_b": TEAM_B}),
            (Deployment, "deployments", {"dpl_team_a": TEAM_A, "dpl_team_b": TEAM_B}),
            (Domain, "domains", {"team_a.com": TEAM_A, "team_b.com": TEAM_B}),
        ],
    )
    def test_every_discovered_team_is_listed_once(
        self, service_class, resources, expected
    ):
        service = scan(service_class, FakeVercelAPI())

        found = getattr(service, resources)
        assert {key: item.team_id for key, item in found.items()} == expected

    @pytest.mark.parametrize(
        "service_class, detail_path",
        [
            (Project, "/v9/projects/prj_team_b/env"),
            (Domain, "/v4/domains/team_b.com/records"),
            (Domain, "/v8/certs/team_b.com"),
        ],
    )
    def test_details_are_requested_to_the_owning_team(self, service_class, detail_path):
        api = FakeVercelAPI()
        scan(service_class, api)

        assert (detail_path, TEAM_B) in api.requests

    def test_a_failing_team_does_not_stop_the_rest(self):
        service = scan(Project, FakeVercelAPI(failing_team=TEAM_A))

        assert set(service.projects) == {"prj_team_a", "prj_team_b"}

    def test_an_explicit_team_is_the_only_scope(self):
        api = FakeVercelAPI()
        service = scan(Project, api, team_id=TEAM_ID)

        assert set(service.projects) == {f"prj_{TEAM_ID}"}
        assert [r for r in api.requests if r[0] == "/v9/projects"] == [
            ("/v9/projects", TEAM_ID)
        ]
