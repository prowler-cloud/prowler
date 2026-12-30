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
            (Domain, "/v4/certs"),
        ],
    )
    def test_details_are_requested_to_the_owning_team(self, service_class, detail_path):
        api = FakeVercelAPI()
        scan(service_class, api)

        assert (detail_path, TEAM_B) in api.requests

    def test_a_failing_team_does_not_stop_the_rest(self):
        service = scan(Project, FakeVercelAPI(failing_team=TEAM_A))

        assert set(service.projects) == {"prj_team_a", "prj_team_b"}

    def test_certs_page_two_failure_preserves_page_one(self):
        """A later certs page failing must not discard certificates already
        retrieved; unresolved domains are marked lookup-incomplete."""

        class PagingCertsAPI(FakeVercelAPI):
            def get(self, service, path, params=None):
                if path == "/v4/certs":
                    if (params or {}).get("until"):
                        raise Exception("page two unavailable")
                    return {
                        "certs": [
                            {
                                "uid": "cert_a",
                                "cns": [f"{TEAM_A}.com"],
                                "created": "2025-06-15T00:00:00.000Z",
                                "expiration": "2027-06-15T00:00:00.000Z",
                                "autoRenew": True,
                            }
                        ],
                        "pagination": {"next": "cursor_2"},
                    }
                return super().get(service, path, params)

        service = scan(Domain, PagingCertsAPI())

        covered = service.domains[f"{TEAM_A}.com"]
        assert covered.ssl_certificate is not None
        assert covered.ssl_certificate.id == "cert_a"
        unresolved = service.domains[f"{TEAM_B}.com"]
        assert unresolved.ssl_certificate is None
        assert unresolved.ssl_certificate_lookup_incomplete is True

    def test_explicit_team_certs_failure_marks_lookup_incomplete(self):
        class FailingCertsAPI(FakeVercelAPI):
            def get(self, service, path, params=None):
                if path == "/v4/certs":
                    raise Exception("certs unavailable")
                if path == "/v5/domains":
                    return {"domains": [{"name": "explicit.com"}]}
                return super().get(service, path, params)

        service = scan(Domain, FailingCertsAPI(), team_id=TEAM_ID)

        domain = service.domains["explicit.com"]
        assert domain.ssl_certificate is None
        assert domain.ssl_certificate_lookup_incomplete is True

    def test_an_explicit_team_is_the_only_scope(self):
        api = FakeVercelAPI()
        service = scan(Project, api, team_id=TEAM_ID)

        assert set(service.projects) == {f"prj_{TEAM_ID}"}
        assert [r for r in api.requests if r[0] == "/v9/projects"] == [
            ("/v9/projects", TEAM_ID)
        ]

    def test_partial_pagination_failure_raises_by_default(self):
        """Existing callers (e.g. env vars) must keep the failure signal:
        a later page failing raises instead of returning a partial list
        that would be evaluated as complete."""
        service = scan(Project, FakeVercelAPI())
        pages = [
            {"envs": [{"id": "env_1"}], "pagination": {"next": "cursor_2"}},
            Exception("page two unavailable"),
        ]
        with mock.patch.object(service, "_get", side_effect=pages):
            with pytest.raises(Exception, match="page two unavailable"):
                service._paginate("/v9/projects/prj_team_a/env", "envs")

    def test_certs_access_denied_marks_lookup_incomplete(self):
        """A 403 on /v4/certs (_get returns None) is unresolved, not a
        confirmed-empty listing."""

        class DeniedCertsAPI(FakeVercelAPI):
            def get(self, service, path, params=None):
                if path == "/v4/certs":
                    return None
                return super().get(service, path, params)

        service = scan(Domain, DeniedCertsAPI())

        for domain in service.domains.values():
            assert domain.ssl_certificate is None
            assert domain.ssl_certificate_lookup_incomplete is True

    def test_empty_certs_list_is_complete(self):
        class EmptyCertsAPI(FakeVercelAPI):
            def get(self, service, path, params=None):
                if path == "/v4/certs":
                    return {"certs": []}
                return super().get(service, path, params)

        service = scan(Domain, EmptyCertsAPI())

        for domain in service.domains.values():
            assert domain.ssl_certificate is None
            assert domain.ssl_certificate_lookup_incomplete is False
