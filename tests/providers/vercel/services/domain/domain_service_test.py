from datetime import datetime, timezone
from unittest import mock

import pytest

from prowler.providers.vercel.models import VercelIdentityInfo, VercelTeamInfo
from prowler.providers.vercel.services.domain.domain_service import Domain
from tests.providers.vercel.vercel_fixtures import (
    DOMAIN_NAME,
    USER_ID,
    set_mocked_vercel_provider,
)

CERT = {
    "uid": "cert_abc123",
    "cns": [DOMAIN_NAME, f"www.{DOMAIN_NAME}"],
    "created": "2025-06-15T00:00:00.000Z",
    "expiration": "2027-06-15T00:00:00.000Z",
    "autoRenew": True,
}
DOMAIN = {
    "name": DOMAIN_NAME,
    "id": "dom_test",
    "apexName": DOMAIN_NAME,
    "verified": True,
    "configured": True,
}


def _make_domain_service(certs, domains=None, get_side_effect=None):
    """Build a Domain service with mocked Vercel API responses.

    Args:
        certs: Raw cert payloads returned for GET /v4/certs, an exception
            to raise, or a callable taking the request params.
        domains: ``(team_id, payload)`` tuples returned for GET /v5/domains.
        get_side_effect: Optional side-effect for _get; when given, the
            real _paginate runs against it for GET /v4/certs.
    """
    team_ids = {team_id for team_id, _ in domains or [] if team_id}
    provider = set_mocked_vercel_provider(
        team_id=None,
        identity=VercelIdentityInfo(
            user_id=USER_ID,
            teams=[VercelTeamInfo(id=t, name=t, slug=t) for t in team_ids],
        ),
    )

    def paginate_scopes(path, key, params=None):
        assert path == "/v5/domains", f"unexpected _paginate_scopes path: {path}"
        return domains if domains is not None else [(None, DOMAIN)]

    def paginate(path, key, params=None, raise_on_denied=False):
        assert path == "/v4/certs", f"unexpected _paginate path: {path}"
        assert raise_on_denied is True
        if callable(certs):
            return certs(params or {})
        if isinstance(certs, Exception):
            raise certs
        return certs

    def get(path, params=None):
        # The per-domain /v8/certs/{domain} endpoint 404s for Vercel-issued
        # certificates (prowler #13392); the fix must never call it.
        assert not path.startswith("/v8/certs/"), f"stale endpoint called: {path}"
        if get_side_effect is not None:
            return get_side_effect(path, params or {})
        if path.startswith("/v4/domains/"):
            return {"records": []}
        raise AssertionError(f"unexpected _get path: {path}")

    patches = [
        mock.patch.object(Domain, "_paginate_scopes", side_effect=paginate_scopes),
        mock.patch.object(Domain, "_get", side_effect=get),
    ]
    if get_side_effect is None:
        patches.append(mock.patch.object(Domain, "_paginate", side_effect=paginate))

    with patches[0], patches[1]:
        if len(patches) > 2:
            with patches[2]:
                return Domain(provider)
        return Domain(provider)


class TestDomainSSLCertificateLookup:
    def test_cert_found_via_certs_list(self):
        """Regression test for #13392: a cert listed by GET /v4/certs whose
        cns cover the domain is attached, even though GET /v8/certs/{domain}
        404s for Vercel-issued certificates."""
        service = _make_domain_service([CERT])
        domain = service.domains[DOMAIN_NAME]
        assert domain.ssl_certificate_fetched is True
        assert domain.ssl_certificate is not None
        assert domain.ssl_certificate.id == "cert_abc123"
        assert domain.ssl_certificate.cns == [DOMAIN_NAME, f"www.{DOMAIN_NAME}"]
        assert domain.ssl_certificate.auto_renew is True
        assert domain.ssl_certificate.expires_at == datetime(
            2027, 6, 15, tzinfo=timezone.utc
        )
        assert domain.ssl_certificate.created_at == datetime(
            2025, 6, 15, tzinfo=timezone.utc
        )

    def test_cert_matches_wildcard_cn(self):
        wildcard_cert = dict(CERT, uid="cert_wild", cns=[f"*.{DOMAIN_NAME}"])
        app_domain = dict(DOMAIN, name=f"app.{DOMAIN_NAME}", id="dom_app")
        deep_domain = dict(DOMAIN, name=f"deep.app.{DOMAIN_NAME}", id="dom_deep")
        service = _make_domain_service(
            [wildcard_cert],
            domains=[(None, app_domain), (None, deep_domain)],
        )
        assert service.domains[f"app.{DOMAIN_NAME}"].ssl_certificate.id == "cert_wild"
        # A single-level wildcard must not cover a deeper subdomain.
        assert service.domains[f"deep.app.{DOMAIN_NAME}"].ssl_certificate is None

    def test_no_matching_cert_leaves_ssl_certificate_unset(self):
        service = _make_domain_service(
            [dict(CERT, uid="cert_other", cns=["other.com"])]
        )
        domain = service.domains[DOMAIN_NAME]
        assert domain.ssl_certificate is None
        assert domain.ssl_certificate_fetched is True

    def test_expired_cert_is_attached_with_past_expiry(self):
        """The /v4/certs list response carries ``expiration`` as an ISO 8601
        string; an expired certificate must be attached with a past
        ``expires_at`` so the check FAILs it instead of passing it."""
        expired = dict(CERT, uid="cert_expired", expiration="2020-01-01T00:00:00.000Z")
        service = _make_domain_service([expired])
        domain = service.domains[DOMAIN_NAME]
        assert domain.ssl_certificate.id == "cert_expired"
        assert domain.ssl_certificate.expires_at < datetime.now(timezone.utc)

    def test_latest_expiry_wins_when_several_certs_cover_domain(self):
        old = dict(CERT, uid="cert_old", expiration="2028-01-01T00:00:00.000Z")
        new = dict(CERT, uid="cert_new", expiration="2029-01-01T00:00:00.000Z")
        service = _make_domain_service([old, new])
        assert service.domains[DOMAIN_NAME].ssl_certificate.id == "cert_new"

    def test_certs_are_read_for_the_owning_team(self):
        team_domain = dict(DOMAIN, name="team.example.com", id="dom_team")
        team_cert = dict(CERT, uid="cert_team", cns=["team.example.com"])

        def certs(params):
            return [team_cert] if params.get("teamId") == "team_1" else []

        service = _make_domain_service(
            certs, domains=[("team_1", team_domain), (None, DOMAIN)]
        )
        assert service.domains["team.example.com"].ssl_certificate.id == "cert_team"
        assert service.domains[DOMAIN_NAME].ssl_certificate is None

    def test_access_denied_in_one_team_marks_only_its_domains_not_fetched(self):
        """A 403 listing one team's certificates (raise_on_denied) leaves
        that team's domains undecided, not the other teams'."""
        denied_domain = dict(DOMAIN, name="denied.example.com", id="dom_denied")

        def certs(params):
            if params.get("teamId") == "team_denied":
                raise Exception("Access denied for /v4/certs")
            return [CERT]

        service = _make_domain_service(
            certs, domains=[("team_denied", denied_domain), (None, DOMAIN)]
        )
        denied = service.domains["denied.example.com"]
        assert denied.ssl_certificate is None
        assert denied.ssl_certificate_fetched is False
        fetched = service.domains[DOMAIN_NAME]
        assert fetched.ssl_certificate.id == "cert_abc123"
        assert fetched.ssl_certificate_fetched is True

    def test_page_two_failure_marks_only_that_team_not_fetched(self):
        """A failure on the second certs page must not discard the verdict
        for other teams, and must not read as a confirmed-empty listing."""
        paging_domain = dict(DOMAIN, name="paging.example.com", id="dom_paging")
        paging_cert = dict(CERT, uid="cert_paging", cns=["paging.example.com"])

        def get(path, params):
            if path.startswith("/v4/domains/"):
                return {"records": []}
            assert path == "/v4/certs"
            if params.get("teamId") == "team_paging":
                if params.get("until"):
                    raise Exception("page two unavailable")
                return {"certs": [paging_cert], "pagination": {"next": "cursor_2"}}
            return {"certs": [CERT]}

        service = _make_domain_service(
            None,
            domains=[("team_paging", paging_domain), (None, DOMAIN)],
            get_side_effect=get,
        )
        paging = service.domains["paging.example.com"]
        assert paging.ssl_certificate is None
        assert paging.ssl_certificate_fetched is False
        fetched = service.domains[DOMAIN_NAME]
        assert fetched.ssl_certificate.id == "cert_abc123"
        assert fetched.ssl_certificate_fetched is True

    @pytest.mark.parametrize(
        "cert",
        [
            dict(CERT, expiration="not-a-date"),
            {key: value for key, value in CERT.items() if key != "expiration"},
        ],
    )
    def test_unreadable_expiration_marks_domains_not_fetched(self, cert):
        service = _make_domain_service([cert])
        domain = service.domains[DOMAIN_NAME]
        assert domain.ssl_certificate is None
        assert domain.ssl_certificate_fetched is False
