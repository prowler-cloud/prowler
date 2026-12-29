import base64
import socket
from unittest.mock import MagicMock, patch

import pytest
import requests

from prowler.providers.image.exceptions.exceptions import (
    ImageInvalidAllowedNetworksError,
    ImageRegistryAuthError,
    ImageRegistryCatalogError,
    ImageRegistryNetworkError,
)
from prowler.providers.image.lib.registry.base import _MAX_REDIRECTS
from prowler.providers.image.lib.registry.oci_adapter import OciRegistryAdapter


def _fake_getaddrinfo(host_to_ip: dict):
    """Build a getaddrinfo stub that resolves names from host_to_ip."""

    def _stub(host, *_args, **_kwargs):
        if host not in host_to_ip:
            raise socket.gaierror(f"unresolved host: {host}")
        ip = host_to_ip[host]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 0, "", (ip, 0))]

    return _stub


@pytest.fixture(autouse=True)
def _default_dns_resolves_public(monkeypatch):
    """Make every host resolve to a public IP by default.

    Individual tests may override with their own patch on
    ``prowler.providers.image.lib.registry.base.socket.getaddrinfo``.
    """

    def _stub(_host, *_a, **_kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("8.8.8.8", 0))]

    monkeypatch.setattr(
        "prowler.providers.image.lib.registry.base.socket.getaddrinfo", _stub
    )


class TestOciAdapterInit:
    def test_normalise_url_adds_https(self):
        adapter = OciRegistryAdapter("myregistry.io")
        assert adapter._base_url == "https://myregistry.io"

    def test_normalise_url_keeps_http(self):
        adapter = OciRegistryAdapter("http://myregistry.io")
        assert adapter._base_url == "http://myregistry.io"

    def test_normalise_url_strips_trailing_slash(self):
        adapter = OciRegistryAdapter("https://myregistry.io/")
        assert adapter._base_url == "https://myregistry.io"

    def test_stores_credentials(self):
        adapter = OciRegistryAdapter(
            "reg.io", username="u", password="p", token="t", verify_ssl=False
        )
        assert adapter.username == "u"
        assert adapter.password == "p"
        assert adapter.token == "t"
        assert adapter.verify_ssl is False


class TestOciAdapterAuth:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_with_token(self, mock_request):
        adapter = OciRegistryAdapter("reg.io", token="my-token")
        adapter._ensure_auth()
        assert adapter._bearer_token == "my-token"
        mock_request.assert_not_called()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_anonymous_ok(self, mock_request):
        resp = MagicMock(status_code=200)
        mock_request.return_value = resp
        adapter = OciRegistryAdapter("reg.io")
        adapter._ensure_auth()
        assert adapter._bearer_token is None

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_bearer_challenge(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "bearer-tok"}
        mock_request.side_effect = [ping_resp, token_resp]
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._ensure_auth()
        assert adapter._bearer_token == "bearer-tok"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_http_realm_from_https_registry_raises(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="http://auth.reg.io/token",service="registry"'
            },
        )
        mock_request.return_value = ping_resp
        adapter = OciRegistryAdapter("https://reg.io", username="u", password="p")
        with pytest.raises(ImageRegistryAuthError, match="cleartext"):
            adapter._ensure_auth()
        # The token exchange must never happen: only the /v2/ ping went out
        assert mock_request.call_count == 1

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_http_realm_from_http_registry_keeps_credentials(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="http://reg.io/token",service="registry"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "bearer-tok"}
        mock_request.side_effect = [ping_resp, token_resp]
        adapter = OciRegistryAdapter("http://reg.io", username="u", password="p")
        adapter._ensure_auth()
        token_call = mock_request.call_args_list[1]
        assert token_call.kwargs.get("auth") == ("u", "p")

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_403_raises(self, mock_request):
        resp = MagicMock(status_code=403)
        mock_request.return_value = resp
        adapter = OciRegistryAdapter("reg.io")
        with pytest.raises(ImageRegistryAuthError):
            adapter._ensure_auth()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_basic_challenge_with_creds(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={"Www-Authenticate": 'Basic realm="https://ecr.aws"'},
        )
        mock_request.return_value = ping_resp
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password="tok")
        adapter._ensure_auth()
        assert adapter._basic_auth_verified is True
        assert adapter._bearer_token is None

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ensure_auth_basic_challenge_no_creds(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={"Www-Authenticate": 'Basic realm="https://ecr.aws"'},
        )
        mock_request.return_value = ping_resp
        adapter = OciRegistryAdapter("ecr.aws")
        with pytest.raises(ImageRegistryAuthError):
            adapter._ensure_auth()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_basic_auth_used_in_requests(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={"Www-Authenticate": 'Basic realm="https://ecr.aws"'},
        )
        catalog_resp = MagicMock(status_code=200, headers={})
        catalog_resp.json.return_value = {"repositories": ["myapp"]}
        mock_request.side_effect = [ping_resp, catalog_resp]
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password="tok")
        adapter._ensure_auth()
        adapter._authed_request("GET", "https://ecr.aws/v2/_catalog")
        # The catalog request should use Basic auth (auth kwarg), not Bearer header
        call_kwargs = mock_request.call_args_list[1][1]
        assert call_kwargs.get("auth") == ("AWS", "tok")
        assert "Authorization" not in call_kwargs.get("headers", {})

    def test_resolve_basic_credentials_decodes_base64_token(self):
        raw_password = "real-jwt-password"
        encoded = base64.b64encode(f"AWS:{raw_password}".encode()).decode()
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password=encoded)
        user, pwd = adapter._resolve_basic_credentials()
        assert user == "AWS"
        assert pwd == raw_password

    def test_resolve_basic_credentials_passthrough_raw_password(self):
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password="plain-pass")
        user, pwd = adapter._resolve_basic_credentials()
        assert user == "AWS"
        assert pwd == "plain-pass"

    def test_resolve_basic_credentials_passthrough_invalid_base64(self):
        adapter = OciRegistryAdapter(
            "ecr.aws", username="AWS", password="not!valid~base64"
        )
        user, pwd = adapter._resolve_basic_credentials()
        assert user == "AWS"
        assert pwd == "not!valid~base64"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_basic_auth_decodes_ecr_token_in_request(self, mock_request):
        raw_password = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abc"
        encoded = base64.b64encode(f"AWS:{raw_password}".encode()).decode()
        ping_resp = MagicMock(
            status_code=401,
            headers={"Www-Authenticate": 'Basic realm="https://ecr.aws"'},
        )
        catalog_resp = MagicMock(status_code=200, headers={})
        catalog_resp.json.return_value = {"repositories": ["myapp"]}
        mock_request.side_effect = [ping_resp, catalog_resp]
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password=encoded)
        adapter._ensure_auth()
        adapter._authed_request("GET", "https://ecr.aws/v2/_catalog")
        call_kwargs = mock_request.call_args_list[1][1]
        assert call_kwargs.get("auth") == ("AWS", raw_password)

    def test_resolve_basic_credentials_none_password(self):
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password=None)
        user, pwd = adapter._resolve_basic_credentials()
        assert user == "AWS"
        assert pwd is None

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_authed_request_retries_on_401_with_bearer(self, mock_request):
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._bearer_token = "expired-token"
        # First request: 401 without a challenge -> blind re-auth fallback
        resp_401 = MagicMock(status_code=401, headers={})
        # _ensure_auth ping: 401 with bearer challenge
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry"'
            },
        )
        # Token exchange: success
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "new-token"}
        # Second request: 200 (new token works)
        resp_200 = MagicMock(status_code=200)
        mock_request.side_effect = [resp_401, ping_resp, token_resp, resp_200]
        result = adapter._authed_request("GET", "https://reg.io/v2/myapp/tags/list")
        assert result.status_code == 200
        assert adapter._bearer_token == "new-token"
        assert mock_request.call_count == 4

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_authed_request_no_retry_on_401_without_bearer(self, mock_request):
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._basic_auth_verified = True
        # No bearer token — using basic auth
        resp_401 = MagicMock(status_code=401, headers={})
        mock_request.return_value = resp_401
        result = adapter._authed_request("GET", "https://reg.io/v2/_catalog")
        assert result.status_code == 401
        # Should only be called once (no retry for basic auth)
        assert mock_request.call_count == 1


class TestOciAdapterListRepositories:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_list_repos_single_page(self, mock_request):
        ping_resp = MagicMock(status_code=200)
        catalog_resp = MagicMock(status_code=200, headers={})
        catalog_resp.json.return_value = {
            "repositories": ["app/frontend", "app/backend"]
        }
        mock_request.side_effect = [ping_resp, catalog_resp]
        adapter = OciRegistryAdapter("reg.io")
        repos = adapter.list_repositories()
        assert repos == ["app/frontend", "app/backend"]

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_list_repos_paginated(self, mock_request):
        ping_resp = MagicMock(status_code=200)
        page1_resp = MagicMock(
            status_code=200,
            headers={"Link": '<https://reg.io/v2/_catalog?n=200&last=b>; rel="next"'},
        )
        page1_resp.json.return_value = {"repositories": ["a"]}
        page2_resp = MagicMock(status_code=200, headers={})
        page2_resp.json.return_value = {"repositories": ["b"]}
        mock_request.side_effect = [ping_resp, page1_resp, page2_resp]
        adapter = OciRegistryAdapter("reg.io")
        repos = adapter.list_repositories()
        assert repos == ["a", "b"]

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_list_repos_404_raises(self, mock_request):
        ping_resp = MagicMock(status_code=200)
        catalog_resp = MagicMock(status_code=404)
        mock_request.side_effect = [ping_resp, catalog_resp]
        adapter = OciRegistryAdapter("reg.io")
        with pytest.raises(ImageRegistryCatalogError):
            adapter.list_repositories()


class TestOciAdapterListTags:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_list_tags(self, mock_request):
        ping_resp = MagicMock(status_code=200)
        tags_resp = MagicMock(status_code=200, headers={})
        tags_resp.json.return_value = {"tags": ["latest", "v1.0"]}
        mock_request.side_effect = [ping_resp, tags_resp]
        adapter = OciRegistryAdapter("reg.io")
        tags = adapter.list_tags("myapp")
        assert tags == ["latest", "v1.0"]

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_list_tags_null_tags(self, mock_request):
        ping_resp = MagicMock(status_code=200)
        tags_resp = MagicMock(status_code=200, headers={})
        tags_resp.json.return_value = {"tags": None}
        mock_request.side_effect = [ping_resp, tags_resp]
        adapter = OciRegistryAdapter("reg.io")
        tags = adapter.list_tags("myapp")
        assert tags == []


class TestOciAdapterRetry:
    @patch("prowler.providers.image.lib.registry.base.time.sleep")
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_retry_on_429(self, mock_request, mock_sleep):
        resp_429 = MagicMock(status_code=429)
        resp_200 = MagicMock(status_code=200)
        mock_request.side_effect = [resp_429, resp_200]
        adapter = OciRegistryAdapter("reg.io")
        result = adapter._request_with_retry("GET", "https://reg.io/v2/")
        assert result.status_code == 200
        mock_sleep.assert_called_once()

    @patch("prowler.providers.image.lib.registry.base.time.sleep")
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_connection_error_retries(self, mock_request, mock_sleep):
        mock_request.side_effect = requests.exceptions.ConnectionError("failed")
        adapter = OciRegistryAdapter("reg.io")
        with pytest.raises(ImageRegistryNetworkError):
            adapter._request_with_retry("GET", "https://reg.io/v2/")
        assert mock_request.call_count == 3

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_timeout_raises_immediately(self, mock_request):
        mock_request.side_effect = requests.exceptions.Timeout("timeout")
        adapter = OciRegistryAdapter("reg.io")
        with pytest.raises(ImageRegistryNetworkError):
            adapter._request_with_retry("GET", "https://reg.io/v2/")
        assert mock_request.call_count == 1


class TestOciAdapterNextPageUrl:
    def test_no_link_header(self):
        adapter = OciRegistryAdapter("https://reg.io")
        resp = MagicMock(headers={})
        assert adapter._next_page_url(resp) is None

    def test_link_header_with_next(self):
        adapter = OciRegistryAdapter("https://reg.io")
        resp = MagicMock(
            headers={"Link": '<https://reg.io/v2/_catalog?n=200&last=b>; rel="next"'}
        )
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"reg.io": "8.8.8.8"}),
        ):
            assert (
                adapter._next_page_url(resp)
                == "https://reg.io/v2/_catalog?n=200&last=b"
            )

    def test_link_header_relative_url(self):
        adapter = OciRegistryAdapter("https://reg.io")
        resp = MagicMock(
            headers={"Link": '</v2/_catalog?n=200&last=b>; rel="next"'},
            url="https://reg.io/v2/_catalog?n=200",
        )
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"reg.io": "8.8.8.8"}),
        ):
            assert (
                adapter._next_page_url(resp)
                == "https://reg.io/v2/_catalog?n=200&last=b"
            )

    def test_link_header_no_next(self):
        adapter = OciRegistryAdapter("https://reg.io")
        resp = MagicMock(
            headers={"Link": '<https://reg.io/v2/_catalog?n=200>; rel="prev"'}
        )
        assert adapter._next_page_url(resp) is None


class TestOutboundUrlValidator:
    """Centralized SSRF defense (PRWLRHELP-2103).

    Layers under test:
      A. Parser unification — validator and connector use the same parser.
      B. DNS resolution — reject hostnames pointing to non-public IPs.
      C. Same registrable-domain — reject realm/pagination on unrelated hosts.
    """

    # --- A: scheme + literal IP rejection ---

    def test_reject_file_scheme(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="scheme"):
            adapter._validate_outbound_url("file:///etc/passwd")

    def test_reject_ftp_scheme(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="scheme"):
            adapter._validate_outbound_url("ftp://reg.example.com/token")

    def test_reject_private_ip_literal(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://10.0.0.1/token")

    def test_reject_loopback_ip_literal(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://127.0.0.1/token")

    def test_reject_link_local_ip_literal(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://169.254.169.254/latest/meta-data")

    def test_reject_ipv6_loopback(self):
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://[::1]/token")

    # --- A: parser-mismatch bypass (the headlining PRWLRHELP-2103 PoC) ---

    def test_reject_parser_mismatch_bypass(self):
        """Reporter PoC: the literal URL parses two different ways.

        urlparse() sees host = 180.101.51.73 (public, would have been allowed)
        requests connects to 127.0.0.1:6666 (loopback)
        The validator must canonicalise via PreparedRequest and reject.
        """
        adapter = OciRegistryAdapter("reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url(
                "http://127.0.0.1:6666\\\\@180.101.51.73/token",
                enforce_origin=False,
            )

    # --- B: DNS resolution to non-public IPs ---

    def test_reject_hostname_resolving_to_loopback(self):
        adapter = OciRegistryAdapter("https://reg.example.com")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {"reg.example.com": "8.8.8.8", "localhost": "127.0.0.1"}
            ),
        ):
            with pytest.raises(ImageRegistryAuthError, match="non-public"):
                adapter._validate_outbound_url(
                    "https://localhost/token", enforce_origin=False
                )

    def test_reject_hostname_resolving_to_metadata_ip(self):
        adapter = OciRegistryAdapter("https://reg.example.com")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {
                    "reg.example.com": "8.8.8.8",
                    "metadata.aws.internal": "169.254.169.254",
                }
            ),
        ):
            with pytest.raises(ImageRegistryAuthError, match="non-public"):
                adapter._validate_outbound_url(
                    "https://metadata.aws.internal/", enforce_origin=False
                )

    def test_unresolvable_host_passes_validator(self):
        """getaddrinfo failure is not the validator's concern — let requests fail naturally."""
        adapter = OciRegistryAdapter("https://reg.example.com")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=socket.gaierror("nope"),
        ):
            # Same eTLD+1, unresolvable — validator should not raise.
            adapter._validate_outbound_url(
                "https://nx.example.com/token", enforce_origin=True
            )

    # --- C: same registrable-domain enforcement ---

    def test_accept_same_etld1(self):
        adapter = OciRegistryAdapter("https://registry-1.docker.io")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {"registry-1.docker.io": "8.8.8.8", "auth.docker.io": "8.8.4.4"}
            ),
        ):
            canonical = adapter._validate_outbound_url("https://auth.docker.io/token")
        assert canonical == "https://auth.docker.io/token"

    def test_accept_same_host(self):
        adapter = OciRegistryAdapter("https://ghcr.io")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"ghcr.io": "8.8.8.8"}),
        ):
            adapter._validate_outbound_url("https://ghcr.io/token")

    def test_reject_unrelated_host(self):
        adapter = OciRegistryAdapter("https://registry-1.docker.io")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {"registry-1.docker.io": "8.8.8.8", "attacker.com": "1.1.1.1"}
            ),
        ):
            with pytest.raises(ImageRegistryAuthError, match="unrelated"):
                adapter._validate_outbound_url("https://attacker.com/token")

    def test_enforce_origin_false_allows_unrelated_public_host(self):
        """When validating the registry URL itself (the trust anchor),
        we don't compare it to itself — pass enforce_origin=False."""
        adapter = OciRegistryAdapter("https://reg.example.com")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"public.elsewhere.io": "8.8.8.8"}),
        ):
            adapter._validate_outbound_url(
                "https://public.elsewhere.io/", enforce_origin=False
            )

    # --- Returns canonical URL for the caller to use ---

    def test_returns_canonical_url(self):
        adapter = OciRegistryAdapter("https://ghcr.io")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"ghcr.io": "8.8.8.8"}),
        ):
            canonical = adapter._validate_outbound_url("https://ghcr.io/token")
        assert canonical == "https://ghcr.io/token"


class TestTenantSuppliedRegistryUrlValidator:
    @pytest.mark.parametrize(
        "registry_url",
        [
            "http://169.254.169.254",
            "http://10.0.0.5:5000",
            "http://127.0.0.1:5000",
            "http://100.100.100.200",
            "http://100.64.0.1",
        ],
    )
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_rejects_a_non_public_registry_url_before_any_request(
        self, mock_request, registry_url
    ):
        adapter = OciRegistryAdapter(registry_url=registry_url)

        with pytest.raises(ImageRegistryAuthError):
            adapter.list_repositories()

        mock_request.assert_not_called()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_allows_a_registry_url_inside_an_allowlisted_network(
        self, mock_request, monkeypatch
    ):
        monkeypatch.setenv("PROWLER_ALLOWED_PRIVATE_NETWORKS", "10.0.0.0/8")
        resp = MagicMock(status_code=200, headers={}, ok=True)
        resp.json.return_value = {"repositories": ["internal-app"]}
        mock_request.return_value = resp
        adapter = OciRegistryAdapter(registry_url="http://10.0.0.5:5000")

        assert adapter.list_repositories() == ["internal-app"]
        assert mock_request.called


class TestOutboundCheckOptOut:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_private_registry_is_reachable_when_the_check_is_skipped(
        self, mock_request, monkeypatch
    ):
        monkeypatch.setenv("PROWLER_SKIP_OUTBOUND_HOST_CHECK", "true")
        resp = MagicMock(status_code=200, headers={}, ok=True)
        resp.json.return_value = {"repositories": ["internal-app"]}
        mock_request.return_value = resp
        adapter = OciRegistryAdapter(registry_url="http://10.0.0.5:5000")

        assert adapter.list_repositories() == ["internal-app"]

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_private_registry_is_refused_when_the_variable_is_unset(
        self, mock_request, monkeypatch
    ):
        monkeypatch.delenv("PROWLER_SKIP_OUTBOUND_HOST_CHECK", raising=False)
        adapter = OciRegistryAdapter(registry_url="http://10.0.0.5:5000")

        with pytest.raises(ImageRegistryAuthError):
            adapter.list_repositories()

        mock_request.assert_not_called()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_the_origin_rule_still_applies_when_skipped(
        self, mock_request, monkeypatch
    ):
        """Skipping the address check must not let a registry redirect us elsewhere."""
        monkeypatch.setenv("PROWLER_SKIP_OUTBOUND_HOST_CHECK", "true")
        adapter = OciRegistryAdapter(registry_url="https://registry.example.com")

        with pytest.raises(ImageRegistryAuthError, match="unrelated to registry host"):
            adapter._validate_outbound_url("https://attacker.example.net/token")

        mock_request.assert_not_called()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_a_same_origin_url_is_allowed_when_skipped(self, mock_request, monkeypatch):
        monkeypatch.setenv("PROWLER_SKIP_OUTBOUND_HOST_CHECK", "true")
        adapter = OciRegistryAdapter(registry_url="https://registry.example.com")

        assert adapter._validate_outbound_url(
            "https://registry.example.com/v2/token"
        ).startswith("https://registry.example.com/")

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_the_scheme_check_still_applies_when_skipped(
        self, mock_request, monkeypatch
    ):
        monkeypatch.setenv("PROWLER_SKIP_OUTBOUND_HOST_CHECK", "true")
        adapter = OciRegistryAdapter(registry_url="https://registry.example.com")

        with pytest.raises(ImageRegistryAuthError, match="Disallowed URL scheme"):
            adapter._validate_outbound_url("file:///etc/passwd", enforce_origin=False)

        mock_request.assert_not_called()


class TestObtainBearerTokenAppliesValidator:
    """Integration: malicious Www-Authenticate realm must be rejected before the second call."""

    @patch(
        "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo({"reg.example.com": "8.8.8.8"}),
    )
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_realm_with_parser_mismatch_payload_is_rejected(
        self, mock_request, _mock_dns
    ):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": (
                    'Bearer realm="http://127.0.0.1:6666\\\\@180.101.51.73/token",'
                    'service="registry"'
                )
            },
        )
        mock_request.return_value = ping_resp
        adapter = OciRegistryAdapter("https://reg.example.com")
        with pytest.raises(ImageRegistryAuthError):
            adapter._ensure_auth()
        # Only the ping should have happened — not the realm GET.
        assert mock_request.call_count == 1

    @patch(
        "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo({"reg.example.com": "8.8.8.8"}),
    )
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_realm_pointing_to_unrelated_host_is_rejected(
        self, mock_request, _mock_dns
    ):
        ping_resp = MagicMock(
            status_code=401,
            headers={"Www-Authenticate": 'Bearer realm="https://attacker.com/token"'},
        )
        mock_request.return_value = ping_resp
        adapter = OciRegistryAdapter("https://reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="unrelated"):
            adapter._ensure_auth()
        assert mock_request.call_count == 1


class TestPaginationLinkValidator:
    """The Link: rel=next URL is server-controlled and must go through the validator."""

    @patch(
        "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo({"reg.example.com": "8.8.8.8"}),
    )
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_oci_pagination_to_unrelated_host_is_rejected(
        self, mock_request, _mock_dns
    ):
        ping_resp = MagicMock(status_code=200)
        catalog_page = MagicMock(
            status_code=200,
            headers={"Link": '<https://attacker.com/v2/_catalog?n=200>; rel="next"'},
        )
        catalog_page.json.return_value = {"repositories": ["a"]}
        mock_request.side_effect = [ping_resp, catalog_page]
        adapter = OciRegistryAdapter("https://reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="unrelated"):
            adapter.list_repositories()

    @patch(
        "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo({"reg.example.com": "8.8.8.8"}),
    )
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_oci_pagination_to_metadata_ip_is_rejected(self, mock_request, _mock_dns):
        ping_resp = MagicMock(status_code=200)
        catalog_page = MagicMock(
            status_code=200,
            headers={"Link": '<http://169.254.169.254/latest/meta-data>; rel="next"'},
        )
        catalog_page.json.return_value = {"repositories": ["a"]}
        mock_request.side_effect = [ping_resp, catalog_page]
        adapter = OciRegistryAdapter("https://reg.example.com")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter.list_repositories()


class TestCrossOriginAuthorizationStrip:
    """Bearer/Basic credentials must not leak to a host different from the registry."""

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_bearer_not_sent_to_different_host(self, mock_request):
        resp_200 = MagicMock(status_code=200)
        mock_request.return_value = resp_200
        adapter = OciRegistryAdapter("https://reg.example.com")
        adapter._bearer_token = "secret-bearer"
        # _do_authed_request — call with a different host
        adapter._do_authed_request("GET", "https://other.example.com/v2/_catalog")
        sent_headers = mock_request.call_args.kwargs.get("headers", {})
        assert "Authorization" not in sent_headers

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_bearer_is_sent_to_same_host(self, mock_request):
        resp_200 = MagicMock(status_code=200)
        mock_request.return_value = resp_200
        adapter = OciRegistryAdapter("https://reg.example.com")
        adapter._bearer_token = "secret-bearer"
        adapter._do_authed_request("GET", "https://reg.example.com/v2/_catalog")
        sent_headers = mock_request.call_args.kwargs.get("headers", {})
        assert sent_headers.get("Authorization") == "Bearer secret-bearer"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_basic_auth_not_sent_to_different_host(self, mock_request):
        resp_200 = MagicMock(status_code=200)
        mock_request.return_value = resp_200
        adapter = OciRegistryAdapter(
            "https://reg.example.com", username="u", password="p"
        )
        adapter._basic_auth_verified = True
        adapter._do_authed_request("GET", "https://other.example.com/v2/_catalog")
        assert mock_request.call_args.kwargs.get("auth") is None


class TestOciAdapterEmptyToken:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_empty_bearer_token_raises(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "", "access_token": ""}
        mock_request.side_effect = [ping_resp, token_resp]
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        with pytest.raises(ImageRegistryAuthError, match="empty token"):
            adapter._ensure_auth()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_none_bearer_token_raises(self, mock_request):
        ping_resp = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {}
        mock_request.side_effect = [ping_resp, token_resp]
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        with pytest.raises(ImageRegistryAuthError, match="empty token"):
            adapter._ensure_auth()


class TestOciAdapterNarrowExcept:
    def test_invalid_utf8_base64_falls_through(self):
        # Create a base64 string that decodes to invalid UTF-8
        invalid_bytes = base64.b64encode(b"\xff\xfe").decode()
        adapter = OciRegistryAdapter("ecr.aws", username="AWS", password=invalid_bytes)
        user, pwd = adapter._resolve_basic_credentials()
        assert user == "AWS"
        assert pwd == invalid_bytes


class TestCredentialRedaction:
    def test_getstate_redacts_credentials(self):
        adapter = OciRegistryAdapter(
            "reg.io", username="u", password="secret", token="tok"
        )
        state = adapter.__getstate__()
        assert state["_password"] == "***"
        assert state["_token"] == "***"
        assert state["username"] == "u"
        assert state["registry_url"] == "reg.io"

    def test_getstate_none_credentials(self):
        adapter = OciRegistryAdapter("reg.io")
        state = adapter.__getstate__()
        assert state["_password"] is None
        assert state["_token"] is None

    def test_repr_redacts_credentials(self):
        adapter = OciRegistryAdapter(
            "reg.io", username="u", password="s3cret_pw", token="s3cret_tk"
        )
        r = repr(adapter)
        assert "s3cret_pw" not in r
        assert "s3cret_tk" not in r
        assert "<redacted>" in r

    def test_properties_still_work(self):
        adapter = OciRegistryAdapter("reg.io", password="secret", token="tok")
        assert adapter.password == "secret"
        assert adapter.token == "tok"


class TestAllowedPrivateNetworks:
    """PROWLER_ALLOWED_PRIVATE_NETWORKS: explicit CIDR allowlist consulted by
    the SSRF guard; unset preserves the default rejection."""

    ENV = "PROWLER_ALLOWED_PRIVATE_NETWORKS"
    DEPRECATED_ENV = "PROWLER_IMAGE_PROVIDER_ALLOWED_PRIVATE_NETWORKS"

    @pytest.fixture(autouse=True)
    def _no_allowlist(self, monkeypatch):
        monkeypatch.delenv(self.ENV, raising=False)
        monkeypatch.delenv(self.DEPRECATED_ENV, raising=False)

    def test_unset_env_keeps_private_origin_rejected(self):
        adapter = OciRegistryAdapter("https://10.0.0.5:5000")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://10.0.0.5:5000/v2/_catalog?last=x")

    def test_empty_env_keeps_private_origin_rejected(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "  ")
        adapter = OciRegistryAdapter("https://10.0.0.5:5000")
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url("https://10.0.0.5:5000/v2/_catalog?last=x")

    def test_allowlisted_literal_ip_permitted(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "192.168.65.254/32,10.20.0.0/16")
        adapter = OciRegistryAdapter("https://10.20.0.5:5000")
        url = adapter._validate_outbound_url(
            "https://10.20.0.5:5000/v2/_catalog?last=x"
        )
        assert url == "https://10.20.0.5:5000/v2/_catalog?last=x"

    def test_allowlisted_resolved_hostname_permitted(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        adapter = OciRegistryAdapter("https://harbor.internal")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"harbor.internal": "10.20.0.5"}),
        ):
            url = adapter._validate_outbound_url(
                "https://harbor.internal/service/token"
            )
        assert url == "https://harbor.internal/service/token"

    def test_private_ip_outside_allowlist_rejected(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        adapter = OciRegistryAdapter("https://harbor.internal")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {"harbor.internal": "10.20.0.5", "evil.internal": "192.168.1.99"}
            ),
        ):
            with pytest.raises(ImageRegistryAuthError, match="non-public"):
                adapter._validate_outbound_url("https://evil.internal/token")

    def test_metadata_ip_rejected_unless_allowlisted(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        adapter = OciRegistryAdapter("https://harbor.internal")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"harbor.internal": "10.20.0.5"}),
        ):
            with pytest.raises(ImageRegistryAuthError, match="non-public"):
                adapter._validate_outbound_url("https://169.254.169.254/latest")

    def test_private_link_from_public_origin_still_rejected(self, monkeypatch):
        """Regression: the allowlist does not open ranges it does not name."""
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        adapter = OciRegistryAdapter("https://reg.example.com")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo({"reg.example.com": "8.8.8.8"}),
        ):
            with pytest.raises(ImageRegistryAuthError, match="non-public"):
                adapter._validate_outbound_url("http://192.168.0.99/v2/_catalog")

    def test_local_tld_origin_enforcement_falls_back_to_allowlist(self, monkeypatch):
        """Hosts without a registrable domain pass only if they resolve into the allowlist."""
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        adapter = OciRegistryAdapter("https://registry.corp.local")
        with patch(
            "prowler.providers.image.lib.registry.base.socket.getaddrinfo",
            side_effect=_fake_getaddrinfo(
                {"registry.corp.local": "10.20.2.3", "auth.corp.local": "10.20.2.4"}
            ),
        ):
            url = adapter._validate_outbound_url("https://auth.corp.local/token")
        assert url == "https://auth.corp.local/token"

    def test_malformed_allowlist_fails_loudly(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16,banana")
        with pytest.raises(ImageInvalidAllowedNetworksError, match="banana"):
            OciRegistryAdapter("https://reg.example.com")

    def test_deprecated_env_still_permits_and_warns(self, monkeypatch, caplog):
        monkeypatch.setenv(self.DEPRECATED_ENV, "10.20.0.0/16")
        with caplog.at_level("WARNING"):
            adapter = OciRegistryAdapter("https://10.20.0.5:5000")
        url = adapter._validate_outbound_url("https://10.20.0.5:5000/v2/")
        assert url == "https://10.20.0.5:5000/v2/"
        assert any(
            self.DEPRECATED_ENV in message and "deprecated" in message
            for message in caplog.messages
        )

    def test_both_envs_set_permit_the_union(self, monkeypatch):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        monkeypatch.setenv(self.DEPRECATED_ENV, "192.168.65.254/32")
        adapter = OciRegistryAdapter("https://10.20.0.5:5000")
        for url in ("https://10.20.0.5:5000/v2/", "https://192.168.65.254/v2/"):
            assert adapter._validate_outbound_url(url, enforce_origin=False) == url
        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            adapter._validate_outbound_url(
                "https://172.16.0.1/v2/", enforce_origin=False
            )

    def test_malformed_deprecated_env_fails_loudly(self, monkeypatch):
        monkeypatch.setenv(self.DEPRECATED_ENV, "banana")
        with pytest.raises(ImageInvalidAllowedNetworksError, match=self.DEPRECATED_ENV):
            OciRegistryAdapter("https://reg.example.com")

    def test_allowlist_logged_as_relaxed_control(self, monkeypatch, caplog):
        monkeypatch.setenv(self.ENV, "10.20.0.0/16")
        with caplog.at_level("WARNING"):
            OciRegistryAdapter("https://reg.example.com")
        assert any(
            "10.20.0.0/16" in message and "SSRF" in message
            for message in caplog.messages
        )


class TestBasicAuthFallback:
    """Registries like Harbor guard /_catalog behind Basic even when /v2/ negotiates Bearer."""

    _BEARER_CHALLENGE = (
        'Bearer realm="https://reg.io/service/token",service="harbor-registry"'
    )

    def _harbor_responses(self):
        ping = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "tok"}
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="harbor"'}
        )
        return ping, token, catalog_401

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_catalog_falls_back_to_basic_when_bearer_rejected(self, mock_request):
        ping, token, catalog_401 = self._harbor_responses()
        catalog_ok = MagicMock(status_code=200, headers={})
        catalog_ok.json.return_value = {"repositories": ["library/debian"]}
        mock_request.side_effect = [
            ping,
            token,
            catalog_401,  # bearer without catalog scope
            ping,
            token,
            catalog_401,  # bearer retry, same result
            catalog_ok,  # basic fallback
        ]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        repos = adapter.list_repositories()

        assert repos == ["library/debian"]
        assert mock_request.call_args.kwargs.get("auth") == ("admin", "secret")

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_basic_challenge_without_credentials_still_fails(self, mock_request):
        ping, token, catalog_401 = self._harbor_responses()
        mock_request.side_effect = [ping, token, catalog_401, ping, token, catalog_401]

        adapter = OciRegistryAdapter("reg.io")
        with pytest.raises(ImageRegistryAuthError, match="catalog listing"):
            adapter.list_repositories()

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_fallback_with_combined_multi_challenge_header(self, mock_request):
        # Basic not first in the header must still trigger the fallback
        ping, token, _ = self._harbor_responses()
        catalog_401 = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": f'{self._BEARER_CHALLENGE}, Basic realm="harbor"'
            },
        )
        catalog_ok = MagicMock(status_code=200, headers={})
        catalog_ok.json.return_value = {"repositories": ["library/debian"]}
        mock_request.side_effect = [
            ping,
            token,
            catalog_401,  # bearer without catalog scope
            token,  # re-auth straight from the response's Bearer challenge
            catalog_401,  # scoped bearer retry, same result
            catalog_ok,  # basic fallback
        ]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        repos = adapter.list_repositories()

        assert repos == ["library/debian"]
        assert mock_request.call_args.kwargs.get("auth") == ("admin", "secret")

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_multi_page_catalog_falls_back_only_once(self, mock_request):
        ping, token, catalog_401 = self._harbor_responses()
        page1 = MagicMock(
            status_code=200,
            ok=True,
            headers={"Link": '<https://reg.io/v2/_catalog?n=200&last=a>; rel="next"'},
        )
        page1.json.return_value = {"repositories": ["a"]}
        page2 = MagicMock(status_code=200, ok=True, headers={})
        page2.json.return_value = {"repositories": ["b"]}
        mock_request.side_effect = [
            ping,
            token,
            catalog_401,  # bearer without catalog scope
            ping,
            token,
            catalog_401,  # bearer retry, same result
            page1,  # basic fallback succeeds -> basic mode persists
            page2,  # second page goes straight to basic
        ]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        repos = adapter.list_repositories()

        assert repos == ["a", "b"]
        assert mock_request.call_count == 8
        assert adapter._basic_auth_verified is True
        assert adapter._bearer_token is None
        page2_call = mock_request.call_args_list[-1]
        assert page2_call.kwargs.get("auth") == ("admin", "secret")
        assert "Authorization" not in page2_call.kwargs.get("headers", {})

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_basic_fallback_not_sent_cross_origin(self, mock_request):
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="other"'}
        )
        mock_request.return_value = catalog_401

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        adapter._bearer_token = "tok"
        resp = adapter._authed_request("GET", "https://other.example.com/v2/_catalog")

        assert resp.status_code == 401
        assert all(
            call.kwargs.get("auth") is None for call in mock_request.call_args_list
        )


class TestBearerAuthSwitch:
    """Registries that negotiate Basic on /v2/ but demand Bearer on other endpoints."""

    _BEARER_CHALLENGE = 'Bearer realm="https://reg.io/token",service="registry",scope="registry:catalog:*"'

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_catalog_switches_to_bearer_when_basic_rejected(self, mock_request):
        ping = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="registry"'}
        )
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "switched-tok"}
        catalog_ok = MagicMock(status_code=200, headers={})
        catalog_ok.json.return_value = {"repositories": ["library/debian"]}
        mock_request.side_effect = [ping, catalog_401, token, catalog_ok]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        repos = adapter.list_repositories()

        assert repos == ["library/debian"]
        assert adapter._bearer_token == "switched-tok"
        # Token exchange carries the credentials
        token_call = mock_request.call_args_list[2]
        assert token_call.kwargs.get("auth") == ("admin", "secret")
        assert token_call.kwargs.get("params", {}).get("scope") == "registry:catalog:*"
        # The retry uses the Bearer header, not Basic
        retry_call = mock_request.call_args_list[3]
        assert retry_call.kwargs.get("auth") is None
        assert (
            retry_call.kwargs.get("headers", {}).get("Authorization")
            == "Bearer switched-tok"
        )

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_multi_page_catalog_switches_only_once(self, mock_request):
        ping = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="registry"'}
        )
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "switched-tok"}
        page1 = MagicMock(
            status_code=200,
            headers={"Link": '<https://reg.io/v2/_catalog?n=200&last=a>; rel="next"'},
        )
        page1.json.return_value = {"repositories": ["a"]}
        page2 = MagicMock(status_code=200, headers={})
        page2.json.return_value = {"repositories": ["b"]}
        mock_request.side_effect = [ping, catalog_401, token, page1, page2]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        repos = adapter.list_repositories()

        assert repos == ["a", "b"]
        assert mock_request.call_count == 5
        page2_call = mock_request.call_args_list[-1]
        assert (
            page2_call.kwargs.get("headers", {}).get("Authorization")
            == "Bearer switched-tok"
        )

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_anonymous_switch_to_bearer(self, mock_request):
        ping = MagicMock(status_code=200)
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "anon-tok"}
        catalog_ok = MagicMock(status_code=200, headers={})
        catalog_ok.json.return_value = {"repositories": ["public/app"]}
        mock_request.side_effect = [ping, catalog_401, token, catalog_ok]

        adapter = OciRegistryAdapter("reg.io")
        repos = adapter.list_repositories()

        assert repos == ["public/app"]
        token_call = mock_request.call_args_list[2]
        assert token_call.kwargs.get("auth") is None

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_switch_not_attempted_cross_origin(self, mock_request):
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        mock_request.return_value = catalog_401

        adapter = OciRegistryAdapter("reg.io", username="admin", password="secret")
        adapter._basic_auth_verified = True
        resp = adapter._authed_request("GET", "https://other.example.com/v2/_catalog")

        assert resp.status_code == 401
        assert adapter._bearer_token is None
        assert mock_request.call_count == 1

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_switch_with_combined_multi_challenge_header(self, mock_request):
        # RFC 7235: multiple challenges in one header, Basic first
        combined = (
            'Basic realm="registry", '
            'Bearer realm="http://reg.io/token",service="registry",scope="registry:catalog:*"'
        )
        ping = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="registry"'}
        )
        catalog_401 = MagicMock(status_code=401, headers={"Www-Authenticate": combined})
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "combined-tok"}
        catalog_ok = MagicMock(status_code=200, headers={})
        catalog_ok.json.return_value = {"repositories": ["library/debian"]}
        mock_request.side_effect = [ping, catalog_401, token, catalog_ok]

        adapter = OciRegistryAdapter(
            "http://reg.io", username="admin", password="secret"
        )
        repos = adapter.list_repositories()

        assert repos == ["library/debian"]
        # The token exchange must hit the Bearer realm, not Basic's realm="registry"
        token_call = mock_request.call_args_list[2]
        assert token_call.args[1] == "http://reg.io/token"
        assert token_call.kwargs.get("params", {}).get("scope") == "registry:catalog:*"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_ping_with_combined_multi_challenge_prefers_bearer(self, mock_request):
        combined = 'Basic realm="registry", Bearer realm="https://auth.reg.io/token",service="registry"'
        ping = MagicMock(status_code=401, headers={"Www-Authenticate": combined})
        token = MagicMock(status_code=200)
        token.json.return_value = {"token": "bearer-tok"}
        mock_request.side_effect = [ping, token]

        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._ensure_auth()

        assert adapter._bearer_token == "bearer-tok"
        token_call = mock_request.call_args_list[1]
        assert token_call.args[1] == "https://auth.reg.io/token"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_failed_token_exchange_raises_auth_error(self, mock_request):
        ping = MagicMock(
            status_code=401, headers={"Www-Authenticate": 'Basic realm="registry"'}
        )
        catalog_401 = MagicMock(
            status_code=401, headers={"Www-Authenticate": self._BEARER_CHALLENGE}
        )
        token_denied = MagicMock(status_code=401)
        mock_request.side_effect = [ping, catalog_401, token_denied]

        adapter = OciRegistryAdapter("reg.io", username="admin", password="wrong")
        with pytest.raises(ImageRegistryAuthError, match="bearer token"):
            adapter.list_repositories()


class TestOciAdapterIsContainerImage:
    def _adapter(self):
        return OciRegistryAdapter("reg.io", token="t")

    @staticmethod
    def _manifest_resp(content_type, body=None):
        resp = MagicMock(status_code=200, headers={"Content-Type": content_type})
        resp.json.return_value = body or {}
        return resp

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_docker_v2_manifest_is_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.docker.distribution.manifest.v2+json"
        )
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_oci_index_is_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.index.v1+json"
        )
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_oci_manifest_with_image_config_is_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.manifest.v1+json",
            {"config": {"mediaType": "application/vnd.oci.image.config.v1+json"}},
        )
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_helm_chart_is_not_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.manifest.v1+json",
            {"config": {"mediaType": "application/vnd.cncf.helm.config.v1+json"}},
        )
        assert self._adapter().is_container_image("charts/app", "1.0") is False

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_artifact_type_wins_over_config(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.manifest.v1+json",
            {
                "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json"},
            },
        )
        assert self._adapter().is_container_image("app", "sig") is False

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_unknown_media_type_is_not_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
        )
        assert self._adapter().is_container_image("charts/app", "1.0") is False

    @patch("prowler.providers.image.lib.registry.base.time.sleep")
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_manifest_error_assumes_image(self, mock_request, _mock_sleep):
        mock_request.side_effect = requests.exceptions.ConnectionError("boom")
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_manifest_404_assumes_image(self, mock_request):
        mock_request.return_value = MagicMock(status_code=404, headers={})
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_anonymous_auth_pings_only_once(self, mock_request):
        mock_request.return_value = MagicMock(status_code=200, headers={})
        adapter = OciRegistryAdapter("reg.io")
        adapter._ensure_auth()
        adapter._ensure_auth(repository="app")
        adapter._ensure_auth(repository="other")
        assert mock_request.call_count == 1


class TestOciAdapterScopedReauth:
    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_401_with_challenge_reauths_with_response_scope(self, mock_request):
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._bearer_token = "token-scoped-to-other-repo"
        resp_401 = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry",scope="repository:myapp:pull"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "myapp-scoped-token"}
        resp_200 = MagicMock(status_code=200)
        mock_request.side_effect = [resp_401, token_resp, resp_200]

        result = adapter._authed_request(
            "GET", "https://reg.io/v2/myapp/manifests/latest"
        )

        assert result.status_code == 200
        assert adapter._bearer_token == "myapp-scoped-token"
        # Token exchange used the scope from the response challenge, no blind /v2/ ping
        token_call = mock_request.call_args_list[1]
        assert token_call.kwargs["params"]["scope"] == "repository:myapp:pull"
        assert mock_request.call_count == 3


class TestOciAdapterPickle:
    def test_adapter_is_picklable_despite_auth_lock(self):
        import pickle

        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        restored = pickle.loads(pickle.dumps(adapter))
        assert restored._base_url == "https://reg.io"
        # The lock is recreated, not carried over
        assert restored._auth_lock is not adapter._auth_lock
        restored._ensure_auth  # attribute access must not blow up

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_retry_uses_own_token_despite_concurrent_overwrite(self, mock_request):
        adapter = OciRegistryAdapter("reg.io", username="u", password="p")
        adapter._bearer_token = "stale-token"
        resp_401 = MagicMock(
            status_code=401,
            headers={
                "Www-Authenticate": 'Bearer realm="https://auth.reg.io/token",service="registry",scope="repository:myapp:pull"'
            },
        )
        token_resp = MagicMock(status_code=200)
        token_resp.json.return_value = {"token": "fresh-token"}
        resp_200 = MagicMock(status_code=200)
        mock_request.side_effect = [resp_401, token_resp, resp_200]

        # Another worker replaces the shared token right after this request's
        # token exchange
        original = adapter._obtain_bearer_token

        def clobbering(challenge, repository=None):
            token = original(challenge, repository)
            adapter._bearer_token = "other-repo-token"
            return token

        adapter._obtain_bearer_token = clobbering

        result = adapter._authed_request(
            "GET", "https://reg.io/v2/myapp/manifests/latest"
        )

        assert result.status_code == 200
        retry_headers = mock_request.call_args_list[2].kwargs["headers"]
        assert retry_headers["Authorization"] == "Bearer fresh-token"


class TestOciAdapterArtifactIndexAndCaseInsensitivity:
    def _adapter(self):
        return OciRegistryAdapter("reg.io", token="t")

    @staticmethod
    def _manifest_resp(content_type, body=None):
        resp = MagicMock(status_code=200, headers={"Content-Type": content_type})
        resp.json.return_value = body or {}
        return resp

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_artifact_index_is_not_image(self, mock_request):
        # image-spec v1.1: an index can represent a non-image artifact
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.index.v1+json",
            {
                "artifactType": "application/vnd.cncf.helm.config.v1+json",
                "manifests": [],
            },
        )
        assert self._adapter().is_container_image("charts/app", "1.0") is False

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_multiarch_index_without_artifact_type_is_image(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.index.v1+json",
            {"schemaVersion": 2, "manifests": [{"platform": {"os": "linux"}}]},
        )
        assert self._adapter().is_container_image("app", "latest") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_mixed_case_media_type_is_normalized(self, mock_request):
        # RFC 9110: type/subtype are case-insensitive
        mock_request.return_value = self._manifest_resp(
            "Application/vnd.OCI.Image.Manifest.v1+JSON",
            {"config": {"mediaType": "application/vnd.oci.image.config.v1+json"}},
        )
        assert self._adapter().is_container_image("app", "1.0") is True

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_mixed_case_artifact_type_still_rejected(self, mock_request):
        mock_request.return_value = self._manifest_resp(
            "application/vnd.oci.image.manifest.v1+json",
            {"artifactType": "Application/vnd.CNCF.Helm.Config.v1+json"},
        )
        assert self._adapter().is_container_image("charts/app", "1.0") is False


def _redirect(location: str):
    return MagicMock(status_code=302, headers={"Location": location})


class TestValidatedRedirects:
    """A registry may redirect, but the guard must see each destination.

    ``requests`` follows redirects itself, so without this the final host is
    never validated.
    """

    def _adapter(self):
        return OciRegistryAdapter("https://reg.io", token="t")

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_never_lets_requests_follow_on_its_own(self, mock_request):
        mock_request.return_value = MagicMock(status_code=200, headers={})

        self._adapter()._request_with_retry("GET", "https://reg.io/v2/")

        assert mock_request.call_args.kwargs["allow_redirects"] is False

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_rejects_a_redirect_to_a_non_public_address(self, mock_request):
        mock_request.return_value = _redirect("http://169.254.169.254/latest/meta-data")

        with pytest.raises(ImageRegistryAuthError, match="non-public"):
            self._adapter()._request_with_retry("GET", "https://reg.io/v2/")

        assert mock_request.call_count == 1

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_follows_a_redirect_to_a_public_address(self, mock_request):
        # Docker Hub sends blob pulls to a CDN on an unrelated host
        final = MagicMock(status_code=200, headers={})
        mock_request.side_effect = [_redirect("https://cdn.example.com/blob"), final]

        resp = self._adapter()._request_with_retry("GET", "https://reg.io/v2/blob")

        assert resp is final
        assert mock_request.call_args_list[1][0][1] == "https://cdn.example.com/blob"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_resolves_a_relative_location_against_the_current_url(self, mock_request):
        final = MagicMock(status_code=200, headers={})
        mock_request.side_effect = [_redirect("/v2/token"), final]

        self._adapter()._request_with_retry("GET", "https://reg.io/v2/")

        assert mock_request.call_args_list[1][0][1] == "https://reg.io/v2/token"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_bounds_a_redirect_chain(self, mock_request):
        mock_request.return_value = _redirect("https://reg.io/v2/again")

        with pytest.raises(ImageRegistryNetworkError, match="redirects"):
            self._adapter()._request_with_retry("GET", "https://reg.io/v2/")

        assert mock_request.call_count == _MAX_REDIRECTS + 1

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_drops_credentials_on_a_cross_origin_redirect(self, mock_request):
        """Following redirects by hand loses what requests' rebuild_auth does."""
        mock_request.side_effect = [
            _redirect("https://cdn.example.com/signed?sig=abc"),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry(
            "GET",
            "https://reg.io/v2/blob",
            headers={"Authorization": "Bearer a-token"},
            auth=("user", "pass"),
        )

        hop_kwargs = mock_request.call_args_list[1].kwargs
        assert "Authorization" not in hop_kwargs["headers"]
        assert "auth" not in hop_kwargs

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_keeps_credentials_on_a_same_origin_redirect(self, mock_request):
        mock_request.side_effect = [
            _redirect("https://reg.io/v2/token"),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry(
            "GET", "https://reg.io/v2/", headers={"Authorization": "Bearer a-token"}
        )

        hop_headers = mock_request.call_args_list[1].kwargs["headers"]
        assert hop_headers["Authorization"] == "Bearer a-token"

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_does_not_reapply_params_to_the_redirect_destination(self, mock_request):
        """A signed URL a registry redirects to carries its own query."""
        mock_request.side_effect = [
            _redirect("https://reg.io/signed?sig=abc"),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry(
            "GET", "https://reg.io/v2/_catalog", params={"n": 200}
        )

        assert "params" not in mock_request.call_args_list[1].kwargs

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_a_redirected_post_becomes_a_get_without_its_body(self, mock_request):
        """A redirected login would otherwise re-send its credentials."""
        mock_request.side_effect = [
            _redirect("https://cdn.example.com/elsewhere"),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry(
            "POST", "https://reg.io/v2/users/login", json={"password": "a-password"}
        )

        hop = mock_request.call_args_list[1]
        assert hop[0][0] == "GET"
        assert "json" not in hop.kwargs

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_a_temporary_redirect_replays_the_request(self, mock_request):
        mock_request.side_effect = [
            MagicMock(status_code=307, headers={"Location": "https://reg.io/v2/moved"}),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry("POST", "https://reg.io/v2/", json={"a": 1})

        hop = mock_request.call_args_list[1]
        assert hop[0][0] == "POST"
        assert hop.kwargs["json"] == {"a": 1}

    @patch("prowler.providers.image.lib.registry.base.requests.request")
    def test_a_301_only_rewrites_a_post(self, mock_request):
        mock_request.side_effect = [
            MagicMock(status_code=301, headers={"Location": "https://reg.io/v2/moved"}),
            MagicMock(status_code=200, headers={}),
        ]

        self._adapter()._request_with_retry("PUT", "https://reg.io/v2/")

        assert mock_request.call_args_list[1][0][0] == "PUT"
