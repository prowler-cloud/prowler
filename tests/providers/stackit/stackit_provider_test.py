"""Tests for StackIT Provider input validation."""

import json
import time
import types
from argparse import Namespace
from unittest.mock import patch
from urllib.parse import parse_qs

import jwt
import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import prowler.providers.common.provider as common_provider
import prowler.providers.stackit.stackit_provider as stackit_provider_module
from prowler.providers.common.models import Connection
from prowler.providers.stackit.exceptions.exceptions import (
    StackITAPIError,
    StackITInvalidProjectIdError,
    StackITInvalidTokenError,
    StackITNonExistentTokenError,
)
from prowler.providers.stackit.models import StackITIdentityInfo
from prowler.providers.stackit.stackit_provider import StackitProvider


class TestStackITProviderValidation:
    """Test suite for StackIT Provider input validation."""

    KEY_PATH = "/tmp/sa-key.json"
    VALID_PROJECT_ID = "12345678-1234-1234-1234-123456789abc"

    def test_validate_arguments_valid(self):
        """Test validation passes with a key path and a valid UUID."""
        StackitProvider.validate_arguments(self.VALID_PROJECT_ID, self.KEY_PATH)

    def test_validate_arguments_empty_key_path(self):
        with pytest.raises(StackITNonExistentTokenError) as exc_info:
            StackitProvider.validate_arguments(self.VALID_PROJECT_ID, "")
        assert "service account credentials are required" in str(exc_info.value)

    def test_validate_arguments_none_key_path(self):
        with pytest.raises(StackITNonExistentTokenError) as exc_info:
            StackitProvider.validate_arguments(self.VALID_PROJECT_ID, None)
        assert "service account credentials are required" in str(exc_info.value)

    def test_validate_arguments_whitespace_only_key_path(self):
        with pytest.raises(StackITNonExistentTokenError) as exc_info:
            StackitProvider.validate_arguments(self.VALID_PROJECT_ID, "   ")
        assert "service account credentials are required" in str(exc_info.value)

    def test_validate_arguments_empty_project_id(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments("", self.KEY_PATH)
        assert "project ID is required" in str(exc_info.value)

    def test_validate_arguments_none_project_id(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments(None, self.KEY_PATH)
        assert "project ID is required" in str(exc_info.value)

    def test_validate_arguments_whitespace_only_project_id(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments("   ", self.KEY_PATH)
        assert "project ID is required" in str(exc_info.value)

    def test_validate_arguments_invalid_uuid_format(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments("not-a-valid-uuid", self.KEY_PATH)
        assert "must be a valid UUID format" in str(exc_info.value)
        assert "not-a-valid-uuid" in str(exc_info.value)

    def test_validate_arguments_invalid_uuid_too_short(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments("1234-5678", self.KEY_PATH)
        assert "must be a valid UUID format" in str(exc_info.value)

    def test_validate_arguments_uuid_without_hyphens(self):
        """Python's UUID() accepts compact form."""
        StackitProvider.validate_arguments(
            "12345678123412341234123456789abc", self.KEY_PATH
        )

    def test_validate_arguments_numeric_only_project_id(self):
        with pytest.raises(StackITInvalidProjectIdError) as exc_info:
            StackitProvider.validate_arguments("123456789012", self.KEY_PATH)
        assert "must be a valid UUID format" in str(exc_info.value)

    def test_validate_arguments_uuid_with_uppercase(self):
        StackitProvider.validate_arguments(
            "12345678-1234-1234-1234-123456789ABC", self.KEY_PATH
        )

    def test_validate_arguments_uuid_with_braces(self):
        StackitProvider.validate_arguments(
            "{12345678-1234-1234-1234-123456789abc}", self.KEY_PATH
        )

    def test_validate_arguments_uuid_v4_format(self):
        StackitProvider.validate_arguments(
            "550e8400-e29b-41d4-a716-446655440000", self.KEY_PATH
        )

    def test_validate_arguments_both_invalid(self):
        """Key path is checked first."""
        with pytest.raises(StackITNonExistentTokenError):
            StackitProvider.validate_arguments("not-a-uuid", "")

    def test_validate_arguments_both_none(self):
        """Key path is checked first."""
        with pytest.raises(StackITNonExistentTokenError):
            StackitProvider.validate_arguments(None, None)

    def test_validate_arguments_accepts_inline_key_without_path(self):
        """Inline key content alone is enough; the path can be omitted."""
        StackitProvider.validate_arguments(
            self.VALID_PROJECT_ID, None, '{"keyId": "abc"}'
        )

    def test_validate_arguments_accepts_inline_key_when_path_is_empty(self):
        StackitProvider.validate_arguments(
            self.VALID_PROJECT_ID, "", '{"keyId": "abc"}'
        )

    def test_validate_arguments_rejects_when_inline_key_is_whitespace(self):
        with pytest.raises(StackITNonExistentTokenError):
            StackitProvider.validate_arguments(self.VALID_PROJECT_ID, None, "   ")


class TestStackITProviderInitialization:
    def test_init_global_provider_passes_key_path_from_cli(self, monkeypatch):
        """The service account key path and inline key content from CLI args
        are forwarded to the provider constructor; tokens are not part of
        the API anymore."""
        captured_kwargs = {}

        class FakeStackitProvider:
            def __init__(self, **kwargs):
                captured_kwargs.update(kwargs)

        fake_module = types.SimpleNamespace(StackitProvider=FakeStackitProvider)
        arguments = Namespace(
            provider="stackit",
            stackit_project_id="12345678-1234-1234-1234-123456789abc",
            stackit_service_account_key_path="/tmp/sa-key.json",
            stackit_service_account_key='{"keyId": "abc"}',
            stackit_region=None,
            scan_unused_services=False,
            config_file="config.yaml",
            mutelist_file=None,
            fixer_config="fixer_config.yaml",
        )

        monkeypatch.setattr(common_provider.Provider, "_global", None)

        with (
            patch.object(common_provider, "import_module", return_value=fake_module),
            patch.object(
                common_provider, "load_and_validate_config_file", return_value={}
            ),
        ):
            common_provider.Provider.init_global_provider(arguments)

        assert "api_token" not in captured_kwargs
        assert captured_kwargs["project_id"] == arguments.stackit_project_id
        assert (
            captured_kwargs["service_account_key_path"]
            == arguments.stackit_service_account_key_path
        )
        assert (
            captured_kwargs["service_account_key"]
            == arguments.stackit_service_account_key
        )
        assert captured_kwargs["scan_unused_services"] is False

    def test_init_global_provider_passes_scan_unused_services_true(self, monkeypatch):
        """scan_unused_services=True is forwarded to the provider constructor."""
        captured_kwargs = {}

        class FakeStackitProvider:
            def __init__(self, **kwargs):
                captured_kwargs.update(kwargs)

        fake_module = types.SimpleNamespace(StackitProvider=FakeStackitProvider)
        arguments = Namespace(
            provider="stackit",
            stackit_project_id="12345678-1234-1234-1234-123456789abc",
            stackit_service_account_key_path="/tmp/sa-key.json",
            stackit_region=None,
            scan_unused_services=True,
            config_file="config.yaml",
            mutelist_file=None,
            fixer_config="fixer_config.yaml",
        )

        monkeypatch.setattr(common_provider.Provider, "_global", None)

        with (
            patch.object(common_provider, "import_module", return_value=fake_module),
            patch.object(
                common_provider, "load_and_validate_config_file", return_value={}
            ),
        ):
            common_provider.Provider.init_global_provider(arguments)

        assert captured_kwargs["scan_unused_services"] is True


class TestStackITProviderTestConnection:
    KEY_PATH = "/tmp/sa-key.json"
    PROJECT_ID = "12345678-1234-1234-1234-123456789abc"

    @pytest.fixture
    def fake_stackit_resourcemanager(self, monkeypatch):
        class FakeConfiguration:
            def __init__(self, service_account_key_path=None, service_account_key=None):
                self.service_account_key_path = service_account_key_path
                self.service_account_key = service_account_key

        class FakeDefaultApi:
            error = None
            calls = []

            def __init__(self, config):
                self.config = config

            def get_project(self, id):
                self.__class__.calls.append(
                    (
                        self.config.service_account_key_path,
                        self.config.service_account_key,
                        id,
                    )
                )
                if self.__class__.error:
                    raise self.__class__.error
                return {"name": "Test Project"}

        # The SDK is imported at module level, so patch the names bound in the
        # provider module rather than sys.modules.
        monkeypatch.setattr(stackit_provider_module, "Configuration", FakeConfiguration)
        monkeypatch.setattr(
            stackit_provider_module, "ResourceManagerDefaultApi", FakeDefaultApi
        )
        return FakeDefaultApi

    def test_connection_success_with_key_path(self, fake_stackit_resourcemanager):
        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key_path=self.KEY_PATH,
        )

        assert connection == Connection(is_connected=True)
        assert fake_stackit_resourcemanager.calls == [
            (self.KEY_PATH, None, self.PROJECT_ID)
        ]

    def test_connection_resource_manager_403_does_not_fail_service_discovery(
        self, fake_stackit_resourcemanager
    ):
        class Http403Error(Exception):
            status = 403

        fake_stackit_resourcemanager.error = Http403Error()

        with patch.object(stackit_provider_module.logger, "warning") as warning:
            connection = StackitProvider.test_connection(
                project_id=self.PROJECT_ID,
                service_account_key_path=self.KEY_PATH,
            )

        assert connection == Connection(is_connected=True)
        warning.assert_called_once_with(
            "StackIT test_connection: Resource Manager access could not be verified "
            "(403). Service permissions will be checked during discovery."
        )

    def test_connection_resource_manager_401_still_fails(
        self, fake_stackit_resourcemanager
    ):
        class Http401Error(Exception):
            status = 401

        fake_stackit_resourcemanager.error = Http401Error()

        with pytest.raises(StackITInvalidTokenError):
            StackitProvider.test_connection(
                project_id=self.PROJECT_ID,
                service_account_key_path=self.KEY_PATH,
            )

    def test_connection_returns_error_when_raise_on_exception_is_false(
        self, fake_stackit_resourcemanager
    ):
        fake_stackit_resourcemanager.error = RuntimeError("denied")

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key_path=self.KEY_PATH,
            raise_on_exception=False,
        )

        assert isinstance(connection.error, StackITAPIError)
        assert "Failed to connect to StackIT using Resource Manager" in str(
            connection.error
        )

    def test_connection_raises_when_raise_on_exception_is_true(
        self, fake_stackit_resourcemanager
    ):
        fake_stackit_resourcemanager.error = RuntimeError("denied")

        with pytest.raises(StackITAPIError):
            StackitProvider.test_connection(
                project_id=self.PROJECT_ID,
                service_account_key_path=self.KEY_PATH,
                raise_on_exception=True,
            )


class TestStackITProviderGetProjectName:
    @pytest.fixture
    def fake_resourcemanager(self, monkeypatch):
        class FakeConfiguration:
            def __init__(self, service_account_key_path=None, service_account_key=None):
                self.service_account_key_path = service_account_key_path
                self.service_account_key = service_account_key

        class FakeDefaultApi:
            error = None

            def __init__(self, config):
                pass

            def get_project(self, id):
                if self.__class__.error:
                    raise self.__class__.error
                return {"name": "My Project"}

        # The SDK is imported at module level, so patch the names bound in the
        # provider module rather than sys.modules.
        monkeypatch.setattr(stackit_provider_module, "Configuration", FakeConfiguration)
        monkeypatch.setattr(
            stackit_provider_module, "ResourceManagerDefaultApi", FakeDefaultApi
        )
        return FakeDefaultApi

    def _make_provider(self):
        provider = object.__new__(StackitProvider)
        provider._service_account_key_path = "/tmp/sa-key.json"
        provider._service_account_key = None
        provider._project_id = "12345678-1234-1234-1234-123456789abc"
        return provider

    def test_get_project_name_403_returns_empty_string_and_does_not_abort(
        self, fake_resourcemanager
    ):
        """The Resource Manager lookup is cosmetic; a 403 there must NOT
        abort the scan because the service account can legitimately hold
        IaaS roles on the project without holding Resource Manager roles.
        """

        class Http403Error(Exception):
            status = 403

        fake_resourcemanager.error = Http403Error()
        provider = self._make_provider()

        # Must not raise; returns an empty project name so the scan can
        # continue and the IaaS service can decide whether *its* endpoints
        # are forbidden too.
        assert provider._get_project_name() == ""

    def test_get_project_name_401_raises_invalid_token_error(
        self, fake_resourcemanager
    ):
        class Http401Error(Exception):
            status = 401

        fake_resourcemanager.error = Http401Error()
        provider = self._make_provider()

        with pytest.raises(StackITInvalidTokenError):
            provider._get_project_name()

    def test_get_project_name_other_error_returns_empty_string(
        self, fake_resourcemanager
    ):
        fake_resourcemanager.error = RuntimeError("network error")
        provider = self._make_provider()

        result = provider._get_project_name()

        assert result == ""


class Test_StackitProvider_Handle_API_Error:
    """Direct coverage for ``StackitProvider.handle_api_error`` so 401 and 403
    are treated as credential failures by every service call site, not just
    ``_get_project_name``.
    """

    def _http(self, status_code: int) -> Exception:
        err = Exception(f"http {status_code}")
        err.status = status_code
        return err

    def test_401_raises_invalid_token_error(self):
        with pytest.raises(StackITInvalidTokenError):
            StackitProvider.handle_api_error(self._http(401))

    def test_403_raises_invalid_token_error(self):
        with pytest.raises(StackITInvalidTokenError):
            StackitProvider.handle_api_error(self._http(403))

    def test_other_http_status_is_reraised_unchanged(self):
        original = self._http(500)
        with pytest.raises(Exception) as excinfo:
            StackitProvider.handle_api_error(original)
        assert excinfo.value is original

    def test_exception_without_status_is_reraised_unchanged(self):
        original = RuntimeError("network error")
        with pytest.raises(RuntimeError) as excinfo:
            StackitProvider.handle_api_error(original)
        assert excinfo.value is original


class TestGenerateRegionalClients:
    """Tests for StackitProvider.generate_regional_clients."""

    def _make_provider(self):
        provider = object.__new__(StackitProvider)
        provider._service_account_key_path = "/tmp/sa-key.json"
        provider._service_account_key = None
        provider._audited_regions = None
        return provider

    def _fake_classes(self):
        class FakeConfig:
            pass

        class FakeIaasClient:
            def __init__(self, config):
                pass

        class FakeObjStorageClient:
            def __init__(self, config):
                pass

        return FakeConfig, FakeIaasClient, FakeObjStorageClient

    def test_objectstorage_service_uses_objectstorage_api_class(self, monkeypatch):
        FakeConfig, FakeIaasClient, FakeObjStorageClient = self._fake_classes()

        monkeypatch.setattr(
            StackitProvider,
            "_SERVICE_API_CLASS",
            {"iaas": FakeIaasClient, "objectstorage": FakeObjStorageClient},
        )
        provider = self._make_provider()
        monkeypatch.setattr(
            provider, "get_available_service_regions", lambda _s, _r: ["eu01"]
        )
        with patch.object(
            StackitProvider, "_build_sdk_configuration", return_value=FakeConfig()
        ):
            clients = provider.generate_regional_clients("objectstorage")

        assert "eu01" in clients
        assert isinstance(clients["eu01"], FakeObjStorageClient)

    def test_iaas_service_uses_iaas_api_class(self, monkeypatch):
        FakeConfig, FakeIaasClient, FakeObjStorageClient = self._fake_classes()

        monkeypatch.setattr(
            StackitProvider,
            "_SERVICE_API_CLASS",
            {"iaas": FakeIaasClient, "objectstorage": FakeObjStorageClient},
        )
        provider = self._make_provider()
        monkeypatch.setattr(
            provider, "get_available_service_regions", lambda _s, _r: ["eu01"]
        )
        with patch.object(
            StackitProvider, "_build_sdk_configuration", return_value=FakeConfig()
        ):
            clients = provider.generate_regional_clients("iaas")

        assert "eu01" in clients
        assert isinstance(clients["eu01"], FakeIaasClient)


class TestStackITProviderInlineKey:
    """Exercise the inline key against the real SDK, faking only HTTP."""

    PROJECT_ID = "12345678-1234-1234-1234-123456789abc"
    INLINE_ISSUER = "inline@sa.stackit.cloud"
    SECRET = "super-secret-material"

    @pytest.fixture(scope="class")
    def private_key(self):
        return (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            .private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            .decode()
        )

    @pytest.fixture
    def stackit_http(self, monkeypatch):
        """Fake the token endpoint and Resource Manager at the HTTP layer."""
        for variable in (
            "STACKIT_SERVICE_ACCOUNT_KEY",
            "STACKIT_SERVICE_ACCOUNT_KEY_PATH",
            "STACKIT_SERVICE_ACCOUNT_TOKEN",
            "STACKIT_PRIVATE_KEY_PATH",
            "STACKIT_CREDENTIALS_PATH",
            "STACKIT_TOKEN_BASEURL",
        ):
            monkeypatch.delenv(variable, raising=False)

        access_token = jwt.encode({"exp": int(time.time()) + 3600}, "x" * 32)
        recorded = types.SimpleNamespace(
            access_token=access_token, issuers=[], authorizations=[]
        )

        def send(_session, request, **_kwargs):
            response = requests.Response()
            response.request = request
            response.url = request.url
            response.headers["Content-Type"] = "application/json"
            response.status_code = 200
            if request.url.endswith("/token"):
                assertion = parse_qs(request.body)["assertion"][0]
                claims = jwt.decode(assertion, options={"verify_signature": False})
                recorded.issuers.append(claims["iss"])
                body = {"access_token": access_token, "refresh_token": access_token}
            else:
                authorization = request.headers.get("Authorization")
                recorded.authorizations.append(authorization)
                if authorization == f"Bearer {access_token}":
                    timestamp = "2026-01-01T00:00:00Z"
                    body = {
                        "projectId": self.PROJECT_ID,
                        "containerId": "my-project",
                        "name": "My Project",
                        "lifecycleState": "ACTIVE",
                        "creationTime": timestamp,
                        "updateTime": timestamp,
                        "parent": {
                            "id": self.PROJECT_ID,
                            "containerId": "my-org",
                            "type": "ORGANIZATION",
                        },
                    }
                else:
                    response.status_code = 401
                    body = {"message": "unauthorized"}
            response._content = json.dumps(body).encode()
            return response

        monkeypatch.setattr(requests.Session, "send", send)
        return recorded

    def _key_content(self, private_key, issuer=INLINE_ISSUER):
        credentials = {
            "kid": "key-id",
            "iss": issuer,
            "sub": "subject",
            "aud": "https://stackit-service-account-prod.example",
        }
        if private_key:
            credentials["privateKey"] = private_key
        return json.dumps(
            {
                "id": "key-id",
                "publicKey": "public-key",
                "createdAt": "2026-01-01T00:00:00.000+00:00",
                "keyType": "USER_MANAGED",
                "keyOrigin": "GENERATED",
                "keyAlgorithm": "RSA_2048",
                "active": True,
                "credentials": credentials,
            }
        )

    def _make_provider(self, key_content):
        provider = object.__new__(StackitProvider)
        provider._service_account_key_path = None
        provider._service_account_key = key_content
        provider._project_id = self.PROJECT_ID
        return provider

    def test_inline_key_authenticates_requests(self, stackit_http, private_key):
        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key=self._key_content(private_key),
        )

        assert connection == Connection(is_connected=True)
        assert stackit_http.issuers == [self.INLINE_ISSUER]
        assert stackit_http.authorizations == [f"Bearer {stackit_http.access_token}"]

    def test_inline_key_fetches_project_name(self, stackit_http, private_key):
        provider = self._make_provider(self._key_content(private_key))

        assert provider._get_project_name() == "My Project"

    def test_inline_key_overrides_key_path(
        self, stackit_http, private_key, monkeypatch, tmp_path
    ):
        """The SDK reads the key path variable itself, so it must not win."""
        key_file = tmp_path / "sa-key.json"
        key_file.write_text(self._key_content(private_key, "path@sa.stackit.cloud"))
        monkeypatch.setenv("STACKIT_SERVICE_ACCOUNT_KEY_PATH", str(key_file))

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key_path=str(key_file),
            service_account_key=self._key_content(private_key),
        )

        assert connection == Connection(is_connected=True)
        assert stackit_http.issuers == [self.INLINE_ISSUER]

    def test_blank_inline_key_falls_back_to_key_path(
        self, stackit_http, private_key, tmp_path
    ):
        key_file = tmp_path / "sa-key.json"
        key_file.write_text(self._key_content(private_key, "path@sa.stackit.cloud"))

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key_path=str(key_file),
            service_account_key=" \n",
        )

        assert connection == Connection(is_connected=True)
        assert stackit_http.issuers == ["path@sa.stackit.cloud"]

    @pytest.mark.parametrize(
        "key_content, expected",
        [
            (" \n", "Service Account Key: /path/sa-key.json"),
            ("key content", "Service Account Key: ***REDACTED*** (inline)"),
        ],
    )
    def test_print_credentials_shows_the_key_in_use(
        self, capsys, key_content, expected
    ):
        provider = self._make_provider(key_content)
        provider._service_account_key_path = "/path/sa-key.json"
        provider._identity = StackITIdentityInfo(
            project_id=self.PROJECT_ID, project_name="My Project"
        )

        provider.print_credentials()

        output = capsys.readouterr().out
        assert expected in output
        assert "key content" not in output

    def test_inline_key_ignores_missing_key_path_file(
        self, stackit_http, private_key, monkeypatch, tmp_path
    ):
        monkeypatch.setenv(
            "STACKIT_SERVICE_ACCOUNT_KEY_PATH", str(tmp_path / "missing.json")
        )

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key=self._key_content(private_key),
        )

        assert connection == Connection(is_connected=True)

    @pytest.mark.parametrize(
        "variable",
        ["STACKIT_PRIVATE_KEY_PATH", "STACKIT_CREDENTIALS_PATH"],
    )
    def test_inline_key_ignores_other_credential_variables(
        self, stackit_http, private_key, monkeypatch, tmp_path, variable
    ):
        monkeypatch.setenv(variable, str(tmp_path / "missing"))

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key=self._key_content(private_key),
        )

        assert connection == Connection(is_connected=True)
        assert stackit_http.issuers == [self.INLINE_ISSUER]

    def test_inline_key_ignores_default_credentials_file(
        self, stackit_http, private_key, monkeypatch, tmp_path
    ):
        credentials_file = tmp_path / ".stackit" / "credentials.json"
        credentials_file.parent.mkdir()
        credentials_file.write_text("not json")
        monkeypatch.setenv("HOME", str(tmp_path))

        connection = StackitProvider.test_connection(
            project_id=self.PROJECT_ID,
            service_account_key=self._key_content(private_key),
        )

        assert connection == Connection(is_connected=True)

    @pytest.mark.parametrize("unusable", ["not_pem", "encrypted", "not_rsa"])
    def test_unusable_private_key_fails_without_leaking_it(
        self, stackit_http, unusable, caplog
    ):
        def to_pem(key, encryption):
            return key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                encryption,
            ).decode()

        if unusable == "not_pem":
            private_key = self.SECRET
        elif unusable == "encrypted":
            private_key = to_pem(
                rsa.generate_private_key(public_exponent=65537, key_size=2048),
                serialization.BestAvailableEncryption(b"password"),
            )
        else:
            private_key = to_pem(
                ec.generate_private_key(ec.SECP256R1()), serialization.NoEncryption()
            )
        key_content = self._key_content(private_key)

        with pytest.raises(StackITInvalidTokenError) as connection_error:
            StackitProvider.test_connection(
                project_id=self.PROJECT_ID, service_account_key=key_content
            )
        with pytest.raises(StackITInvalidTokenError):
            self._make_provider(key_content)._get_project_name()

        assert private_key not in str(connection_error.value)
        assert private_key not in caplog.text
        assert connection_error.value.__suppress_context__
        assert stackit_http.issuers == []

    def test_unusable_private_key_stops_the_cli(
        self, stackit_http, monkeypatch, tmp_path
    ):
        """The scan must not finish with exit code 0 and no findings."""
        from prowler.__main__ import prowler

        monkeypatch.setenv(
            "STACKIT_SERVICE_ACCOUNT_KEY", self._key_content(self.SECRET)
        )
        monkeypatch.setenv("STACKIT_PROJECT_ID", self.PROJECT_ID)
        monkeypatch.setattr(
            "sys.argv", ["prowler", "stackit", "--no-banner", "-o", str(tmp_path)]
        )

        with pytest.raises(SystemExit) as exit_error:
            prowler()

        assert exit_error.value.code == 1

    @pytest.mark.parametrize(
        "malformed",
        ["not_json", "missing_fields", "missing_private_key"],
    )
    def test_malformed_inline_key_fails_without_leaking_it(
        self, stackit_http, malformed, caplog
    ):
        key_content = {
            "not_json": self.SECRET,
            "missing_fields": json.dumps({"privateKey": self.SECRET}),
            "missing_private_key": self._key_content(None, issuer=self.SECRET),
        }[malformed]

        with pytest.raises(StackITInvalidTokenError) as connection_error:
            StackitProvider.test_connection(
                project_id=self.PROJECT_ID, service_account_key=key_content
            )
        with pytest.raises(StackITInvalidTokenError):
            self._make_provider(key_content)._get_project_name()

        assert self.SECRET not in str(connection_error.value)
        assert self.SECRET not in caplog.text
        # The parsing error quotes the key, so it must not reach tracebacks.
        assert connection_error.value.__cause__ is None
        assert connection_error.value.__suppress_context__
        assert stackit_http.issuers == []
