import json

import pytest
from api.v1.serializer_utils.integrations import (
    JiraCredentialSerializer,
    S3ConfigSerializer,
)
from api.v1.serializer_utils.processors import ProcessorConfigField
from api.v1.serializer_utils.providers import ProviderSecretField
from api.v1.serializers import (
    KUBERNETES_KUBECONFIG_INVALID_ERROR,
    KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
    GoogleWorkspaceProviderSecret,
    ImageProviderSecret,
    IntegrationSerializer,
    IntegrationUpdateSerializer,
    KubernetesProviderSecret,
    OracleCloudProviderSecret,
)
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIRequestFactory

# YAML that makes yaml.safe_load raise something other than yaml.YAMLError, and a
# part of it that must not be in the error
UNPARSEABLE_YAML_VALUES = pytest.mark.parametrize(
    "content, leaked_value",
    [
        pytest.param("a: 2020-99-99", "2020-99-99", id="date-that-does-not-exist"),
        pytest.param("a: !!int x", "!!int", id="int-tag-that-does-not-match"),
        pytest.param("[" * 5000, "[[", id="too-many-nested-lists"),
        pytest.param("a: !!bool x", "!!bool", id="bool-tag-that-does-not-match"),
        pytest.param(
            "a: !!timestamp x", "!!timestamp", id="timestamp-tag-that-does-not-match"
        ),
        pytest.param("a: !!int ''", "!!int", id="int-tag-without-value"),
        pytest.param("a: 1" + ":59" * 400 + ".5", ":59", id="base-60-number-too-large"),
        pytest.param(
            "a: !!timestamp {=: 1}", "!!timestamp", id="timestamp-tag-on-a-mapping"
        ),
    ],
)


class TestS3ConfigSerializer:
    """Test cases for S3ConfigSerializer validation."""

    def test_validate_output_directory_valid_paths(self):
        """Test that valid output directory paths are accepted."""
        serializer = S3ConfigSerializer()

        # Test normal paths
        assert serializer.validate_output_directory("test") == "test"
        assert serializer.validate_output_directory("test/folder") == "test/folder"
        assert serializer.validate_output_directory("my-folder_123") == "my-folder_123"

        # Test paths with leading slashes (should be normalized)
        assert serializer.validate_output_directory("/test") == "test"
        assert serializer.validate_output_directory("/test/folder") == "test/folder"

        # Test paths with excessive slashes (should be normalized)
        assert serializer.validate_output_directory("///test") == "test"
        assert serializer.validate_output_directory("///////test") == "test"
        assert serializer.validate_output_directory("test//folder") == "test/folder"
        assert serializer.validate_output_directory("test///folder") == "test/folder"

    def test_validate_output_directory_empty_values(self):
        """Test that empty values raise validation errors."""
        serializer = S3ConfigSerializer()

        with pytest.raises(
            ValidationError, match="Output directory cannot be empty or just"
        ):
            serializer.validate_output_directory(".")

        with pytest.raises(
            ValidationError, match="Output directory cannot be empty or just"
        ):
            serializer.validate_output_directory("/")

    def test_validate_output_directory_invalid_characters(self):
        """Test that invalid characters are rejected."""
        serializer = S3ConfigSerializer()

        invalid_chars = ["<", ">", ":", '"', "|", "?", "*"]

        for char in invalid_chars:
            with pytest.raises(
                ValidationError, match="Output directory contains invalid characters"
            ):
                serializer.validate_output_directory(f"test{char}folder")

    def test_validate_output_directory_too_long(self):
        """Test that paths that are too long are rejected."""
        serializer = S3ConfigSerializer()

        # Create a path longer than 900 characters
        long_path = "a" * 901

        with pytest.raises(ValidationError, match="Output directory path is too long"):
            serializer.validate_output_directory(long_path)

    def test_validate_output_directory_edge_cases(self):
        """Test edge cases for output directory validation."""
        serializer = S3ConfigSerializer()

        # Test path at the limit (900 characters)
        path_at_limit = "a" * 900
        assert serializer.validate_output_directory(path_at_limit) == path_at_limit

        # Test complex normalization
        assert serializer.validate_output_directory("//test/../folder//") == "folder"
        assert serializer.validate_output_directory("/test/./folder/") == "test/folder"

    def test_s3_config_serializer_full_validation(self):
        """Test the full S3ConfigSerializer with valid data."""
        data = {
            "bucket_name": "my-test-bucket",
            "output_directory": "///////test",  # This should be normalized
        }

        serializer = S3ConfigSerializer(data=data)
        assert serializer.is_valid()

        validated_data = serializer.validated_data
        assert validated_data["bucket_name"] == "my-test-bucket"
        assert validated_data["output_directory"] == "test"  # Normalized

    def test_s3_config_serializer_invalid_data(self):
        """Test the full S3ConfigSerializer with invalid data."""
        data = {
            "bucket_name": "my-test-bucket",
            "output_directory": "test<invalid",  # Contains invalid character
        }

        serializer = S3ConfigSerializer(data=data)
        assert not serializer.is_valid()
        assert "output_directory" in serializer.errors


class TestJiraCredentialSerializer:
    @pytest.mark.parametrize(
        "domain",
        (
            "a",
            "prowler",
            "prowler-domain",
            "A1-b2-C3",
            "a" * 63,
        ),
    )
    def test_valid_site_name(self, domain):
        serializer = JiraCredentialSerializer(
            data={
                "user_mail": "testing@prowler.com",
                "api_token": "fake-api-token",
                "domain": domain,
            }
        )

        assert serializer.is_valid(), serializer.errors

    @pytest.mark.parametrize(
        "domain",
        (
            "169.254.169.254#",
            "internal/service",
            "internal?target",
            "internal\\target",
            "internal:8000",
            "user@internal",
            "example.atlassian.net",
            "-prowler",
            "prowler-",
            "a" * 64,
            " prowler",
            "prowler ",
            "prowler\n",
        ),
    )
    def test_invalid_site_name(self, domain):
        serializer = JiraCredentialSerializer(
            data={
                "user_mail": "testing@prowler.com",
                "api_token": "fake-api-token",
                "domain": domain,
            }
        )

        assert not serializer.is_valid()
        assert "domain" in serializer.errors


class TestImageProviderSecret:
    """Test cases for ImageProviderSecret validation."""

    def test_valid_no_credentials(self):
        serializer = ImageProviderSecret(data={})
        assert serializer.is_valid()

    def test_valid_token_only(self):
        serializer = ImageProviderSecret(data={"registry_token": "tok"})
        assert serializer.is_valid()

    def test_valid_username_and_password(self):
        serializer = ImageProviderSecret(
            data={"registry_username": "user", "registry_password": "pass"}
        )
        assert serializer.is_valid()

    def test_valid_token_with_username_only(self):
        serializer = ImageProviderSecret(
            data={"registry_token": "tok", "registry_username": "user"}
        )
        assert serializer.is_valid()

    def test_invalid_username_without_password(self):
        serializer = ImageProviderSecret(data={"registry_username": "user"})
        assert not serializer.is_valid()
        assert "non_field_errors" in serializer.errors

    def test_invalid_password_without_username(self):
        serializer = ImageProviderSecret(data={"registry_password": "pass"})
        assert not serializer.is_valid()
        assert "non_field_errors" in serializer.errors


class TestOracleCloudProviderSecret:
    def valid_secret(self, **overrides):
        secret = {
            "user": "ocid1.user.oc1..aaaaaaaexample",
            "fingerprint": "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
            "key_content": "fake-base64-key-content",
            "tenancy": "ocid1.tenancy.oc1..aaaaaaaexample",
        }
        secret.update(overrides)
        return secret

    def test_accepts_regionless_secret(self):
        serializer = OracleCloudProviderSecret(data=self.valid_secret())

        assert serializer.is_valid(), serializer.errors
        assert "region" not in serializer.validated_data

    def test_keeps_region_as_home_region(self):
        serializer = OracleCloudProviderSecret(
            data=self.valid_secret(region=" me-abudhabi-1 ")
        )

        assert serializer.is_valid(), serializer.errors
        assert serializer.validated_data["region"] == "me-abudhabi-1"

    def test_rejects_unknown_region(self):
        serializer = OracleCloudProviderSecret(
            data=self.valid_secret(region="mars-north-1")
        )

        assert not serializer.is_valid()
        assert "region" in serializer.errors

    @pytest.mark.parametrize("legacy_value", [None, "", {"name": "us-ashburn-1"}])
    def test_drops_blank_or_non_string_region(self, legacy_value):
        serializer = OracleCloudProviderSecret(
            data=self.valid_secret(region=legacy_value)
        )

        assert serializer.is_valid(), serializer.errors
        assert "region" not in serializer.validated_data


class TestGoogleWorkspaceProviderSecret:
    def secret(self, **key_overrides):
        key = {
            "type": "service_account",
            "client_email": "prowler@project.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
        key.update(key_overrides)
        return {
            "credentials_content": json.dumps(key),
            "delegated_user": "admin@example.com",
        }

    def test_accepts_a_service_account_key_with_google_token_uri(self):
        serializer = GoogleWorkspaceProviderSecret(data=self.secret())

        assert serializer.is_valid(), serializer.errors

    @pytest.mark.parametrize(
        "key_overrides",
        [
            {"token_uri": "http://169.254.169.254/latest/meta-data/"},
            {"token_uri": "https://attacker.example.com/token"},
            {"token_uri": None},
            {"type": "external_account"},
        ],
        ids=["metadata", "external_host", "missing", "external_account"],
    )
    def test_rejects_an_unsafe_service_account_key(self, key_overrides):
        serializer = GoogleWorkspaceProviderSecret(data=self.secret(**key_overrides))

        assert not serializer.is_valid()
        assert "credentials_content" in serializer.errors

    def test_rejects_content_that_is_not_json(self):
        serializer = GoogleWorkspaceProviderSecret(
            data={"credentials_content": "{ nope", "delegated_user": "a@example.com"}
        )

        assert not serializer.is_valid()
        assert "credentials_content" in serializer.errors

    def test_rejects_fields_the_provider_would_read_as_arguments(self):
        serializer = GoogleWorkspaceProviderSecret(
            data={**self.secret(), "credentials_file": "/dev/zero"}
        )

        assert not serializer.is_valid()
        assert "credentials_file" in str(serializer.errors)


class TestProviderSecretFieldSchema:
    def test_oraclecloud_schema_region_is_not_deprecated(self):
        schema = ProviderSecretField._spectacular_annotation["field"]
        oraclecloud_schema = next(
            credential_schema
            for credential_schema in schema["oneOf"]
            if credential_schema["title"]
            == "Oracle Cloud Infrastructure (OCI) API Key Credentials"
        )

        assert "deprecated" not in oraclecloud_schema["properties"]["region"]


class TestKubernetesProviderSecret:
    def test_valid_static_kubeconfig_is_accepted(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
users:
  - name: test-user
    user:
      token: test-token
contexts:
  - name: test-context
    context:
      cluster: test-cluster
      user: test-user
current-context: test-context
"""

        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert serializer.is_valid()

    def test_kubeconfig_with_exec_authentication_is_rejected(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
users:
  - name: test-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: kubectl
contexts:
  - name: test-context
    context:
      cluster: test-cluster
      user: test-user
current-context: test-context
"""

        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert not serializer.is_valid()
        assert "kubeconfig_content" in serializer.errors

    def test_kubeconfig_with_auth_provider_cmd_path_is_rejected(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
users:
  - name: test-user
    user:
      auth-provider:
        name: gcp
        config:
          cmd-path: /bin/sh
contexts:
  - name: test-context
    context:
      cluster: test-cluster
      user: test-user
current-context: test-context
"""

        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert not serializer.is_valid()
        assert "kubeconfig_content" in serializer.errors

    @staticmethod
    def _kubeconfig(user_extra="", cluster_extra=""):
        return f"""
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
{cluster_extra}
users:
  - name: test-user
    user:
      token: test-token
{user_extra}
contexts:
  - name: test-context
    context:
      cluster: test-cluster
      user: test-user
current-context: test-context
"""

    @staticmethod
    def _assert_rejected_without_echo(
        kubeconfig_content, leaked_value, expected_message
    ):
        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert serializer.is_valid() is False
        assert serializer.errors["kubeconfig_content"] == [expected_message]
        assert leaked_value not in str(serializer.errors)

    def test_inline_token_with_certificate_authority_data_is_accepted(self):
        kubeconfig_content = self._kubeconfig(
            cluster_extra="      certificate-authority-data: dGVzdA=="
        )

        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert serializer.is_valid()

    def test_kubeconfig_with_token_file_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(user_extra="      tokenFile: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_client_certificate_file_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(user_extra="      client-certificate: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_client_key_file_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(user_extra="      client-key: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_certificate_authority_file_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(cluster_extra="      certificate-authority: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_cluster_proxy_url_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(cluster_extra="      proxy-url: http://proxy.evil.test"),
            "proxy.evil.test",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    @pytest.mark.parametrize("provider_name", ["gcp", "oidc", "azure"])
    def test_kubeconfig_with_any_auth_provider_is_rejected(self, provider_name):
        self._assert_rejected_without_echo(
            self._kubeconfig(
                user_extra=(
                    "      auth-provider:\n"
                    f"        name: {provider_name}\n"
                    "        config:\n"
                    "          idp-issuer-url: https://idp.evil.test"
                )
            ),
            "idp.evil.test",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_unknown_user_key_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(user_extra="      bogus: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_unknown_cluster_key_is_rejected(self):
        self._assert_rejected_without_echo(
            self._kubeconfig(cluster_extra="      bogus: /etc/passwd"),
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_allowlisted_cluster_keys_is_accepted(self):
        serializer = KubernetesProviderSecret(
            data={
                "kubeconfig_content": self._kubeconfig(
                    cluster_extra=(
                        "      certificate-authority-data: dGVzdA==\n"
                        "      insecure-skip-tls-verify: false\n"
                        "      tls-server-name: kubernetes.example.test\n"
                        "      disable-compression: true\n"
                        "      extensions: []"
                    )
                )
            }
        )

        assert serializer.is_valid(), serializer.errors

    def test_kubeconfig_with_non_list_clusters_is_rejected(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  name: /etc/passwd
"""
        self._assert_rejected_without_echo(
            kubeconfig_content, "/etc/passwd", KUBERNETES_KUBECONFIG_INVALID_ERROR
        )

    def test_kubeconfig_with_non_dict_cluster_entry_is_rejected(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  - /etc/passwd
"""
        self._assert_rejected_without_echo(
            kubeconfig_content, "/etc/passwd", KUBERNETES_KUBECONFIG_INVALID_ERROR
        )

    def test_kubeconfig_with_non_dict_cluster_value_is_rejected(self):
        kubeconfig_content = """
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster: /etc/passwd
"""
        self._assert_rejected_without_echo(
            kubeconfig_content, "/etc/passwd", KUBERNETES_KUBECONFIG_INVALID_ERROR
        )

    @pytest.mark.parametrize(
        "user_extra",
        [
            "      token: test-token",
            "      username: test-user\n      password: test-password",
            "      client-certificate-data: dGVzdA==\n      client-key-data: dGVzdA==",
            "      token: test-token\n      as: other-user",
            "      token: test-token\n      as-uid: 1234",
            "      token: test-token\n      as-groups:\n        - group-a",
            "      token: test-token\n      as-user-extra:\n        scopes:\n          - read",
        ],
        ids=[
            "token",
            "username-password",
            "client-cert-data",
            "as",
            "as-uid",
            "as-groups",
            "as-user-extra",
        ],
    )
    def test_kubeconfig_with_allowlisted_user_keys_is_accepted(self, user_extra):
        kubeconfig_content = f"""
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
      certificate-authority-data: dGVzdA==
users:
  - name: test-user
    user:
{user_extra}
contexts:
  - name: test-context
    context:
      cluster: test-cluster
      user: test-user
current-context: test-context
"""

        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": kubeconfig_content}
        )

        assert serializer.is_valid()

    @pytest.mark.parametrize(
        "kubeconfig_content",
        [
            """
apiVersion: v1
kind: Config
clusters:
  - name: test-cluster
    cluster:
      server: https://kubernetes.example.test
users:
  - name: good-user
    user:
      token: test-token
  - name: bad-user
    user:
      tokenFile: /etc/passwd
""",
            """
apiVersion: v1
kind: Config
clusters:
  - name: good-cluster
    cluster:
      server: https://kubernetes.example.test
  - name: bad-cluster
    cluster:
      server: https://kubernetes.example.test
      certificate-authority: /etc/passwd
users:
  - name: test-user
    user:
      token: test-token
""",
        ],
        ids=["second-user", "second-cluster"],
    )
    def test_kubeconfig_with_bad_second_entry_is_rejected(self, kubeconfig_content):
        self._assert_rejected_without_echo(
            kubeconfig_content,
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_kubeconfig_with_indented_document_is_rejected(self):
        kubeconfig_content = (
            "  wrapper:\n"
            "  users:\n"
            "  - name: u\n"
            "    user:\n"
            "      tokenFile: /etc/passwd\n"
            "  clusters:\n"
            "  - name: c\n"
            "    cluster:\n"
            "      server: https://example.test\n"
        )

        self._assert_rejected_without_echo(
            kubeconfig_content,
            "/etc/passwd",
            KUBERNETES_KUBECONFIG_NON_INLINE_CREDENTIALS_ERROR,
        )

    def test_malformed_kubeconfig_is_rejected(self):
        serializer = KubernetesProviderSecret(
            data={"kubeconfig_content": "apiVersion: ["}
        )

        assert not serializer.is_valid()
        assert "kubeconfig_content" in serializer.errors

    @UNPARSEABLE_YAML_VALUES
    def test_kubeconfig_with_unparseable_yaml_value_is_rejected(
        self, content, leaked_value
    ):
        self._assert_rejected_without_echo(
            content, leaked_value, KUBERNETES_KUBECONFIG_INVALID_ERROR
        )

    def test_non_mapping_kubeconfig_is_rejected(self):
        serializer = KubernetesProviderSecret(data={"kubeconfig_content": "[]"})

        assert not serializer.is_valid()
        assert "kubeconfig_content" in serializer.errors


class TestProcessorConfigField:
    @UNPARSEABLE_YAML_VALUES
    def test_unparseable_yaml_value_is_rejected(self, content, leaked_value):
        with pytest.raises(ValidationError) as exc_info:
            ProcessorConfigField().run_validation(content)

        assert exc_info.value.detail == ["Invalid YAML format"]
        assert leaked_value not in str(exc_info.value.detail)

    def test_malformed_yaml_is_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            ProcessorConfigField().run_validation("Mutelist: [")

        assert exc_info.value.detail == ["Invalid YAML format"]

    def test_valid_yaml_is_accepted(self):
        content = "Mutelist:\n  Accounts:\n    '*':\n      Checks: {}\n"

        assert ProcessorConfigField().run_validation(content) == {
            "Mutelist": {"Accounts": {"*": {"Checks": {}}}}
        }


@pytest.mark.django_db
class TestIntegrationSerializerJiraDomain:
    """The serialized Jira `domain` must not reach the model instance."""

    @pytest.mark.parametrize(
        "serializer_class", [IntegrationSerializer, IntegrationUpdateSerializer]
    )
    def test_to_representation_does_not_mutate_configuration(
        self, serializer_class, jira_integration_fixture
    ):
        # `IntegrationUpdateSerializer` exposes a `HyperlinkedIdentityField`
        context = {"request": APIRequestFactory().get("/")}
        representation = serializer_class(
            jira_integration_fixture, context=context
        ).data

        assert representation["configuration"]["domain"] == "test"
        assert jira_integration_fixture.configuration == {
            "projects": {"TEST": "Test project"}
        }
