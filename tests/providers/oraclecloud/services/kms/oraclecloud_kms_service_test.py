from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from tests.providers.oraclecloud.oci_fixtures import set_mocked_oraclecloud_provider


class TestKmsService:
    def test_service(self):
        """Test that kms service can be instantiated and mocked"""
        oraclecloud_provider = set_mocked_oraclecloud_provider()

        # Mock the entire service initialization
        with patch(
            "prowler.providers.oraclecloud.services.kms.kms_service.Kms.__init__",
            return_value=None,
        ):
            from prowler.providers.oraclecloud.services.kms.kms_service import Kms

            kms_client = Kms(oraclecloud_provider)

            # Manually set required attributes since __init__ was mocked
            kms_client.service = "kms"
            kms_client.provider = oraclecloud_provider
            kms_client.audited_compartments = {}
            kms_client.regional_clients = {}

            # Verify service name
            assert kms_client.service == "kms"
            assert kms_client.provider == oraclecloud_provider

    def test_list_keys_in_other_compartments_than_the_vault(self):
        """Keys are found when their compartment is not the one of the vault."""
        provider = set_mocked_oraclecloud_provider()
        provider.compartments = [
            SimpleNamespace(id=name) for name in ("security", "denied", "app")
        ]
        version_created = datetime(2026, 1, 1, tzinfo=timezone.utc)
        compartment_keys = {
            "security": ["key-unreadable", "key-security"],
            "app": ["key-app"],
        }

        def list_keys(compartment_id):
            if compartment_id not in compartment_keys:
                raise Exception("NotAuthorizedOrNotFound")
            return [
                SimpleNamespace(
                    id=key_id,
                    compartment_id=compartment_id,
                    lifecycle_state="ENABLED",
                )
                for key_id in compartment_keys[compartment_id]
            ]

        def get_key(key_id, **_):
            if key_id == "key-unreadable":
                raise Exception("TooManyRequests")
            return SimpleNamespace(
                data=SimpleNamespace(
                    id=key_id,
                    display_name=key_id,
                    lifecycle_state="ENABLED",
                    current_key_version=f"{key_id}-version",
                    is_auto_rotation_enabled=True,
                    auto_key_rotation_details=None,
                )
            )

        def get_key_version(key_id, **_):
            if key_id == "key-app":
                raise Exception("TooManyRequests")
            return SimpleNamespace(data=SimpleNamespace(time_created=version_created))

        vault_client = MagicMock()
        vault_client.list_vaults.side_effect = lambda compartment_id: (
            [SimpleNamespace(lifecycle_state="ACTIVE", management_endpoint="endpoint")]
            if compartment_id == "security"
            else []
        )
        management_client = MagicMock()
        management_client.list_keys.side_effect = list_keys
        management_client.get_key.side_effect = get_key
        management_client.get_key_version.side_effect = get_key_version

        with (
            patch("oci.key_management.KmsVaultClient", return_value=vault_client),
            patch(
                "oci.key_management.KmsManagementClient",
                return_value=management_client,
            ),
            patch(
                "oci.pagination.list_call_get_all_results",
                side_effect=lambda call, **kwargs: SimpleNamespace(data=call(**kwargs)),
            ),
        ):
            from prowler.providers.oraclecloud.services.kms.kms_service import Kms

            kms = Kms(provider)

        assert [
            call.kwargs["compartment_id"]
            for call in management_client.list_keys.call_args_list
        ] == ["security", "denied", "app"]
        assert [
            (call.kwargs["key_id"], call.kwargs["key_version_id"])
            for call in management_client.get_key_version.call_args_list
        ] == [
            ("key-security", "key-security-version"),
            ("key-app", "key-app-version"),
        ]
        assert len(kms.keys) == 2
        assert {key.id: key.compartment_id for key in kms.keys} == {
            "key-security": "security",
            "key-app": "app",
        }
        # A key whose version cannot be read is kept without its creation time
        assert {key.id: key.current_key_version_time_created for key in kms.keys} == {
            "key-security": version_created,
            "key-app": None,
        }
