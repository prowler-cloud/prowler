from unittest import mock

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)

VAULT_NAME = "test-vault"
VAULT_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg1/providers/Microsoft.RecoveryServices/vaults/{VAULT_NAME}"
VAULT_LOCATION = "eastus"

CHECK_MODULE = "prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled"


class Test_recovery_vault_immutability_enabled:
    def test_no_subscriptions(self):
        recovery_client = mock.MagicMock()
        recovery_client.vaults = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 0

    def test_subscription_without_vaults(self):
        recovery_client = mock.MagicMock()
        recovery_client.vaults = {AZURE_SUBSCRIPTION_ID: {}}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 0

    def test_pass_immutability_unlocked(self):
        recovery_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_service import (
                BackupVault,
            )
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            recovery_client.vaults = {
                AZURE_SUBSCRIPTION_ID: {
                    VAULT_ID: BackupVault(
                        id=VAULT_ID,
                        name=VAULT_NAME,
                        location=VAULT_LOCATION,
                        immutability_state="Unlocked",
                    )
                }
            }

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Recovery Services vault '{VAULT_NAME}' has immutability enabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_id == VAULT_ID
            assert result[0].resource_name == VAULT_NAME
            assert result[0].location == VAULT_LOCATION

    def test_pass_immutability_locked(self):
        recovery_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_service import (
                BackupVault,
            )
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            recovery_client.vaults = {
                AZURE_SUBSCRIPTION_ID: {
                    VAULT_ID: BackupVault(
                        id=VAULT_ID,
                        name=VAULT_NAME,
                        location=VAULT_LOCATION,
                        immutability_state="Locked",
                    )
                }
            }

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Recovery Services vault '{VAULT_NAME}' has immutability enabled and locked."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_id == VAULT_ID
            assert result[0].resource_name == VAULT_NAME
            assert result[0].location == VAULT_LOCATION

    def test_fail_immutability_disabled(self):
        recovery_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_service import (
                BackupVault,
            )
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            recovery_client.vaults = {
                AZURE_SUBSCRIPTION_ID: {
                    VAULT_ID: BackupVault(
                        id=VAULT_ID,
                        name=VAULT_NAME,
                        location=VAULT_LOCATION,
                        immutability_state="Disabled",
                    )
                }
            }

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Recovery Services vault '{VAULT_NAME}' does not have immutability enabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_id == VAULT_ID
            assert result[0].resource_name == VAULT_NAME
            assert result[0].location == VAULT_LOCATION

    def test_immutability_state_unavailable(self):
        recovery_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_service import (
                BackupVault,
            )
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            recovery_client.vaults = {
                AZURE_SUBSCRIPTION_ID: {
                    VAULT_ID: BackupVault(
                        id=VAULT_ID,
                        name=VAULT_NAME,
                        location=VAULT_LOCATION,
                        immutability_state=None,
                    )
                }
            }

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 0

    def test_multiple_vaults(self):
        recovery_client = mock.MagicMock()
        second_vault_name = "test-vault-2"
        second_vault_id = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg1/providers/Microsoft.RecoveryServices/vaults/{second_vault_name}"
        third_vault_name = "test-vault-3"
        third_vault_id = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg1/providers/Microsoft.RecoveryServices/vaults/{third_vault_name}"

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.recovery_client",
                new=recovery_client,
            ),
        ):
            from prowler.providers.azure.services.recovery.recovery_service import (
                BackupVault,
            )
            from prowler.providers.azure.services.recovery.recovery_vault_immutability_enabled.recovery_vault_immutability_enabled import (
                recovery_vault_immutability_enabled,
            )

            recovery_client.vaults = {
                AZURE_SUBSCRIPTION_ID: {
                    VAULT_ID: BackupVault(
                        id=VAULT_ID,
                        name=VAULT_NAME,
                        location=VAULT_LOCATION,
                        immutability_state="Unlocked",
                    ),
                    second_vault_id: BackupVault(
                        id=second_vault_id,
                        name=second_vault_name,
                        location=VAULT_LOCATION,
                        immutability_state="Disabled",
                    ),
                    third_vault_id: BackupVault(
                        id=third_vault_id,
                        name=third_vault_name,
                        location=VAULT_LOCATION,
                        immutability_state=None,
                    ),
                }
            }

            check = recovery_vault_immutability_enabled()
            result = check.execute()
            assert len(result) == 2

            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Recovery Services vault '{VAULT_NAME}' has immutability enabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_id == VAULT_ID
            assert result[0].resource_name == VAULT_NAME
            assert result[0].location == VAULT_LOCATION

            assert result[1].status == "FAIL"
            assert (
                result[1].status_extended
                == f"Recovery Services vault '{second_vault_name}' does not have immutability enabled."
            )
            assert result[1].subscription == AZURE_SUBSCRIPTION_ID
            assert result[1].resource_id == second_vault_id
            assert result[1].resource_name == second_vault_name
            assert result[1].location == VAULT_LOCATION
