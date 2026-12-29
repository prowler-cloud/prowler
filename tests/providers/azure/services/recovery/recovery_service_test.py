from types import SimpleNamespace
from unittest import mock
from unittest.mock import MagicMock, patch

import pytest
from azure.mgmt.recoveryservicesbackup.activestamp.models import (
    AzureIaaSVMProtectionPolicy,
    AzureVmWorkloadProtectionPolicy,
    DailyRetentionSchedule,
    DataSourceType,
    LongTermRetentionPolicy,
    ProtectionPolicyResource,
    RetentionDuration,
    SimpleRetentionPolicy,
    SubProtectionPolicy,
)

from prowler.providers.azure.services.recovery.recovery_service import (
    BackupItem,
    BackupVault,
    Recovery,
    RecoveryBackup,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    RESOURCE_GROUP,
    RESOURCE_GROUP_LIST,
    set_mocked_azure_provider,
)

VAULT_ID = (
    f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg1/"
    "providers/Microsoft.RecoveryServices/vaults/test-vault"
)
VM_ID = (
    f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg1/"
    "providers/Microsoft.Compute/virtualMachines/web"
)
POLICY_ID = f"{VAULT_ID}/backupPolicies/ShortPolicy"


class BackupClientFake:
    def __init__(self, policies):
        self.backup_policies = mock.MagicMock()
        self.backup_policies.list.return_value = policies


class Test_Recovery_get_vaults:
    def test_get_vaults_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_subscription_id.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.Recovery._get_vaults",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.RecoveryBackup",
            ),
        ):
            recovery = Recovery(set_mocked_azure_provider())

        recovery.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        recovery.resource_groups = None

        result = recovery._get_vaults()

        mock_client.vaults.list_by_subscription_id.assert_called_once()
        mock_client.vaults.list_by_resource_group.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_vaults_with_resource_group(self):
        mock_vault = MagicMock()
        mock_vault.id = "vault-id-1"
        mock_vault.name = "my-vault"
        mock_vault.location = "eastus"

        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = [mock_vault]

        with (
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.Recovery._get_vaults",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.RecoveryBackup",
            ),
        ):
            recovery = Recovery(set_mocked_azure_provider())

        recovery.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        recovery.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        result = recovery._get_vaults()

        mock_client.vaults.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP
        )
        mock_client.vaults.list_by_subscription_id.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result
        assert "vault-id-1" in result[AZURE_SUBSCRIPTION_ID]

    def test_get_vaults_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()

        with (
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.Recovery._get_vaults",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.RecoveryBackup",
            ),
        ):
            recovery = Recovery(set_mocked_azure_provider())

        recovery.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        recovery.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        result = recovery._get_vaults()

        mock_client.vaults.list_by_resource_group.assert_not_called()
        mock_client.vaults.list_by_subscription_id.assert_not_called()
        assert result[AZURE_SUBSCRIPTION_ID] == {}

    def test_get_vaults_with_multiple_resource_groups(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.Recovery._get_vaults",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.RecoveryBackup",
            ),
        ):
            recovery = Recovery(set_mocked_azure_provider())

        recovery.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        recovery.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        result = recovery._get_vaults()

        assert mock_client.vaults.list_by_resource_group.call_count == 2
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_vaults_with_mixed_case_resource_group(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = []

        with (
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.Recovery._get_vaults",
                return_value={},
            ),
            patch(
                "prowler.providers.azure.services.recovery.recovery_service.RecoveryBackup",
            ),
        ):
            recovery = Recovery(set_mocked_azure_provider())

        recovery.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        recovery.resource_groups = {AZURE_SUBSCRIPTION_ID: ["RG"]}

        recovery._get_vaults()

        mock_client.vaults.list_by_resource_group.assert_called_once_with(
            resource_group_name="RG"
        )


class Test_BackupItem_protects_vm:
    @pytest.mark.parametrize(
        "workload_type, source_resource_id, expected",
        [
            (DataSourceType.VM, VM_ID.upper(), True),
            (DataSourceType.VM, VM_ID.replace("rg1", "rg2"), False),
            (DataSourceType.VM, None, True),
            (DataSourceType.SQL_DATA_BASE, VM_ID, False),
        ],
        ids=["same_vm", "same_name_other_group", "no_source_id", "not_a_vm"],
    )
    def test_protects_vm(self, workload_type, source_resource_id, expected):
        item = BackupItem(
            id="item",
            name="VM;iaasvmcontainerv2;rg1;web",
            workload_type=workload_type,
            source_resource_id=source_resource_id,
        )

        assert item.protects_vm(VM_ID, "web") is expected

    def test_protects_vm_without_source_id_compares_the_name(self):
        item = BackupItem(
            id="item",
            name="VM;iaasvmcontainerv2;rg1;web",
            workload_type=DataSourceType.VM,
        )

        assert not item.protects_vm(VM_ID, "database")


class Test_RecoveryBackup_Service:
    def test_get_backup_protected_items_reads_the_protected_resource(self):
        client = MagicMock()
        client.backup_protected_items.list.return_value = [
            SimpleNamespace(
                id="item",
                name="VM;iaasvmcontainerv2;rg1;web",
                properties=SimpleNamespace(
                    workload_type=DataSourceType.VM,
                    policy_id=POLICY_ID,
                    source_resource_id=VM_ID,
                ),
            )
        ]
        vault = BackupVault(
            id=VAULT_ID,
            name="test-vault",
            location="eastus",
            backup_protected_items={},
        )
        recovery_backup = object.__new__(RecoveryBackup)
        recovery_backup.clients = {AZURE_SUBSCRIPTION_ID: client}

        items = recovery_backup._get_backup_protected_items(
            subscription_id=AZURE_SUBSCRIPTION_ID, vault=vault
        )

        assert items["item"].source_resource_id == VM_ID
        assert items["item"].backup_policy_id == POLICY_ID

    def test_get_backup_policies_lists_unprotected_vault_policies(self):
        policy = SimpleNamespace(
            id=POLICY_ID,
            name="ShortPolicy",
            properties=SimpleNamespace(
                retention_policy=SimpleNamespace(
                    daily_schedule=SimpleNamespace(
                        retention_duration=SimpleNamespace(count=7)
                    )
                )
            ),
        )
        client = BackupClientFake(policies=[policy])
        vault = BackupVault(
            id=VAULT_ID,
            name="test-vault",
            location="eastus",
            backup_protected_items={},
        )
        recovery_backup = object.__new__(RecoveryBackup)
        recovery_backup.clients = {AZURE_SUBSCRIPTION_ID: client}

        backup_policies = recovery_backup._get_backup_policies(
            subscription_id=AZURE_SUBSCRIPTION_ID,
            vault=vault,
        )

        client.backup_policies.list.assert_called_once_with(
            vault_name="test-vault",
            resource_group_name="rg1",
        )
        assert list(backup_policies) == [POLICY_ID]
        assert backup_policies[POLICY_ID].name == "ShortPolicy"
        assert backup_policies[POLICY_ID].retention_days == 7

    def test_get_backup_policy_retention_days_workload_policy_uses_full_sub_policy(
        self,
    ):
        policy = ProtectionPolicyResource(
            properties=AzureVmWorkloadProtectionPolicy(
                work_load_type="SQLDataBase",
                sub_protection_policy=[
                    SubProtectionPolicy(
                        policy_type="Log",
                        retention_policy=SimpleRetentionPolicy(
                            retention_duration=RetentionDuration(
                                count=15, duration_type="Days"
                            )
                        ),
                    ),
                    SubProtectionPolicy(
                        policy_type="Full",
                        retention_policy=LongTermRetentionPolicy(
                            daily_schedule=DailyRetentionSchedule(
                                retention_duration=RetentionDuration(
                                    count=30, duration_type="Days"
                                )
                            )
                        ),
                    ),
                ],
            )
        )

        assert RecoveryBackup._get_backup_policy_retention_days(policy) == 30

    def test_get_backup_policy_retention_days_workload_policy_without_full(self):
        policy = ProtectionPolicyResource(
            properties=AzureVmWorkloadProtectionPolicy(
                work_load_type="SQLDataBase",
                sub_protection_policy=[
                    SubProtectionPolicy(
                        policy_type="Log",
                        retention_policy=SimpleRetentionPolicy(
                            retention_duration=RetentionDuration(
                                count=15, duration_type="Days"
                            )
                        ),
                    )
                ],
            )
        )

        assert RecoveryBackup._get_backup_policy_retention_days(policy) is None

    def test_get_backup_policy_retention_days_iaas_vm_policy(self):
        policy = ProtectionPolicyResource(
            properties=AzureIaaSVMProtectionPolicy(
                retention_policy=LongTermRetentionPolicy(
                    daily_schedule=DailyRetentionSchedule(
                        retention_duration=RetentionDuration(
                            count=7, duration_type="Days"
                        )
                    )
                )
            )
        )

        assert RecoveryBackup._get_backup_policy_retention_days(policy) == 7
