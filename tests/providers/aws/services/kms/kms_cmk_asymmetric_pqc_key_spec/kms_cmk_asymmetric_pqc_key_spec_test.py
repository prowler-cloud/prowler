from unittest import mock

import pytest
from boto3 import client
from moto import mock_aws

from prowler.providers.aws.services.kms.kms_service import Key
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"

PASS_SPECS = [
    ("ML_DSA_44", "SIGN_VERIFY"),
    ("ML_DSA_65", "SIGN_VERIFY"),
    ("ML_DSA_87", "SIGN_VERIFY"),
    ("ML_KEM_512", "ENCAPSULATE_DECAPSULATE"),
    ("ML_KEM_768", "ENCAPSULATE_DECAPSULATE"),
    ("ML_KEM_1024", "ENCAPSULATE_DECAPSULATE"),
]

FAIL_SPECS = [
    ("RSA_2048", "ENCRYPT_DECRYPT"),
    ("RSA_3072", "ENCRYPT_DECRYPT"),
    ("RSA_4096", "SIGN_VERIFY"),
    ("ECC_NIST_P256", "SIGN_VERIFY"),
    ("ECC_NIST_P384", "SIGN_VERIFY"),
    ("ECC_NIST_P521", "KEY_AGREEMENT"),
    ("ECC_SECG_P256K1", "SIGN_VERIFY"),
    ("ECC_NIST_EDWARDS25519", "SIGN_VERIFY"),
    ("SM2", "ENCRYPT_DECRYPT"),
]

SKIP_SPECS = [
    "SYMMETRIC_DEFAULT",
    "HMAC_224",
    "HMAC_256",
    "HMAC_384",
    "HMAC_512",
]


def _key(
    spec,
    *,
    key_id=KEY_ID,
    manager="CUSTOMER",
    state="Enabled",
    key_usage="ENCRYPT_DECRYPT",
):
    return Key(
        id=key_id,
        arn=f"arn:aws:kms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:key/{key_id}",
        state=state,
        origin="AWS_KMS",
        manager=manager,
        spec=spec,
        key_usage=key_usage,
        region=AWS_REGION_US_EAST_1,
        multi_region=False,
    )


def _execute(keys, audit_config=None):
    kms_client = mock.MagicMock()
    kms_client.keys = keys
    kms_client.audit_config = audit_config or {}
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(
            "prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec.kms_client",
            new=kms_client,
        ),
    ):
        from prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec import (
            kms_cmk_asymmetric_pqc_key_spec,
        )

        return kms_cmk_asymmetric_pqc_key_spec().execute()


# Key specs moto can create. The rest are created as RSA_3072 keys and
# reported with their real spec through a DescribeKey response override.
MOTO_KEY_SPECS = {spec for spec, _ in FAIL_SPECS} - {"ECC_NIST_EDWARDS25519"}


def _execute_with_moto(spec, key_usage, audit_config=None):
    """Run the check through the KMS service against a moto key.

    Must be called inside ``mock_aws``. Returns the findings and the key id.
    """
    kms = client("kms", region_name=AWS_REGION_US_EAST_1)
    if spec in MOTO_KEY_SPECS:
        metadata = kms.create_key(KeySpec=spec, KeyUsage=key_usage)["KeyMetadata"]
    else:
        metadata = kms.create_key(KeySpec="RSA_3072", KeyUsage="SIGN_VERIFY")[
            "KeyMetadata"
        ]

    from prowler.providers.aws.services.kms.kms_service import KMS

    aws_provider = set_mocked_aws_provider(
        [AWS_REGION_US_EAST_1], audit_config=audit_config or {}
    )
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=aws_provider,
    ):
        kms_service = KMS(aws_provider)

        if spec not in MOTO_KEY_SPECS:
            regional_client = kms_service.regional_clients[AWS_REGION_US_EAST_1]
            original_describe_key = regional_client.describe_key

            def _describe_key(**kwargs):
                response = original_describe_key(**kwargs)
                key_metadata = dict(response["KeyMetadata"])
                key_metadata["KeySpec"] = spec
                key_metadata["CustomerMasterKeySpec"] = spec
                key_metadata["KeyUsage"] = key_usage
                response["KeyMetadata"] = key_metadata
                return response

            regional_client.describe_key = _describe_key
            kms_service._describe_key()

        with mock.patch(
            "prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec.kms_client",
            new=kms_service,
        ):
            from prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec import (
                kms_cmk_asymmetric_pqc_key_spec,
            )

            return kms_cmk_asymmetric_pqc_key_spec().execute(), metadata["KeyId"]


class Test_kms_cmk_asymmetric_pqc_key_spec:
    def test_no_keys(self):
        assert _execute([]) == []

    @mock_aws
    @pytest.mark.parametrize(("spec", "key_usage"), PASS_SPECS)
    def test_post_quantum_key_spec_passes(self, spec, key_usage):
        result, key_id = _execute_with_moto(spec, key_usage)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"KMS CMK {key_id} uses key spec {spec} for {key_usage}, which is in the allowed key specs."
        )
        assert result[0].resource_id == key_id
        assert (
            result[0].resource_arn
            == f"arn:aws:kms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:key/{key_id}"
        )
        assert result[0].region == AWS_REGION_US_EAST_1

    @mock_aws
    @pytest.mark.parametrize(("spec", "key_usage"), FAIL_SPECS)
    def test_classical_asymmetric_key_spec_fails(self, spec, key_usage):
        result, key_id = _execute_with_moto(spec, key_usage)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"KMS CMK {key_id} uses key spec {spec} for {key_usage}, "
            "which is not in the allowed key specs."
        )
        assert result[0].resource_id == key_id
        assert (
            result[0].resource_arn
            == f"arn:aws:kms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:key/{key_id}"
        )
        assert result[0].region == AWS_REGION_US_EAST_1

    def test_missing_key_usage_is_reported(self):
        result = _execute([_key("RSA_3072", key_usage=None)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"KMS CMK {KEY_ID} uses key spec RSA_3072 for <none>, "
            "which is not in the allowed key specs."
        )

    @pytest.mark.parametrize("spec", SKIP_SPECS)
    def test_symmetric_and_hmac_keys_are_skipped(self, spec):
        key_usage = (
            "GENERATE_VERIFY_MAC" if spec.startswith("HMAC_") else "ENCRYPT_DECRYPT"
        )
        assert _execute([_key(spec, key_usage=key_usage)]) == []

    def test_aws_managed_key_is_skipped(self):
        assert _execute([_key("RSA_2048", manager="AWS")]) == []

    @pytest.mark.parametrize(
        "state", ["Disabled", "PendingDeletion", "PendingImport", "Unavailable"]
    )
    def test_key_that_is_not_enabled_is_skipped(self, state):
        assert _execute([_key("RSA_3072", state=state)]) == []

    @pytest.mark.parametrize("spec", [None, ""])
    def test_unreadable_key_spec_is_skipped(self, spec):
        assert _execute([_key(spec)]) == []

    def test_configurable_allowlist_accepts_listed_spec(self):
        result = _execute(
            [_key("RSA_3072", key_usage="ENCRYPT_DECRYPT")],
            audit_config={"kms_pqc_key_specs": ["ML_DSA_65", "RSA_3072"]},
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"KMS CMK {KEY_ID} uses key spec RSA_3072 for ENCRYPT_DECRYPT, which is in the allowed key specs."
        )

    def test_configurable_allowlist_rejects_unlisted_post_quantum_spec(self):
        result = _execute(
            [_key("ML_KEM_512", key_usage="ENCAPSULATE_DECAPSULATE")],
            audit_config={"kms_pqc_key_specs": ["ML_DSA_65", "ML_KEM_768"]},
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"KMS CMK {KEY_ID} uses key spec ML_KEM_512 for ENCAPSULATE_DECAPSULATE, "
            "which is not in the allowed key specs."
        )

    def test_empty_allowlist_fails_post_quantum_spec(self):
        result = _execute(
            [_key("ML_DSA_65", key_usage="SIGN_VERIFY")],
            audit_config={"kms_pqc_key_specs": []},
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_non_list_allowlist_uses_default(self):
        result = _execute(
            [_key("ML_DSA_65", key_usage="SIGN_VERIFY")],
            audit_config={"kms_pqc_key_specs": None},
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_mixed_keys_report_only_asymmetric_customer_managed_keys(self):
        keys = [
            _key("ML_DSA_65", key_id="ml-dsa", key_usage="SIGN_VERIFY"),
            _key("RSA_3072", key_id="rsa", key_usage="ENCRYPT_DECRYPT"),
            _key("SYMMETRIC_DEFAULT", key_id="symmetric"),
            _key("ECC_NIST_P256", key_id="aws-managed", manager="AWS"),
            _key("ML_KEM_768", key_id="disabled", state="Disabled"),
            _key(None, key_id="unreadable"),
        ]

        result = _execute(keys)

        assert len(result) == 2
        by_id = {report.resource_id: report for report in result}
        assert by_id["ml-dsa"].status == "PASS"
        assert (
            by_id["ml-dsa"].status_extended
            == "KMS CMK ml-dsa uses key spec ML_DSA_65 for SIGN_VERIFY, which is in the allowed key specs."
        )
        assert by_id["rsa"].status == "FAIL"
        assert (
            by_id["rsa"].status_extended
            == "KMS CMK rsa uses key spec RSA_3072 for ENCRYPT_DECRYPT, "
            "which is not in the allowed key specs."
        )

    @mock_aws
    @pytest.mark.parametrize(
        ("audit_config", "expected_status", "membership"),
        [
            ({}, "FAIL", "not in the allowed key specs"),
            ({"kms_pqc_key_specs": ["RSA_3072"]}, "PASS", "in the allowed key specs"),
        ],
    )
    def test_moto_rsa_key_reports_allowlist_membership(
        self, audit_config, expected_status, membership
    ):
        kms = client("kms", region_name=AWS_REGION_US_EAST_1)
        metadata = kms.create_key(
            KeySpec="RSA_3072", KeyUsage="ENCRYPT_DECRYPT", MultiRegion=False
        )["KeyMetadata"]

        from prowler.providers.aws.services.kms.kms_service import KMS

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config=audit_config
        )
        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec.kms_client",
                new=KMS(aws_provider),
            ),
        ):
            from prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec import (
                kms_cmk_asymmetric_pqc_key_spec,
            )

            result = kms_cmk_asymmetric_pqc_key_spec().execute()

        assert len(result) == 1
        assert result[0].resource_id == metadata["KeyId"]
        assert result[0].status == expected_status
        assert (
            result[0].status_extended
            == f"KMS CMK {metadata['KeyId']} uses key spec RSA_3072 for ENCRYPT_DECRYPT, "
            f"which is {membership}."
        )

    @mock_aws
    def test_moto_symmetric_customer_key_is_skipped(self):
        kms = client("kms", region_name=AWS_REGION_US_EAST_1)
        kms.create_key()

        from prowler.providers.aws.services.kms.kms_service import KMS

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec.kms_client",
                new=KMS(aws_provider),
            ),
        ):
            from prowler.providers.aws.services.kms.kms_cmk_asymmetric_pqc_key_spec.kms_cmk_asymmetric_pqc_key_spec import (
                kms_cmk_asymmetric_pqc_key_spec,
            )

            assert kms_cmk_asymmetric_pqc_key_spec().execute() == []
