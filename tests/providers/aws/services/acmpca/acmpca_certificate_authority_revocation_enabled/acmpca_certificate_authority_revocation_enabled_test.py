from unittest import mock

import pytest

from prowler.providers.aws.services.acmpca.acmpca_service import CertificateAuthority
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CA_ID = "12345678-1234-1234-1234-123456789012"
CA_ARN = f"arn:aws:acm-pca:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:certificate-authority/{CA_ID}"

CHECK_MODULE = "prowler.providers.aws.services.acmpca.acmpca_certificate_authority_revocation_enabled.acmpca_certificate_authority_revocation_enabled"


def _build_client(certificate_authorities):
    acmpca_client = mock.MagicMock()
    acmpca_client.certificate_authorities = certificate_authorities
    acmpca_client.audit_config = {}
    return acmpca_client


def _ca(
    crl_enabled: bool = False,
    ocsp_enabled: bool = False,
    status: str = "ACTIVE",
    usage_mode: str = "GENERAL_PURPOSE",
):
    return CertificateAuthority(
        arn=CA_ARN,
        id=CA_ID,
        region=AWS_REGION_US_EAST_1,
        status=status,
        type="SUBORDINATE",
        usage_mode=usage_mode,
        key_algorithm="RSA_2048",
        signing_algorithm="SHA256WITHRSA",
        crl_enabled=crl_enabled,
        ocsp_enabled=ocsp_enabled,
    )


def _run_check(acmpca_client):
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.acmpca_client", new=acmpca_client),
    ):
        from prowler.providers.aws.services.acmpca.acmpca_certificate_authority_revocation_enabled.acmpca_certificate_authority_revocation_enabled import (
            acmpca_certificate_authority_revocation_enabled,
        )

        check = acmpca_certificate_authority_revocation_enabled()
        return check.execute()


class Test_acmpca_certificate_authority_revocation_enabled:
    def test_no_cas(self):
        result = _run_check(_build_client({}))
        assert len(result) == 0

    def test_no_revocation_fails(self):
        result = _run_check(_build_client({CA_ARN: _ca()}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AWS Private CA {CA_ID} has no certificate revocation mechanism (CRL or OCSP) enabled."
        )
        assert result[0].resource_id == CA_ID
        assert result[0].resource_arn == CA_ARN
        assert result[0].region == AWS_REGION_US_EAST_1

    def test_crl_enabled_passes(self):
        result = _run_check(_build_client({CA_ARN: _ca(crl_enabled=True)}))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"AWS Private CA {CA_ID} has certificate revocation enabled using CRL."
        )

    def test_ocsp_enabled_passes(self):
        result = _run_check(_build_client({CA_ARN: _ca(ocsp_enabled=True)}))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"AWS Private CA {CA_ID} has certificate revocation enabled using OCSP."
        )

    def test_crl_and_ocsp_enabled_passes(self):
        result = _run_check(
            _build_client({CA_ARN: _ca(crl_enabled=True, ocsp_enabled=True)})
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "CRL and OCSP" in result[0].status_extended

    def test_short_lived_ca_without_revocation_passes(self):
        result = _run_check(
            _build_client({CA_ARN: _ca(usage_mode="SHORT_LIVED_CERTIFICATE")})
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"AWS Private CA {CA_ID} has no revocation mechanism enabled, but it issues short-lived certificates that are valid for at most seven days."
        )

    def test_disabled_ca_is_evaluated(self):
        result = _run_check(_build_client({CA_ARN: _ca(status="DISABLED")}))

        assert len(result) == 1
        assert result[0].status == "FAIL"

    @pytest.mark.parametrize("status", ["DELETED", "EXPIRED", "FAILED"])
    def test_inactive_ca_skipped(self, status):
        result = _run_check(_build_client({CA_ARN: _ca(status=status)}))
        assert len(result) == 0

    @pytest.mark.parametrize("status", ["CREATING", "PENDING_CERTIFICATE"])
    def test_ca_being_set_up_is_evaluated(self, status):
        result = _run_check(_build_client({CA_ARN: _ca(status=status)}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
