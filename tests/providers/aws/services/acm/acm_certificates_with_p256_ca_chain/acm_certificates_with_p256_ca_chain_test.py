import datetime
from unittest import mock

from boto3 import client
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from moto import mock_aws

from prowler.providers.aws.services.acm.acm_service import ACM
from tests.providers.aws.utils import AWS_REGION_EU_WEST_1, set_mocked_aws_provider


def _make_certificate(cn, curve, issuer=None, issuer_key=None, ca=False):
    """Generate a synthetic certificate; returns (cert, key, cert_pem, key_pem)."""
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return cert, key, cert_pem, key_pem


def _import_chain(acm, intermediate_curve, include_root=True):
    """Import a leaf chained through an intermediate of the given curve."""
    root, root_key, root_pem, _ = _make_certificate(
        "synthetic-root", ec.SECP384R1(), ca=True
    )
    intermediate, intermediate_key, intermediate_pem, _ = _make_certificate(
        "synthetic-intermediate",
        intermediate_curve,
        issuer=root,
        issuer_key=root_key,
        ca=True,
    )
    _, _, leaf_pem, leaf_key_pem = _make_certificate(
        "example.com",
        ec.SECP384R1(),
        issuer=intermediate,
        issuer_key=intermediate_key,
    )
    chain_pem = intermediate_pem + root_pem if include_root else intermediate_pem
    return acm.import_certificate(
        Certificate=leaf_pem,
        PrivateKey=leaf_key_pem,
        CertificateChain=chain_pem,
    )["CertificateArn"]


class Test_acm_certificates_with_p256_ca_chain:
    @mock_aws
    def test_no_acm_certificates(self):
        client("acm", region_name=AWS_REGION_EU_WEST_1)

        aws_mocked_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_mocked_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain.acm_client",
                new=ACM(aws_mocked_provider),
            ),
        ):
            from prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain import (
                acm_certificates_with_p256_ca_chain,
            )

            check = acm_certificates_with_p256_ca_chain()
            result = check.execute()

            assert len(result) == 0

    @mock_aws
    def test_acm_certificate_with_p384_ca_chain_passes(self):
        acm = client("acm", region_name=AWS_REGION_EU_WEST_1)
        certificate_arn = _import_chain(acm, ec.SECP384R1())
        certificate_id = certificate_arn.split("/")[-1]

        aws_mocked_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_mocked_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain.acm_client",
                new=ACM(aws_mocked_provider),
            ),
        ):
            from prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain import (
                acm_certificates_with_p256_ca_chain,
            )

            check = acm_certificates_with_p256_ca_chain()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert result[0].resource_id == certificate_id
            assert result[0].resource_arn == certificate_arn
            assert (
                result[0].status_extended
                == f"ACM Certificate {certificate_id} for example.com: "
                "Certificate chain contains no P-256 CA."
            )

    @mock_aws
    def test_acm_certificate_with_p256_ca_chain_fails(self):
        acm = client("acm", region_name=AWS_REGION_EU_WEST_1)
        certificate_arn = _import_chain(acm, ec.SECP256R1())
        certificate_id = certificate_arn.split("/")[-1]

        aws_mocked_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_mocked_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain.acm_client",
                new=ACM(aws_mocked_provider),
            ),
        ):
            from prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain import (
                acm_certificates_with_p256_ca_chain,
            )

            check = acm_certificates_with_p256_ca_chain()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert result[0].resource_id == certificate_id
            assert result[0].resource_arn == certificate_arn
            assert (
                result[0].status_extended
                == f"ACM Certificate {certificate_id} for example.com: "
                "Certificate chain contains a P-256 CA: "
                "CN=synthetic-intermediate."
            )

    @mock_aws
    def test_acm_certificate_without_root_is_manual(self):
        # AWS GetCertificate may omit the root, presenting only the
        # intermediate. Without a verifiable root the check must report
        # MANUAL rather than PASS.
        acm = client("acm", region_name=AWS_REGION_EU_WEST_1)
        certificate_arn = _import_chain(acm, ec.SECP384R1(), include_root=False)
        certificate_id = certificate_arn.split("/")[-1]

        aws_mocked_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_mocked_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain.acm_client",
                new=ACM(aws_mocked_provider),
            ),
        ):
            from prowler.providers.aws.services.acm.acm_certificates_with_p256_ca_chain.acm_certificates_with_p256_ca_chain import (
                acm_certificates_with_p256_ca_chain,
            )

            check = acm_certificates_with_p256_ca_chain()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "MANUAL"
            assert result[0].resource_id == certificate_id
            assert result[0].resource_arn == certificate_arn
            assert (
                result[0].status_extended
                == f"ACM Certificate {certificate_id} for example.com: "
                "No P-256 intermediate CA found, but the root CA was not "
                "present in the chain or its signature could not be verified."
            )
