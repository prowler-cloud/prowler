import datetime
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests.providers.gcp.gcp_fixtures import (
    GCP_PROJECT_ID,
    GCP_US_CENTER1_LOCATION,
    set_mocked_gcp_provider,
)

CERTIFICATE_ID = (
    f"projects/{GCP_PROJECT_ID}/locations/{GCP_US_CENTER1_LOCATION}"
    "/certificates/synthetic-cert"
)


def _make_certificate(cn, curve, issuer=None, issuer_key=None, ca=False):
    """Generate a synthetic certificate; returns (cert, key, cert_pem)."""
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
    return cert, key, cert.public_bytes(serialization.Encoding.PEM).decode()


def _pem_chain(intermediate_curve):
    """Build a leaf-first PEM chain through an intermediate of the curve."""
    root, root_key, root_pem = _make_certificate(
        "synthetic-root", ec.SECP384R1(), ca=True
    )
    intermediate, intermediate_key, intermediate_pem = _make_certificate(
        "synthetic-intermediate",
        intermediate_curve,
        issuer=root,
        issuer_key=root_key,
        ca=True,
    )
    _, _, leaf_pem = _make_certificate(
        "example.com",
        ec.SECP384R1(),
        issuer=intermediate,
        issuer_key=intermediate_key,
    )
    return leaf_pem + intermediate_pem + root_pem


class Test_certificatemanager_certificates_with_p256_ca_chain:
    def _run_check(self, certificates):
        certificatemanager_client = mock.MagicMock()
        certificatemanager_client.certificates = certificates

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.certificatemanager.certificatemanager_certificates_with_p256_ca_chain.certificatemanager_certificates_with_p256_ca_chain.certificatemanager_client",
                new=certificatemanager_client,
            ),
        ):
            from prowler.providers.gcp.services.certificatemanager.certificatemanager_certificates_with_p256_ca_chain.certificatemanager_certificates_with_p256_ca_chain import (
                certificatemanager_certificates_with_p256_ca_chain,
            )

            check = certificatemanager_certificates_with_p256_ca_chain()
            return check.execute()

    def _certificate(self, pem_certificate, issuance_config=""):
        from prowler.providers.gcp.services.certificatemanager.certificatemanager_service import (
            Certificate,
        )

        return Certificate(
            id=CERTIFICATE_ID,
            name="synthetic-cert",
            project_id=GCP_PROJECT_ID,
            location=GCP_US_CENTER1_LOCATION,
            pem_certificate=pem_certificate,
            issuance_config=issuance_config,
            san_dnsnames=["example.com"],
        )

    def test_no_certificates(self):
        result = self._run_check([])
        assert len(result) == 0

    def test_certificate_with_p384_ca_chain_passes(self):
        result = self._run_check([self._certificate(_pem_chain(ec.SECP384R1()))])

        assert len(result) == 1
        assert result[0].status == "PASS"
        # resource_id is the full certificate resource name, not the
        # short display name.
        assert result[0].resource_id == CERTIFICATE_ID
        assert result[0].resource_name == "synthetic-cert"
        assert result[0].project_id == GCP_PROJECT_ID
        assert result[0].location == GCP_US_CENTER1_LOCATION
        assert (
            result[0].status_extended
            == "Certificate Manager certificate synthetic-cert: "
            "Certificate chain contains no P-256 CA."
        )

    def test_certificate_with_p256_ca_chain_fails(self):
        result = self._run_check([self._certificate(_pem_chain(ec.SECP256R1()))])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == CERTIFICATE_ID
        assert result[0].resource_name == "synthetic-cert"
        assert (
            result[0].status_extended
            == "Certificate Manager certificate synthetic-cert: "
            "Certificate chain contains a P-256 CA: "
            "CN=synthetic-intermediate."
        )

    def test_private_pki_certificate_is_manual(self):
        result = self._run_check(
            [
                self._certificate(
                    _pem_chain(ec.SECP256R1()),
                    issuance_config=(
                        f"projects/{GCP_PROJECT_ID}/locations/"
                        f"{GCP_US_CENTER1_LOCATION}/certificateIssuanceConfigs/"
                        "synthetic-config"
                    ),
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert result[0].resource_id == CERTIFICATE_ID
        assert result[0].resource_name == "synthetic-cert"
        assert (
            result[0].status_extended
            == "Certificate Manager certificate synthetic-cert uses a "
            "private PKI issuance config and is out of scope for the "
            "public P-256 CA distrust."
        )
