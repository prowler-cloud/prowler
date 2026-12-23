"""Certificate chain parsing and P-256 CA verdict logic.

Why: browser/OS trust programs will reject publicly trusted chains that
contain an ECDSA P-256 CA key (Chrome/Edge/Safari/Firefox from 2027-03-15,
Windows root distrust from 2027-02-23, Apple issuance stop from 2027-01-15).
The verdict therefore depends on CA certificates at depth >= 1, never on
the leaf key.

Parsing uses the ``cryptography`` package when available (it is a Prowler
dependency) and falls back to the ``openssl`` CLI so the logic can be
tested standalone.
"""

import re
import subprocess
from dataclasses import dataclass, field

P256_CURVES = {"prime256v1", "secp256r1", "nist p-256", "p-256"}


@dataclass
class ChainCertificate:
    depth: int
    subject: str = ""
    issuer: str = ""
    key_algorithm: str = ""
    curve: str = ""
    is_ca: bool = False
    is_self_signed: bool = False

    @property
    def is_p256(self) -> bool:
        return self.curve.strip().lower() in P256_CURVES


@dataclass
class ChainVerdict:
    status: str  # PASS, FAIL, or MANUAL
    reason: str
    certificates: list = field(default_factory=list)
    p256_ca_subjects: list = field(default_factory=list)
    root_verified: bool = False


def split_pem_chain(pem: str) -> list:
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem or "", re.S
    )


def _parse_with_cryptography(pem: str, depth: int) -> ChainCertificate:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    cert = x509.load_pem_x509_certificate(pem.encode())
    public_key = cert.public_key()
    curve = ""
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        key_algorithm = "EC"
        curve = public_key.curve.name
    elif isinstance(public_key, rsa.RSAPublicKey):
        key_algorithm = f"RSA-{public_key.key_size}"
    else:
        key_algorithm = type(public_key).__name__
    try:
        basic_constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        is_ca = bool(basic_constraints.ca)
    except x509.ExtensionNotFound:
        is_ca = depth > 0
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    return ChainCertificate(
        depth=depth,
        subject=subject,
        issuer=issuer,
        key_algorithm=key_algorithm,
        curve=curve,
        is_ca=is_ca,
        is_self_signed=subject == issuer,
    )


def _parse_with_openssl(pem: str, depth: int) -> ChainCertificate:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-issuer", "-text"],
        input=pem,
        capture_output=True,
        text=True,
        timeout=10,
    )
    text = proc.stdout
    subject = issuer = key_algorithm = curve = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("subject="):
            subject = stripped[len("subject="):]
        elif stripped.startswith("issuer="):
            issuer = stripped[len("issuer="):]
    match = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if match:
        key_algorithm = match.group(1)
    match = re.search(r"(?:ASN1 OID|NIST CURVE):\s*([A-Za-z0-9\- ]+)", text)
    if match:
        curve = match.group(1).strip()
    is_ca = "CA:TRUE" in text or depth > 0
    return ChainCertificate(
        depth=depth,
        subject=subject,
        issuer=issuer,
        key_algorithm=key_algorithm,
        curve=curve,
        is_ca=is_ca,
        is_self_signed=bool(subject) and subject == issuer,
    )


def parse_certificate(pem: str, depth: int) -> ChainCertificate:
    try:
        return _parse_with_cryptography(pem, depth)
    except ImportError:
        return _parse_with_openssl(pem, depth)


def evaluate_chain(leaf_pem: str, chain_pem: str = "") -> ChainVerdict:
    """Evaluate a leaf plus its presented chain.

    ``chain_pem`` may already include the leaf (GCP style) or start at the
    intermediate (AWS ACM ``CertificateChain`` style). Duplicated leaf
    entries are de-duplicated by subject/issuer position: if the first
    chain certificate matches the leaf subject, it is treated as the leaf.
    """
    leaf_blocks = split_pem_chain(leaf_pem)
    chain_blocks = split_pem_chain(chain_pem)
    if not leaf_blocks and not chain_blocks:
        return ChainVerdict("MANUAL", "No certificate material was available.")

    # GCP style: the full chain (leaf first) may arrive in ``leaf_pem``.
    blocks = leaf_blocks + chain_blocks if not chain_blocks else leaf_blocks[:1] + chain_blocks
    certificates = [parse_certificate(block, depth) for depth, block in enumerate(blocks)]
    if (
        len(certificates) > 1
        and certificates[0].subject
        and certificates[0].subject == certificates[1].subject
        and certificates[0].issuer == certificates[1].issuer
    ):
        certificates = certificates[:1] + certificates[2:]
        for depth, certificate in enumerate(certificates):
            certificate.depth = depth

    ca_certificates = [c for c in certificates if c.depth >= 1]
    p256_cas = [c for c in ca_certificates if c.is_p256]
    root_verified = any(c.is_self_signed and c.depth >= 1 for c in certificates)

    if p256_cas:
        subjects = [c.subject for c in p256_cas]
        return ChainVerdict(
            "FAIL",
            "Certificate chain contains a P-256 CA: " + "; ".join(subjects),
            certificates,
            subjects,
            root_verified,
        )
    if not ca_certificates:
        return ChainVerdict(
            "MANUAL",
            "No CA chain was presented, so the issuing CA could not be verified.",
            certificates,
            [],
            root_verified,
        )
    if not root_verified:
        return ChainVerdict(
            "MANUAL",
            "No P-256 intermediate CA found, but the root CA was not present "
            "in the chain and could not be verified.",
            certificates,
            [],
            root_verified,
        )
    return ChainVerdict(
        "PASS",
        "Certificate chain contains no P-256 CA.",
        certificates,
        [],
        root_verified,
    )
