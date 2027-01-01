"""Certificate chain parsing and P-256 CA verdict logic.

Why: browser/OS trust programs will reject publicly trusted chains that
contain an ECDSA P-256 CA key (Chrome/Edge/Safari/Firefox from 2027-03-15,
Windows root distrust from 2027-02-23, Apple issuance stop from 2027-01-15).
The verdict therefore depends on CA certificates: any certificate marked
CA:TRUE, plus depth >= 1 certificates that omit BasicConstraints. A
certificate explicitly marked CA:FALSE never counts as a CA, and an
end-entity leaf key never decides the verdict.

Parsing uses the ``cryptography`` package when available (it is a Prowler
dependency) and falls back to the ``openssl`` CLI so the logic can be
tested standalone.
"""

import base64
import hashlib
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

P256_CURVES = {"prime256v1", "secp256r1", "nist p-256", "p-256"}


@dataclass
class ChainCertificate:
    """A single certificate parsed from a presented chain.

    Attributes:
        depth: Position in the chain; 0 is the first presented block (the
            leaf slot), >= 1 are the certificates after it.
        subject: RFC 4514 subject name.
        issuer: RFC 4514 issuer name.
        key_algorithm: Public key algorithm, e.g. ``EC`` or ``RSA-2048``.
        curve: EC curve name (e.g. ``secp256r1``), empty for non-EC keys.
        is_ca: Whether the certificate is a CA: the basicConstraints
            CA:TRUE flag, or (when the extension is absent) a position at
            depth >= 1.
        is_self_signed: Whether subject and issuer names are equal. This
            is a naming property only; it does not prove the signature.
        fingerprint: SHA-256 fingerprint of the DER encoding, hex encoded.
        self_signature_verified: Whether the certificate's signature was
            cryptographically verified against its own public key. Only
            meaningful for a self-signed root candidate.
    """

    depth: int
    subject: str = ""
    issuer: str = ""
    key_algorithm: str = ""
    curve: str = ""
    is_ca: bool = False
    is_self_signed: bool = False
    fingerprint: str = ""
    self_signature_verified: bool = False

    @property
    def is_p256(self) -> bool:
        """Whether this certificate's key is ECDSA on the P-256 curve.

        Returns:
            True if the EC curve is a P-256 alias, False otherwise
            (including non-EC keys, which have no curve).
        """
        return self.curve.strip().lower() in P256_CURVES


@dataclass
class ChainVerdict:
    """Verdict of evaluating a presented certificate chain.

    Attributes:
        status: ``PASS``, ``FAIL`` or ``MANUAL``. ``MANUAL`` means the
            presented material was not enough to decide (missing root,
            unparsable block, unverifiable signature), never a guess.
        reason: Human-readable explanation of the verdict.
        certificates: Parsed certificates, leaf first.
        p256_ca_subjects: Subjects of P-256 CA certificates found.
        root_verified: Whether the chain ends in a root whose
            self-signature verified and every link below it verified
            against its issuer in the chain.
    """

    status: str  # PASS, FAIL, or MANUAL
    reason: str
    certificates: list = field(default_factory=list)
    p256_ca_subjects: list = field(default_factory=list)
    root_verified: bool = False


def split_pem_chain(pem: str) -> list:
    """Split PEM text into individual certificate blocks.

    Args:
        pem: PEM-encoded text possibly holding several certificates.

    Returns:
        List of ``-----BEGIN CERTIFICATE-----`` blocks, in order.
    """
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem or "", re.S
    )


def _fingerprint(pem: str) -> str:
    """Return the SHA-256 fingerprint of a PEM certificate's DER bytes."""
    body = re.sub(r"-----[^-]+-----", "", pem)
    try:
        der = base64.b64decode(re.sub(r"\s+", "", body), validate=True)
    except Exception:
        return ""
    return hashlib.sha256(der).hexdigest()


def _verify_signature(issuer_public_key, cert) -> bool:
    """Verify a cryptography certificate's signature with an issuer key."""
    from cryptography.hazmat.primitives.asymmetric import (
        dsa,
        ec,
        ed448,
        ed25519,
        padding,
        rsa,
    )

    try:
        # Preferred: parameters exactly as encoded in the certificate
        # (covers ECDSA and RSASSA-PSS). Older cryptography versions may
        # not expose them, so fall through to the explicit forms below.
        params = getattr(cert, "signature_algorithm_parameters", None)
        if params is not None and isinstance(
            issuer_public_key, ec.EllipticCurvePublicKey
        ):
            issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes, params)
            return True
        if params is not None and isinstance(issuer_public_key, rsa.RSAPublicKey):
            issuer_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                params,
                cert.signature_hash_algorithm,
            )
            return True
        if isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
            issuer_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
        elif isinstance(issuer_public_key, rsa.RSAPublicKey):
            issuer_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
        elif isinstance(issuer_public_key, dsa.DSAPublicKey):
            issuer_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                cert.signature_hash_algorithm,
            )
        elif isinstance(
            issuer_public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)
        ):
            issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
    except Exception:
        return False
    return True


def _parse_with_cryptography(pem: str, depth: int):
    """Parse one PEM block with cryptography; return (ChainCertificate, cert)."""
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
    is_self_signed = subject == issuer
    parsed = ChainCertificate(
        depth=depth,
        subject=subject,
        issuer=issuer,
        key_algorithm=key_algorithm,
        curve=curve,
        is_ca=is_ca,
        is_self_signed=is_self_signed,
        fingerprint=_fingerprint(pem),
        self_signature_verified=(
            _verify_signature(public_key, cert) if is_self_signed else False
        ),
    )
    return parsed, cert


def _openssl_verify(issuer_pem: str, cert_pem: str, partial_chain: bool = True) -> bool:
    """Verify cert_pem was signed by issuer_pem using the openssl CLI.

    ``-partial_chain`` lets a non-self-signed intermediate in ``issuer_pem``
    act as the trust anchor for a chain link. It must be turned off when
    verifying a root's self-signature: with ``-partial_chain`` OpenSSL
    trusts the presented certificate as an anchor without checking its
    self-signature, so a forged root would pass.
    """
    try:
        with tempfile.TemporaryDirectory() as tmp:
            issuer_path = Path(tmp) / "issuer.pem"
            cert_path = Path(tmp) / "cert.pem"
            issuer_path.write_text(issuer_pem)
            cert_path.write_text(cert_pem)
            command = [
                "openssl",
                "verify",
                "-check_ss_sig",
                "-no_check_time",
                "-CAfile",
                str(issuer_path),
                str(cert_path),
            ]
            if partial_chain:
                command.insert(2, "-partial_chain")
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=10,
            )
        return proc.returncode == 0 and proc.stdout.strip().endswith(": OK")
    except Exception:
        return False


def _parse_with_openssl(pem: str, depth: int) -> ChainCertificate:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-issuer", "-text"],
        input=pem,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        raise ValueError("openssl could not parse certificate block")
    text = proc.stdout
    subject = issuer = key_algorithm = curve = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("subject="):
            subject = stripped[len("subject=") :]
        elif stripped.startswith("issuer="):
            issuer = stripped[len("issuer=") :]
    match = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if match:
        key_algorithm = match.group(1)
    match = re.search(r"(?:ASN1 OID|NIST CURVE):\s*([A-Za-z0-9\- ]+)", text)
    if match:
        curve = match.group(1).strip()
    # Follow an explicit BasicConstraints CA flag (including CA:FALSE at
    # depth >= 1); infer from depth only when the extension is absent,
    # matching the cryptography parser.
    basic_constraints = re.search(
        r"X509v3 Basic Constraints:[^\n]*\n\s*CA:(TRUE|FALSE)", text
    )
    is_ca = basic_constraints.group(1) == "TRUE" if basic_constraints else depth > 0
    # Compare names only; the self-signature check below stays the gate,
    # so an empty subject/issuer pair matches the cryptography parser.
    is_self_signed = subject == issuer
    return ChainCertificate(
        depth=depth,
        subject=subject,
        issuer=issuer,
        key_algorithm=key_algorithm,
        curve=curve,
        is_ca=is_ca,
        is_self_signed=is_self_signed,
        fingerprint=_fingerprint(pem),
        self_signature_verified=(
            _openssl_verify(pem, pem, partial_chain=False) if is_self_signed else False
        ),
    )


def parse_certificate(pem: str, depth: int) -> ChainCertificate:
    """Parse a single PEM certificate block.

    Args:
        pem: One ``-----BEGIN CERTIFICATE-----`` block.
        depth: Position in the chain; 0 is the leaf.

    Returns:
        The parsed certificate summary.

    Raises:
        ValueError: If the block cannot be parsed as a certificate.
    """
    try:
        parsed, _ = _parse_with_cryptography(pem, depth)
        return parsed
    except ImportError:
        return _parse_with_openssl(pem, depth)


def _issuer_is_ca(cert) -> bool:
    """Whether a cryptography certificate may act as an issuer.

    An explicit BasicConstraints ``CA:FALSE`` disqualifies the certificate.
    A certificate without BasicConstraints stays eligible, matching the
    OpenSSL fallback, which infers CA status from depth when the extension
    is absent.
    """
    from cryptography import x509

    try:
        constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        return True
    return bool(constraints.ca)


def _chain_linkage_verified(blocks: list, certs: list) -> bool:
    """Verify every certificate was signed by the next one in the chain.

    Args:
        blocks: PEM blocks in presented order, leaf first.
        certs: Parsed cryptography certificates, or None entries when the
            openssl fallback parsed the chain.

    Returns:
        True only if every link verifies and each issuer is eligible to
        act as a CA (its BasicConstraints is not CA:FALSE); a
        single-certificate chain has no links and returns True.
    """
    for index in range(len(blocks) - 1):
        if certs[index] is not None and certs[index + 1] is not None:
            if not _issuer_is_ca(certs[index + 1]):
                return False
            if not _verify_signature(certs[index + 1].public_key(), certs[index]):
                return False
        elif not _openssl_verify(blocks[index + 1], blocks[index]):
            return False
    return True


def evaluate_chain(leaf_pem: str, chain_pem: str = "") -> ChainVerdict:
    """Evaluate a leaf plus its presented chain for a P-256 CA.

    ``leaf_pem`` may hold a full leaf-first chain (GCP style) and
    ``chain_pem`` the remaining chain starting at the intermediate (AWS
    ACM ``CertificateChain`` style), which may repeat the leaf. Every
    supplied block is evaluated; duplicates are removed by certificate
    fingerprint, never by name.

    Args:
        leaf_pem: PEM leaf certificate, or a full leaf-first chain.
        chain_pem: PEM chain starting at the intermediate, if separate.

    Returns:
        FAIL if a CA certificate uses P-256. A certificate counts as a CA
        when basicConstraints marks CA:TRUE at any position (including
        the leaf slot) or when depth >= 1 and the extension is absent; an
        end-entity leaf (CA:FALSE) never counts. PASS only if no P-256 CA
        is present and the chain terminates in a root whose
        self-signature and every chain link verified; MANUAL otherwise
        (missing leaf or root, unverifiable root, incomplete or unparsable
        block, no material).
    """
    leaf_blocks = split_pem_chain(leaf_pem)
    chain_blocks = split_pem_chain(chain_pem)
    # An incomplete (truncated) PEM block or any other text outside
    # complete blocks must not be silently dropped: the remaining chain
    # could otherwise return PASS on partial material.
    for pem in (leaf_pem, chain_pem):
        residue = re.sub(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            "",
            pem or "",
            flags=re.S,
        )
        if residue.strip():
            return ChainVerdict(
                "MANUAL",
                "The presented chain contains an incomplete certificate "
                "block or data outside certificate blocks, so the CA chain "
                "could not be verified.",
            )
    if not leaf_blocks and not chain_blocks:
        return ChainVerdict("MANUAL", "No certificate material was available.")
    if not leaf_blocks:
        # Without a leaf, chain_pem's first CA would silently take the
        # depth 0 position and be evaluated as an end-entity leaf (e.g. a
        # CA without BasicConstraints would escape P-256 CA detection).
        return ChainVerdict(
            "MANUAL",
            "No leaf certificate was presented, so the CA chain could not "
            "be evaluated.",
        )

    # GCP style puts the full leaf-first chain in ``leaf_pem``; ACM style
    # passes the leaf separately and may repeat the leaf at the start of
    # ``chain_pem``. Merge all supplied blocks and drop duplicate
    # certificates by fingerprint (identical DER bytes), never by
    # subject/issuer names, which distinct certificates can share.
    blocks = []
    seen_fingerprints = set()
    for block in leaf_blocks + chain_blocks:
        fingerprint = _fingerprint(block)
        if fingerprint and fingerprint in seen_fingerprints:
            continue
        if fingerprint:
            seen_fingerprints.add(fingerprint)
        blocks.append(block)

    certificates = []
    parsed_certs = []
    for depth, block in enumerate(blocks):
        try:
            try:
                parsed, cert = _parse_with_cryptography(block, depth)
            except ImportError:
                parsed, cert = _parse_with_openssl(block, depth), None
        except Exception:
            return ChainVerdict(
                "MANUAL",
                "A certificate block in the presented chain could not be "
                "parsed, so the CA chain could not be verified.",
            )
        certificates.append(parsed)
        parsed_certs.append(cert)

    # A CA-flagged certificate in the leaf slot still counts as a CA, while
    # an explicit CA:FALSE at any depth never does. Both parsers infer CA
    # status from depth >= 1 only when BasicConstraints is absent, so
    # ``is_ca`` alone is the CA test.
    ca_certificates = [c for c in certificates if c.is_ca]
    p256_cas = [c for c in ca_certificates if c.is_p256]
    # The root need not be the last presented certificate: providers may
    # append extra (e.g. cross-signed) certificates after it. The root
    # counts as verified when a self-signed certificate whose
    # self-signature verifies terminates a fully linked chain from the
    # leaf. Name equality alone never verifies a root.
    root_verified = any(
        certificate.is_self_signed
        and certificate.self_signature_verified
        and _chain_linkage_verified(blocks[: index + 1], parsed_certs[: index + 1])
        for index, certificate in enumerate(certificates)
        if index >= 1
    )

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
            "No P-256 intermediate CA found, but the root CA was not "
            "present in the chain or its signature could not be verified.",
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
