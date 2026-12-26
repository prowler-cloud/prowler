"""Synthetic-chain tests for the P-256 CA verdict logic.

All certificates are generated locally with openssl; no real domains,
accounts, or employer data are involved.
"""

import subprocess

import pytest

from prowler.lib.crypto import certificate_chain
from prowler.lib.crypto.certificate_chain import evaluate_chain


def _run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True)


def _make_ca(
    tmp_path, name, curve=None, rsa_bits=None, issuer=None, ca=True, subject=None
):
    key = tmp_path / f"{name}.key"
    cert = tmp_path / f"{name}.pem"
    subject = subject or f"/CN={name}"
    if rsa_bits:
        _run("openssl", "genrsa", "-out", str(key), str(rsa_bits), cwd=tmp_path)
    else:
        _run(
            "openssl",
            "ecparam",
            "-genkey",
            "-name",
            curve,
            "-noout",
            "-out",
            str(key),
            cwd=tmp_path,
        )
    if issuer is None:
        _run(
            "openssl",
            "req",
            "-x509",
            "-new",
            "-key",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-subj",
            subject,
            "-addext",
            (
                "basicConstraints=critical,CA:TRUE"
                if ca
                else "basicConstraints=critical,CA:FALSE"
            ),
            cwd=tmp_path,
        )
    else:
        csr = tmp_path / f"{name}.csr"
        _run(
            "openssl",
            "req",
            "-new",
            "-key",
            str(key),
            "-out",
            str(csr),
            "-subj",
            subject,
            cwd=tmp_path,
        )
        _sign(tmp_path, name, issuer, csr, cert, ca=ca)
    return cert.read_text()


def _make_without_basic_constraints(tmp_path, name, curve, issuer):
    """Issue an intermediate signed by issuer with no BasicConstraints."""
    key = tmp_path / f"{name}.key"
    csr = tmp_path / f"{name}.csr"
    cert = tmp_path / f"{name}.pem"
    ext = tmp_path / f"{name}.ext"
    ext.write_text("subjectAltName=DNS:example.com\n")
    _run(
        "openssl",
        "ecparam",
        "-genkey",
        "-name",
        curve,
        "-noout",
        "-out",
        str(key),
        cwd=tmp_path,
    )
    _run(
        "openssl",
        "req",
        "-new",
        "-key",
        str(key),
        "-out",
        str(csr),
        "-subj",
        f"/CN={name}",
        cwd=tmp_path,
    )
    _run(
        "openssl",
        "x509",
        "-req",
        "-in",
        str(csr),
        "-CA",
        str(tmp_path / f"{issuer}.pem"),
        "-CAkey",
        str(tmp_path / f"{issuer}.key"),
        "-CAcreateserial",
        "-out",
        str(cert),
        "-days",
        "30",
        "-extfile",
        str(ext),
        cwd=tmp_path,
    )
    return cert.read_text()


def _sign(tmp_path, name, issuer, csr, cert, ca):
    ext = tmp_path / f"{name}.ext"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\n"
        if ca
        else "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:example.com\n"
    )
    _run(
        "openssl",
        "x509",
        "-req",
        "-in",
        str(csr),
        "-CA",
        str(tmp_path / f"{issuer}.pem"),
        "-CAkey",
        str(tmp_path / f"{issuer}.key"),
        "-CAcreateserial",
        "-out",
        str(cert),
        "-days",
        "30",
        "-extfile",
        str(ext),
        cwd=tmp_path,
    )


def _make_leaf(tmp_path, name, curve, issuer):
    key = tmp_path / f"{name}.key"
    csr = tmp_path / f"{name}.csr"
    cert = tmp_path / f"{name}.pem"
    _run(
        "openssl",
        "ecparam",
        "-genkey",
        "-name",
        curve,
        "-noout",
        "-out",
        str(key),
        cwd=tmp_path,
    )
    _run(
        "openssl",
        "req",
        "-new",
        "-key",
        str(key),
        "-out",
        str(csr),
        "-subj",
        "/CN=example.com",
        cwd=tmp_path,
    )
    _sign(tmp_path, name, issuer, csr, cert, ca=False)
    return cert.read_text()


@pytest.fixture(scope="module")
def chains(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("chains")
    root384 = _make_ca(tmp, "root384", curve="secp384r1")
    inter256 = _make_ca(tmp, "inter256", curve="prime256v1", issuer="root384")
    inter384 = _make_ca(tmp, "inter384", curve="secp384r1", issuer="root384")
    leaf384_under256 = _make_leaf(tmp, "leaf384a", "secp384r1", issuer="inter256")
    leaf256_under384 = _make_leaf(tmp, "leaf256", "prime256v1", issuer="inter384")
    leaf384_under384 = _make_leaf(tmp, "leaf384b", "secp384r1", issuer="inter384")
    return {
        "root384": root384,
        "inter256": inter256,
        "inter384": inter384,
        "leaf384_under256": leaf384_under256,
        "leaf256_under384": leaf256_under384,
        "leaf384_under384": leaf384_under384,
    }


@pytest.fixture(scope="module")
def edge_chains(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("edge_chains")
    root384 = _make_ca(tmp, "root384", curve="secp384r1")
    # P-256 CA (CA:TRUE) that ends up in the leaf slot.
    ca256_leaf_slot = _make_ca(tmp, "ca256leaf", curve="prime256v1", issuer="root384")
    # P-256 certificate with an explicit CA:FALSE at depth 1.
    nonca256 = _make_ca(tmp, "nonca256", curve="prime256v1", issuer="root384", ca=False)
    leaf_under_nonca = _make_leaf(tmp, "leaf384_nonca", "secp384r1", issuer="nonca256")
    # Self-signed P-256 certificate with an explicit CA:FALSE, and a P-384
    # leaf it signed: the chain presents no CA at all.
    self_nonca256 = _make_ca(tmp, "nonca256root", curve="prime256v1", ca=False)
    leaf_under_self_nonca = _make_leaf(
        tmp, "leaf384_self_nonca", "secp384r1", issuer="nonca256root"
    )
    # P-256 certificate at depth 1 with no BasicConstraints extension.
    nobc256 = _make_without_basic_constraints(tmp, "nobc256", "prime256v1", "root384")
    leaf_under_nobc = _make_leaf(tmp, "leaf384_nobc", "secp384r1", issuer="nobc256")
    # Self-signed root with an empty subject and issuer.
    root_empty = _make_ca(tmp, "rootempty", curve="secp384r1", subject="/")
    leaf_under_empty = _make_leaf(tmp, "leaf384_empty", "secp384r1", issuer="rootempty")
    return {
        "root384": root384,
        "ca256_leaf_slot": ca256_leaf_slot,
        "nonca256": nonca256,
        "leaf384_under_nonca": leaf_under_nonca,
        "self_nonca256": self_nonca256,
        "leaf384_under_self_nonca": leaf_under_self_nonca,
        "nobc256": nobc256,
        "leaf384_under_nobc": leaf_under_nobc,
        "root_empty": root_empty,
        "leaf384_under_empty": leaf_under_empty,
    }


def _evaluate_openssl_fallback(monkeypatch, leaf_pem, chain_pem=""):
    def _no_cryptography(*args, **kwargs):
        raise ImportError("cryptography disabled for fallback test")

    monkeypatch.setattr(certificate_chain, "_parse_with_cryptography", _no_cryptography)
    return evaluate_chain(leaf_pem, chain_pem)


def test_p256_intermediate_fails_even_with_p384_leaf(chains):
    verdict = evaluate_chain(
        chains["leaf384_under256"], chains["inter256"] + chains["root384"]
    )
    assert verdict.status == "FAIL"
    assert any("inter256" in subject for subject in verdict.p256_ca_subjects)


def test_p256_leaf_with_p384_chain_passes(chains):
    verdict = evaluate_chain(
        chains["leaf256_under384"], chains["inter384"] + chains["root384"]
    )
    assert verdict.status == "PASS"


def test_full_p384_chain_passes(chains):
    verdict = evaluate_chain(
        chains["leaf384_under384"], chains["inter384"] + chains["root384"]
    )
    assert verdict.status == "PASS"
    assert verdict.root_verified is True


def test_missing_root_is_manual_not_pass(chains):
    verdict = evaluate_chain(chains["leaf384_under384"], chains["inter384"])
    assert verdict.status == "MANUAL"
    assert verdict.root_verified is False


def test_no_chain_is_manual(chains):
    verdict = evaluate_chain(chains["leaf384_under384"], "")
    assert verdict.status == "MANUAL"


def test_missing_leaf_with_chain_is_manual_not_pass(chains):
    # Without a leaf, the first CA must not be promoted to depth 0 where
    # it would escape P-256 CA detection and return PASS.
    verdict = evaluate_chain("", chains["inter256"] + chains["root384"])
    assert verdict.status == "MANUAL"
    assert verdict.certificates == []


def test_intermediate_in_leaf_pem_preserved_with_separate_chain(chains):
    # leaf_pem carries the leaf plus a P-256 intermediate; chain_pem
    # carries only the root. The intermediate must not be discarded.
    verdict = evaluate_chain(
        chains["leaf384_under256"] + chains["inter256"], chains["root384"]
    )
    assert verdict.status == "FAIL"
    assert any("inter256" in subject for subject in verdict.p256_ca_subjects)


def test_gcp_style_chain_including_leaf(chains):
    pem_chain = chains["leaf384_under256"] + chains["inter256"] + chains["root384"]
    verdict = evaluate_chain(pem_chain, "")
    assert verdict.status == "FAIL"


def test_empty_material_is_manual():
    assert evaluate_chain("", "").status == "MANUAL"


def test_duplicated_leaf_deduplicated_by_fingerprint(chains):
    # GCP style chain that repeats the identical leaf block: the copy is
    # dropped by fingerprint so the P-256 intermediate stays at depth 1.
    pem_chain = (
        chains["leaf384_under256"]
        + chains["leaf384_under256"]
        + chains["inter256"]
        + chains["root384"]
    )
    verdict = evaluate_chain(pem_chain, "")
    assert verdict.status == "FAIL"
    assert len(verdict.certificates) == 3


def test_same_name_distinct_certificate_not_deduplicated(chains):
    # leaf256 and leaf384b share subject (CN=example.com) and issuer
    # (inter384) but are distinct certificates; name-based dedup would
    # wrongly drop the second one.
    pem_chain = (
        chains["leaf384_under384"]
        + chains["leaf256_under384"]
        + chains["inter384"]
        + chains["root384"]
    )
    verdict = evaluate_chain(pem_chain, "")
    assert len(verdict.certificates) == 4
    assert verdict.certificates[0].fingerprint != verdict.certificates[1].fingerprint


def test_unparsable_block_is_manual_not_raising(chains):
    garbage = (
        "-----BEGIN CERTIFICATE-----\n"
        "aGVsbG8gd29ybGQ=\n"
        "-----END CERTIFICATE-----\n"
    )
    verdict = evaluate_chain(chains["leaf384_under384"], garbage)
    assert verdict.status == "MANUAL"


def test_broken_chain_linkage_is_manual_not_pass(chains):
    # Leaf was issued by inter256, but the presented chain shows inter384:
    # no P-256 CA is presented, yet linkage cannot verify, so not PASS.
    verdict = evaluate_chain(
        chains["leaf384_under256"], chains["inter384"] + chains["root384"]
    )
    assert verdict.status == "MANUAL"
    assert verdict.root_verified is False


def test_forged_root_self_signature_is_manual_not_pass(tmp_path, monkeypatch):
    # Root candidate whose subject == issuer but whose signature was made
    # by a different key than its own public key: name equality alone
    # must not verify the root. The intermediate is signed by the root
    # candidate's key so chain linkage itself verifies, isolating the
    # self-signature failure.
    def keygen(name):
        _run(
            "openssl",
            "ecparam",
            "-genkey",
            "-name",
            "secp384r1",
            "-noout",
            "-out",
            str(tmp_path / f"{name}.key"),
            cwd=tmp_path,
        )

    def csr(name, cn):
        _run(
            "openssl",
            "req",
            "-new",
            "-key",
            str(tmp_path / f"{name}.key"),
            "-out",
            str(tmp_path / f"{name}.csr"),
            "-subj",
            f"/CN={cn}",
            cwd=tmp_path,
        )

    def sign(name, ca_cert, ca_key, ca):
        ext = tmp_path / f"{name}.ext"
        ext.write_text(
            "basicConstraints=critical,CA:TRUE\n"
            if ca
            else "basicConstraints=critical,CA:FALSE\n"
        )
        _run(
            "openssl",
            "x509",
            "-req",
            "-in",
            str(tmp_path / f"{name}.csr"),
            "-CA",
            str(tmp_path / ca_cert),
            "-CAkey",
            str(tmp_path / ca_key),
            "-CAcreateserial",
            "-out",
            str(tmp_path / f"{name}.pem"),
            "-days",
            "30",
            "-extfile",
            str(ext),
            cwd=tmp_path,
        )
        return (tmp_path / f"{name}.pem").read_text()

    # Signer root (key A) and presented root (key B), same CN.
    keygen("signer")
    _run(
        "openssl",
        "req",
        "-x509",
        "-new",
        "-key",
        str(tmp_path / "signer.key"),
        "-out",
        str(tmp_path / "signer.pem"),
        "-days",
        "30",
        "-subj",
        "/CN=forgedroot",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        cwd=tmp_path,
    )
    keygen("presented")
    csr("presented", "forgedroot")
    # Signed by key A: subject == issuer == CN=forgedroot, public key B.
    forged_root = sign("presented", "signer.pem", "signer.key", ca=True)
    # Intermediate signed by key B so linkage to the presented root holds.
    keygen("inter")
    csr("inter", "inter384")
    intermediate = sign("inter", "presented.pem", "presented.key", ca=True)
    keygen("leaf")
    csr("leaf", "example.com")
    leaf = sign("leaf", "inter.pem", "inter.key", ca=False)

    verdict = evaluate_chain(leaf, intermediate + forged_root)
    assert verdict.status == "MANUAL"
    assert verdict.root_verified is False
    assert verdict.certificates[-1].is_self_signed is True
    assert verdict.certificates[-1].self_signature_verified is False

    # The OpenSSL fallback must reject the same forged root: -partial_chain
    # must not be used for root self-signature verification.
    def _no_cryptography(*args, **kwargs):
        raise ImportError("cryptography disabled for fallback test")

    monkeypatch.setattr(certificate_chain, "_parse_with_cryptography", _no_cryptography)
    fallback = evaluate_chain(leaf, intermediate + forged_root)
    assert fallback.status == "MANUAL"
    assert fallback.root_verified is False
    assert fallback.certificates[-1].is_self_signed is True
    assert fallback.certificates[-1].self_signature_verified is False


def test_openssl_fallback_verifies_valid_root_self_signature(chains, monkeypatch):
    def _no_cryptography(*args, **kwargs):
        raise ImportError("cryptography disabled for fallback test")

    monkeypatch.setattr(certificate_chain, "_parse_with_cryptography", _no_cryptography)
    verdict = evaluate_chain(
        chains["leaf384_under384"], chains["inter384"] + chains["root384"]
    )
    assert verdict.status == "PASS"
    assert verdict.root_verified is True
    assert verdict.certificates[-1].self_signature_verified is True


def test_truncated_pem_block_is_manual_not_pass(chains):
    leaf = chains["leaf384_under384"]
    intermediate = chains["inter384"]
    root = chains["root384"]
    complete = evaluate_chain(leaf, intermediate + root)
    assert complete.status == "PASS"
    truncated = evaluate_chain(
        leaf, intermediate + root + "-----BEGIN CERTIFICATE-----\nMIIBtruncated\n"
    )
    assert truncated.status == "MANUAL"


def test_partial_pem_header_is_manual_not_pass(chains):
    # A fragment that is not a complete certificate block (a partial
    # header here) must not be silently dropped while complete blocks
    # verify.
    leaf = chains["leaf384_under384"]
    intermediate = chains["inter384"]
    root = chains["root384"]
    assert evaluate_chain(leaf, intermediate + root).status == "PASS"
    partial = evaluate_chain(
        leaf,
        intermediate + root + "-----BEGIN CERTIFICATE----\nMIIBpartial\n",
    )
    assert partial.status == "MANUAL"


def test_empty_subject_self_signed_root_verifies(edge_chains, monkeypatch):
    # A self-signed root with an empty subject and issuer must verify in
    # both parsers; the OpenSSL fallback used to skip the self-signature
    # check whenever the subject was empty.
    leaf = edge_chains["leaf384_under_empty"]
    root = edge_chains["root_empty"]
    verdict = evaluate_chain(leaf, root)
    assert verdict.status == "PASS"
    assert verdict.root_verified is True
    assert verdict.certificates[-1].is_self_signed is True
    assert verdict.certificates[-1].self_signature_verified is True

    fallback = _evaluate_openssl_fallback(monkeypatch, leaf, root)
    assert fallback.status == "PASS"
    assert fallback.root_verified is True
    assert fallback.certificates[-1].is_self_signed is True
    assert fallback.certificates[-1].self_signature_verified is True


def test_p256_ca_in_leaf_slot_fails(edge_chains, monkeypatch):
    # A P-256 CA (CA:TRUE) presented as the first block must still FAIL
    # even though its depth is 0.
    chain = edge_chains["ca256_leaf_slot"] + edge_chains["root384"]
    verdict = evaluate_chain(chain, "")
    assert verdict.status == "FAIL"
    assert any("ca256leaf" in subject for subject in verdict.p256_ca_subjects)

    fallback = _evaluate_openssl_fallback(monkeypatch, chain, "")
    assert fallback.status == "FAIL"
    assert any("ca256leaf" in subject for subject in fallback.p256_ca_subjects)


def test_p256_certificate_with_ca_false_is_not_a_p256_ca(edge_chains, monkeypatch):
    # A P-256 certificate with an explicit CA:FALSE at depth 1 is not a
    # CA, so it must not be reported as a P-256 CA in either parser. It is
    # also not an eligible issuer, so the link below the root cannot
    # verify and both parsers stay MANUAL instead of reporting FAIL or
    # PASS.
    leaf = edge_chains["leaf384_under_nonca"]
    chain = edge_chains["nonca256"] + edge_chains["root384"]
    verdict = evaluate_chain(leaf, chain)
    assert verdict.status == "MANUAL"
    assert verdict.root_verified is False
    assert verdict.certificates[1].is_ca is False
    assert verdict.p256_ca_subjects == []

    fallback = _evaluate_openssl_fallback(monkeypatch, leaf, chain)
    # OpenSSL refuses a CA:FALSE certificate as an issuer, so the fallback
    # cannot verify the link and stays MANUAL instead of reporting FAIL.
    assert fallback.status == "MANUAL"
    assert fallback.certificates[1].is_ca is False
    assert fallback.p256_ca_subjects == []


def test_self_signed_p256_ca_false_issuer_is_manual_not_pass(edge_chains, monkeypatch):
    # A P-384 CA:FALSE leaf signed by a self-signed P-256 certificate that
    # is itself CA:FALSE presents no CA at all. The cryptography path used
    # to accept the signature and return PASS because the depth >= 1
    # certificate slipped into ca_certificates; it must be MANUAL, like
    # the OpenSSL fallback.
    leaf = edge_chains["leaf384_under_self_nonca"]
    chain = edge_chains["self_nonca256"]
    verdict = evaluate_chain(leaf, chain)
    assert verdict.status == "MANUAL"
    assert verdict.root_verified is False
    assert verdict.certificates[1].is_ca is False
    assert verdict.p256_ca_subjects == []

    fallback = _evaluate_openssl_fallback(monkeypatch, leaf, chain)
    assert fallback.status == "MANUAL"
    assert fallback.root_verified is False
    assert fallback.certificates[1].is_ca is False
    assert fallback.p256_ca_subjects == []


def test_missing_basic_constraints_at_depth_one_still_counts_as_ca(
    edge_chains, monkeypatch
):
    # Without a BasicConstraints extension both parsers infer CA status
    # from depth >= 1, so a P-256 intermediate without the extension
    # still FAILs in both.
    leaf = edge_chains["leaf384_under_nobc"]
    chain = edge_chains["nobc256"] + edge_chains["root384"]
    verdict = evaluate_chain(leaf, chain)
    assert verdict.status == "FAIL"
    assert verdict.certificates[1].is_ca is True

    fallback = _evaluate_openssl_fallback(monkeypatch, leaf, chain)
    assert fallback.status == "FAIL"
    assert fallback.certificates[1].is_ca is True
