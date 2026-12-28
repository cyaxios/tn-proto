import datetime
import json
from pathlib import Path

import polars as pl
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tn_polars import CompiledPolicy, Decision
from tn_polars.admission import admit
from tn_polars.c2pa_card import make_release_card, read_release_card, sign_release_card

TN_BODY = {
    "instruction": "Compute only the requested analytical transformation.",
    "use_for": "Internal risk reporting.",
    "do_not_use_for": "External disclosure.",
    "on_violation_or_error": "Record a policy violation.",
    "policy": "tn://policy/desk-risk@1",
}


class AllowingEvaluator:
    def decide(self, policy_input):
        return Decision(allow=True, reason="allowed for test", decision_id="d-1")


def policy():
    return CompiledPolicy.from_dict({
        "schema": "tn.polars-policy.v1",
        "policy_ref": TN_BODY["policy"],
        "fields": {"account_id": "public", "notional": "public",
                   "var_95": "confidential", "credit_spread": "confidential"},
        "release": {"public": {"allow_aggregates": True, "min_group_size": 5}},
    })


def matching_frame():
    return pl.LazyFrame({
        "account_id": ["a1"], "notional": [1_000_000.0],
        "var_95": [12.5], "credit_spread": [140.0],
    })


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key_usage(*, sign_certs):
    return x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=sign_certs,
        crl_sign=sign_certs, encipher_only=False, decipher_only=False)


def _make_certificate_chain():
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issuer_id = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("tn-polars test CA")).issuer_name(_name("tn-polars test CA"))
        .public_key(ca_key.public_key())
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(issuer_id, critical=False)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(sign_certs=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("tn-polars test signer")).issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(issuer_id, critical=False)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(sign_certs=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(
            [ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = (leaf_cert.public_bytes(serialization.Encoding.PEM)
                + ca_cert.public_bytes(serialization.Encoding.PEM))
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def released_manifest(tmp_path):
    frame = admit(matching_frame(), policy(), TN_BODY, AllowingEvaluator()).with_columns(
        (pl.col("var_95") * pl.col("credit_spread") / 100).alias("var_factor")
    ).select("account_id", "var_factor")
    artifact = frame.release(tmp_path / "risk.parquet", to="internal")
    return json.loads(artifact.manifest_path.read_text(encoding="utf-8"))


def test_signed_card_round_trips_the_release_assertion(tmp_path):
    manifest = released_manifest(tmp_path)
    card = make_release_card(manifest, tmp_path / "card.png")
    cert_pem, key_pem = _make_certificate_chain()
    signed = sign_release_card(manifest, card, tmp_path / "card-signed.png",
                               cert_pem=cert_pem, key_pem=key_pem)
    ca = x509.load_pem_x509_certificates(cert_pem)[-1].public_bytes(serialization.Encoding.PEM)
    with pytest.raises(ValueError, match="trusted signer"):
        read_release_card(signed)
    data = read_release_card(signed, trust_anchors=ca.decode())
    assert data["policy_ref"] == TN_BODY["policy"]
    assert data["file_sha256"] == manifest["file_sha256"]
    assert data["covered_columns"] == ["var_factor"]
    assert data["sensitivity_label"] == "Confidential - Third-Party Licensed"


def test_unsigned_card_is_refused(tmp_path):
    manifest = released_manifest(tmp_path)
    card = make_release_card(manifest, tmp_path / "card.png")
    with pytest.raises(Exception):
        read_release_card(card)


def test_card_with_changed_release_claim_is_refused(tmp_path):
    manifest = released_manifest(tmp_path)
    card = make_release_card(manifest, tmp_path / "card.png")
    cert, key = _make_certificate_chain()
    signed = sign_release_card(manifest, card, tmp_path / "signed.png", cert_pem=cert, key_pem=key)
    ca = x509.load_pem_x509_certificates(cert)[-1].public_bytes(serialization.Encoding.PEM)
    original = signed.read_bytes()
    modified = original.replace(b"desk-risk", b"desk-test", 1)
    assert original != modified
    signed.write_bytes(modified)
    with pytest.raises(ValueError, match="trusted signer"):
        read_release_card(signed, trust_anchors=ca.decode())
