import json
from update_signing import (
    canonical_manifest_bytes,
    ensure_signing_keypair,
    sign_manifest,
    verify_file_sha256,
    verify_manifest_signature,
)


def test_ed25519_sign_and_verify_roundtrip(tmp_path):
    key_p = str(tmp_path / "update.key")
    pub_p = str(tmp_path / "update.pub")
    _, pub_b64 = ensure_signing_keypair(key_p, pub_p)

    manifest = {
        "rtr_version": "2.1.0",
        "sha256_py": "a" * 64,
        "sha256_ps1": "b" * 64,
    }
    signed = sign_manifest(manifest, key_path=key_p, pub_path=pub_p)
    ok, msg = verify_manifest_signature(signed, expected_pubkey_b64=pub_b64)
    assert ok, msg

    # Tampered hash must fail Ed25519 verification
    tampered = {**signed, "sha256_py": "c" * 64}
    ok_t, msg_t = verify_manifest_signature(tampered, expected_pubkey_b64=pub_b64)
    assert not ok_t
    assert "failed" in msg_t.lower() or "verification" in msg_t.lower()

    # Wrong pinned public key must fail even with valid signature from another key
    other_k = str(tmp_path / "other.key")
    other_pub = str(tmp_path / "other.pub")
    ensure_signing_keypair(other_k, other_pub)
    other_signed = sign_manifest(manifest, key_path=other_k, pub_path=other_pub)
    ok_pin, _ = verify_manifest_signature(other_signed, expected_pubkey_b64=pub_b64)
    assert not ok_pin


def test_canonical_manifest_excludes_sig_fields():
    m1 = {"b": 2, "a": 1, "ed25519_sig": "abc", "ed25519_pubkey_b64": "xyz"}
    m2 = {"a": 1, "b": 2}
    assert canonical_manifest_bytes(m1) == canonical_manifest_bytes(m2)
    assert json.loads(canonical_manifest_bytes(m1).decode("utf-8")) == {"a": 1, "b": 2}


def test_verify_file_sha256():
    payload = b"rastro-edr-binary"
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    assert verify_file_sha256(payload, digest)
    assert not verify_file_sha256(b"tampered", digest)
    assert not verify_file_sha256(payload, "short")
