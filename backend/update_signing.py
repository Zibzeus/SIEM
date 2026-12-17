#!/usr/bin/env python3
"""Ed25519 + SHA-256 cryptographic signing and verification for RastroSOC agent/RTR updates."""
import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_KEY_PATH = "/etc/rastrosoc/update_signing.key"
DEFAULT_PUB_PATH = "/etc/rastrosoc/update_signing.pub"
SIGNATURE_FIELDS = ("ed25519_sig", "ed25519_pubkey_b64")


def _resolve_key_paths(key_path: str | None = None, pub_path: str | None = None) -> tuple[str, str]:
    kp = key_path or os.environ.get("RASTRO_UPDATE_SIGNING_KEY") or DEFAULT_KEY_PATH
    pp = pub_path or os.environ.get("RASTRO_UPDATE_SIGNING_PUB") or DEFAULT_PUB_PATH
    return kp, pp


def _load_private_key(key_path: str) -> Ed25519PrivateKey:
    with open(key_path, "rb") as f:
        raw = f.read().strip()
    if raw.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Signing key is not an Ed25519 private key")
        return loaded
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    decoded = base64.b64decode(raw, validate=True)
    if len(decoded) != 32:
        raise ValueError("Expected 32-byte raw or PEM Ed25519 private key")
    return Ed25519PrivateKey.from_private_bytes(decoded)


def load_public_key_b64(pub_path: str | None = None) -> str:
    _, pp = _resolve_key_paths(pub_path=pub_path)
    if not os.path.exists(pp):
        return ""
    with open(pp, "rb") as f:
        raw = f.read().strip()
    if raw.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_public_key(raw)
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("Public key is not an Ed25519 public key")
        raw_bytes = loaded.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw_bytes).decode("ascii")
    raw_bytes = base64.b64decode(raw, validate=True)
    if len(raw_bytes) != 32:
        raise ValueError("Expected 32-byte Ed25519 public key")
    return base64.b64encode(raw_bytes).decode("ascii")


def ensure_signing_keypair(key_path: str | None = None, pub_path: str | None = None) -> tuple[str, str]:
    """Load existing Ed25519 keypair or generate a new one atomically."""
    kp, pp = _resolve_key_paths(key_path, pub_path)
    os.makedirs(os.path.dirname(kp) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(pp) or ".", exist_ok=True)

    if os.path.exists(kp):
        priv = _load_private_key(kp)
    else:
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        tmp_k = f"{kp}.tmp.{os.getpid()}"
        fd = os.open(tmp_k, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        os.chmod(tmp_k, 0o600)
        os.replace(tmp_k, kp)

    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(raw_pub).decode("ascii")
    if not os.path.exists(pp):
        tmp_p = f"{pp}.tmp.{os.getpid()}"
        with open(tmp_p, "w", encoding="ascii") as f:
            f.write(pub_b64 + "\n")
        os.chmod(tmp_p, 0o644)
        os.replace(tmp_p, pp)
    return kp, pub_b64


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Serialize manifest deterministically without signature fields."""
    clean = {k: v for k, v in (manifest or {}).items() if k not in SIGNATURE_FIELDS}
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_manifest(
    manifest: dict[str, Any],
    key_path: str | None = None,
    pub_path: str | None = None,
) -> dict[str, Any]:
    """Return a copy of manifest signed with Ed25519 signature over canonical payload."""
    kp, pub_b64 = ensure_signing_keypair(key_path, pub_path)
    priv = _load_private_key(kp)
    payload = canonical_manifest_bytes(manifest)
    sig_b64 = base64.b64encode(priv.sign(payload)).decode("ascii")
    signed = {k: v for k, v in manifest.items() if k not in SIGNATURE_FIELDS}
    signed["ed25519_pubkey_b64"] = pub_b64
    signed["ed25519_sig"] = sig_b64
    return signed


def verify_manifest_signature(
    manifest: dict[str, Any],
    expected_pubkey_b64: str | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 signature on manifest and optional pinned base64 public key."""
    if not isinstance(manifest, dict):
        return False, "Manifest must be a JSON object"
    sig_b64 = str(manifest.get("ed25519_sig") or "").strip()
    pub_b64 = str(manifest.get("ed25519_pubkey_b64") or "").strip()
    if not sig_b64 or not pub_b64:
        return False, "Manifest missing ed25519_sig or ed25519_pubkey_b64"
    if expected_pubkey_b64:
        if not hmac.compare_digest(pub_b64, expected_pubkey_b64.strip()):
            return False, "Manifest public key does not match pinned trusted key"
    try:
        pub_bytes = base64.b64decode(pub_b64, validate=True)
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False, "Invalid Ed25519 key or signature length"
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, canonical_manifest_bytes(manifest))
        return True, "OK"
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except Exception as exc:
        return False, f"Signature parse error: {exc}"


def verify_file_sha256(data: bytes, expected_hex: str) -> bool:
    """Verify SHA-256 hex digest in constant time."""
    exp = str(expected_hex or "").strip().lower()
    if len(exp) != 64:
        return False
    actual = hashlib.sha256(data).hexdigest().lower()
    return hmac.compare_digest(actual, exp)


def compute_sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()
