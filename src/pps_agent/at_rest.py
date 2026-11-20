"""AES-256-GCM protection for capture and Zeek artifacts stored on disk.

Set PPS_AT_REST_KEY to 64 hexadecimal characters (32 random bytes). Keep this
key outside the results directory and back it up securely; losing it makes
protected captures and logs unrecoverable.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"PPSENC1"
NONCE_BYTES = 12


def encryption_key() -> bytes | None:
    value = os.environ.get("PPS_AT_REST_KEY", "").strip()
    if not value:
        if os.environ.get("PPS_REQUIRE_AT_REST_ENCRYPTION", "0") == "1":
            raise RuntimeError("PPS_AT_REST_KEY is required when at-rest encryption is enforced")
        return None
    try:
        key = bytes.fromhex(value)
    except ValueError as exc:
        raise RuntimeError("PPS_AT_REST_KEY must be 64 hexadecimal characters") from exc
    if len(key) != 32:
        raise RuntimeError("PPS_AT_REST_KEY must decode to exactly 32 bytes (AES-256)")
    return key


def is_encrypted(path: Path | str) -> bool:
    return Path(path).suffix == ".enc"


def encrypt_file(path: Path | str) -> Path:
    """Encrypt one file with AES-256-GCM, remove plaintext, and return .enc path."""
    source = Path(path)
    if not source.is_file() or is_encrypted(source):
        return source
    key = encryption_key()
    if key is None:
        return source
    plaintext = source.read_bytes()
    import secrets
    nonce = secrets.token_bytes(NONCE_BYTES)
    # Bind ciphertext to its original filename so renaming/tampering is detected.
    encrypted = MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, source.name.encode())
    target = source.with_name(source.name + ".enc")
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_bytes(encrypted)
    os.replace(temporary, target)
    source.unlink()
    return target


def decrypt_bytes(path: Path | str) -> bytes:
    source = Path(path)
    data = source.read_bytes()
    if not is_encrypted(source):
        return data
    key = encryption_key()
    if key is None:
        raise RuntimeError("PPS_AT_REST_KEY is required to read encrypted PPS artifacts")
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + NONCE_BYTES + 16:
        raise ValueError(f"Invalid encrypted PPS artifact: {source.name}")
    nonce_start = len(MAGIC)
    nonce = data[nonce_start:nonce_start + NONCE_BYTES]
    ciphertext = data[nonce_start + NONCE_BYTES:]
    original_name = source.name[:-4]
    return AESGCM(key).decrypt(nonce, ciphertext, original_name.encode())


def read_text(path: Path | str, encoding: str = "utf-8") -> str:
    return decrypt_bytes(path).decode(encoding)


@contextmanager
def decrypted_temp_file(path: Path | str) -> Iterator[Path]:
    """Yield a temporary plaintext copy for libraries that require a filesystem path."""
    source = Path(path)
    if not is_encrypted(source):
        yield source
        return
    suffix = source.name[:-4]
    fd, temp_name = tempfile.mkstemp(prefix="pps-decrypt-", suffix="-" + suffix)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(decrypt_bytes(source))
        yield Path(temp_name)
    finally:
        Path(temp_name).unlink(missing_ok=True)


def encrypt_session_artifacts(session_dir: Path | str) -> list[Path]:
    """Encrypt capture files and Zeek logs after analysis has finished."""
    root = Path(session_dir)
    protected: list[Path] = []
    candidates = list(root.glob("capture.pcap")) + list(root.glob("capture.pcapng"))
    zeek_dir = root / "zeek"
    if zeek_dir.is_dir():
        candidates.extend(sorted(zeek_dir.glob("*.log")))
    for path in candidates:
        encrypted = encrypt_file(path)
        if encrypted != path:
            protected.append(encrypted)
    return protected
