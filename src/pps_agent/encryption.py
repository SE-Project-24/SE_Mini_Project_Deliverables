
"""AES-256-GCM encryption for PPS files.

The operator supplies PPS_ENCRYPTION_PASSPHRASE at runtime.
The passphrase is never written to disk.
"""

import os
import struct
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"PPSENC01"
SALT_SIZE = 16
NONCE_PREFIX_SIZE = 8
KEY_SIZE = 32
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_PREFIX_SIZE
CHUNK_SIZE = 1024 * 1024


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("PPS encryption passphrase is required")
    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=2**14,
        r=8,
        p=1,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def get_passphrase() -> str:
    value = os.environ.get("PPS_ENCRYPTION_PASSPHRASE")
    if not value:
        raise RuntimeError(
            "Set PPS_ENCRYPTION_PASSPHRASE before starting PPS"
        )
    return value


class EncryptedWriter:
    """File-like writer encrypting every write with AES-256-GCM."""

    def __init__(self, path: Path, passphrase: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        password = passphrase if passphrase is not None else get_passphrase()

        salt = os.urandom(SALT_SIZE)
        self._prefix = os.urandom(NONCE_PREFIX_SIZE)
        self._key = _derive_key(password, salt)
        self._cipher = AESGCM(self._key)
        self._counter = 0
        self._file = self.path.open("xb")
        self._closed = False

        self._file.write(MAGIC + salt + self._prefix)
        self._file.flush()

    @property
    def closed(self):
        return self._closed

    def write(self, data: bytes):
        if self._closed:
            raise ValueError("write to closed encrypted file")
        if not isinstance(data, bytes):
            raise TypeError("encrypted writer accepts bytes only")
        if not data:
            return 0
        if self._counter > 0xFFFFFFFF:
            raise OverflowError("encrypted file chunk limit reached")

        counter = self._counter
        nonce = self._prefix + struct.pack(">I", counter)
        aad = struct.pack(">I", counter)
        encrypted = self._cipher.encrypt(nonce, data, aad)

        self._file.write(struct.pack(">I", len(encrypted)))
        self._file.write(encrypted)
        self._counter += 1
        return len(data)

    def flush(self):
        if not self._closed:
            self._file.flush()

    def close(self):
        if not self._closed:
            self._file.flush()
            self._file.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


def decrypt_file(source: Path, destination: Path, passphrase: str | None = None):
    """Decrypt an encrypted PPS file to a destination file."""
    source = Path(source)
    destination = Path(destination)
    password = passphrase if passphrase is not None else get_passphrase()

    with source.open("rb") as src:
        header = src.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE or not header.startswith(MAGIC):
            raise ValueError("File is not a PPS encrypted file")

        salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
        prefix = header[-NONCE_PREFIX_SIZE:]
        cipher = AESGCM(_derive_key(password, salt))

        destination.parent.mkdir(parents=True, exist_ok=True)
        counter = 0
        with destination.open("wb") as dst:
            while True:
                length_bytes = src.read(4)
                if not length_bytes:
                    break
                if len(length_bytes) != 4:
                    raise ValueError("Truncated encrypted file")

                length = struct.unpack(">I", length_bytes)[0]
                if length < 16 or length > CHUNK_SIZE + 16:
                    raise ValueError("Invalid encrypted chunk length")

                encrypted = src.read(length)
                if len(encrypted) != length:
                    raise ValueError("Truncated encrypted chunk")

                nonce = prefix + struct.pack(">I", counter)
                aad = struct.pack(">I", counter)
                dst.write(cipher.decrypt(nonce, encrypted, aad))
                counter += 1


@contextmanager
def decrypted_tempfile(source: Path, passphrase: str | None = None):
    """Provide a temporary plaintext file for tools such as Zeek and Scapy."""
    fd, name = tempfile.mkstemp(prefix="pps-decrypted-")
    os.close(fd)
    temp_path = Path(name)
    try:
        decrypt_file(source, temp_path, passphrase)
        yield temp_path
    finally:
        temp_path.unlink(missing_ok=True)
