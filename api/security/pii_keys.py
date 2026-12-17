"""Per-parcel envelope keys in a separately managed, non-snapshotted key volume."""

from __future__ import annotations

import os
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyStoreUnavailable(RuntimeError):
    pass


class ParcelKeyStore:
    def __init__(self, directory: str | None) -> None:
        if not directory or not Path(directory).is_absolute():
            raise KeyStoreUnavailable("GIS_PII_KEY_DIRECTORY must identify the separate key volume")
        self.directory = Path(directory)
        if not self.directory.is_dir() or self.directory.stat().st_mode & 0o077:
            raise KeyStoreUnavailable("PII key volume is unavailable or not private")

    def _path(self, key_id: str) -> Path:
        return self.directory / UUID(key_id).hex

    def _sync_directory(self) -> None:
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def create(self) -> tuple[str, bytes]:
        key_id = uuid4().hex
        key = AESGCM.generate_key(bit_length=256)
        path = self._path(key_id)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(key)
                file.flush()
                os.fsync(file.fileno())
            self._sync_directory()
        except OSError:
            path.unlink(missing_ok=True)
            raise
        return key_id, key

    def get(self, key_id: str) -> bytes:
        return self._path(key_id).read_bytes()

    def destroy(self, key_id: str) -> None:
        self._path(key_id).unlink(missing_ok=True)
        self._sync_directory()
