"""Per-parcel keys isolated from database backups; production wraps keys with Azure Key Vault."""

from __future__ import annotations

import base64
import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from azure.core.exceptions import AzureError
from azure.core.rest import HttpRequest
from azure.identity import ManagedIdentityCredential
from azure.keyvault.keys.crypto import CryptographyClient

KEY_ID_PATTERN = re.compile(r"https://[a-z0-9-]+\.vault\.azure\.net/keys/[A-Za-z0-9-]+/[0-9a-f]{32}")
ENVELOPE_PREFIX = b"gis-pii-envelope-v1\n"
RSA_WRAPPED_SIZES = {256, 384, 512}
VOLUME_ID_PATTERN = re.compile(r"[0-9a-f]{32}")
VOLUME_ID_FILE = ".gis-pii-volume-id"


class KeyStoreUnavailable(RuntimeError):
    pass


class KeyVaultWrappingKey:
    def __init__(self, key_id: str, client_id: str | None = None) -> None:
        if KEY_ID_PATTERN.fullmatch(key_id) is None:
            raise KeyStoreUnavailable("GIS_PII_KEY_VAULT_KEY_ID must be a versioned Azure Key Vault key URL")
        self.key_id = key_id
        self.client_id = client_id

    def _checked_id(self, envelope: bytes) -> tuple[str, bytes]:
        marker, _, fields = envelope.partition(b"\n")
        key_id_bytes, _, wrapped = fields.partition(b"\n")
        if marker + b"\n" != ENVELOPE_PREFIX or len(wrapped) not in RSA_WRAPPED_SIZES:
            raise KeyStoreUnavailable("PII key is not a managed envelope")
        try:
            key_id = key_id_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise KeyStoreUnavailable("Invalid PII key envelope") from exc
        if KEY_ID_PATTERN.fullmatch(key_id) is None or key_id.rsplit("/", 1)[0] != self.key_id.rsplit("/", 1)[0]:
            raise KeyStoreUnavailable("PII key envelope references a different wrapping key")
        return key_id, wrapped

    def _operate(self, key_id: str, operation: str, value: bytes) -> bytes:
        # Send the operation to Key Vault even when its SDK could wrap locally with a public key.
        request = HttpRequest(
            "POST",
            f"{key_id}/{operation}",
            params={"api-version": "2025-07-01"},
            json={"alg": "RSA-OAEP-256", "value": base64.urlsafe_b64encode(value).decode().rstrip("=")},
        )
        try:
            with ManagedIdentityCredential(client_id=self.client_id) as credential:
                client = CryptographyClient(
                    key_id, credential, retry_total=0, connection_timeout=5, read_timeout=10,
                    permit_redirects=False, verify_challenge_resource=True,
                )
                with client:
                    response = client.send_request(request)
                    response.raise_for_status()
                    if response.status_code != 200:
                        raise KeyStoreUnavailable("Key Vault did not complete the key operation")
                    result = response.json()
            if not isinstance(result, dict) or result.get("kid") != key_id:
                raise KeyStoreUnavailable("Key Vault returned a different wrapping key")
            encoded = result.get("value")
            if not isinstance(encoded, str) or re.fullmatch(r"[A-Za-z0-9_+/-]+={0,2}", encoded) is None:
                raise KeyStoreUnavailable("Key Vault returned an invalid cryptographic result")
            return base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        except (AzureError, ValueError) as exc:
            raise KeyStoreUnavailable("Key Vault key operation failed") from exc

    def wrap(self, key: bytes) -> bytes:
        wrapped = self._operate(self.key_id, "wrapkey", key)
        if len(wrapped) not in RSA_WRAPPED_SIZES:
            raise KeyStoreUnavailable("Key Vault returned an invalid wrapped parcel key")
        return ENVELOPE_PREFIX + self.key_id.encode("ascii") + b"\n" + wrapped

    def unwrap(self, envelope: bytes) -> bytes:
        key_id, wrapped = self._checked_id(envelope)
        key = self._operate(key_id, "unwrapkey", wrapped)
        if len(key) != 32:
            raise KeyStoreUnavailable("Key Vault returned an invalid parcel key")
        return key


class ParcelKeyStore:
    def __init__(
        self, directory: str | None, wrapping_key: KeyVaultWrappingKey | None = None, *, volume_id: str | None = None,
    ) -> None:
        if not directory or not Path(directory).is_absolute():
            raise KeyStoreUnavailable("GIS_PII_KEY_DIRECTORY must identify the separate key volume")
        if (wrapping_key is not None or volume_id is not None) and not VOLUME_ID_PATTERN.fullmatch(volume_id or ""):
            raise KeyStoreUnavailable("GIS_PII_KEY_VOLUME_ID must be the configured 32-character volume ID")
        self.directory = Path(directory)
        self.wrapping_key = wrapping_key
        self.volume_id = volume_id

    @classmethod
    def from_environment(cls) -> ParcelKeyStore:
        key_id = os.environ.get("GIS_PII_KEY_VAULT_KEY_ID")
        managed_identity = os.environ.get("GIS_PII_MANAGED_IDENTITY_CLIENT_ID")
        if key_id is None and (os.environ.get("APP_ENV", "").strip().lower() == "production" or managed_identity is not None):
            raise KeyStoreUnavailable("GIS_PII_KEY_VAULT_KEY_ID is required for managed PII keys")
        wrapping_key = KeyVaultWrappingKey(key_id, managed_identity) if key_id is not None else None
        return cls(os.environ.get("GIS_PII_KEY_DIRECTORY"), wrapping_key, volume_id=os.environ.get("GIS_PII_KEY_VOLUME_ID"))

    @contextmanager
    def _volume(self) -> Iterator[int]:
        # Verify the same directory descriptor used for key I/O, even if the mount path changes.
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise KeyStoreUnavailable("PII key volume must be owned by the process UID with mode 0700")
                if self.volume_id is not None:
                    expected = self.volume_id.encode("ascii") + b"\n"
                    try:
                        actual = self._read_file(fd, VOLUME_ID_FILE, len(expected) + 1)
                    except FileNotFoundError as exc:
                        raise KeyStoreUnavailable("PII key volume has no identity marker") from exc
                    if actual != expected:
                        raise KeyStoreUnavailable("PII key volume identity does not match")
                yield fd
            finally:
                os.close(fd)
        except OSError as exc:
            raise KeyStoreUnavailable("PII key volume I/O failed") from exc

    @staticmethod
    def _check_file(info: os.stat_result) -> None:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise KeyStoreUnavailable("Unexpected or linked file on the PII key volume")

    @classmethod
    def _read_file(cls, directory_fd: int, name: str, limit: int = -1) -> bytes:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(fd)
            cls._check_file(info)
            if name == VOLUME_ID_FILE and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
                raise KeyStoreUnavailable("PII key volume identity marker must be owned by the process UID with mode 0600")
            return file.read(limit)

    @staticmethod
    def _unlink(directory_fd: int, name: str) -> None:
        try:
            os.unlink(name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass

    @classmethod
    def _write_new(cls, directory_fd: int, name: str, contents: bytes) -> None:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(contents)
                file.flush()
                os.fsync(file.fileno())
        except OSError:
            cls._unlink(directory_fd, name)
            raise

    def persist_new(self, key_id: str, key: bytes) -> None:
        name = UUID(key_id).hex
        if len(key) != 32:
            raise KeyStoreUnavailable("PII parcel keys must be 256 bits")
        with self._volume() as fd:
            contents = self.wrapping_key.wrap(key) if self.wrapping_key is not None else key
            self._write_new(fd, name, contents)
            try:
                os.fsync(fd)
            except OSError:
                self._unlink(fd, name)
                raise

    def get(self, key_id: str) -> bytes:
        with self._volume() as fd:
            try:
                contents = self._read_file(fd, UUID(key_id).hex)
            except FileNotFoundError as exc:
                raise KeyStoreUnavailable("Parcel key is missing; erasure is not confirmed") from exc
        if self.wrapping_key is not None:
            return self.wrapping_key.unwrap(contents)
        if len(contents) != 32:
            raise KeyStoreUnavailable("PII key is not a local parcel key")
        return contents

    def destroy(self, key_id: str) -> None:
        name = UUID(key_id).hex
        entries = (f".wrap-{name}", name)
        with self._volume() as fd:
            for entry in entries:
                try:
                    self._check_file(os.stat(entry, dir_fd=fd, follow_symlinks=False))
                except FileNotFoundError:
                    continue
            for entry in entries:
                self._unlink(fd, entry)
            os.fsync(fd)

    def wrap_existing(self) -> int:
        wrapping_key = self.wrapping_key
        if wrapping_key is None:
            raise KeyStoreUnavailable("Wrapping existing keys requires GIS_PII_KEY_VAULT_KEY_ID")
        converted = 0
        with self._volume() as fd:
            for name in sorted(os.listdir(fd)):
                if VOLUME_ID_PATTERN.fullmatch(name) is None:
                    continue
                contents = self._read_file(fd, name)
                staged = f".wrap-{name}"
                self._unlink(fd, staged)
                if len(contents) != 32:
                    wrapping_key._checked_id(contents)
                    continue
                envelope = wrapping_key.wrap(contents)
                if wrapping_key.unwrap(envelope) != contents:
                    raise KeyStoreUnavailable("Wrapped parcel key did not round-trip; the original was not replaced")
                self._write_new(fd, staged, envelope)
                try:
                    os.replace(staged, name, src_dir_fd=fd, dst_dir_fd=fd)
                    os.fsync(fd)
                finally:
                    self._unlink(fd, staged)
                converted += 1
        return converted


if __name__ == "__main__":
    if sys.argv[1:] != ["wrap-existing"]:
        raise SystemExit("Usage: python -m api.security.pii_keys wrap-existing")
    try:
        count = ParcelKeyStore.from_environment().wrap_existing()
    except (KeyStoreUnavailable, OSError) as exc:
        raise SystemExit(f"PII key conversion stopped: {exc}") from None
    print(f"Wrapped {count} existing parcel keys")
