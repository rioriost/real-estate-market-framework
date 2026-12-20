"""Exercise the source bridge and Lean on synthetic source mutations only."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.security import lean_erasure_proofs as proofs

ROOT = Path(__file__).resolve().parents[2]
INPUTS = (proofs.REPOSITORY, proofs.KEYS, proofs.CONNECT, proofs.MIGRATION, proofs.VERIFIER)


@pytest.fixture
def sources() -> dict[str, str]:
    return {path: (ROOT / path).read_text(encoding="utf-8") for path in INPUTS}


def mutated(sources: dict[str, str], path: str, old: str, new: str) -> str:
    assert old in sources[path]
    sources[path] = sources[path].replace(old, new, 1)
    return proofs._render(*(sources[source] for source in INPUTS))


@pytest.mark.parametrize(("path", "old", "new", "error"), [
    (proofs.REPOSITORY, 'conn.execute("SET synchronous_commit = on")',
     'conn.execute("SET synchronous_commit = off")', "synchronous transaction commit"),
    (proofs.REPOSITORY, "self._connect(autocommit=True) as conn", "self._connect() as conn", "autocommit connection"),
    (proofs.CONNECT, "autocommit=autocommit, password=token", "autocommit=False, password=token", "driver autocommit"),
    (proofs.REPOSITORY, "parcel_pseudo_id = %s FOR UPDATE", "parcel_pseudo_id = %s", "row lock"),
    (proofs.REPOSITORY, "(audit_id, tenant_id, parcel, actor, role, reason),",
     "(audit_id, tenant_id, parcel, role, actor, reason),", "audit table and parameter bindings"),
    (proofs.REPOSITORY, "key_id, _, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)",
     "key_id, _, shredded, request_audit_id = self._lock_pii(conn, parcel_pseudo_id, tenant_id)", "request row lock"),
    (proofs.REPOSITORY, "if (locked_key_id, locked_request_id) != (key_id, request_audit_id):",
     "if locked_request_id != request_audit_id:", "re-locked for completion"),
    (proofs.REPOSITORY, "self._keys().destroy(locked_key_id)",
     "self._keys().destroy(parcel_pseudo_id)", "completion bindings"),
    (proofs.REPOSITORY, "SET aead_ciphertext_b64 = 'SHREDDED', lot_number_hmac = 'SHREDDED',",
     "SET aead_ciphertext_b64 = 'SHREDDED', lot_number_hmac = 'SHREDDED', price_yen = 0,", "completion bindings"),
    (proofs.REPOSITORY, "UPDATE owner_pii.parcel_owner_vault\n                       SET aead_ciphertext_b64",
     "UPDATE gis_core.sale_record\n                       SET aead_ciphertext_b64", "completion bindings"),
    (proofs.KEYS, "os.unlink(name, dir_fd=directory_fd)", "os.unlink(name)", "relative unlink"),
    (proofs.KEYS, 'raise KeyStoreUnavailable("Parcel key is missing; erasure is not confirmed") from exc',
     "return bytes(32)", "missing-key error"),
    (proofs.MIGRATION, "BEFORE UPDATE ON owner_pii.parcel_owner_vault",
     "AFTER UPDATE ON owner_pii.parcel_owner_vault", "trigger or audit relationship"),
    (proofs.MIGRATION, "OR OLD.shred_request_audit_id IS NULL", "OR FALSE", "trigger or audit relationship"),
    (proofs.MIGRATION, "THEN '[ERASURE-PENDING]'", "THEN v.lot_number_masked", "erasure masked view"),
])
def test_source_bridge_rejects_unchecked_bindings(
    sources: dict[str, str], path: str, old: str, new: str, error: str,
) -> None:
    with pytest.raises(ValueError, match=error):
        mutated(sources, path, old, new)


def run_lean(source: str) -> subprocess.CompletedProcess[str]:
    if shutil.which("lake") is None:
        pytest.skip("Lake is required to check the translated erasure theorem")
    return subprocess.run(
        ["lake", "env", "lean", "--stdin"], cwd=ROOT / "formal",
        input=source, text=True, capture_output=True, timeout=60, check=False,
    )


def test_real_lean_audits_the_shipped_source() -> None:
    checked = run_lean(proofs.render(ROOT))
    assert checked.returncode == 0, checked.stdout + checked.stderr
    audited = json.loads(checked.stdout)
    assert audited.keys() == proofs.PROOF_SOURCES.keys()
    assert set(audited[proofs.ERASURE]) <= {"propext", "Quot.sound"}


@pytest.mark.parametrize(("path", "old", "new", "lean"), [
    (proofs.KEYS, 'entries = (f".wrap-{name}", name)', "entries = (name,)", "[.unlink .main, .sync]"),
    (proofs.KEYS, "                self._unlink(fd, entry)\n            os.fsync(fd)\n",
     "                self._unlink(fd, entry)\n", "[.unlink .staged, .unlink .main]"),
    (proofs.REPOSITORY, '            if request_audit_id is not None:\n'
     '                raise PiiErasurePendingError("Parcel PII is pending erasure")\n', "",
     "[.rejectShredded, .loadMain]"),
    (proofs.REPOSITORY, '            if request_audit_id is not None:\n'
     '                raise PiiErasurePendingError("Parcel PII is pending erasure")\n'
     '            key = self._keys().get(key_id)\n',
     '            key = self._keys().get(key_id)\n'
     '            if request_audit_id is not None:\n'
     '                raise PiiErasurePendingError("Parcel PII is pending erasure")\n',
     "[.rejectShredded, .loadMain, .rejectIntent]"),
])
def test_real_lean_refutes_weakened_runtime(
    sources: dict[str, str], path: str, old: str, new: str, lean: str,
) -> None:
    checked = mutated(sources, path, old, new)
    assert lean in checked
    result = run_lean(checked)
    assert result.returncode != 0
    assert "unsolved goals" in result.stdout + result.stderr


def test_real_lean_rejects_marking_completion_before_local_deletion(sources: dict[str, str]) -> None:
    source = sources[proofs.REPOSITORY]
    start = source.index("                try:\n                    self._keys().destroy(locked_key_id)")
    redact = source.index("                conn.execute(\n", start)
    audit = source.index("                audit_id = self._audit_pii(", redact)
    sources[proofs.REPOSITORY] = source[:start] + source[redact:audit] + source[start:redact] + source[audit:]
    checked = proofs._render(*(sources[path] for path in INPUTS))
    assert "[.redact, .destroyKey, .insertAudit]" in checked
    result = run_lean(checked)
    assert result.returncode != 0
    assert "unsolved goals" in result.stdout + result.stderr
