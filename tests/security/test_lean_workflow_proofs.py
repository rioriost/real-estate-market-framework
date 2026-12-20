"""The workflow certificate is checked by Lean and fails closed on source drift."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.security.lean_workflow_proofs import (
    MIGRATION_DIR,
    WORKFLOW_JOB_SOURCE,
    WORKFLOW_THEOREMS,
    WORKFLOW_VERIFIER,
    workflow_program,
    workflow_source,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def certificate():
    if shutil.which("lake") is None:
        pytest.skip("Lean toolchain is not installed")
    result = subprocess.run(
        ["lake", "env", "lean", WORKFLOW_VERIFIER],
        cwd=ROOT / "formal",
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def sources():
    return (
        {path.name: path.read_bytes() for path in (ROOT / MIGRATION_DIR).glob("*.sql")},
        (ROOT / WORKFLOW_JOB_SOURCE).read_bytes(),
    )


def test_workflow_certificate_compiles_and_matches_sources(certificate):
    assert certificate.keys() == {"proof_axioms", "program"}
    assert certificate["proof_axioms"].keys() == set(WORKFLOW_THEOREMS)
    assert all(set(deps) <= {"propext", "Quot.sound"} for deps in certificate["proof_axioms"].values())
    assert certificate["program"].encode() == workflow_source(ROOT)


@pytest.mark.parametrize(("filename", "before", "after"), [
    ("015_seal_dataset_staging.sql", b"AND stage_status IS NULL AND NOT is_frozen", b"AND NOT is_frozen"),
    ("015_seal_dataset_staging.sql", b"ARRAY[OLD.release_id, NEW.release_id]", b"ARRAY[NEW.release_id]"),
    ("015_seal_dataset_staging.sql", b" - 'is_frozen' = to_jsonb(OLD) - 'is_frozen'", b" IS NOT NULL"),
    ("016_dataset_publication_integrity.sql", b"AND s.tenant_id = p_tenant", b""),
    ("016_dataset_publication_integrity.sql", b"AND r.dataset_kind = p_kind AND r.is_frozen", b"AND r.dataset_kind = p_kind"),
    ("016_dataset_publication_integrity.sql", b"THEN NEW.previous_release IS NOT DISTINCT FROM OLD.previous_release", b"THEN TRUE"),
    ("017_catchment_source_kinds.sql", b"FOREIGN KEY (release_id, dataset_kind)", b"FOREIGN KEY (release_id)"),
])
def test_lean_certificate_rejects_sql_policy_mutations(certificate, sources, filename, before, after):
    migrations, worker = sources
    assert before in migrations[filename]
    changed = {**migrations, filename: migrations[filename].replace(before, after, 1)}
    assert workflow_program(changed, worker) != certificate["program"].encode()


@pytest.mark.parametrize(("before", "after"), [
    (b"AND (r.is_frozen OR r.stage_status = 'sealed')", b"AND TRUE"),
    (b"FOR NO KEY UPDATE OF r", b"FOR KEY SHARE OF r"),
    (b"ON CONFLICT (tenant_id, dataset_kind) DO UPDATE", b"ON CONFLICT (tenant_id) DO UPDATE"),
    (b"current_release = previous_release, previous_release = NULL", b"current_release = previous_release"),
    (b"dataset_kind = %s AND current_release = %s AND previous_release IS NOT NULL", b"dataset_kind = %s"),
])
def test_lean_certificate_rejects_worker_sql_mutations(certificate, sources, before, after):
    migrations, worker = sources
    assert before in worker
    # The same readiness predicate also occurs in the preceding stage method.
    publish_start = worker.index(b"    def publish(")
    changed = worker[:publish_start] + worker[publish_start:].replace(before, after, 1)
    assert workflow_program(migrations, changed) != certificate["program"].encode()


@pytest.mark.parametrize(("before", "after"), [
    (b"if not frozen:\n", b"if frozen:\n"),
    (b"(release, tenant),\n", b"(tenant, release),\n"),
    (b"    def publish(", b"    def publish(self):\n        return None\n\n    def publish("),
    (b"    def rollback(", b"    publish = None\n\n    def rollback("),
])
def test_workflow_extractor_rejects_worker_control_mutations(sources, before, after):
    migrations, worker = sources
    publish_start = worker.index(b"    def publish(")
    assert before in worker[publish_start:]
    changed = worker[:publish_start] + worker[publish_start:].replace(before, after, 1)
    with pytest.raises(ValueError, match="control flow differs|Unexpected or duplicate members"):
        workflow_program(migrations, changed)


def test_workflow_extractor_rejects_new_migrations_and_known_context_drift(sources):
    migrations, worker = sources
    with pytest.raises(ValueError, match="Unreviewed workflow migration sequence"):
        workflow_program({**migrations, "023_new_migration.sql": b"SELECT 1;\n"}, worker)
    filename = "021_frozen_zoning_features.sql"
    with pytest.raises(ValueError, match="Unreviewed change to workflow migration context"):
        workflow_program({**migrations, filename: migrations[filename] + b"\nSELECT 1;\n"}, worker)
