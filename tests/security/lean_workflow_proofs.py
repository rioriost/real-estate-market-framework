"""Build the byte-equality input for the Lean PostgreSQL workflow certificate."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from hashlib import sha256
from pathlib import Path
from textwrap import dedent

WORKFLOW_VERIFIER = "VerifyWorkflow.lean"
WORKFLOW_THEOREMS = (
    "workflow_validated_stage_refines_contract",
    "workflow_stage_seal_refines_contract",
    "workflow_active_release_refines_contract",
)
WORKFLOW_JOB_SOURCE = "jobs/ingest_and_worker.py"
MIGRATION_DIR = "db/migrations"

# Migrations 015–017 are fully rendered by Lean. Pin all other reviewed migration
# inputs so that even an indirect override or an unrecognized new migration fails
# closed until reviewed, rather than trusting a search for object names.
_MIGRATIONS = {
    "001_gis_schema.sql": "70fc9885fff58fafb48caf3fd78ceff29d7e95d33891111f3dd65eb38851c6f8",
    "002_spatial_partitions_indexes.sql": "8665a8795712f7ac8ab2f7627d25885942238713f3b26ce3de0602b682afc474",
    "003_rls_and_entitlements.sql": "d3beef082e778929dc37a0a72e6d7b62ee3fb0b585774b015bf274f3ac9bfc03",
    "004_pii_and_anonymizer.sql": "cf4f499e92a961616b03a95aad4951eacb071301f422960c05d71be98089940b",
    "005_quality_hardening.sql": "56b159fbec74e0c92ccb4c7178b522d31a17f7b7f6a1c56cae2d169bd81e2ead",
    "006_release_safety.sql": "936c799257ccbda7c41289643e3b2f8c3fbab18dc5bf6eb7ab2cca297ff162e5",
    "007_gis_runtime.sql": "e526718df73b21645089c24445e907d1562f577eabe790dbb517f074e5aa7708",
    "008_fabric_snapshot_materialization.sql": "81ef4c0b09fecd2e8c0614ff078349c7a9c4e518ae23c78747084aaae5092197",
    "009_audit_ledger_outbox.sql": "60ee36c2a2d65d81303e0202eb36e3af7eb1bf66ecacde31ae0b3d85bda32b66",
    "010_pii_erasure_intent.sql": "278293c1b13eb6a35027a1b3ae0d56f556ba804525de36ec7f3f68f65fc37638",
    "011_frozen_release_features.sql": "2d4468fcea90dc8069636111690b1d30449225b3cdb8d17732275c5572750847",
    "012_review_run_integrity.sql": "9aa978e415852157fd0c7649dca72b1d234bad6d57c94d6f466238cd97e5ac0a",
    "013_run_evidence_projection.sql": "4c2d44bcb08934109b070d5e8fd44278f1e11797f1d225afd7de55712ed196e5",
    "014_review_entitlement.sql": "08e36f4ff1b83e560f0471bb833dfcef755e9c4bc482184d4ea9d26ff553491e",
    "015_seal_dataset_staging.sql": None,
    "016_dataset_publication_integrity.sql": None,
    "017_catchment_source_kinds.sql": None,
    "018_analysis_run_entitlement.sql": "d403a26432b1223a510bf0c4527930689aa5be61bb7fb9f03e2f2e88d00b0e67",
    "019_analysis_run_read_scope.sql": "aadf4cfe1fb084331fa650991dd923bf424accf9165612439890d8264146366e",
    "020_mesh_count_visibility.sql": "239831574db17eddba20e5f022dce4afc3cc5f61d6f658f707909809d4ab500f",
    "021_frozen_zoning_features.sql": "65b26b4cefa9b47bbe54972d63f21ac8087c29e7bba3828ad4e23c4521730dc4",
    "022_job_completion_deadline.sql": "91715b53cc6c9f6cfc549fb00a9c5bd711b4e2ff60573a49d4687d6f17f1132d",
}
WORKFLOW_SOURCES = tuple(
    f"{MIGRATION_DIR}/{name}" for name in _MIGRATIONS if name[:3] in {
        "001", "005", "007", "011", "015", "016", "017", "021",
    }
) + (WORKFLOW_JOB_SOURCE,)

_INHERITED_STATEMENTS = {
    "005": (("release-trigger", "TRIGGER trg_dataset_release_immutability"),),
    "007": (
        ("publication-table", "TABLE gis_core.dataset_publication"),
        ("stage-table", "TABLE gis_core.dataset_stage"),
        ("road-rows", "TRIGGER trg_frozen_road_features"),
        ("mesh-rows", "TRIGGER trg_frozen_mesh_features"),
    ),
    "011": (
        ("sale-rows", "TRIGGER trg_frozen_sale_features"),
        ("sale-truncate", "TRIGGER trg_sale_no_truncate"),
        ("road-truncate", "TRIGGER trg_road_no_truncate"),
        ("mesh-truncate", "TRIGGER trg_mesh_no_truncate"),
    ),
    "021": (
        ("zone-rows", "TRIGGER trg_frozen_zone_features"),
        ("zone-part-rows", "TRIGGER trg_frozen_zone_parts"),
        ("zone-truncate", "TRIGGER trg_zone_no_truncate"),
        ("zone-part-truncate", "TRIGGER trg_zone_parts_no_truncate"),
    ),
}

_PUBLISH = """
def publish(self, tenant: str, release: str) -> str:
    with psycopg.connect(self.dsn) as conn:
        row = conn.execute(select, (release, tenant)).fetchone()
        if row is None:
            raise LookupError("VALIDATED_DATASET_NOT_FOUND")
        kind, frozen = row
        if not frozen:
            conn.execute(freeze, (release,))
        conn.execute(upsert, (tenant, kind, release))
    return release
"""
_ROLLBACK = """
def rollback(self, tenant: str, kind: str, expected_current: str) -> str:
    with psycopg.connect(self.dsn) as conn:
        row = conn.execute(update, (tenant, kind, expected_current)).fetchone()
        if row is None:
            raise LookupError("ROLLBACK_TARGET_NOT_FOUND")
        return str(row[0])
"""
_INIT = """
def __init__(self, dsn: str) -> None:
    self.dsn = dsn
"""


def _statement(source: bytes, start: str) -> bytes:
    # Only used on pinned migrations, with a unique top-level, short DDL header.
    anchor = rb"^CREATE " + re.escape(start.encode()) + rb"(?=[ \n])"
    matches = list(re.finditer(anchor, source, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"Expected one inherited workflow statement: {start}")
    end = source.find(b";\n", matches[0].end())
    if end == -1 or source[matches[0].start():end].count(b"\n") > 8:
        raise ValueError(f"Unbounded inherited workflow statement: {start}")
    return source[matches[0].start():end + 2]


def _is_execute(node: ast.Call) -> bool:
    return (
        isinstance(node.func, ast.Attribute) and node.func.attr == "execute"
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "conn"
    )


class _SQLSlots(ast.NodeTransformer):
    def __init__(self, labels: tuple[str, ...]):
        self.labels = labels
        self.sql: list[tuple[str, bytes]] = []

    def visit_Call(self, node: ast.Call) -> ast.AST:
        if _is_execute(node):
            if (
                len(self.sql) >= len(self.labels) or not node.args
                or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str)
            ):
                raise ValueError("Expected one literal SQL program at each verified workflow call")
            label = self.labels[len(self.sql)]
            self.sql.append((label, (dedent(node.args[0].value).strip() + "\n").encode()))
            node.args[0] = ast.Name(id=label, ctx=ast.Load())
        return self.generic_visit(node)


def _method_sql(source: bytes) -> list[tuple[str, bytes]]:
    # Verify these method bodies, not Python module execution or external rebinding.
    try:
        module = ast.parse(source)
    except SyntaxError as error:
        raise ValueError("Invalid Python in the workflow implementation") from error
    classes = [
        node for node in module.body
        if isinstance(node, ast.ClassDef) and node.name == "PostGISDatasetStaging"
    ]
    if len(classes) != 1 or classes[0].decorator_list or classes[0].bases or classes[0].keywords:
        raise ValueError("Expected one plain PostGISDatasetStaging class")
    body = classes[0].body[1:] if ast.get_docstring(classes[0], clean=False) is not None else classes[0].body
    members = {node.name: node for node in body if isinstance(node, ast.FunctionDef)}
    if members.keys() != {"__init__", "stage", "publish", "rollback"} or len(body) != len(members):
        raise ValueError("Unexpected or duplicate members in PostGISDatasetStaging")
    if ast.dump(members["__init__"]) != ast.dump(ast.parse(_INIT).body[0]):
        raise ValueError("PostGISDatasetStaging connection binding differs from the verified workflow")
    result = []
    for name, expected, labels in (
        ("publish", _PUBLISH, ("select", "freeze", "upsert")),
        ("rollback", _ROLLBACK, ("update",)),
    ):
        slots = _SQLSlots(labels)
        shape = slots.visit(members[name])
        if ast.dump(shape) != ast.dump(ast.parse(expected).body[0]) or len(slots.sql) != len(labels):
            raise ValueError(f"PostGISDatasetStaging.{name} control flow differs from the verified workflow")
        result.extend((f"{name}:{label}", sql) for label, sql in slots.sql)
    return result


def workflow_program(migrations: Mapping[str, bytes], worker: bytes) -> bytes:
    """Check effective migration history and return the exact certificate input."""
    if migrations.keys() != _MIGRATIONS.keys():
        missing = sorted(_MIGRATIONS.keys() - migrations.keys())
        unknown = sorted(migrations.keys() - _MIGRATIONS.keys())
        raise ValueError(f"Unreviewed workflow migration sequence (missing: {missing}; unknown: {unknown})")
    fragments = []
    for filename, reviewed in _MIGRATIONS.items():
        source = migrations[filename]
        number = filename[:3]
        if reviewed is None:
            fragments.append((number, source))
            continue
        if sha256(source).hexdigest() != reviewed:
            raise ValueError(f"Unreviewed change to workflow migration context: {filename}")
        fragments.extend(
            (f"{number}:{label}", _statement(source, start))
            for label, start in _INHERITED_STATEMENTS.get(number, ())
        )
    fragments.extend(_method_sql(worker))
    return b"".join(f"-- {name}\n".encode() + source for name, source in fragments)


def workflow_source(root: Path) -> bytes:
    return workflow_program(
        {path.name: path.read_bytes() for path in (root / MIGRATION_DIR).glob("*.sql")},
        (root / WORKFLOW_JOB_SOURCE).read_bytes(),
    )
