"""Source binding for the Lean effective PostgreSQL access-control certificate."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from hashlib import sha256
from pathlib import Path

VERIFIER = "VerifyAccessRls.lean"
TENANT_ENTITLEMENT = "access_tenant_entitlement_refines_contract"
RELEASE_REGION = "access_release_region_refines_contract"
RELEASE_REGION_THEOREMS = (
    RELEASE_REGION,
    "access_release_region_mesh_reader_refines_contract",
    "access_release_region_saved_reads_refine_contract",
    "access_release_region_evidence_reads_refine_contract",
)
THEOREMS = (TENANT_ENTITLEMENT, *RELEASE_REGION_THEOREMS)
REVIEW_VERIFIER = "VerifyAccessReview.lean"
REVIEW = "access_review_refines_contract"
MIGRATION_DIR = "db/migrations"
REPOSITORY_SOURCE = "api/repositories/postgis_repo.py"

# Pin the complete applied sequence, including files with no extracted SQL. A new
# grant, policy, view, trigger, or replacement function requires review regardless
# of where or how that override is written.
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
    "015_seal_dataset_staging.sql": "ac95ac7b174b80f7836fc30f3d50e54a23e565bf0865a8999cedc5fe6d43d0d5",
    "016_dataset_publication_integrity.sql": "7dbb52852704838fb23d2d9242eb3a60dfdfddb84cae58ba129d8149c788e4cc",
    "017_catchment_source_kinds.sql": "91fafd438926cd7fac0e81d62f239011eb2866382ef059f6cbd3fd001e8f3d25",
    "018_analysis_run_entitlement.sql": "d403a26432b1223a510bf0c4527930689aa5be61bb7fb9f03e2f2e88d00b0e67",
    "019_analysis_run_read_scope.sql": "aadf4cfe1fb084331fa650991dd923bf424accf9165612439890d8264146366e",
    "020_mesh_count_visibility.sql": "239831574db17eddba20e5f022dce4afc3cc5f61d6f658f707909809d4ab500f",
    "021_frozen_zoning_features.sql": "65b26b4cefa9b47bbe54972d63f21ac8087c29e7bba3828ad4e23c4521730dc4",
    "022_job_completion_deadline.sql": "91715b53cc6c9f6cfc549fb00a9c5bd711b4e2ff60573a49d4687d6f17f1132d",
}
REVIEW_SOURCES = tuple(f"{MIGRATION_DIR}/{filename}" for filename in _MIGRATIONS)
PROGRAM_SOURCES = REVIEW_SOURCES + (REPOSITORY_SOURCE,)

_CONNECTION_BINDINGS = {
    "__init__": "87c5da1ae72a318f82f638c69fe5902c547eee7d25db7a31e9eb2cf58ac1a41e",
    "_connect": "f256ae71c11aa27bea3fab62ecac572e173df8ff735796d24a311aba5c0e6347",
}


def _checked_migrations(migrations: Mapping[str, bytes]) -> dict[str, bytes]:
    if migrations.keys() != _MIGRATIONS.keys():
        missing = sorted(_MIGRATIONS.keys() - migrations.keys())
        unknown = sorted(migrations.keys() - _MIGRATIONS.keys())
        raise ValueError(f"Unreviewed access migration sequence (missing: {missing}; unknown: {unknown})")
    for filename, reviewed in _MIGRATIONS.items():
        if sha256(migrations[filename]).hexdigest() != reviewed:
            raise ValueError(f"Unreviewed change to access migration: {filename}")
    return {filename[:3]: migrations[filename] for filename in _MIGRATIONS}


def _sql(source: bytes, header: str, *, end: bytes = b";\n", max_lines: int = 9) -> bytes:
    # Use a unique statement start and bound; this runs only on exact reviewed bytes.
    anchor = rb"^" + re.escape(header.encode()) + rb"(?=[ (;\n])"
    matches = list(re.finditer(anchor, source, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"Expected one access SQL statement: {header}")
    start = matches[0].start()
    stop = source.find(end, matches[0].end())
    if stop == -1 or source[start:stop].count(b"\n") >= max_lines:
        raise ValueError(f"Unbounded access SQL statement: {header}")
    return source[start:stop + len(end)]


def _rls(source: bytes, table: str) -> bytes:
    return b"".join(
        _sql(source, f"ALTER TABLE gis_core.{table} {mode} ROW LEVEL SECURITY", max_lines=1)
        for mode in ("ENABLE", "FORCE")
    )


def _repository_methods(source: bytes) -> list[tuple[str, bytes]]:
    try:
        module = ast.parse(source)
    except SyntaxError as error:
        raise ValueError("Invalid Python in the access implementation") from error
    classes = [
        node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "PostGISRepository"
    ]
    if len(classes) != 1 or classes[0].decorator_list or classes[0].bases or classes[0].keywords:
        raise ValueError("Expected one plain PostGISRepository class")
    # A later assignment or executable module statement must not replace a verified method.
    alias = ast.dump(ast.parse("PostgisRepository = PostGISRepository").body[0])
    body = module.body[1:] if ast.get_docstring(module, clean=False) is not None else module.body
    helpers = []
    for node in body:
        if node is classes[0] or isinstance(node, ast.Import | ast.ImportFrom) or ast.dump(node) == alias:
            continue
        if isinstance(node, ast.FunctionDef | ast.ClassDef) and not node.decorator_list:
            helpers.append(node.name)
        else:
            raise ValueError("Unreviewed executable repository module statement")
    if helpers != ["PiiErasurePendingError", "_normalize_pg_dsn", "_bind_idempotency"]:
        raise ValueError("Unreviewed repository module declarations")
    members = classes[0].body
    if ast.get_docstring(classes[0], clean=False) is not None:
        members = members[1:]
    methods = {node.name: node for node in members if isinstance(node, ast.FunctionDef)}
    if len(methods) != len(members):
        raise ValueError("Unexpected or duplicate members in PostGISRepository")

    lines = source.splitlines(keepends=True)

    def method_bytes(name: str) -> bytes:
        node = methods.get(name)
        if node is None or node.decorator_list or node.end_lineno is None:
            raise ValueError(f"Expected one plain PostGISRepository.{name} method")
        return b"".join(lines[node.lineno - 1:node.end_lineno])

    for name, expected in _CONNECTION_BINDINGS.items():
        if sha256(method_bytes(name)).hexdigest() != expected:
            raise ValueError(f"Unreviewed application connection binding: {name}")

    return [(f"repository:{name}", method_bytes(name)) for name in ("_set_tx_context", "vector_tile")]


def access_program(migrations: Mapping[str, bytes], repository: bytes) -> bytes:
    """Check migration context and collect the exact effective control-flow bytes."""
    ddl = _checked_migrations(migrations)
    inputs = [
        ("003:currentTenant", _sql(ddl["003"], "CREATE OR REPLACE FUNCTION gis_core.current_tenant_id",
                                  end=b"\n$$;\n")),
        ("003:grantForce", _rls(ddl["003"], "dataset_entitlement")),
        ("003:saleForce", _rls(ddl["003"], "sale_record")),
        ("003:salePolicy", _sql(ddl["003"], "CREATE POLICY p_tenant_sale_record ON gis_core.sale_record")),
        ("005:verify", _sql(ddl["005"], "CREATE OR REPLACE FUNCTION gis_core.verify_entitlement_scope",
                            end=b"\n$$;\n", max_lines=24)),
        ("005:hasRegion", _sql(ddl["005"], "CREATE OR REPLACE FUNCTION gis_core.has_region_entitlement",
                               end=b"\n$$;\n")),
        ("005:grantPolicy", _sql(ddl["005"], "CREATE POLICY p_tenant_entitlement_select "
                                           "ON gis_core.dataset_entitlement")),
    ]
    for version, table, policy in (
        ("005", "zone_polygon", "p_zone_polygon_entitlement"),
        ("005", "zone_polygon_subdivided", "p_zone_subdivided_entitlement"),
        ("005", "mesh_stat", "p_mesh_stat_entitlement"),
        ("007", "road_edge", "p_road_query"),
    ):
        inputs.extend((
            (f"{version}:{table}:force", _rls(ddl[version], table)),
            (f"{version}:{table}:policy", _sql(ddl[version], f"CREATE POLICY {policy} ON gis_core.{table}")),
        ))
    inputs.extend((
        ("020:meshReaderFilter", _sql(ddl["020"], "     WHERE m.release_id = p_release_id", max_lines=2)),
        ("019:runInputs", _sql(ddl["019"], "CREATE FUNCTION gis_core.analysis_run_inputs",
                              end=b"\n$$;\n", max_lines=18)),
        ("019:runEntitlement", _sql(ddl["019"], "CREATE FUNCTION gis_core.analysis_run_is_entitled",
                                   end=b"\n$$;\n")),
        ("003:runTenant", _sql(ddl["003"], "CREATE POLICY p_tenant_analysis_run ON gis_core.analysis_run")),
        ("019:runEntitledRead", _sql(ddl["019"], "CREATE POLICY p_entitled_analysis_run ON gis_core.analysis_run")),
    ))
    for table in ("comparable_evidence", "mesh_contribution"):
        inputs.extend((
            (f"003:{table}:tenant", _sql(ddl["003"], f"CREATE POLICY p_tenant_{table} ON gis_core.{table}")),
            (f"019:{table}:entitledRead", _sql(ddl["019"], f"CREATE POLICY p_entitled_{table} ON gis_core.{table}")),
        ))
    inputs.extend(_repository_methods(repository))
    return b"".join(f"-- {name}\n".encode() + source for name, source in inputs)


def read_program(root: Path) -> bytes:
    return access_program(
        _read_migrations(root),
        (root / REPOSITORY_SOURCE).read_bytes(),
    )


def review_program(migrations: Mapping[str, bytes]) -> bytes:
    ddl = _checked_migrations(migrations)
    return (
        b"-- 005:beforeReview\n"
        + _sql(ddl["005"], "CREATE TRIGGER trg_run_review_integrity")
        + b"-- 005:actorContext\n"
        + _sql(ddl["005"], "CREATE OR REPLACE FUNCTION gis_core.current_actor_id", end=b"\n$$;\n")
        + _sql(ddl["005"], "CREATE OR REPLACE FUNCTION gis_core.current_actor_role", end=b"\n$$;\n")
        + b"-- 006:reviewActor\n"
        + _sql(ddl["006"], "    CREATE OR REPLACE FUNCTION gis_core.require_review_principal",
               end=b"\n    $$;\n", max_lines=12)
        + _sql(ddl["006"], "    CREATE TRIGGER trg_review_actor")
        + b"-- 012:effectiveReview\n"
        + ddl["012"]
    )


def read_review_program(root: Path) -> bytes:
    return review_program(_read_migrations(root))


def _read_migrations(root: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in (root / MIGRATION_DIR).glob("*.sql")}
