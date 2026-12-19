"""Extract Lean declarations from restricted production Python fragments."""

from __future__ import annotations

import ast
import json
from collections import Counter
from datetime import date
from functools import lru_cache
from pathlib import Path
from textwrap import dedent
from typing import Any

from api.domain.valuation import evaluate_valuation_records
from tests.security import lean_spatial_import

MARKER = "-- RUNTIME_IMPLEMENTATION_DECLARATIONS"
VALUATION_SOURCE = "api/domain/valuation.py"
CATCHMENT_SOURCE = "api/domain/catchment.py"
JOB_SOURCE = "jobs/ingest_and_worker.py"
JOB_COMPLETION_PROOF = "runtime_job_completion_refines_contract"
JOB_IDEMPOTENCY_PROOF = "runtime_job_idempotency_refines_contract"
IMPLEMENTATION_PROOF_SOURCES = {
    "runtime_valuation_status_refines_spec": VALUATION_SOURCE,
    "runtime_comparable_decision_refines_spec": VALUATION_SOURCE,
    "runtime_catchment_counts_refine_spec": CATCHMENT_SOURCE,
    JOB_COMPLETION_PROOF: JOB_SOURCE,
    JOB_IDEMPOTENCY_PROOF: JOB_SOURCE,
    lean_spatial_import.PROOF: lean_spatial_import.SOURCE,
}
VALUATION_CASES = "lean_oracle_vs_shipped_valuation"
FABRIC_SQL = "postgis_fabric_snapshot"
POSTGIS = "tests.integration.test_postgis_and_jobs::"
LIFECYCLE = f"{POSTGIS}test_postgis_repository_lifecycle_rls_sod_pii_and_jobs"
WITNESSES = {
    f"GisSpec.{theorem}": witnesses
    for theorems, witnesses in (
        ((
            "thm_bitemporal_no_future_leakage", "thm_future_published_sale_excluded",
            "thm_valuation_comparable_soundness", "thm_valuation_insufficient_when_below_min_comps",
        ), (VALUATION_CASES, LIFECYCLE)),
        ((
            "cell_inclusion_exclusion", "cell_partition_added_b", "cell_added_b_le_b",
            "thm_catchment_inclusion_exclusion", "thm_catchment_partition_identity",
            "thm_catchment_added_bounded_by_candidate",
        ), (LIFECYCLE,)),
        (("cell_confidential_zero_disclosure",), (f"{POSTGIS}test_mesh_reader_redacts_confidential_counts_without_hiding_public_zero",)),
        (("thm_release_immutability_and_sod", "thm_self_approval_always_rejected"), (LIFECYCLE,)),
        (("thm_tenant_entitlement_isolation",), (
            f"{POSTGIS}test_tile_uses_zoom_limit_at_render_time", f"{POSTGIS}test_postgis_backed_http_api_and_job_queue",
        )),
        (("thm_unauthenticated_tenant_fails_closed",), (f"{POSTGIS}test_bff_round_trip_uses_postgis",)),
        (("thm_crypto_shred_preserves_valuation",), (LIFECYCLE, f"{POSTGIS}test_managed_pii_shred_survives_database_restore_and_vault_outage")),
        (("thm_k_anonymity_suppression_gate",), (FABRIC_SQL, LIFECYCLE)),
        (("thm_fenced_lease_rejects_stale_worker",), (LIFECYCLE,)),
        (("thm_staging_publish_requires_validated",), (f"{POSTGIS}test_postgis_staging_publication_and_rollback",)),
        (("thm_grounded_ai_never_mutates_price",), (
            "tests.property.test_domain_and_diff_harness::test_valuation_domain_and_ai_guardrails",
        )),
    )
    for theorem in theorems
}
JOB_SQL_WITNESSES = frozenset({
    f"{POSTGIS}test_job_expiring_before_completion_update_is_rejected",
    f"{POSTGIS}test_installed_job_function_matches_formal_source[enqueue]",
    f"{POSTGIS}test_installed_job_function_matches_formal_source[complete]",
})
PYTEST_WITNESSES = frozenset(witness for witnesses in WITNESSES.values() for witness in witnesses if "::" in witness) | JOB_SQL_WITNESSES


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _runtime_function(source: str, name: str) -> ast.FunctionDef:
    functions = [
        node for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    if len(functions) != 1 or functions[0].decorator_list:
        raise ValueError(f"Expected one undecorated production function: {name}")
    return functions[0]


def _status(statements: list[ast.stmt]) -> str:
    match statements:
        case [ast.Assign(targets=[ast.Name(id="status")], value=ast.Constant(value=str(value))), *_]:
            if value in {"insufficient_evidence", "completed"}:
                return value
    raise ValueError("Valuation status branch is not a supported literal assignment")


def valuation_declaration(source: str) -> str:
    function = _runtime_function(source, "evaluate_valuation_records")
    count_shape = _shape(ast.parse("len(sorted_units)", mode="eval").body)
    branches = [
        (idx, node) for idx, node in enumerate(function.body)
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and _shape(node.test.left) == count_shape
    ]
    if len(branches) != 1:
        raise ValueError("Expected one supported count branch in production valuation")
    idx, branch = branches[0]
    expected_binding = _shape(ast.parse("sorted_units = sorted(adopted_units)").body[0])
    if idx == 0 or _shape(function.body[idx - 1]) != expected_binding:
        raise ValueError("Valuation count is no longer the adopted unit count")
    match branch.test:
        case ast.Compare(ops=[ast.Lt()], comparators=[ast.Constant(value=int(threshold))]) if type(threshold) is int and threshold >= 0:
            pass
        case _:
            raise ValueError("Unsupported valuation comparison; expected a literal natural-number lower bound")
    stores = sum(
        isinstance(node, ast.Name) and node.id == "status" and isinstance(node.ctx, ast.Store)
        for node in ast.walk(function)
    )
    if stores != 2:
        raise ValueError("Valuation status has assignments outside the two verified branches")
    returns = [node for node in ast.walk(function) if isinstance(node, ast.Return)]
    if len(returns) != 1 or not isinstance(returns[0].value, ast.Name) or returns[0].value.id != "result":
        raise ValueError("Production valuation no longer returns the supported result")
    statuses = [
        expression
        for node in function.body[idx + 1:]
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "result"
        and isinstance(node.value, ast.Dict)
        for key, expression in zip(node.value.keys, node.value.values, strict=True)
        if isinstance(key, ast.Constant) and key.value == "status"
    ]
    if len(statuses) != 1 or not isinstance(statuses[0], ast.Name) or statuses[0].id != "status":
        raise ValueError("Production valuation result does not use the verified status")
    return (
        f"private def runtimeValuationStatus (count : Nat) : String :=\n"
        f"  if count < {threshold} then {json.dumps(_status(branch.body))} else {json.dumps(_status(branch.orelse))}\n"
    )


def _comparable_result(statements: list[ast.stmt]) -> str:
    match statements:
        case [
            ast.Assign(targets=[ast.Name(id="adopted")], value=ast.Constant(value=bool(adopted))),
            ast.Assign(targets=[ast.Name(id="reason_code")], value=ast.Constant(value=str(reason))),
            *_,
        ]:
            return f"({'true' if adopted else 'false'}, {json.dumps(reason)})"
    raise ValueError("Comparable decision must assign literal adopted and reason_code values")


def comparable_declaration(source: str) -> str:
    function = _runtime_function(source, "evaluate_valuation_records")
    loops = [
        node for node in function.body
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name) and node.target.id == "s"
        and isinstance(node.iter, ast.Name) and node.iter.id == "sales_records"
    ]
    branches = [
        node for loop in loops for node in loop.body
        if isinstance(node, ast.If) and len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If)
    ]
    if len(loops) != 1 or len(branches) != 1:
        raise ValueError("Expected one comparable decision in the production sales loop")
    # The comparison results are inputs to this proof; Python coercion and ordering are not modeled.
    guards = {
        _shape(ast.parse(expr, mode="eval").body): field for expr, field in (
            ("outside_radius", "outsideRadius"),
            ('s["zone_category"] != zone_category', "zoneMismatch"),
            ('s["land_type"] != land_type', "landTypeMismatch"),
            ("tx_start_dt <= as_of_dt < tx_end_dt", "midTransaction"),
            ("tx_end_dt > as_of_dt", "txAfterAsOf"),
            ("pub_dt > known_at_dt", "publishedAfterKnownAt"),
            ('precision != "verified_point"', "lowPrecision"),
            ("adj_unit <= 0", "nonPositivePrice"),
        )
    }
    clauses = []
    branch = branches[0]
    while True:
        guard = guards.pop(_shape(branch.test), None)
        if guard is None:
            raise ValueError("Unsupported or duplicate comparable decision guard")
        clauses.append(f"  if f.{guard} then {_comparable_result(branch.body)} else\n")
        if len(branch.orelse) == 1 and isinstance(branch.orelse[0], ast.If):
            branch = branch.orelse[0]
        else:
            break
    if guards:
        raise ValueError("Comparable decision is missing required guards")
    writes = Counter(
        node.id for node in ast.walk(function)
        if isinstance(node, ast.Name) and node.id in ("adopted", "reason_code")
        and isinstance(node.ctx, ast.Store | ast.Del)
    )
    if any(writes[name] != len(clauses) + 1 for name in ("adopted", "reason_code")):
        raise ValueError("Comparable decision writes exist outside the extracted assignments")
    return (
        "private def runtimeComparableDecision (f : ComparableFailures) : Bool × String :=\n"
        + "".join(clauses)
        + f"  {_comparable_result(branch.orelse)}\n"
    )


def _catchment_count(expression: ast.expr) -> str:
    match expression:
        case ast.Name(id=name) if name in ("a_only", "shared", "b_only"):
            return {"a_only": "aOnly", "shared": "shared", "b_only": "bOnly"}[name]
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            return f"({_catchment_count(left)} + {_catchment_count(right)})"
    raise ValueError("Unsupported public catchment total; expected sums of the rounded disjoint counts")


def catchment_declaration(source: str) -> str:
    function = _runtime_function(source, "compute_spatial_catchment")
    returns = [node for node in ast.walk(function) if isinstance(node, ast.Return)]
    if (
        len(returns) != 1 or returns[0] is not function.body[-1]
        or not isinstance(payload := returns[0].value, ast.Dict)
    ):
        raise ValueError("Expected one literal public catchment result")
    rounded = ast.parse("a_only, shared, b_only = (round(value) for value in (pa - po, po, pd))").body[0]
    bound = ast.parse('if b_only > b_only + shared:\n    raise RuntimeError("CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE")').body[0]
    if len(function.body) < 3 or list(map(_shape, function.body[-3:-1])) != list(map(_shape, (rounded, bound))):
        raise ValueError("Expected the rounded disjoint counts and bound before the public catchment result")
    fields = {"pop_a": "popA", "pop_b": "popB", "pop_overlap": "overlap", "pop_union": "union", "pop_added_b": "addedB"}
    totals = {}
    seen = set()
    for key, value in zip(payload.keys, payload.values, strict=True):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str) or key.value in seen:
            raise ValueError("Public catchment result must use unique literal keys")
        seen.add(key.value)
        if key.value in fields:
            totals[key.value] = _catchment_count(value)
    if totals.keys() != fields.keys():
        raise ValueError("Missing public catchment totals")
    return "private def runtimeCatchmentCounts (aOnly shared bOnly : Int) : PublicCatchmentCounts where\n" + "".join(
        f"  {fields[key]} := {value}\n" for key, value in totals.items()
    )


def _job_body(source: str, method: str) -> list[ast.stmt]:
    methods = [
        node for cls in ast.parse(source).body if isinstance(cls, ast.ClassDef) and cls.name == "LeaseFencedJobQueue"
        for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method
    ]
    if len(methods) != 1 or methods[0].decorator_list:
        raise ValueError(f"Expected one undecorated LeaseFencedJobQueue.{method} method")
    return methods[0].body


def _job_dispatch_shape(dispatch: ast.stmt) -> str:
    for node in ast.walk(dispatch):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            normalized = " ".join(node.value.split())
            if normalized.startswith("SELECT tenant_id, job_id,"):
                node.value = normalized
    return _shape(dispatch)


def _verify_job_dispatch(dispatch: ast.stmt, *, enqueue: bool = False) -> None:
    # Verify the delegation boundary separately from the SQL certificate.
    if enqueue:
        condition, name = "self.dsn", "enqueue_async_job"
        placeholders = "%s, %s, %s, %s, %s::jsonb, %s"
        parameters = "tenant_id, job_id_candidate, idempotency_key, job_kind, json.dumps(payload), payload_sha256"
    else:
        condition, name = "self.dsn and tenant_id", "complete_async_job"
        placeholders = "%s, %s, %s, %s::jsonb"
        parameters = "tenant_id, job_id, attempt_token, json.dumps(result)"
    template = dedent('''
        if {condition}:
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute("SELECT set_config('app.current_tenant_id', %s, false)", (tenant_id,))
                row = conn.execute(
                    """SELECT tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash,
                              status, attempt_number, attempt_token, lease_until, result_json
                         FROM gis_core.{name}({placeholders})""",
                    ({parameters}),
                ).fetchone()
                if row is None:
                    raise RuntimeError("{name} returned no rows")
                return {{
                    "tenant_id": row[0], "job_id": row[1], "idempotency_key": row[2], "job_kind": row[3],
                    "payload": row[4], "payload_sha256": row[5], "status": row[6],
                    "attempt_number": row[7], "attempt_token": row[8], "lease_until": row[9], "result": row[10],
                }}
    ''')
    expected = ast.parse(template.format(
        condition=condition, name=name, placeholders=placeholders, parameters=parameters,
    )).body[0]
    if enqueue and isinstance(expected, ast.If):
        expected.body[:0] = ast.parse('job_id_candidate = f"job-{secrets.token_hex(6)}"').body
    if _job_dispatch_shape(dispatch) != _job_dispatch_shape(expected):
        raise ValueError(f"Job dispatch does not delegate to the audited SQL function {name} with the supported arguments and result")


def _job_guard(expression: ast.expr, atoms: dict[str, str]) -> str:
    if (atom := atoms.get(_shape(expression))) is not None:
        return atom
    if isinstance(expression, ast.BoolOp) and isinstance(expression.op, ast.Or):
        return "(" + " || ".join(_job_guard(value, atoms) for value in expression.values) + ")"
    raise ValueError("Unsupported Python job guard")


def job_completion_declaration(source: str) -> str:
    body = _job_body(source, "complete")
    setup = ast.parse('current_time = now or datetime.now(UTC)\njob = self.jobs_by_id[job_id]').body
    finish = ast.parse('job["status"] = "completed"\njob["result"] = result\nreturn job').body
    if len(body) < 6 or list(map(_shape, body[1:3])) != list(map(_shape, setup)):
        raise ValueError("Unsupported Python job completion clock or job lookup")
    if list(map(_shape, body[-3:])) != list(map(_shape, finish)):
        raise ValueError("Python job completion must write the supported status and result before returning the job")
    _verify_job_dispatch(body[0])
    atoms = {
        _shape(ast.parse(expr, mode="eval").body): lean for expr, lean in (
            ('job["status"] == "completed"', 'decide (lease.status = "completed")'),
            ('job["status"] != "running"', 'decide (lease.status ≠ "running")'),
            ('job["attempt_token"] != attempt_token', "decide (lease.attempt ≠ some token)"),
            ('job["attempt_token"] == attempt_token', "decide (lease.attempt = some token)"),
            ('job["lease_until"] is None', "decide (lease.deadline = none)"),
            ('current_time >= job["lease_until"]', "(lease.deadline.any fun deadline => decide (deadline ≤ now))"),
            ('current_time > job["lease_until"]', "(lease.deadline.any fun deadline => decide (deadline < now))"),
        )
    }
    guards = []
    for node in body[3:-3]:
        match node:
            case ast.If(test=test, body=[ast.Raise(exc=ast.Call(
                func=ast.Name(id="PermissionError"), args=[ast.JoinedStr()], keywords=[],
            ), cause=None)], orelse=[]):
                guards.append(f"  if {_job_guard(test, atoms)} then none else\n")
            case _:
                raise ValueError("Unsupported Python job completion control flow")
    return (
        "private def runtimeJobCompletion (lease : RuntimeJobLease) (token : String) (now : Int)\n"
        "    (result : α) : Option (String × α) :=\n"
        + "".join(guards)
        + '  some ("completed", result)\n'
    )


def job_idempotency_declaration(source: str) -> str:
    body = _job_body(source, "enqueue")
    init = ast.parse("payload_sha256 = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()").body[0]
    finish = ast.parse(dedent('''
        job_id = f"job-{len(self.jobs_by_id) + 1:04d}"
        job = {
            "tenant_id": tenant_id,
            "job_id": job_id,
            "idempotency_key": idempotency_key,
            "job_kind": job_kind,
            "payload": payload,
            "payload_sha256": payload_sha256,
            "status": "queued",
            "attempt_number": 0,
            "attempt_token": None,
            "lease_until": None,
            "result": None,
        }
        self.jobs_by_id[job_id] = job
        self.idempotency_index[composite_key] = job_id
        return job
    ''')).body
    if len(body) != 9 or _shape(body[0]) != _shape(init) or list(map(_shape, body[4:])) != list(map(_shape, finish)):
        raise ValueError("Unsupported Python job idempotency state or digest")
    _verify_job_dispatch(body[1], enqueue=True)
    match body[2]:
        case ast.Assign(targets=[ast.Name(id="composite_key")], value=ast.Tuple(elts=[ast.Name(id=a), ast.Name(id=b)])):
            fields = {"tenant_id": "tenant", "idempotency_key": "key"}
            if a not in fields or b not in fields:
                raise ValueError("Unsupported Python job idempotency key elements")
            index = f"({fields[a]}, {fields[b]})"
        case _:
            raise ValueError("Expected a tuple for the Python job idempotency key")
    match body[3]:
        case ast.If(test=test, body=[
            ast.Assign() as read,
            ast.If(test=predicate, body=[ast.Raise(exc=ast.Call(
                func=ast.Name(id="ValueError"), args=[ast.JoinedStr()], keywords=[],
            ), cause=None)], orelse=[]),
            ast.Return(value=ast.Name(id="existing")),
        ], orelse=[]):
            expected_test = ast.parse("composite_key in self.idempotency_index", mode="eval").body
            expected_read = ast.parse("existing = self.jobs_by_id[self.idempotency_index[composite_key]]").body[0]
            if _shape(test) != _shape(expected_test) or _shape(read) != _shape(expected_read):
                raise ValueError("Python jobs must replay the row indexed by the exact scope")
        case _:
            raise ValueError("Unsupported Python job idempotency replay path")
    atoms = {
        _shape(ast.parse(expr, mode="eval").body): lean for expr, lean in (
            ('existing["payload_sha256"] != payload_sha256', "decide (stored.payload ≠ requested.payload)"),
            ('existing["job_kind"] != job_kind', "decide (stored.kind ≠ requested.kind)"),
        )
    }
    return (
        f"private def runtimeJobIndex (tenant key : String) : String × String := {index}\n"
        "private def runtimeJobReplay (existing : Option JobRequestIdentity) (requested : JobRequestIdentity)"
        " : JobEnqueueOutcome :=\n"
        "  match existing with\n"
        "  | none => .insert\n"
        f"  | some stored => if {_job_guard(predicate, atoms)} then .conflict else .replay\n"
    )


def render_implementation_proof(root: Path) -> str:
    valuation = (root / VALUATION_SOURCE).read_text(encoding="utf-8")
    catchment = (root / CATCHMENT_SOURCE).read_text(encoding="utf-8")
    jobs = (root / JOB_SOURCE).read_text(encoding="utf-8")
    template = (root / "formal/VerifyRuntimeImplementation.lean").read_text(encoding="utf-8")
    if template.count(MARKER) != 1:
        raise ValueError("Lean implementation proof must include exactly one insertion point")
    declarations = (
        valuation_declaration(valuation), comparable_declaration(valuation), catchment_declaration(catchment),
        job_completion_declaration(jobs), job_idempotency_declaration(jobs),
        lean_spatial_import.declaration((root / lean_spatial_import.SOURCE).read_text(encoding="utf-8")),
    )
    return template.replace(MARKER, "\n".join(declarations))


@lru_cache(maxsize=64)
def _iso_day(day: int) -> str:
    return date.fromordinal(date(2026, 1, 1).toordinal() + day).isoformat()


def runtime_valuation_cases(traces: Any, expected_count: int) -> dict[str, int]:
    if not isinstance(traces, list) or len(traces) != expected_count:
        raise ValueError("Unexpected Lean implementation case count")
    boundaries: Counter[int] = Counter()
    cutoff = _iso_day(274)
    for seed, case in enumerate(traces, start=1):
        if type(case["seed"]) is not int or case["seed"] != seed:
            raise ValueError(f"Lean implementation case is missing or out of order at seed {seed}")
        # Customer and release entitlements are enforced upstream in PostGIS, not by the valuation kernel.
        sales = [
            {
                "sale_id": s["id"], "parcel_pseudo_id": s["id"], "distance_m": s["distance"],
                "zone_category": str(s["zone"]), "land_type": "vacant_land", "tx_start_date": _iso_day(s["start"]),
                "tx_end_date": _iso_day(s["end"]), "published_at": _iso_day(s["published"]),
                "base_unit_man_yen": s["unit_yen"] / 10_000, "time_adj_factor": 1.0,
                "precision_level": "verified_point" if s["verified"] else "chome_centroid",
            }
            for s in case["sales"]
            if s["tenant"] == 1
        ]
        result = evaluate_valuation_records(sales, as_of=cutoff, known_at=cutoff, zone_category="1")
        if (result["adopted_ids"], result["status"]) != (case["adopted_ids"], case["status"]):
            raise ValueError(f"Shipped valuation diverged from the Lean oracle at seed {seed}")
        boundaries[len(case["adopted_ids"])] += 1
    if not boundaries[2] or not boundaries[3]:
        raise ValueError("Lean runtime cases did not exercise both sides of the 2/3-comparable boundary")
    return {"cases_compared": expected_count, "two_comparables": boundaries[2], "three_comparables": boundaries[3]}
