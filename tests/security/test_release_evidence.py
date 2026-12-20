from __future__ import annotations

import errno
import json
import subprocess
import sys
import traceback
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest

from jobs import anchor_audit_ledger as ledger
from tests.security import lean_principal_proofs
from tests.security import run_quality_gates as gates

LEDGER_POSTGRES_DSN = (
    "postgresql://ledger_worker@fixture.postgres.database.azure.com/gis?sslmode=verify-full&sslrootcert=system"
)
LEDGER_POSTGRES_IDENTITY = "11111111-1111-4111-8111-111111111111"
LEDGER_SERVICE_IDENTITY = "22222222-2222-4222-8222-222222222222"


@pytest.fixture()
def ledger_worker_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pin = tmp_path / "service-pinned.pem"
    pin.write_text("synthetic pinned certificate", encoding="ascii")
    monkeypatch.setenv("GIS_LEDGER_ENDPOINT", "https://fixture.confidential-ledger.azure.com")
    monkeypatch.setenv("GIS_LEDGER_SERVICE_CERTIFICATE", str(pin))
    monkeypatch.setenv("GIS_LEDGER_MANAGED_IDENTITY_CLIENT_ID", LEDGER_SERVICE_IDENTITY)
    monkeypatch.delenv("GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", raising=False)
    for name in ("PGSERVICE", "PGSERVICEFILE", "PGHOSTADDR", "PGPASSWORD", "PGPASSFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ledger, "TemporaryDirectory", lambda **_: nullcontext(tmp_path))
    monkeypatch.setattr(ledger, "ManagedIdentityCredential", MagicMock())
    monkeypatch.setattr(ledger, "ConfidentialLedgerClient", MagicMock())
    certificate = Mock()
    certificate.public_key.return_value = Mock(spec=ledger.EllipticCurvePublicKey)
    certificate.fingerprint.return_value = bytes(32)
    monkeypatch.setattr(ledger.x509, "load_pem_x509_certificates", Mock(return_value=[certificate]))


@pytest.mark.usefixtures("ledger_worker_environment")
@pytest.mark.parametrize(("opt_in", "dedicated_role"), [(False, True), (True, True), (True, False)])
def test_ledger_worker_database_identity_keeps_role_preflight(
    opt_in: bool, dedicated_role: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = LEDGER_POSTGRES_DSN if opt_in else "postgresql://ledger_worker:fixture-local-password@localhost/gis"
    monkeypatch.setenv("GIS_LEDGER_DATABASE_URL", dsn)
    if opt_in:
        monkeypatch.setenv("GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", LEDGER_POSTGRES_IDENTITY)
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.execute.return_value.fetchone.side_effect = [(dedicated_role,), None]
    local_connect = Mock(return_value=connection)
    managed_connect = Mock(return_value=connection)
    monkeypatch.setattr(ledger.psycopg, "connect", local_connect)
    monkeypatch.setattr(ledger, "connect_postgres", managed_connect)

    if dedicated_role:
        assert ledger.main() == 0
    else:
        with pytest.raises(RuntimeError, match="dedicated, non-owner database login"):
            ledger.main()

    ledger.ManagedIdentityCredential.assert_called_once_with(client_id=LEDGER_SERVICE_IDENTITY)
    if opt_in:
        managed_connect.assert_called_once_with(
            dsn, managed_identity_client_id=LEDGER_POSTGRES_IDENTITY, connect_timeout=5, autocommit=True,
        )
        local_connect.assert_not_called()
    else:
        local_connect.assert_called_once_with(dsn, connect_timeout=5, autocommit=True)
        managed_connect.assert_not_called()
    queries = [call.args[0] for call in connection.execute.call_args_list]
    assert "gis_ledger_worker_role" in queries[0]
    if dedicated_role:
        assert "gis_audit.ledger_outbox" in queries[-1]
    else:
        assert len(queries) == 1


@pytest.mark.usefixtures("ledger_worker_environment")
@pytest.mark.parametrize("identity", ["", LEDGER_POSTGRES_IDENTITY])
def test_ledger_worker_rejects_unsafe_identity_configuration_without_credentials(
    identity: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "fixture-postgres-password"
    dsn = LEDGER_POSTGRES_DSN.replace("ledger_worker@", f"ledger_worker:{secret}@") if identity else LEDGER_POSTGRES_DSN
    monkeypatch.setenv("GIS_LEDGER_DATABASE_URL", dsn)
    monkeypatch.setenv("GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", identity)
    local_connect, managed_connect = Mock(), Mock()
    monkeypatch.setattr(ledger.psycopg, "connect", local_connect)
    monkeypatch.setattr(ledger, "connect_postgres", managed_connect)

    with pytest.raises(ValueError) as error:
        ledger.main()

    for output in ("".join(traceback.format_exception(error.value)), caplog.text):
        assert dsn not in output
        assert secret not in output
    local_connect.assert_not_called()
    managed_connect.assert_not_called()
    ledger.ManagedIdentityCredential.assert_not_called()
    ledger.ConfidentialLedgerClient.assert_not_called()


@pytest.mark.usefixtures("ledger_worker_environment")
def test_ledger_worker_authentication_failure_is_redacted_without_fallback(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "fixture-postgres-access-token"
    monkeypatch.setenv("GIS_LEDGER_DATABASE_URL", LEDGER_POSTGRES_DSN)
    monkeypatch.setenv("GIS_LEDGER_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", LEDGER_POSTGRES_IDENTITY)
    local_connect = Mock()
    monkeypatch.setattr(ledger.psycopg, "connect", local_connect)
    monkeypatch.setattr(ledger, "connect_postgres", Mock(
        side_effect=ledger.psycopg.OperationalError(f"Connection failed: {LEDGER_POSTGRES_DSN} {secret}"),
    ))

    with pytest.raises(RuntimeError, match="could not connect to Postgres using managed identity") as error:
        ledger.main()

    for output in ("".join(traceback.format_exception(error.value)), caplog.text):
        assert LEDGER_POSTGRES_DSN not in output
        assert secret not in output
    local_connect.assert_not_called()


@pytest.mark.parametrize(("audit_status", "audit_output", "error"), [
    ("FAIL", "Required theorem GisSpec.thm_grounded_ai_never_mutates_price is missing", "Required theorem"),
    ("PASS", "{}", "did not report all 20 required theorem dependencies"),
])
def test_lean_gate_requires_compiled_proof_evidence(
    audit_status: gates.Status, audit_output: str, error: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], *, cwd: Path):
        if cmd == ["lake", "build"]:
            return "PASS", "", "", 0.1
        assert cmd == ["lake", "env", "lean", "VerifyProofs.lean"]
        return audit_status, audit_output, "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_lean4_proofs()
    assert result["status"] == "FAIL"
    assert error in result["error"]


@pytest.mark.parametrize("mutation", ["threshold", "unsupported_count", "bypassed_result"])
def test_lean_implementation_translates_the_production_count_branch(mutation: str) -> None:
    source = (gates.ROOT_DIR / gates.lean_coverage.VALUATION_SOURCE).read_text(encoding="utf-8")
    if mutation == "threshold":
        changed = source.replace("if len(sorted_units) < 3:", "if len(sorted_units) < 4:", 1)
        assert "if count < 4" in gates.lean_coverage.valuation_declaration(changed)
    elif mutation == "unsupported_count":
        changed = source.replace("sorted_units = sorted(adopted_units)", "sorted_units = sorted(sales_records)", 1)
        with pytest.raises(ValueError, match="adopted unit count"):
            gates.lean_coverage.valuation_declaration(changed)
    else:
        changed = source.replace('"status": status,', '"status": "completed",', 1)
        with pytest.raises(ValueError, match="does not use the verified status"):
            gates.lean_coverage.valuation_declaration(changed)


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ("if outside_radius:", "if not outside_radius:", "Unsupported or duplicate"),
    ('reason_code = "ADOPTED"', 'reason_code = str("ADOPTED")', "literal adopted and reason_code"),
    ("evidences.append(", 'reason_code = "ADOPTED"\n        evidences.append(', "writes exist outside"),
])
def test_lean_implementation_refuses_unsupported_comparable_decisions(
    original: str, replacement: str, error: str,
) -> None:
    source = (gates.ROOT_DIR / gates.lean_coverage.VALUATION_SOURCE).read_text(encoding="utf-8")
    changed = source.replace(original, replacement, 1)
    with pytest.raises(ValueError, match=error):
        gates.lean_coverage.comparable_declaration(changed)


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ('"pop_added_b": b_only', '"pop_added_b": b_only - shared', "Unsupported public catchment total"),
    ('"pop_overlap": shared', '"pop_a": shared', "unique literal keys"),
    ("round(value) for value in (pa - po, po, pd)", "value for value in (pa - po, po, pd)", "rounded disjoint counts"),
])
def test_lean_implementation_refuses_unsupported_catchment_totals(original: str, replacement: str, error: str) -> None:
    source = (gates.ROOT_DIR / gates.lean_coverage.CATCHMENT_SOURCE).read_text(encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        gates.lean_coverage.catchment_declaration(source.replace(original, replacement, 1))


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ("FROM gis_core.complete_async_job(", "FROM gis_core.claim_async_job(", "does not delegate"),
    ('raise RuntimeError("complete_async_job returned no rows")', "return {}", "does not delegate"),
    ('job["result"] = result', 'job["result"] = {}', "supported status and result"),
])
def test_lean_job_completion_requires_the_audited_dispatch_and_result(
    original: str, replacement: str, error: str,
) -> None:
    source = (gates.ROOT_DIR / gates.lean_coverage.JOB_SOURCE).read_text(encoding="utf-8")
    changed = source.replace(original, replacement, 1)
    assert changed != source
    with pytest.raises(ValueError, match=error):
        gates.lean_coverage.job_completion_declaration(changed)


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ("composite_key = (tenant_id, idempotency_key)", 'composite_key = f"{tenant_id}:{idempotency_key}"', "Expected a tuple"),
    ("self.idempotency_index[composite_key] = job_id", "self.idempotency_index[idempotency_key] = job_id", "idempotency state"),
    ("FROM gis_core.enqueue_async_job(", "FROM gis_core.complete_async_job(", "does not delegate"),
])
def test_lean_job_idempotency_requires_scoped_storage_and_dispatch(original: str, replacement: str, error: str) -> None:
    source = (gates.ROOT_DIR / gates.lean_coverage.JOB_SOURCE).read_text(encoding="utf-8")
    changed = source.replace(original, replacement, 1)
    assert changed != source
    with pytest.raises(ValueError, match=error):
        gates.lean_coverage.job_idempotency_declaration(changed)


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ("get_coordinates(geom, include_z=geom.has_z)", "get_coordinates(geom)", "validation condition"),
    ("metric_before.area", "geom.area", "audited inputs"),
    ("quarantined.append(q_err)", "converted.append(q_err)", "routes the validated output"),
])
def test_lean_spatial_import_pins_guard_inputs_and_batch_routes(original: str, replacement: str, error: str) -> None:
    importer = gates.lean_coverage.lean_spatial_import
    source = (gates.ROOT_DIR / importer.SOURCE).read_text(encoding="utf-8")
    changed = source.replace(original, replacement, 1)
    assert changed != source
    with pytest.raises(ValueError, match=error):
        importer.declaration(changed)


@pytest.mark.parametrize(("original", "replacement", "error"), [
    ("provided_sig, signing_input, padding", 'provided_sig, b"unused", padding', "signed bytes binding"),
    ("supplied_actor != claim_actor", "supplied_actor == claim_actor", "actor conflict predicate"),
    ("tenant_id=claim_tenant,", "tenant_id=hdr_tenant,", "signed identity return"),
])
def test_principal_proof_pins_signature_and_binding_sources(original: str, replacement: str, error: str) -> None:
    source = (gates.ROOT_DIR / lean_principal_proofs.SOURCE).read_text(encoding="utf-8")
    changed = source.replace(original, replacement, 1)
    assert changed != source
    with pytest.raises(ValueError, match=error):
        lean_principal_proofs.declaration(changed)


@pytest.mark.parametrize("outcome", ["pass", "omitted", "skipped", "duplicate"])
def test_lean_implementation_gate_requires_exact_runtime_witnesses(
    outcome: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    witnesses = gates.lean_coverage.PYTEST_WITNESSES
    target = gates.lean_coverage.LIFECYCLE
    testcases = []
    for descriptor in sorted(witnesses):
        if descriptor == target and outcome == "omitted":
            continue
        classname, name = descriptor.split("::")
        result = "<skipped/>" if descriptor == target and outcome == "skipped" else ""
        case = f'<testcase classname="{classname}" name="{name}">{result}</testcase>'
        testcases.append(case * (2 if descriptor == target and outcome == "duplicate" else 1))
    monkeypatch.setenv("GIS_TEST_ISOLATED", "1")
    for variable in gates.REQUIRED_DB_ENV:
        monkeypatch.setenv(variable, "postgresql://fixture.invalid/test")
    _stub_pytest_junit(monkeypatch, f"<testsuite>{''.join(testcases)}</testsuite>")
    pytest_gate = gates.verify_pytest_and_coverage()
    assert (target in pytest_gate["lean_runtime_tests_passed"]) == (outcome == "pass")

    def run(cmd: list[str], **_kwargs):
        if cmd[0] == "lake":
            generated = Path(cmd[-1]).read_text(encoding="utf-8")
            assert "if count < 3" in generated
            assert 'if f.outsideRadius then (false, "EXCLUDED_OUTSIDE_RADIUS")' in generated
            assert "union := ((aOnly + shared) + bOnly)" in generated
            output = json.dumps(dict.fromkeys(gates.lean_coverage.IMPLEMENTATION_PROOF_SOURCES, []))
        else:
            assert cmd[1:] == ["--runtime-valuation-batch", "10000"]
            output = "[]"
        return "PASS", output, "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    monkeypatch.setattr(gates.lean_coverage, "runtime_valuation_cases", lambda *args: {"cases_compared": 10000})
    evidence = gates.verify_lean4_implementation(
        10000, {"status": "PASS", "theorems": sorted(gates.lean_coverage.WITNESSES)},
        [pytest_gate, {"gate": gates.lean_coverage.FABRIC_SQL, "status": "PASS"}],
    )
    assert (evidence["status"] == "PASS") == (outcome == "pass")
    assert evidence["missing_runtime_tests"] == ([] if outcome == "pass" else [target])


@pytest.mark.parametrize("proofs", [
    {"runtime_valuation_status_refines_spec": ["propext"]},
    {
        "runtime_valuation_status_refines_spec": ["propext"],
        "runtime_comparable_decision_refines_spec": ["sorryAx"],
        "runtime_catchment_counts_refine_spec": [],
    },
])
def test_lean_implementation_gate_rejects_incomplete_or_untrusted_proofs(
    proofs: dict[str, list[str]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], **_kwargs):
        assert cmd[0] == "lake"
        return "PASS", json.dumps(proofs), "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    evidence = gates.verify_lean4_implementation(
        10000, {"status": "PASS", "theorems": sorted(gates.lean_coverage.WITNESSES)}, [],
    )
    assert evidence["status"] == "FAIL"
    assert "Missing or unapproved" in evidence["error"]
    assert "proved_python_fragments" not in evidence


@pytest.mark.parametrize("mode", ["matching", "changed", "missing-proof"])
@pytest.mark.parametrize("artifact", [item for item in gates.formal_release_coverage.LEAN_ARTIFACTS if item.read_program is None])
def test_lean_artifact_gate_requires_proof_and_exact_script(
    mode: str, artifact: gates.formal_release_coverage.LeanArtifact, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    canonical = (gates.ROOT_DIR / artifact.source).read_bytes()
    source = tmp_path / artifact.source
    source.parent.mkdir(parents=True)
    source.write_bytes(canonical if mode != "changed" else canonical + b"\nSELECT 'PASS';\n")
    region = canonical[canonical.index(artifact.start_at.encode()):] if artifact.start_at is not None else canonical
    monkeypatch.setattr(gates, "ROOT_DIR", tmp_path)
    proof_axioms = dict.fromkeys(artifact.theorems, ["propext"]) if mode != "missing-proof" else {}

    def run(cmd: list[str], *, cwd: Path):
        assert cmd == ["lake", "env", "lean", artifact.verifier] and cwd == tmp_path / "formal"
        return "PASS", json.dumps({"proof_axioms": proof_axioms, "program": region.decode()}), "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_lean_artifact(artifact)
    if mode == "matching":
        assert result["status"] == "PASS"
        assert result["proved_artifact"] == {
            "path": artifact.source, "sha256": sha256(canonical).hexdigest(), "proof_axioms": proof_axioms,
            **({"start_at": artifact.start_at, "fragment_sha256": sha256(region).hexdigest()}
               if artifact.start_at is not None else {}),
        }
    else:
        assert result["status"] == "FAIL"
        assert "proved_artifact" not in result


@pytest.mark.parametrize("altered", [False, True])
def test_multisource_lean_certificate_requires_exact_bundle(altered: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    artifact = gates.formal_release_coverage.WORKFLOW
    assert artifact.read_program is not None
    bundle = artifact.read_program(gates.ROOT_DIR)
    report = {"proof_axioms": dict.fromkeys(artifact.theorems, []), "program": bundle.decode()}
    if altered:
        report["program"] += "\n"
    monkeypatch.setattr(gates, "_run_cmd", lambda *_args, **_kwargs: ("PASS", json.dumps(report), "", 0.1))
    actual = gates.verify_lean_artifact(artifact)
    assert (actual["status"] == "PASS") is not altered
    if not altered:
        assert actual["proved_artifact"]["bundle_sha256"] == sha256(bundle).hexdigest()


@pytest.mark.parametrize("omitted", ["python", "sql"])
def test_job_obligations_require_both_shipped_paths(omitted: str) -> None:
    coverage = gates.formal_release_coverage
    sql = coverage.JOB_COMPLETION
    report = coverage.audit_obligations(
        gates.ROOT_DIR, model_proofs={"status": "PASS"},
        implementation_proofs={
            "status": "PASS",
            "proved_python_fragments": {} if omitted == "python" else {gates.lean_coverage.JOB_COMPLETION_PROOF: []},
        },
        checked_artifacts=[] if omitted == "sql" else [
            {"gate": sql.gate, "status": "PASS", "proved_artifact": {"path": sql.source, "proof_axioms": {sql.theorem: []}}},
        ],
    )
    assert {"jobs.fencing", "jobs.exclusive_deadline"} <= set(report["groups"]["implementation"]["unproved"])


def test_tla_rejects_an_unrecognized_archive_without_starting_java(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    jar = tmp_path / "tla2tools.jar"
    jar.write_bytes(b"not the pinned TLC release")
    monkeypatch.setenv("TLA_TOOLS_JAR", str(jar))
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")

    def run(*_args, **_kwargs):
        pytest.fail("The unrecognized archive was passed to Java")

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "FAIL"
    assert "SHA-256" in result["error"]


@pytest.fixture()
def tlc_archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    jar = tmp_path / "tla2tools.jar"
    jar.write_bytes(b"fixture TLC release")
    monkeypatch.setenv("TLA_TOOLS_JAR", str(jar))
    monkeypatch.setattr(gates, "TLC_JAR_SHA256", sha256(jar.read_bytes()).hexdigest())
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")
    return jar


def test_tla_executes_the_verified_copy_not_the_original_archive(
    tlc_archive: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_bytes = tlc_archive.read_bytes()

    def run(cmd: list[str], *, cwd: Path):
        tlc_archive.write_bytes(b"replacement archive")
        artifact = Path(cmd[cmd.index("-cp") + 1])
        assert artifact.parent == cwd
        assert artifact.read_bytes() == trusted_bytes
        return "PASS", "Model checking completed\n7980 distinct states found, 0 states left on queue", "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "PASS"
    assert result["jar_sha256"] == sha256(trusted_bytes).hexdigest()
    assert result["reachable_states_explored"] == 7980
    assert result["configured_invariants"] == ["FencingTokenSafety", "SingleActiveReleasePerTenant", "SoDNoSelfApproval"]


def test_tla_rejects_a_commented_out_workflow_invariant(
    tlc_archive: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = gates.ROOT_DIR / "formal" / "tla"
    model = tmp_path / "formal" / "tla"
    model.mkdir(parents=True)
    gates.shutil.copyfile(source / "GisWorkflow.tla", model / "GisWorkflow.tla")
    config = (source / "GisWorkflow.cfg").read_text(encoding="utf-8")
    (model / "GisWorkflow.cfg").write_text(
        config.replace("    FencingTokenSafety", r"    \* FencingTokenSafety"), encoding="utf-8",
    )
    monkeypatch.setattr(gates, "ROOT_DIR", tmp_path)

    def run(*_args, **_kwargs):
        pytest.fail("TLC was started without all required invariants")

    monkeypatch.setattr(gates, "_run_cmd", run)
    result = gates.verify_tla_workflow_model()
    assert result["status"] == "FAIL"
    assert "FencingTokenSafety" not in result["configured_invariants"]
    assert "FencingTokenSafety" in result["error"]


@pytest.fixture()
def isolated_evidence_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIS_TEST_ISOLATED", "1")
    for name in (
        "GIS_ADMIN_DATABASE_URL", "GIS_TEST_DATABASE_URL", "GIS_TEST_PLATFORM_DATABASE_URL", "GIS_TEST_LEDGER_DATABASE_URL",
    ):
        monkeypatch.setenv(name, "postgresql://test:fixture-timeout-password@127.0.0.1/test")


BFF_JUNIT_CASE = (
    '<testcase classname="tests.integration.test_postgis_and_jobs" '
    'name="test_bff_round_trip_uses_postgis">{outcome}</testcase>'
)


def _stub_pytest_junit(
    monkeypatch: pytest.MonkeyPatch, xml: str | None, *, status: gates.Status = "PASS",
) -> None:
    def run(cmd: list[str], *, timeout: int):
        if xml is not None:
            report_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
            Path(report_arg.split("=", 1)[1]).write_text(xml, encoding="utf-8")
        return status, "", "", 0.1

    monkeypatch.setattr(gates, "_run_cmd", run)


@pytest.mark.usefixtures("isolated_evidence_database")
@pytest.mark.parametrize(("testcases", "passed", "skipped"), [
    pytest.param(BFF_JUNIT_CASE.format(outcome=""), True, 0, id="exact"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="").replace("tests.integration.", "unrelated."), False, 0, id="wrong-class"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="").replace('_postgis"', '_postgis[param]"'), False, 0, id="parameterized"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="") * 2, False, 0, id="duplicate"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="<skipped/>"), False, 1, id="skipped"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="<failure/>"), False, 0, id="failed"),
    pytest.param(BFF_JUNIT_CASE.format(outcome="<error/>"), False, 0, id="errored"),
])
def test_postgis_evidence_requires_the_exact_live_bff_case(
    testcases: str, passed: bool, skipped: int, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_pytest_junit(monkeypatch, f"<testsuites><testsuite>{testcases}</testsuite></testsuites>")
    evidence = gates.verify_pytest_and_coverage()
    assert evidence["status"] == ("PASS" if passed else "FAIL")
    assert evidence["live_bff_postgis_passed"] is passed
    assert evidence["skipped"] == skipped
    if passed:
        assert evidence["failed_tests"] == []
    else:
        assert "required live BFF/PostGIS test" in evidence["output_tail"]


@pytest.mark.usefixtures("isolated_evidence_database")
@pytest.mark.parametrize("command_status", ["PASS", "FAIL"])
def test_postgis_evidence_records_only_failed_and_errored_test_identities(
    command_status: gates.Status, monkeypatch: pytest.MonkeyPatch,
) -> None:
    bff = BFF_JUNIT_CASE.format(outcome="")
    _stub_pytest_junit(
        monkeypatch,
        f"""<testsuites><testsuite>{bff}
          <testcase classname="tests.integration.test_fixture" name="test_http[tenant-a]">
            <failure message="fixture-junit-failure-message">fixture-junit-failure-traceback</failure>
            <system-out>fixture-junit-captured-output</system-out>
          </testcase>
          <testcase classname="" name="test_collection.py">
            <error message="fixture-junit-error-message">fixture-junit-error-traceback</error>
          </testcase>
        </testsuite></testsuites>""",
        status=command_status,
    )
    evidence = gates.verify_pytest_and_coverage()
    assert evidence["status"] == "FAIL"
    assert evidence["live_bff_postgis_passed"] is True
    assert evidence["skipped"] == 0
    assert evidence["failed_tests"] == [
        {"classname": "tests.integration.test_fixture", "name": "test_http[tenant-a]", "outcome": "failure"},
        {"classname": "", "name": "test_collection.py", "outcome": "error"},
    ]
    assert "fixture-junit-" not in json.dumps(evidence)


@pytest.mark.usefixtures("isolated_evidence_database")
@pytest.mark.parametrize("xml", [
    pytest.param(None, id="missing"),
    pytest.param("<testsuites", id="malformed"),
    pytest.param(f"<other><testsuite>{BFF_JUNIT_CASE.format(outcome='')}</testsuite></other>", id="not-junit"),
])
def test_postgis_evidence_fails_closed_without_usable_junit(
    xml: str | None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_pytest_junit(monkeypatch, xml)
    evidence = gates.verify_pytest_and_coverage()
    assert evidence["status"] == "FAIL"
    assert evidence["live_bff_postgis_passed"] is False
    assert evidence["skipped"] is None
    assert evidence["failed_tests"] is None
    assert "The pytest JUnit report is missing, unreadable, or invalid" in evidence["output_tail"]


@pytest.mark.usefixtures("isolated_evidence_database")
def test_release_evidence_is_written_after_tool_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "release-evidence.json"
    monkeypatch.setattr(sys, "argv", ["run_quality_gates.py", "--output", str(output)])
    monkeypatch.setattr(gates.shutil, "which", lambda name: f"/fixture/{name}")
    monkeypatch.delenv("TLA_TOOLS_JAR", raising=False)

    def fingerprint(_root: Path) -> str:
        raise PermissionError("Fixture source files are unreadable")

    def run(cmd: list[str], *, timeout: int, **_kwargs) -> subprocess.CompletedProcess[str]:
        tool = Path(cmd[0]).name
        if tool == "ruff":
            raise FileNotFoundError(errno.ENOENT, "Fixture tool is absent", cmd[0])
        if tool == "psql":
            raise subprocess.TimeoutExpired(cmd, timeout)
        if tool == "pytest":
            report_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
            Path(report_arg.split("=", 1)[1]).write_text("<testsuites", encoding="utf-8")
            raise subprocess.TimeoutExpired(cmd, timeout)
        if "tests/diff-harness/run_diff_10k.py" in cmd:
            return subprocess.CompletedProcess(cmd, 0, '{"seeds_compared": 10000, "mismatches": 0}', "")
        if cmd[:2] == ["git", "rev-parse"]:
            return subprocess.CompletedProcess(cmd, 0, "a" * 40 + "\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(gates, "source_fingerprint", fingerprint)
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: {"status": "PASS"})
    assert gates.main() == 1
    raw_report = output.read_text(encoding="utf-8")
    assert "fixture-timeout-password" not in raw_report
    assert capsys.readouterr().out == raw_report
    report = json.loads(raw_report)
    results = {gate["gate"]: gate for gate in report["verification_gates"]}
    assert report["schema_version"] == "3.7.0"
    assert report["overall_local_ci_status"] == "FAIL"
    assert report["source_provenance"]["status"] == "BLOCKED"
    assert report["source_provenance"]["start"] is None
    assert results["static_analysis_and_security"]["status"] == "BLOCKED"
    assert results["static_analysis_and_security"]["tools"]["ruff"]["status"] == "BLOCKED"
    assert results["postgis_sql_invariants_nonowner"]["status"] == "FAIL"
    assert "psql timed out" in results["postgis_sql_invariants_nonowner"]["output"]
    assert results["postgis_runtime_and_pytest"]["status"] == "FAIL"
    assert results["postgis_runtime_and_pytest"]["skipped"] is None
    assert results["postgis_runtime_and_pytest"]["failed_tests"] is None
    assert results["model_differential_three_lanes"]["status"] == "PASS"


@pytest.fixture()
def evidence_worktree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / "model.tla").write_text("Original model\n", encoding="utf-8")
    (worktree / ".gitignore").write_text("generated.log\n", encoding="utf-8")
    subprocess.run(["git", "init", "--quiet"], cwd=worktree, check=True)
    subprocess.run(["git", "add", "model.tla", ".gitignore"], cwd=worktree, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Evidence Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Evidence fixture",
         "-m", "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"],
        cwd=worktree, check=True,
    )
    monkeypatch.setattr(gates, "ROOT_DIR", worktree)
    coverage = gates.formal_release_coverage
    monkeypatch.setattr(coverage, "OBLIGATIONS", {"workflow.fixture": coverage.Obligation("Transition", ("model.tla",))})
    monkeypatch.setattr(sys, "argv", ["run_quality_gates.py"])
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITHUB_SHA", raising=False)
    monkeypatch.delenv("GITHUB_REF_TYPE", raising=False)
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: {"status": "PASS"})
    monkeypatch.setattr(gates, "verify_lean_artifact", lambda artifact: {"gate": artifact.gate, "status": "PASS"})
    monkeypatch.setattr(gates, "verify_lean_source_artifact", lambda artifact: {"gate": artifact.gate, "status": "PASS"})
    for name in (
        "verify_lean4_proofs", "verify_lean4_implementation",
        "verify_tla_workflow_model", "verify_static_analysis", "verify_bicep_ast",
        "verify_db_invariants", "verify_pytest_and_coverage", "verify_diff_harness", "verify_web_e2e",
    ):
        monkeypatch.setattr(gates, name, lambda *_, gate=name: {"gate": gate, "status": "PASS"})
    return worktree


@pytest.mark.parametrize("outcome", [
    "complete", "new-pending-rule", "missing-runtime-proof", "unbound-source", "wrong-artifact", "unregistered-proof",
])
def test_formal_coverage_counts_scoped_rules_not_files_or_test_results(
    evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, outcome: str,
) -> None:
    coverage = gates.formal_release_coverage
    artifact = coverage.FABRIC_SCOPE
    for name in (artifact.source, "docs/notes.md", "web/view.html"):
        path = evidence_worktree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Fixture content\n", encoding="utf-8")
    obligations = {
        "transition": coverage.Obligation(
            "Transition", ("model.tla",), ("GisSpec.transition",), ("runtime_transition",),
        ),
        "publication": coverage.Obligation(
            "Publication", (artifact.source,), (artifact.theorem,), (artifact.theorem,),
        ),
    }
    if outcome == "unbound-source":
        obligations["transition"] = coverage.Obligation(
            "Transition", ("model.tla", "docs/notes.md"), ("GisSpec.transition",), ("runtime_transition",),
        )
    if outcome == "new-pending-rule":
        obligations["pending"] = coverage.Obligation("Pending", (artifact.source,))
    monkeypatch.setattr(coverage, "OBLIGATIONS", obligations)
    runtime = {} if outcome == "missing-runtime-proof" else {"runtime_transition": []}
    if outcome == "unregistered-proof":
        runtime["runtime_unregistered"] = []
    report = coverage.audit_obligations(
        evidence_worktree, model_proofs={"status": "PASS", "theorems": ["GisSpec.transition"]},
        implementation_proofs={
            "status": "PASS", "proved_python_fragments": runtime, "proof_sources": {"runtime_transition": ("model.tla",)},
            "valuation_cases": {"cases_compared": 10000},
        },
        checked_artifacts=[
            {
                "gate": artifact.gate, "status": "PASS",
                "proved_artifact": {
                    "path": "docs/notes.md" if outcome == "wrong-artifact" else artifact.source,
                    "proof_axioms": {artifact.theorem: []},
                },
            },
        ],
    )
    assert report["unit"] == "lean_eligible_obligation"
    assert report["status"] == ("PASS" if outcome == "complete" else "FAIL")
    assert report["unregistered_theorems"] == (["runtime_unregistered"] if outcome == "unregistered-proof" else [])
    specifications = report["groups"]["specification"]
    implementation = report["groups"]["implementation"]
    expected_spec, expected_implementation = {
        "complete": ([], []),
        "new-pending-rule": (["pending"], ["pending"]),
        "missing-runtime-proof": ([], ["transition"]),
        "unbound-source": ([], ["transition"]),
        "wrong-artifact": (["publication"], ["publication"]),
        "unregistered-proof": ([], []),
    }[outcome]
    assert specifications["total"] == implementation["total"] == len(obligations)
    assert specifications["unproved"] == expected_spec
    assert implementation["unproved"] == expected_implementation
    assert implementation["percent"] == 100 * (len(obligations) - len(expected_implementation)) / len(obligations)


def test_lean_coverage_does_not_drop_an_obligation_with_a_missing_source(
    evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    coverage = gates.formal_release_coverage
    monkeypatch.setattr(
        coverage, "OBLIGATIONS", {"missing": coverage.Obligation("Absent", ("missing.sql",))},
    )
    assert coverage.audit_obligations(
        evidence_worktree, model_proofs={"status": "PASS"}, implementation_proofs={"status": "PASS"}, checked_artifacts=[],
    ) == {
        "gate": coverage.GATE, "status": "BLOCKED",
        "error": "Required coverage sources missing", "missing_sources": ["missing.sql"],
    }


@pytest.mark.parametrize("correct_source", [True, False])
def test_formal_coverage_requires_matching_source_proof_receipt(
    evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, correct_source: bool,
) -> None:
    coverage = gates.formal_release_coverage
    theorem = "runtime_transition"
    artifact = coverage.LeanSourceArtifact("lean4_fixture", str, {theorem: ("model.tla",)})
    monkeypatch.setattr(coverage, "LEAN_SOURCE_ARTIFACTS", (artifact,))
    monkeypatch.setattr(coverage, "OBLIGATIONS", {
        "transition": coverage.Obligation("Transition", ("model.tla",), (theorem,), (theorem,)),
    })
    report = coverage.audit_obligations(
        evidence_worktree, model_proofs={"status": "PASS"}, implementation_proofs={"status": "PASS"},
        checked_artifacts=[], source_checks=({
            "gate": artifact.gate, "status": "PASS",
            "proof_sources": artifact.proof_sources if correct_source else {theorem: ("different.tla",)},
            "proved_source_fragments": {theorem: []},
        },),
    )
    assert report["status"] == ("PASS" if correct_source else "FAIL")
    assert report["groups"]["implementation"]["proved"] == (["transition"] if correct_source else [])


def test_formal_coverage_reports_partial_proofs_without_giving_credit(
    evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    coverage = gates.formal_release_coverage
    theorem = "runtime_transition"
    artifact = coverage.LeanSourceArtifact("lean4_fixture", str, {theorem: ("model.tla",)})
    missing = ("Rollback is not proved",)
    monkeypatch.setattr(coverage, "LEAN_SOURCE_ARTIFACTS", (artifact,))
    monkeypatch.setattr(coverage, "OBLIGATIONS", {
        "transition": coverage.Obligation(
            "Transition", ("model.tla",), partial_theorems=(theorem,), remaining_scope=missing,
        ),
    })
    report = coverage.audit_obligations(
        evidence_worktree, model_proofs={"status": "PASS"}, implementation_proofs={"status": "PASS"},
        checked_artifacts=[], source_checks=({
            "gate": artifact.gate, "status": "PASS",
            "proof_sources": artifact.proof_sources, "proved_source_fragments": {theorem: []},
        },),
    )
    assert report["status"] == "FAIL"
    assert report["unregistered_theorems"] == []
    assert report["obligations"]["transition"]["partial_theorems_verified"] == [theorem]
    assert report["obligations"]["transition"]["remaining_scope"] == missing
    assert all(group["unproved"] == ["transition"] for group in report["groups"].values())


@pytest.mark.parametrize("profile", ["pull-request", "local-release", "tag-release"])
def test_missing_complete_proofs_block_release_without_hiding_runtime_ci_result(
    profile: str, evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    if profile == "local-release":
        monkeypatch.setattr(sys, "argv", ["run_quality_gates.py", "--require-complete-formal-coverage"])
    else:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=evidence_worktree, text=True).strip()
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_SHA", sha)
        monkeypatch.setenv("GITHUB_REF_TYPE", "tag" if profile == "tag-release" else "branch")
    enforced = profile != "pull-request"
    assert gates.main() == int(enforced)
    report = json.loads(capsys.readouterr().out)
    assert report["overall_local_ci_status"] == "PASS"
    assert report["production_release_status"] == "BLOCKED"
    assert report["formal_release_gate"]["status"] == "FAIL"
    assert report["formal_release_gate"]["enforced"] is enforced


@pytest.mark.usefixtures("evidence_worktree")
def test_postgis_preflight_failure_blocks_only_the_database_gates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    failure = {"status": "FAIL", "same_database_verified": False, "error": "The ledger DSN did not resolve to the admin database"}
    monkeypatch.setattr(gates, "verify_postgis_environment", lambda: failure)

    def unexpected(*_args) -> None:
        pytest.fail("A database gate ran after the preflight rejected the connections")

    monkeypatch.setattr(gates, "verify_db_invariants", unexpected)
    monkeypatch.setattr(gates, "verify_pytest_and_coverage", unexpected)
    assert gates.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["environment"]["postgis"] == failure
    blocked = {gate["gate"] for gate in report["verification_gates"] if gate["status"] == "BLOCKED"}
    assert blocked == {"postgis_sql_invariants_nonowner", "postgis_fabric_snapshot", "postgis_runtime_and_pytest"}
    assert all(gate["status"] == "PASS" for gate in report["verification_gates"] if gate["gate"] not in blocked)
    assert report["overall_local_ci_status"] == "FAIL"


@pytest.mark.parametrize("drift", [False, True])
def test_release_provenance_detects_drift_in_a_dirty_worktree(
    drift: bool, evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    migration = evidence_worktree / "new_migration.sql"
    migration.write_text("SELECT 1;\n", encoding="utf-8")

    def run() -> dict[str, str]:
        (evidence_worktree / "generated.log").write_text("Build log\n", encoding="utf-8")
        if drift:
            migration.write_text("SELECT 2;\n", encoding="utf-8")
        return {"gate": "lean4_formal_proofs", "status": "PASS"}

    monkeypatch.setattr(gates, "verify_lean4_proofs", run)
    assert gates.main() == int(drift)
    report = json.loads(capsys.readouterr().out)
    source = report["source_provenance"]
    assert source["start"]["worktree_dirty"] and source["end"]["worktree_dirty"]
    assert source["start"]["commit_sha"] == source["end"]["commit_sha"]
    if drift:
        assert report["overall_local_ci_status"] == source["status"] == "FAIL"
        assert source["scope"] is None
        assert source["start"]["worktree_sha256"] != source["end"]["worktree_sha256"]
        assert "Source snapshot changed" in source["errors"][0]
        assert report["formal_release_gate"]["status"] == "BLOCKED"
    else:
        assert report["overall_local_ci_status"] == source["status"] == "PASS"
        assert source["scope"] == "local_worktree"
        assert source["start"] == source["end"]
        live_gates = {gate["gate"]: gate["status"] for gate in report["live_cloud_gates"]}
        assert report["production_release_status"] == live_gates["azure_stamp_api_live_authentication"] == "BLOCKED"


@pytest.mark.parametrize(("checkout", "status"), [
    ("matching", "PASS"), ("dirty", "FAIL"), ("wrong_commit", "FAIL"), ("missing_sha", "BLOCKED"),
    ("hidden_change", "BLOCKED"),
])
def test_github_actions_evidence_requires_a_verified_checkout(
    checkout: str, status: str, evidence_worktree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=evidence_worktree, text=True).strip()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    if checkout != "missing_sha":
        monkeypatch.setenv("GITHUB_SHA", "0" * len(sha) if checkout == "wrong_commit" else sha)
    if checkout == "hidden_change":
        subprocess.run(["git", "update-index", "--assume-unchanged", "model.tla"], cwd=evidence_worktree, check=True)
    if checkout in ("dirty", "hidden_change"):
        (evidence_worktree / "model.tla").write_text("Different model\n", encoding="utf-8")
    assert gates.main() == int(status != "PASS")
    report = json.loads(capsys.readouterr().out)
    assert report["overall_local_ci_status"] == status
    source = report["source_provenance"]
    assert source["status"] == status
    assert source["scope"] == ("github_actions_commit" if status == "PASS" else None)
