"""Check the ARM-linked certificate and mutation handling from one local Bicep build."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from infra.validate_infra import compile_bicep_to_arm
from tests.security import lean_deployment_template as deployment

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def compiled():
    if shutil.which("az") is None:
        pytest.skip("Azure CLI and its local Bicep compiler are required")
    return compile_bicep_to_arm(ROOT / deployment.MAIN), json.loads(
        (ROOT / deployment.PARAMETERS).read_text(encoding="utf-8")
    )


def _check_lean(source):
    if shutil.which("lake") is None:
        pytest.skip("Lean toolchain is not installed")
    return subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=ROOT / "formal",
        input=source,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _resources(template):
    resources = template["resources"]
    return resources.values() if isinstance(resources, dict) else resources


def _module(main, output):
    for resource in _resources(main):
        template = resource.get("properties", {}).get("template", {})
        if output in template.get("outputs", {}):
            return resource, template
    raise AssertionError(f"Missing compiled module with output {output}")


def test_deployment_template_compiles_and_audits_declared_contracts(compiled, monkeypatch):
    main, _ = compiled
    monkeypatch.setattr(deployment, "compile_bicep_to_arm", lambda path: main if path == ROOT / deployment.MAIN else None)
    result = _check_lean(deployment.render(ROOT))
    assert result.returncode == 0, result.stdout + result.stderr
    proof_axioms = json.loads(result.stdout)
    assert proof_axioms.keys() == deployment.PROOF_SOURCES.keys()
    assert all(set(deps) <= {"propext", "Quot.sound"} for deps in proof_axioms.values())


def test_deployment_proofs_reject_valid_arm_policy_regressions(compiled):
    main, parameters = deepcopy(compiled)
    # Mutations remain within the supported ARM expression subset and must fail in Lean.
    parameters["parameters"]["tenantIsolationMode"]["value"] = "SHARED_RLS"
    _, stamp = _module(main, "stampHorizonDbFqdn")
    storage = next(resource for resource in _resources(stamp) if resource["type"] == "Microsoft.Storage/storageAccounts")
    storage["properties"]["allowBlobPublicAccess"] = True
    main["outputs"]["fabricMirroringRequested"]["value"] = main["outputs"]["fabricMirroringRequested"]["value"].replace(
        "[and(", "[or(", 1
    )
    source = deployment.render_arm(ROOT, main, parameters)
    result = _check_lean(source)
    assert result.returncode != 0
    error_lines = [int(line) for line in re.findall(r"<stdin>:(\d+):\d+: error:", result.stdout)]
    theorems = [
        (line, text.split()[1])
        for line, text in enumerate(source.splitlines(), 1)
        if text.startswith("theorem deployment_") or text.startswith("run_cmd")
    ]
    for ((start, theorem), (end, _)) in zip(theorems, theorems[1:], strict=False):
        assert theorem in deployment.PROOF_SOURCES
        assert any(start <= line < end for line in error_lines), result.stdout + result.stderr


def test_deployment_translation_exposes_overlapping_modes_and_unguarded_database(compiled):
    main, parameters = deepcopy(compiled)
    stamp_module, _ = _module(main, "stampHorizonDbFqdn")
    shared_module, shared = _module(main, "sharedHorizonDbFqdn")
    shared_module["condition"] = stamp_module["condition"]
    server = next(
        resource for resource in _resources(shared)
        if resource["type"] == "Microsoft.DBforPostgreSQL/flexibleServers"
    )
    del server["condition"]
    source = deployment.render_arm(ROOT, main, parameters)
    assert 'runtimeSharedGuard : Predicate := (.modeEq "DEPLOYMENT_STAMP")' in source
    assert '  guard := (.literal true)' in source.split("runtimeSharedDatabase", 1)[1]


def test_deployment_translation_visits_both_api_environment_branches(compiled):
    main, parameters = deepcopy(compiled)
    _, stamp = _module(main, "stampHorizonDbFqdn")
    containers = [
        container
        for resource in _resources(stamp)
        for container in resource.get("properties", {}).get("template", {}).get("containers", [])
    ]
    api = next(container for container in containers if container["name"] == "gis-api")
    original, empty, end = api["env"].rpartition("createArray()")
    assert empty
    api["env"] = original + "createArray(createObject('name', 'DEFAULT_ISOLATION_MODE', 'value', 'SHARED_RLS'))" + end
    source = deployment.render_arm(ROOT, main, parameters)
    assert 'runtimeApiIsolationDefaults : List (List String) := [["DEPLOYMENT_STAMP"], ["DEPLOYMENT_STAMP", "SHARED_RLS"]]' in source


def test_deployment_translation_exposes_fabric_flag_used_in_resources(compiled):
    main, parameters = deepcopy(compiled)
    stamp_module, _ = _module(main, "stampHorizonDbFqdn")
    stamp_module["properties"]["parameters"]["resourceToken"]["value"] = (
        "[if(Parameters('ENABLEFABRICMIRRORING'), 'opted-in', 'unchanged')]"
    )
    source = deployment.render_arm(ROOT, main, parameters)
    reads = next(line for line in source.splitlines() if line.startswith("private def runtimeFabricParameterReads"))
    assert ".properties.parameters.resourceToken.value" in reads


def test_deployment_translation_rejects_unmodeled_template_link(compiled):
    main, parameters = deepcopy(compiled)
    stamp_module, _ = _module(main, "stampHorizonDbFqdn")
    stamp_module["properties"]["templateLink"] = {"id": "unknown"}
    with pytest.raises(ValueError, match="Expected an inline ARM deployment"):
        deployment.render_arm(ROOT, main, parameters)
