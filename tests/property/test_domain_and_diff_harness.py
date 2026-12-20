"""
Property-Based Domain Invariant Tests, Differential Harness Contract Tests, and Infra AST Negative Tests
(`tests/property/test_domain_and_diff_harness.py`, GIS-08, GIS-15).
"""

from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import infra.validate_infra as validate_infra
from api.domain.valuation import (
    evaluate_valuation_records,
    generate_grounded_narrative,
    translate_nl_to_dsl,
)
from api.engine import compute_catchment_grid, evaluate_valuation_case, run_seed_trace

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _load_diff_harness_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "run_diff_10k", REPO_ROOT / "tests" / "diff-harness" / "run_diff_10k.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@settings(max_examples=50, deadline=None)
@given(seed=st.integers(min_value=1, max_value=100_000))
def test_property_seed_trace_invariants(seed: int) -> None:
    trace = run_seed_trace(seed)
    assert trace["seed"] == seed
    assert trace["invariants_all_hold"] is True
    assert trace["pop_union"] + trace["pop_overlap"] == trace["pop_a"] + trace["pop_b"]
    assert trace["pop_a"] + trace["pop_added_b"] == trace["pop_union"]
    assert trace["pop_added_b"] <= trace["pop_b"]
    if len(trace["adopted_sale_ids"]) < 3:
        assert trace["valuation_status"] == "insufficient_evidence"
        assert trace["reference_price_yen"] == 0
    else:
        assert trace["valuation_status"] == "completed"
        assert trace["reference_price_yen"] > 0


def test_valuation_domain_and_ai_guardrails() -> None:
    # Default canonical case
    val = evaluate_valuation_case(
        tenant_id="tenant-mitsui-stamp",
        as_of="2026-10-01",
        known_at="2026-10-01",
        radius_m=600,
        area_m2=150,
    )
    assert val["status"] == "completed"
    assert val["adopted_ids"] == ["A", "B", "C"]
    assert val["total_man_yen"] == 2992.5

    # Insufficient evidence branch
    val_short = evaluate_valuation_case(
        tenant_id="tenant-mitsui-stamp",
        as_of="2026-10-01",
        known_at="2026-10-01",
        radius_m=200,
        area_m2=150,
    )
    assert val_short["status"] == "insufficient_evidence"
    assert "下限 3 件未満" in val_short["ai_narrative"]["summary_ja"]

    # Exercise all exclusion reason codes & even-count median (4 adopted sales)
    mixed_sales = [
        {"sale_id": "S1", "parcel_pseudo_id": "p1", "distance_m": 100.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 10.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "S2", "parcel_pseudo_id": "p2", "distance_m": 200.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 20.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "S3", "parcel_pseudo_id": "p3", "distance_m": 300.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 30.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "S4", "parcel_pseudo_id": "p4", "distance_m": 400.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 40.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "EX_LAND", "parcel_pseudo_id": "p5", "distance_m": 100.0, "zone_category": "residential", "land_type": "land_with_building", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 20.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "EX_TX_AFTER", "parcel_pseudo_id": "p6", "distance_m": 100.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-11-01", "tx_end_date": "2026-11-01", "published_at": "2026-06-01", "base_unit_man_yen": 20.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "EX_MID_TX", "parcel_pseudo_id": "p7", "distance_m": 100.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-09-15", "tx_end_date": "2026-10-01", "published_at": "2026-10-01", "base_unit_man_yen": 20.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
        {"sale_id": "EX_LOW_PREC", "parcel_pseudo_id": "p8", "distance_m": 100.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 20.0, "time_adj_factor": 1.0, "precision_level": "chome_centroid"},
        {"sale_id": "EX_NEG_PRICE", "parcel_pseudo_id": "p9", "distance_m": 100.0, "zone_category": "residential", "land_type": "vacant_land", "tx_start_date": "2026-05-01", "tx_end_date": "2026-05-01", "published_at": "2026-06-01", "base_unit_man_yen": 0.0, "time_adj_factor": 1.0, "precision_level": "verified_point"},
    ]
    val_even = evaluate_valuation_records(
        mixed_sales,
        as_of="2026-09-20",
        known_at="2026-10-01",
    )
    assert val_even["adopted_count"] == 4
    assert val_even["median_unit_man_yen"] == 25.0
    reason_codes = {e["sale_id"]: e["reason_code"] for e in val_even["evidences"]}
    assert reason_codes["EX_LAND"] == "EXCLUDED_LAND_TYPE_MISMATCH"
    assert reason_codes["EX_TX_AFTER"] == "EXCLUDED_TX_AFTER_AS_OF"
    assert reason_codes["EX_MID_TX"] == "EXCLUDED_MID_TRANSACTION"
    assert reason_codes["EX_LOW_PREC"] == "EXCLUDED_LOW_PRECISION"
    assert reason_codes["EX_NEG_PRICE"] == "EXCLUDED_NON_POSITIVE_PRICE"

    # Grounded narrative deterministic formatting
    valuation_before_narration = deepcopy(val)
    nar = generate_grounded_narrative(val)
    assert nar["llm_numeric_mutation_allowed"] is False
    assert val == valuation_before_narration

    # NL-to-DSL translation branches
    dsl1 = translate_nl_to_dsl("半径800mの工業地で更地を検索")
    assert dsl1["dsl_ast"]["zone_category"] == "industrial"
    assert dsl1["dsl_ast"]["radius_m"] == 800

    # Engine catchment wrapper
    cat = compute_catchment_grid(cutoff_minutes=10, bridge_open=False)
    assert cat["conservation_holds"] is True


def test_diff_harness_contract_validation_negative_cases() -> None:
    diff_mod = _load_diff_harness_module()
    valid_trace = run_seed_trace(1)
    diff_mod.validate_trace_output(valid_trace, expected_seed=1)

    # 1. Empty array `[]` when expecting > 0 traces must fail
    with pytest.raises(ValueError, match="ORACLE_TRACE_COUNT_MISMATCH"):
        diff_mod.verify_lean_batch_contract([], start_seed=1, expected_count=10)

    # 2. Truncated output must fail
    with pytest.raises(ValueError, match="ORACLE_TRACE_COUNT_MISMATCH"):
        diff_mod.verify_lean_batch_contract([valid_trace], start_seed=1, expected_count=2)

    # 3. Out-of-order seed must fail
    wrong_seed_trace = dict(valid_trace, seed=99)
    with pytest.raises(ValueError, match="ORACLE_SEED_SEQUENCE_MISMATCH"):
        diff_mod.verify_lean_batch_contract([wrong_seed_trace], start_seed=1, expected_count=1)

    # 4. Missing required field or invalid type must fail
    bad_schema_trace = dict(valid_trace)
    del bad_schema_trace["reference_price_yen"]
    with pytest.raises(ValueError, match="ORACLE_SCHEMA_INVALID"):
        diff_mod.validate_trace_output(bad_schema_trace, expected_seed=1)

    # 5. Violated invariant must fail
    broken_inv_trace = dict(valid_trace, invariants_all_hold=False)
    with pytest.raises(ValueError, match="ORACLE_INVARIANT_VIOLATION"):
        diff_mod.validate_trace_output(broken_inv_trace, expected_seed=1)


def test_infra_ast_validator_positive_and_negative_cases() -> None:
    summary = validate_infra.validate_all()
    assert "main.bicep" in summary["modules_verified"]

    # Negative test: default isolation mode changed to SHARED_RLS
    bad_main_arm: dict[str, Any] = {
        "parameters": {
            "tenantIsolationMode": {
                "defaultValue": "SHARED_RLS",
                "allowedValues": ["DEPLOYMENT_STAMP", "SHARED_RLS"],
            }
        },
        "resources": [],
    }
    with pytest.raises(ValueError, match="ARM_AST_INVALID"):
        validate_infra.validate_main_arm_ast(
            bad_main_arm,
            {"parameters": {"tenantIsolationMode": {"value": "DEPLOYMENT_STAMP"}}},
        )

    # Negative test: passwordAuth enabled on PostgreSQL resource
    bad_module_arm: dict[str, Any] = {
        "resources": [
            {
                "type": "Microsoft.DBforPostgreSQL/flexibleServers",
                "properties": {
                    "version": "17",
                    "authConfig": {"activeDirectoryAuth": "Enabled", "passwordAuth": "Enabled"},
                    "highAvailability": {"mode": "ZoneRedundant"},
                },
            }
        ]
    }
    with pytest.raises(ValueError, match="passwordAuth must be 'Disabled'"):
        validate_infra.validate_module_arm_ast(bad_module_arm, "bad-module.bicep")

    # Negative test: SQL clauses hidden inside comments must be rejected
    commented_out_fabric = "-- CREATE PUBLICATION pub_fabric_onelake_gis\n-- verify_fabric_publication_no_pii"
    valid_ai = "SELECT * FROM s WHERE s.tx_end_date <= p_as_of AND s.published_at <= p_known_at AND ST_DWithin(a, b, 100);"
    with pytest.raises(ValueError, match="SQL_AST_INVALID"):
        validate_infra.validate_sql_governance(commented_out_fabric, valid_ai)


@pytest.fixture(scope="module")
def compiled_private_acceptance() -> dict[str, Any]:
    return validate_infra.compile_bicep_to_arm(REPO_ROOT / "infra" / "acceptance-private.bicep")


def test_private_acceptance_rejects_unconditional_subnet_redeployment(compiled_private_acceptance: dict[str, Any]) -> None:
    arm = deepcopy(compiled_private_acceptance)
    subnet = next(resource for resource in arm["resources"] if resource["type"] == "Microsoft.Network/virtualNetworks/subnets")
    del subnet["condition"]
    with pytest.raises(ValueError, match="must not deploy a subnet when reuseAcaSubnet is true"):
        validate_infra.validate_acceptance_subnet_arm_ast(arm)


def test_private_acceptance_rejects_registry_credentials_in_docker_hub_mode(compiled_private_acceptance: dict[str, Any]) -> None:
    arm = deepcopy(compiled_private_acceptance)
    migration = next(resource for resource in arm["resources"] if resource["type"] == "Microsoft.App/jobs")
    config = migration["properties"]["configuration"]
    config["registries"] = config["registries"].replace("createArray(),", "createArray(createObject('server', 'example.azurecr.io')),", 1)
    with pytest.raises(ValueError, match="migrate must omit registry credentials"):
        validate_infra.validate_acceptance_image_pull_arm_ast(arm)


def test_private_acceptance_rejects_tag_based_public_image(compiled_private_acceptance: dict[str, Any]) -> None:
    arm = deepcopy(compiled_private_acceptance)
    api = next(resource for resource in arm["resources"] if resource["name"].startswith("[format('ca-gis-acc-api-"))
    container = api["properties"]["template"]["containers"][0]
    container["image"] = container["image"].replace("{0}/{1}@{2}", "{0}/{1}:{2}", 1)
    with pytest.raises(ValueError, match="api must pull a digest-pinned image"):
        validate_infra.validate_acceptance_image_pull_arm_ast(arm)


@pytest.fixture(scope="module")
def compiled_infra_main() -> tuple[dict[str, Any], dict[str, Any]]:
    infra_dir = REPO_ROOT / "infra"
    main_arm = validate_infra.compile_bicep_to_arm(infra_dir / "main.bicep")
    params_doc = json.loads((infra_dir / "main.parameters.json").read_text(encoding="utf-8"))
    return main_arm, params_doc


@pytest.mark.parametrize(
    ("mode", "role_symbol", "role_definition", "key_scoped"),
    [
        pytest.param(
            "DEPLOYMENT_STAMP", "kvSecretsRole", "4633458b-17de-408a-b874-0445c86b69e6", False,
            id="historical-stamp-secrets-user",
        ),
        pytest.param(
            "DEPLOYMENT_STAMP", "kvCryptoRole", "e147488a-f6f5-4113-8e2d-b22465e65bf6", False,
            id="historical-stamp-crypto-user",
        ),
        pytest.param(
            "SHARED_RLS", "keyCryptoRole", "e147488a-f6f5-4113-8e2d-b22465e65bf6", True,
            id="shared-vault-child-key",
        ),
    ],
)
def test_infra_rejects_key_vault_role_assignments(
    compiled_infra_main: tuple[dict[str, Any], dict[str, Any]],
    mode: str,
    role_symbol: str,
    role_definition: str,
    key_scoped: bool,
) -> None:
    main_arm, params_doc = deepcopy(compiled_infra_main)
    resources = next(
        resource["properties"]["template"]["resources"]
        for resource in main_arm["resources"]
        if resource.get("condition") == f"[equals(parameters('tenantIsolationMode'), '{mode}')]"
    )
    module_resources = resources.values() if isinstance(resources, dict) else resources
    vault = next(resource for resource in module_resources if resource["type"] == "Microsoft.KeyVault/vaults")
    identity = next(resource for resource in module_resources if resource["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities")
    vault_type = vault["type"] + ("/keys" if key_scoped else "")
    vault_names = vault["name"][1:-1] + (", 'audit-anchor'" if key_scoped else "")
    scope = f"resourceId('{vault_type}', {vault_names})"
    identity_id = f"resourceId('{identity['type']}', {identity['name'][1:-1]})"
    role_definition_id = f"subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '{role_definition}')"
    assignment = {
        "type": "Microsoft.Authorization/roleAssignments",
        "apiVersion": "2022-04-01",
        "name": f"[guid({scope}, {identity_id}, {role_definition_id})]",
        "scope": f"[{scope}]",
        "properties": {
            "principalId": f"[reference({identity_id}, '{identity['apiVersion']}').principalId]",
            "principalType": "ServicePrincipal",
            "roleDefinitionId": f"[{role_definition_id}]",
        },
    }
    if isinstance(resources, dict):
        resources[role_symbol] = assignment
    else:
        resources.append(assignment)

    with pytest.raises(ValueError, match="must not assign roles at a Key Vault or child scope"):
        validate_infra.validate_main_arm_ast(main_arm, params_doc)


def test_infra_rejects_fabric_request_as_enabled(
    compiled_infra_main: tuple[dict[str, Any], dict[str, Any]],
) -> None:
    main_arm, params_doc = deepcopy(compiled_infra_main)
    outputs = main_arm["outputs"]
    outputs["fabricMirroringEnabled"]["value"] = outputs["fabricMirroringRequested"]["value"]

    with pytest.raises(ValueError, match="fabricMirroringEnabled must be literal false"):
        validate_infra.validate_main_arm_ast(main_arm, params_doc)


@pytest.mark.parametrize(
    ("output_name", "value", "error"),
    [
        pytest.param(
            "rlsPolicyEnforcement",
            "FORCE_ROW_LEVEL_SECURITY_ACTIVE",
            "rlsPolicyEnforcement must be literal NOT_VERIFIED_BY_ARM",
            id="arm-claims-rls-enforcement",
        ),
        pytest.param(
            "sharedHorizonDbFqdn",
            "[format('hdb-shared-rls-{0}.postgres.database.azure.com', parameters('resourceToken'))]",
            "sharedHorizonDbFqdn must be empty unless the module deploys its server",
            id="arm-reports-unprovisioned-fqdn",
        ),
    ],
)
def test_infra_rejects_unverified_database_outputs(
    compiled_infra_main: tuple[dict[str, Any], dict[str, Any]],
    output_name: str,
    value: str,
    error: str,
) -> None:
    main_arm, params_doc = deepcopy(compiled_infra_main)
    shared_arm = next(
        resource["properties"]["template"]
        for resource in main_arm["resources"]
        if resource.get("condition") == "[equals(parameters('tenantIsolationMode'), 'SHARED_RLS')]"
    )
    shared_arm["outputs"][output_name]["value"] = value

    with pytest.raises(ValueError, match=error):
        validate_infra.validate_main_arm_ast(main_arm, params_doc)


def test_infra_stamp_runtime_rejects_azd_and_identity_wiring_regressions(
    compiled_infra_main: tuple[dict[str, Any], dict[str, Any]],
) -> None:
    main_arm, params_doc = deepcopy(compiled_infra_main)
    params_doc["parameters"]["stampJwtAudience"]["value"] = "${GIS_JWT_ISSUER=}"
    with pytest.raises(ValueError, match="PARAMETERS_FILE_INVALID: stampJwtAudience"):
        validate_infra.validate_main_arm_ast(main_arm, params_doc)

    stamp_arm = next(
        resource["properties"]["template"]
        for resource in main_arm["resources"]
        if resource.get("type") == "Microsoft.Resources/deployments"
        and "apiRuntimeConfig" in resource["properties"]["parameters"]
    )
    api = stamp_arm["resources"]["gisApiApp"]["properties"]["template"]["containers"][0]
    original_env = api["env"]
    api["env"] = original_env.replace("reference('apiPostgresIdentity').clientId", "reference('managedIdentity').clientId")
    with pytest.raises(ValueError, match="real UAMI client ID"):
        validate_infra.validate_stamp_api_arm_ast(stamp_arm)
    api["env"] = original_env

    web = stamp_arm["resources"]["gisWebApp"]["properties"]["template"]["containers"][0]
    web["env"].append({"name": "DATABASE_URL", "value": "[variables('postgresDsn')]"})
    with pytest.raises(ValueError, match="leaked to gisWebApp"):
        validate_infra.validate_stamp_api_arm_ast(stamp_arm)


@pytest.mark.parametrize(
    ("path", "replacement", "error"),
    [
        pytest.param(
            ("azd", "parameters", "stampApiExists", "value"),
            "${SERVICE_GIS_API_RESOURCE_EXISTS=true}",
            "PARAMETERS_FILE_INVALID: stampApiExists",
            id="azd-defaults-to-existing",
        ),
        pytest.param(
            ("stamp", "parameters", "apiExists", "value"),
            "[parameters('stampWebExists')]",
            "must receive stampApiExists as apiExists",
            id="crossed-stamp-inputs",
        ),
        pytest.param(
            ("stamp", "template", "resources", "existingWebImage", "condition"),
            "[parameters('apiExists')]",
            "existingWebImage must be gated by webExists",
            id="web-lookup-guarded-by-api",
        ),
        pytest.param(
            ("stamp", "template", "resources", "existingApiImage", "properties", "parameters", "containerName", "value"),
            "gis-web",
            "exact gis-api container name",
            id="api-lookup-selects-web-container",
        ),
        pytest.param(
            ("stamp", "template", "resources", "existingWebImage", "properties", "template", "outputs", "image", "value"),
            "[first(reference(resourceId('Microsoft.App/containerApps', parameters('appName')), "
            "'2024-03-01').template.containers).image]",
            "must return the first matching container image",
            id="lookup-uses-first-container-without-filter",
        ),
        pytest.param(
            ("stamp", "template", "resources", "gisWebApp", "properties", "template", "containers", 0, "image"),
            "[if(parameters('webExists'), variables('bootstrapImage'), reference('existingWebImage').outputs.image.value)]",
            "gis-web must use its own existing image when webExists is true",
            id="web-app-reverts-existing-image",
        ),
    ],
)
def test_infra_stamp_image_preservation_rejects_regressions(
    compiled_infra_main: tuple[dict[str, Any], dict[str, Any]],
    path: tuple[str | int, ...],
    replacement: str,
    error: str,
) -> None:
    main_arm, params_doc = deepcopy(compiled_infra_main)
    stamp = next(
        resource["properties"]
        for resource in main_arm["resources"]
        if resource.get("condition") == "[equals(parameters('tenantIsolationMode'), 'DEPLOYMENT_STAMP')]"
    )
    target: Any = {"azd": params_doc, "stamp": stamp}
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = replacement

    with pytest.raises(ValueError, match=error):
        validate_infra.validate_main_arm_ast(main_arm, params_doc)
