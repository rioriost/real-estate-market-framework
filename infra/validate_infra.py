#!/usr/bin/env python3
"""
Infrastructure & Governance AST Validator for Track 5 (`infra/**`, GIS-15).

Replaces naive substring assertions with real `az bicep build --stdout` ARM JSON AST compilation
and structural validation:
  1. Compiles `infra/main.bicep`, `infra/modules/deployment-stamp.bicep`, and
     `infra/modules/shared-rls-cluster.bicep` into ARM Deployment Template JSON ASTs.
  2. Verifies `parameters.tenantIsolationMode.defaultValue == 'DEPLOYMENT_STAMP'` and
     `allowedValues == ['DEPLOYMENT_STAMP', 'SHARED_RLS']` in the compiled ARM AST and `main.parameters.json`.
  3. Verifies every `Microsoft.DBforPostgreSQL/flexibleServers` resource in the compiled ARM AST
     enforces `version == '17'`, `authConfig.activeDirectoryAuth == 'Enabled'`,
     `authConfig.passwordAuth == 'Disabled'`, and `highAvailability.mode == 'ZoneRedundant'`.
  4. Verifies every `Microsoft.KeyVault/vaults` resource enforces `enableRbacAuthorization == True`
     and `enablePurgeProtection == True`.
  5. Verifies every `Microsoft.Storage/storageAccounts` resource enforces
     `allowBlobPublicAccess == False`, `minimumTlsVersion == 'TLS1_2'`, and `supportsHttpsTrafficOnly == True`.
  6. Verifies `infra/fabric/onelake-mirroring-rls.sql` and `infra/ai/005_ai_diskann.sql` after stripping SQL comments.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

INFRA_DIR = Path(__file__).resolve().parent


def _resolve_az_binary() -> str:
    az_bin = shutil.which("az")
    if az_bin:
        return az_bin
    for candidate in ("/opt/homebrew/bin/az", "/usr/local/bin/az"):
        if os.path.exists(candidate):
            return candidate
    raise RuntimeError("AZURE_CLI_NOT_FOUND: 'az' CLI is required for Bicep AST compilation.")


def compile_bicep_to_arm(bicep_path: Path) -> dict[str, Any]:
    """
    Compiles a `.bicep` file into an ARM Template JSON AST using `az bicep build --stdout`.
    """
    az_bin = _resolve_az_binary()
    env = dict(os.environ)
    env["PATH"] = f"/usr/local/bin:/opt/homebrew/bin:{env.get('PATH', '')}"
    proc = subprocess.run(
        [az_bin, "bicep", "build", "--file", str(bicep_path), "--stdout"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"BICEP_COMPILATION_FAILED ({bicep_path.name}): {proc.stderr.strip()}"
        )
    if "Warning " in proc.stderr:
        raise ValueError(
            f"BICEP_LINTER_WARNING ({bicep_path.name}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def _iter_arm_resources(arm_template: dict[str, Any]) -> list[dict[str, Any]]:
    resources = arm_template.get("resources", [])
    if isinstance(resources, dict):
        return list(resources.values())
    return list(resources)


def validate_main_arm_ast(
    main_arm: dict[str, Any], params_doc: dict[str, Any]
) -> None:
    params = main_arm.get("parameters", {})
    if "tenantIsolationMode" not in params:
        raise ValueError("ARM_AST_INVALID: missing parameter 'tenantIsolationMode'")
    iso_param = params["tenantIsolationMode"]
    if iso_param.get("defaultValue") != "DEPLOYMENT_STAMP":
        raise ValueError(
            f"ARM_AST_INVALID: tenantIsolationMode.defaultValue must be 'DEPLOYMENT_STAMP', got {iso_param.get('defaultValue')!r}"
        )
    allowed = iso_param.get("allowedValues", [])
    if set(allowed) != {"DEPLOYMENT_STAMP", "SHARED_RLS"}:
        raise ValueError(
            f"ARM_AST_INVALID: tenantIsolationMode.allowedValues must be ['DEPLOYMENT_STAMP', 'SHARED_RLS'], got {allowed!r}"
        )

    param_file_val = (
        params_doc.get("parameters", {})
        .get("tenantIsolationMode", {})
        .get("value")
    )
    if param_file_val != "DEPLOYMENT_STAMP":
        raise ValueError(
            f"PARAMETERS_FILE_INVALID: main.parameters.json tenantIsolationMode must be 'DEPLOYMENT_STAMP', got {param_file_val!r}"
        )

    resources = _iter_arm_resources(main_arm)
    nested_conditions = [
        r.get("condition", "")
        for r in resources
        if r.get("type") == "Microsoft.Resources/deployments"
    ]
    if not any("DEPLOYMENT_STAMP" in c for c in nested_conditions):
        raise ValueError("ARM_AST_INVALID: missing conditional deployment for DEPLOYMENT_STAMP")
    if not any("SHARED_RLS" in c for c in nested_conditions):
        raise ValueError("ARM_AST_INVALID: missing conditional deployment for SHARED_RLS")


def validate_module_arm_ast(arm_template: dict[str, Any], module_name: str) -> None:
    resources = _iter_arm_resources(arm_template)
    pg_servers = [
        r for r in resources if r.get("type") == "Microsoft.DBforPostgreSQL/flexibleServers"
    ]
    if not pg_servers:
        raise ValueError(f"ARM_AST_INVALID ({module_name}): no PostgreSQL flexibleServers resource found")

    for pg in pg_servers:
        props = pg.get("properties", {})
        if props.get("version") != "17":
            raise ValueError(
                f"ARM_AST_INVALID ({module_name}): PostgreSQL version must be '17', got {props.get('version')!r}"
            )
        auth = props.get("authConfig", {})
        if auth.get("activeDirectoryAuth") != "Enabled":
            raise ValueError(
                f"ARM_AST_INVALID ({module_name}): activeDirectoryAuth must be 'Enabled', got {auth.get('activeDirectoryAuth')!r}"
            )
        if auth.get("passwordAuth") != "Disabled":
            raise ValueError(
                f"ARM_AST_INVALID ({module_name}): passwordAuth must be 'Disabled', got {auth.get('passwordAuth')!r}"
            )
        ha = props.get("highAvailability", {})
        if ha.get("mode") != "ZoneRedundant":
            raise ValueError(
                f"ARM_AST_INVALID ({module_name}): highAvailability.mode must be 'ZoneRedundant'"
            )

    vaults = [r for r in resources if r.get("type") == "Microsoft.KeyVault/vaults"]
    if not vaults:
        raise ValueError(f"ARM_AST_INVALID ({module_name}): no KeyVault resource found")
    for kv in vaults:
        props = kv.get("properties", {})
        if props.get("enableRbacAuthorization") is not True:
            raise ValueError(f"ARM_AST_INVALID ({module_name}): KeyVault enableRbacAuthorization must be True")
        if props.get("enablePurgeProtection") is not True:
            raise ValueError(f"ARM_AST_INVALID ({module_name}): KeyVault enablePurgeProtection must be True")

    storages = [r for r in resources if r.get("type") == "Microsoft.Storage/storageAccounts"]
    if not storages:
        raise ValueError(f"ARM_AST_INVALID ({module_name}): no StorageAccount resource found")
    for st in storages:
        props = st.get("properties", {})
        if props.get("allowBlobPublicAccess") is not False:
            raise ValueError(f"ARM_AST_INVALID ({module_name}): allowBlobPublicAccess must be False")
        if props.get("minimumTlsVersion") != "TLS1_2":
            raise ValueError(f"ARM_AST_INVALID ({module_name}): minimumTlsVersion must be 'TLS1_2'")
        if props.get("supportsHttpsTrafficOnly") is not True:
            raise ValueError(f"ARM_AST_INVALID ({module_name}): supportsHttpsTrafficOnly must be True")


def _strip_sql_comments(sql_text: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", sql_text, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


def validate_sql_governance(fabric_sql: str, ai_sql: str) -> None:
    clean_fabric = _strip_sql_comments(fabric_sql)
    clean_ai = _strip_sql_comments(ai_sql)

    if "CREATE PUBLICATION pub_fabric_onelake_gis" not in clean_fabric:
        raise ValueError("SQL_AST_INVALID: missing publication pub_fabric_onelake_gis in executable SQL")
    if "verify_fabric_publication_no_pii" not in clean_fabric:
        raise ValueError("SQL_AST_INVALID: missing verify_fabric_publication_no_pii guard in executable SQL")
    tables = re.findall(r"(?:FOR|SET)\s+TABLE\s+([^;]+)", clean_fabric, flags=re.IGNORECASE)
    if not tables or any(table.strip() != "gis_core.fabric_sales_snapshot" for table in tables):
        raise ValueError("SQL_AST_INVALID: Fabric publication must contain only the suppressed sales snapshot")

    if "s.tx_end_date <= p_as_of" not in clean_ai:
        raise ValueError("SQL_AST_INVALID: missing bitemporal tx_end_date <= p_as_of guard in executable AI SQL")
    if "s.published_at <= p_known_at" not in clean_ai:
        raise ValueError("SQL_AST_INVALID: missing bitemporal published_at <= p_known_at guard in executable AI SQL")
    if "ST_DWithin" not in clean_ai:
        raise ValueError("SQL_AST_INVALID: missing spatial ST_DWithin guard in executable AI SQL")


def validate_all(infra_dir: Path = INFRA_DIR) -> dict[str, Any]:
    main_arm = compile_bicep_to_arm(infra_dir / "main.bicep")
    stamp_arm = compile_bicep_to_arm(infra_dir / "modules" / "deployment-stamp.bicep")
    rls_arm = compile_bicep_to_arm(infra_dir / "modules" / "shared-rls-cluster.bicep")
    params_doc = json.loads((infra_dir / "main.parameters.json").read_text(encoding="utf-8"))
    fabric_sql = (infra_dir / "fabric" / "onelake-mirroring-rls.sql").read_text(encoding="utf-8")
    ai_sql = (infra_dir / "ai" / "005_ai_diskann.sql").read_text(encoding="utf-8")

    validate_main_arm_ast(main_arm, params_doc)
    validate_module_arm_ast(stamp_arm, "deployment-stamp.bicep")
    validate_module_arm_ast(rls_arm, "shared-rls-cluster.bicep")
    validate_sql_governance(fabric_sql, ai_sql)

    return {
        "main_template_hash": main_arm.get("metadata", {}).get("_generator", {}).get("templateHash"),
        "bicep_version": main_arm.get("metadata", {}).get("_generator", {}).get("version"),
        "modules_verified": ["main.bicep", "deployment-stamp.bicep", "shared-rls-cluster.bicep"],
    }


def main() -> None:
    summary = validate_all(INFRA_DIR)
    print(
        f"INFRA AST VALIDATION PASSED (bicep {summary['bicep_version']}, hash {summary['main_template_hash']}): "
        "Deployment Stamps (Default) + Shared RLS (Selectable) + Fabric OneLake + AI Guardrails verified."
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"INFRA AST VALIDATION FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
