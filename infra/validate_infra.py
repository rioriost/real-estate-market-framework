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
     and `enablePurgeProtection == True`, with no template role assignments at vault or child scopes.
  5. Verifies every `Microsoft.Storage/storageAccounts` resource enforces
     `allowBlobPublicAccess == False`, `minimumTlsVersion == 'TLS1_2'`, and `supportsHttpsTrafficOnly == True`.
  6. Verifies `infra/fabric/onelake-mirroring-rls.sql` and `infra/ai/005_ai_diskann.sql` after stripping SQL comments.
  7. Verifies azd input wiring, passwordless DSN, and API-only identity/JWT settings for a configured stamp.
  8. Verifies that stamp provision preserves each deployed app's image and uses the placeholder only for a new app.
  9. Verifies that Fabric mirroring is reported only as opt-in external intent, not as enabled.
 10. Verifies that ARM does not claim SQL RLS enforcement and only reports an FQDN for a deployed module server.
 11. Verifies that private acceptance can reuse its delegated subnet without redeploying it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

INFRA_DIR = Path(__file__).resolve().parent
POSTGRES_RESOURCE_TYPE = "Microsoft.DBforPostgreSQL/flexibleServers"
STAMP_BOOTSTRAP_IMAGE = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"
STAMP_AZD_INPUTS = {
    "stampPostgresServerName": "GIS_STAMP_POSTGRES_SERVER_NAME",
    "stampPostgresDatabase": "GIS_STAMP_POSTGRES_DATABASE",
    "stampPostgresUser": "GIS_STAMP_POSTGRES_USER",
    "stampPostgresIdentityResourceGroup": "GIS_STAMP_POSTGRES_IDENTITY_RESOURCE_GROUP",
    "stampPostgresIdentityName": "GIS_STAMP_POSTGRES_IDENTITY_NAME",
    "stampJwtIssuer": "GIS_JWT_ISSUER",
    "stampJwtAudience": "GIS_JWT_AUDIENCE",
    "stampJwtPublicKeyBase64": "GIS_JWT_RS256_PUBLIC_KEY_BASE64",
}
STAMP_CONFIG_FIELDS = {
    "postgresServerName", "postgresDatabase", "postgresUser",
    "postgresIdentityResourceGroup", "postgresIdentityName", "jwtIssuer", "jwtAudience", "jwtPublicKeyPem",
}
STAMP_API_ENV = {
    "DATABASE_URL": "variables('postgresDsn')",
    "GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID": "reference('apiPostgresIdentity').clientId",
    "GIS_JWT_ISSUER": "parameters('apiRuntimeConfig').jwtIssuer",
    "GIS_JWT_AUDIENCE": "parameters('apiRuntimeConfig').jwtAudience",
    "GIS_JWT_RS256_PUBLIC_KEY": "parameters('apiRuntimeConfig').jwtPublicKeyPem",
}
FORBIDDEN_API_ENV = {"GIS_JWT_HS256_SECRET", "GIS_JWT_RS256_PRIVATE_KEY", "GIS_PLATFORM_DATABASE_URL"}


def _require_arm(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(f"ARM_AST_INVALID: {reason}")


def _arm_args(expression: Any, function: str) -> list[str]:
    """Read the top-level arguments of an ARM function, including nested calls and quoted literals."""
    _require_arm(isinstance(expression, str), f"expected {function}() expression")
    expression = expression.removeprefix("[").removesuffix("]")
    _require_arm(expression.startswith(function + "(") and expression.endswith(")"), f"expected {function}() expression")
    arguments = expression[len(function) + 1:-1]
    if not arguments:
        return []
    start = depth = 0
    quoted = False
    result = []
    for i, char in enumerate(arguments):
        if char == "'":
            quoted = not quoted
        elif not quoted:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif char == "," and depth == 0:
                result.append(arguments[start:i].strip())
                start = i + 1
    return [*result, arguments[start:].strip()]


def _arm_object(expression: Any) -> dict[str, str]:
    args = _arm_args(expression, "createObject")
    return dict(zip(args[::2], args[1::2], strict=True))


def _stamp_config_is_absent(value: Any) -> bool:
    serialized = json.dumps(value)
    return not any(
        marker in serialized for marker in (
            *STAMP_API_ENV, *FORBIDDEN_API_ENV, *STAMP_AZD_INPUTS,
            "apiPostgresIdentity", "apiRuntimeConfig", "postgresDsn",
        )
    )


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


def _arm_expressions(value: Any) -> Iterator[str]:
    if isinstance(value, str) and value.startswith("[") and not value.startswith("[[") and value.endswith("]"):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _arm_expressions(key)
            yield from _arm_expressions(item)
    elif isinstance(value, list):
        for item in value:
            yield from _arm_expressions(item)


def _validate_no_vault_role_assignments(arm_template: dict[str, Any], template_name: str) -> None:
    vault_type = "microsoft.keyvault/vaults"

    def is_vault_type(resource_type: str) -> bool:
        return resource_type == vault_type or resource_type.startswith(vault_type + "/")

    def validate_resources(container: dict[str, Any], inside_vault: bool = False) -> None:
        resources = container.get("resources", [])
        vault_symbols = {
            name.casefold()
            for name, resource in resources.items()
            if is_vault_type(resource.get("type", "").casefold())
        } if isinstance(resources, dict) else set()
        for resource in _iter_arm_resources(container):
            resource_type = resource.get("type", "").casefold()
            scope = resource.get("scope", "").casefold()
            at_vault = inside_vault or is_vault_type(resource_type) or vault_type in scope or scope in vault_symbols
            _require_arm(
                not (at_vault and resource_type.rsplit("/", 1)[-1] == "roleassignments"),
                f"{template_name} must not assign roles at a Key Vault or child scope",
            )
            validate_resources(resource, at_vault)
            if resource_type == "microsoft.resources/deployments":
                template = resource.get("properties", {}).get("template")
                if isinstance(template, dict):
                    validate_resources(template)

    validate_resources(arm_template)


def _fabric_names(declarations: dict[str, Any]) -> set[str]:
    return {name for name in declarations if "fabric" in name.casefold()}


def _validate_module_fabric_contract(arm_template: dict[str, Any], module_name: str) -> None:
    _require_arm(
        not any(_fabric_names(arm_template.get(section, {})) for section in ("parameters", "outputs")),
        f"{module_name} must not declare Fabric parameters or outputs",
    )


def _validate_fabric_contract(
    main_arm: dict[str, Any], params_doc: dict[str, Any], modules: list[dict[str, Any]], stamp_condition: str
) -> None:
    definition = main_arm.get("parameters", {}).get("enableFabricMirroring", {})
    _require_arm(
        definition.get("type") == "bool" and definition.get("defaultValue") is False,
        "enableFabricMirroring must be a bool defaulting to false",
    )
    if params_doc.get("parameters", {}).get("enableFabricMirroring", {}).get("value") is not False:
        raise ValueError("PARAMETERS_FILE_INVALID: enableFabricMirroring must default to false")

    outputs = main_arm.get("outputs", {})
    enabled = outputs.get("fabricMirroringEnabled", {})
    _require_arm(
        enabled.get("type") == "bool" and enabled.get("value") is False,
        "fabricMirroringEnabled must be literal false because no Fabric connector is deployed",
    )
    requested = outputs.get("fabricMirroringRequested", {})
    request_input = "parameters('enableFabricMirroring')"
    request_args = _arm_args(requested.get("value"), "and")
    _require_arm(
        requested.get("type") == "bool" and len(request_args) == 2 and set(request_args) == {stamp_condition, request_input},
        "fabricMirroringRequested must report the opt-in only for DEPLOYMENT_STAMP",
    )
    _require_arm(
        _fabric_names(outputs) == {"fabricMirroringEnabled", "fabricMirroringRequested"},
        "the root must not expose any other Fabric outputs",
    )
    for module in modules:
        props = module.get("properties", {})
        _require_arm(not _fabric_names(props.get("parameters", {})), "Fabric input must not be passed to a child module")
        _validate_module_fabric_contract(props.get("template", {}), "child module")

    request_reference = re.compile(r"\bparameters\s*\(\s*'enableFabricMirroring'\s*\)", re.IGNORECASE)
    _require_arm(
        not any(
            request_reference.search(expr)
            for expr in _arm_expressions([
                main_arm.get("variables", {}),
                main_arm.get("resources", []),
                {name: output for name, output in outputs.items() if name != "fabricMirroringRequested"},
            ])
        ),
        "enableFabricMirroring must only report external intent in fabricMirroringRequested",
    )


def _validate_module_database_outputs(arm_template: dict[str, Any], module_name: str) -> None:
    outputs = arm_template.get("outputs", {})
    if module_name == "shared-rls-cluster.bicep":
        rls_status = outputs.get("rlsPolicyEnforcement", {})
        _require_arm(
            rls_status.get("type") == "string" and rls_status.get("value") == "NOT_VERIFIED_BY_ARM",
            "rlsPolicyEnforcement must be literal NOT_VERIFIED_BY_ARM; ARM cannot verify SQL policy enforcement",
        )
        server_symbol = "sharedHorizonDb"
    elif module_name == "deployment-stamp.bicep":
        server_symbol = "stampHorizonDb"
    else:
        return

    resources = arm_template.get("resources", [])
    if isinstance(resources, dict):
        server = resources.get(server_symbol, {})
        reference = f"reference('{server_symbol}')"
    else:
        servers = [resource for resource in resources if resource.get("type") == POSTGRES_RESOURCE_TYPE]
        _require_arm(len(servers) == 1, f"{module_name} must declare one PostgreSQL server")
        (server,) = servers
        name = server["name"]
        name_expr = name[1:-1] if name.startswith("[") else f"'{name}'"
        reference = f"reference(resourceId('{POSTGRES_RESOURCE_TYPE}', {name_expr}), '{server['apiVersion']}')"

    deploy = "parameters('deployPostgresFlexibleServer')"
    _require_arm(
        server.get("type") == POSTGRES_RESOURCE_TYPE and server.get("existing") is not True
        and server.get("condition") == f"[{deploy}]",
        f"{module_name} must deploy its PostgreSQL server only when deployPostgresFlexibleServer is true",
    )
    output_name = f"{server_symbol}Fqdn"
    fqdn = outputs.get(output_name, {})
    _require_arm(
        fqdn.get("type") == "string" and fqdn.get("value") == f"[if({deploy}, {reference}.fullyQualifiedDomainName, '')]",
        f"{output_name} must be empty unless the module deploys its server, then report the server's fullyQualifiedDomainName",
    )


def _validate_stamp_image_inputs(
    main_arm: dict[str, Any], params_doc: dict[str, Any], stamp: dict[str, Any], modules: list[dict[str, Any]]
) -> None:
    stamp_params = stamp["properties"]["parameters"]
    for service in ("api", "web"):
        root_flag = f"stamp{service.capitalize()}Exists"
        stamp_flag = f"{service}Exists"
        azd_input = f"SERVICE_GIS_{service.upper()}_RESOURCE_EXISTS"
        definition = main_arm["parameters"].get(root_flag, {})
        _require_arm(
            definition.get("type") == "bool" and definition.get("defaultValue") is False,
            f"{root_flag} must be a bool defaulting to false",
        )
        if params_doc.get("parameters", {}).get(root_flag) != {"value": "${" + azd_input + "=false}"}:
            raise ValueError(f"PARAMETERS_FILE_INVALID: {root_flag} must use azd input {azd_input} defaulting to false")
        _require_arm(
            stamp_params.get(stamp_flag) == {"value": f"[parameters('{root_flag}')]"},
            f"DEPLOYMENT_STAMP must receive {root_flag} as {stamp_flag}",
        )
        output = main_arm.get("outputs", {}).get(f"SERVICE_GIS_{service.upper()}_NAME", {})
        _require_arm(
            output.get("type") == "string"
            and output.get("value") == f"[format('ca-gis-{service}-{{0}}', variables('resourceToken'))]"
            and stamp_params.get("resourceToken") == {"value": "[variables('resourceToken')]"},
            f"azd must discover the same gis-{service} app name deployed by the stamp",
        )
    other_inputs = [
        value
        for module in modules
        for key, value in module.get("properties", {}).get("parameters", {}).items()
        if module is not stamp or key not in {"apiExists", "webExists"}
    ]
    flag_reference = re.compile(r"\bparameters\s*\(\s*'stamp(?:Api|Web)Exists'\s*\)", re.IGNORECASE)
    _require_arm(
        not any(flag_reference.search(expr) for expr in _arm_expressions([main_arm.get("variables", {}), other_inputs])),
        "stamp image existence flags must only be passed as DEPLOYMENT_STAMP apiExists and webExists",
    )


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

    for param, env in STAMP_AZD_INPUTS.items():
        definition = params.get(param, {})
        expected_type = "securestring" if param == "stampJwtPublicKeyBase64" else "string"
        _require_arm(
            definition.get("type") == expected_type and definition.get("defaultValue") == "",
            f"{param} must accept a blank default for stamp bootstrap",
        )
        if params_doc.get("parameters", {}).get(param) != {"value": "${" + env + "=}"}:
            raise ValueError(f"PARAMETERS_FILE_INVALID: {param} must use azd input {env} with a blank default")

    modules = [r for r in _iter_arm_resources(main_arm) if r.get("type") == "Microsoft.Resources/deployments"]
    stamp_condition = "equals(parameters('tenantIsolationMode'), 'DEPLOYMENT_STAMP')"
    rls_condition = "equals(parameters('tenantIsolationMode'), 'SHARED_RLS')"
    stamp = [r for r in modules if r.get("condition") == f"[{stamp_condition}]"]
    shared = [r for r in modules if r.get("condition") == f"[{rls_condition}]"]
    _require_arm(len(stamp) == len(shared) == 1, "expected one conditional module per isolation mode")
    _validate_no_vault_role_assignments(main_arm, "main.bicep")
    _validate_fabric_contract(main_arm, params_doc, modules, stamp_condition)
    _validate_stamp_image_inputs(main_arm, params_doc, stamp[0], modules)
    for module in modules:
        if module is not stamp[0]:
            _require_arm(_stamp_config_is_absent(module), "stamp API settings must not be passed to another module")
    _require_arm(
        stamp[0]["properties"]["parameters"].get("apiRuntimeConfig") == {"value": "[variables('stampApiRuntimeConfig')]"},
        "the stamp module must receive the optional runtime configuration",
    )

    variables = main_arm.get("variables", {})
    mode, has_input = _arm_args(variables.get("stampApiRuntimeConfigured"), "and")
    (nonempty,) = _arm_args(has_input, "not")
    (joined_inputs,) = _arm_args(nonempty, "empty")
    input_array, separator = _arm_args(joined_inputs, "join")
    _require_arm(
        mode == stamp_condition and separator == "''" and set(_arm_args(input_array, "createArray"))
        == {f"parameters('{param}')" for param in STAMP_AZD_INPUTS},
        "any nonblank stamp-specific input must opt in to validating a complete stamp config",
    )
    enabled, config_object, bootstrap = _arm_args(variables.get("stampApiRuntimeConfig"), "if")
    fields = _arm_object(config_object)
    _require_arm(
        enabled == "variables('stampApiRuntimeConfigured')" and bootstrap == "null()"
        and fields.keys() == {f"'{field}'" for field in STAMP_CONFIG_FIELDS},
        "pass the complete typed runtime object only when configured, null otherwise",
    )
    for field, param in {
        "postgresDatabase": "stampPostgresDatabase", "postgresUser": "stampPostgresUser",
        "postgresIdentityResourceGroup": "stampPostgresIdentityResourceGroup",
        "postgresIdentityName": "stampPostgresIdentityName", "jwtIssuer": "stampJwtIssuer", "jwtAudience": "stampJwtAudience",
    }.items():
        _require_arm(f"parameters('{param}')" in fields[f"'{field}'"], f"wrong source for stamp {field}")
    _require_arm(
        fields["'postgresIdentityName'"] == "if(variables('usesSharedStampIdentity'), '', trim(parameters('stampPostgresIdentityName')))"
        and variables.get("usesSharedStampIdentity")
        == "[and(equals(toLower(trim(parameters('stampPostgresIdentityResourceGroup'))), toLower(variables('resourceGroupName'))), "
        "equals(toLower(trim(parameters('stampPostgresIdentityName'))), format('id-gis-{0}', variables('resourceToken'))))]",
        "reject the shared stamp identity as the API database identity",
    )
    _require_arm(
        fields["'postgresServerName'"] == "if(variables('validPostgresServerLabel'), variables('postgresServerLabel'), '')"
        and variables.get("postgresServerLabel") == "[toLower(parameters('stampPostgresServerName'))]"
        and fields["'jwtPublicKeyPem'"] == "if(variables('isJwtPublicPem'), variables('jwtPublicKeyPem'), '')"
        and "base64ToString(parameters('stampJwtPublicKeyBase64'))" in variables.get("jwtPublicKeyPem", ""),
        "validate the Azure PostgreSQL server label and decode only the dedicated public PEM input",
    )

    output = main_arm.get("outputs", {}).get("GIS_STAMP_API_RUNTIME_CONFIGURED", {})
    mode, status, otherwise = _arm_args(output.get("value"), "if")
    _require_arm(
        output.get("type") == "bool" and mode == stamp_condition and otherwise == "false()"
        and status.endswith(".outputs.apiRuntimeConfigured.value")
        and stamp[0]["name"][1:-1] in status,
        "expose only the stamp module's configuration status, false for SHARED_RLS",
    )
    stamp_template = stamp[0]["properties"]["template"]
    _validate_module_database_outputs(stamp_template, "deployment-stamp.bicep")
    _validate_module_database_outputs(shared[0]["properties"]["template"], "shared-rls-cluster.bicep")
    validate_stamp_api_arm_ast(stamp_template)
    validate_stamp_image_arm_ast(stamp_template)


def _validate_existing_image_lookup(template: dict[str, Any], loader_symbol: str) -> None:
    params = template.get("parameters", {})
    outputs = template.get("outputs", {})
    image = outputs.get("image", {})
    value = image.get("value")
    _require_arm(
        params.keys() == {"appName", "containerName"} and all(param.get("type") == "string" for param in params.values())
        and not _iter_arm_resources(template) and outputs.keys() == {"image"} and image.get("type") == "string",
        f"{loader_symbol} must only read an existing app and return a string image",
    )
    _require_arm(
        isinstance(value, str) and value.startswith("[first(filter(") and value.endswith(".image]"),
        f"{loader_symbol} must return the first matching container image without a fallback",
    )
    (filtered,) = _arm_args(value.removesuffix(".image]"), "first")
    containers, predicate = _arm_args(filtered, "filter")
    _require_arm(
        containers == "reference(resourceId('Microsoft.App/containerApps', parameters('appName')), '2024-03-01').template.containers",
        f"{loader_symbol} must read the existing appName Container App in the stamp resource group",
    )
    variable, test = _arm_args(predicate, "lambda")
    _require_arm(
        re.fullmatch(r"'[A-Za-z_][A-Za-z0-9_]*'", variable) is not None
        and _arm_args(test, "equals") == [f"lambdaVariables({variable}).name", "parameters('containerName')"],
        f"{loader_symbol} must select the container by exact containerName",
    )


def validate_stamp_image_arm_ast(arm_template: dict[str, Any]) -> None:
    resources = arm_template.get("resources", {})
    _require_arm(isinstance(resources, dict), "stamp resources must use ARM symbolic names")
    variables = arm_template.get("variables", {})
    _require_arm(
        variables.get("bootstrapImage") == STAMP_BOOTSTRAP_IMAGE,
        "stamp bootstrapImage must be the original MCR placeholder",
    )
    for service in ("api", "web"):
        suffix = service.capitalize()
        flag = f"{service}Exists"
        condition = f"parameters('{flag}')"
        app_name = f"[variables('{service}AppName')]"
        container_name = f"gis-{service}"
        _require_arm(
            arm_template.get("parameters", {}).get(flag, {}).get("type") == "bool"
            and variables.get(f"{service}AppName") == f"[format('ca-gis-{service}-{{0}}', parameters('resourceToken'))]",
            f"the stamp must declare {flag} as a bool and preserve the {container_name} app name",
        )
        loader_symbol = f"existing{suffix}Image"
        loader = resources.get(loader_symbol, {})
        props = loader.get("properties", {})
        _require_arm(
            loader.get("type") == "Microsoft.Resources/deployments" and loader.get("condition") == f"[{condition}]"
            and not {"scope", "resourceGroup", "subscriptionId"}.intersection(loader)
            and props.get("expressionEvaluationOptions", {}).get("scope") == "inner"
            and props.get("mode") == "Incremental",
            f"{loader_symbol} must be gated by {flag} and run in the stamp resource group",
        )
        _require_arm(
            props.get("parameters") == {"appName": {"value": app_name}, "containerName": {"value": container_name}},
            f"{loader_symbol} must receive the stamp app name and the exact {container_name} container name",
        )
        _validate_existing_image_lookup(props.get("template", {}), loader_symbol)

        app = resources.get(f"gis{suffix}App", {})
        containers = app.get("properties", {}).get("template", {}).get("containers", [])
        matching = [container for container in containers if container.get("name") == container_name]
        _require_arm(
            app.get("type") == "Microsoft.App/containerApps" and app.get("name") == app_name
            and "condition" not in app and len(matching) == 1,
            f"the stamp must deploy the same {container_name} app and named container whether it exists or not",
        )
        _require_arm(
            _arm_args(matching[0].get("image"), "if") == [
                condition, f"reference('{loader_symbol}').outputs.image.value", "variables('bootstrapImage')",
            ],
            f"{container_name} must use its own existing image when {flag} is true and bootstrapImage otherwise",
        )


def validate_stamp_api_arm_ast(arm_template: dict[str, Any]) -> None:
    resources = arm_template.get("resources", {})
    _require_arm(isinstance(resources, dict), "stamp resources must use ARM symbolic names")
    config = arm_template.get("parameters", {}).get("apiRuntimeConfig", {})
    schema = arm_template.get("definitions", {}).get("ApiRuntimeConfig", {})
    fields = schema.get("properties", {})
    _require_arm(
        config.get("$ref") == "#/definitions/ApiRuntimeConfig" and config.get("nullable") is True
        and schema.get("additionalProperties") is False and fields.keys() == STAMP_CONFIG_FIELDS
        and all(field.get("type") == "string" and field.get("minLength") == 1 and not field.get("nullable") for field in fields.values()),
        "the stamp runtime parameter must be null for bootstrap or a complete nonempty object",
    )
    configured = "variables('apiRuntimeConfigured')"
    variables = arm_template["variables"]
    _require_arm(
        variables.get("apiRuntimeConfigured") == "[not(equals(parameters('apiRuntimeConfig'), null()))]"
        and arm_template["outputs"].get("apiRuntimeConfigured") == {"type": "bool", "value": f"[{configured}]"},
        "the stamp identity, env, and status must share the runtime opt-in condition",
    )
    _require_arm(
        _arm_args(variables.get("postgresDsn"), "if") == [
            configured,
            "format('postgresql://{0}@{1}.postgres.database.azure.com:5432/{2}?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt', "
            "uriComponent(parameters('apiRuntimeConfig').postgresUser), parameters('apiRuntimeConfig').postgresServerName, "
            "uriComponent(parameters('apiRuntimeConfig').postgresDatabase))",
            "''",
        ],
        "DATABASE_URL must be passwordless, URI-encoded, Azure public-cloud PostgreSQL with verify-full and the image CA bundle",
    )

    identity = resources.get("apiPostgresIdentity", {})
    identity_type = "Microsoft.ManagedIdentity/userAssignedIdentities"
    _require_arm(
        identity.get("existing") is True and identity.get("type") == identity_type
        and identity.get("condition") == f"[{configured}]" and "subscriptionId" not in identity
        and identity.get("resourceGroup") == "[parameters('apiRuntimeConfig').postgresIdentityResourceGroup]"
        and identity.get("name") == "[parameters('apiRuntimeConfig').postgresIdentityName]",
        "the database identity must be an existing same-subscription UAMI, looked up by configured group/name",
    )
    api = resources["gisApiApp"]
    attachment = api["identity"]["userAssignedIdentities"]
    shared_ids, postgres_ids = _arm_args(attachment, "union")
    existing_id_scope = "format('/subscriptions/{0}/resourceGroups/{1}', subscription().subscriptionId, parameters('apiRuntimeConfig').postgresIdentityResourceGroup)"
    existing_id = f"extensionResourceId({existing_id_scope}, '{identity_type}', parameters('apiRuntimeConfig').postgresIdentityName)"
    shared_id = f"resourceId('{identity_type}', {resources['managedIdentity']['name'][1:-1]})"
    _require_arm(
        api["identity"]["type"] == "UserAssigned"
        and _arm_object(shared_ids) == {f"format('{{0}}', {shared_id})": "createObject()"}
        and _arm_args(postgres_ids, "if") == [configured, f"createObject(format('{{0}}', {existing_id}), createObject())", "createObject()"],
        "the API must attach the shared identity and the dedicated database UAMI only when configured",
    )

    (container,) = api["properties"]["template"]["containers"]
    base_env, runtime_env = _arm_args(container["env"], "concat")
    enabled, env_array, unconfigured = _arm_args(runtime_env, "if")
    entries = [_arm_object(entry) for entry in _arm_args(env_array, "createArray")]
    _require_arm(
        api.get("type") == "Microsoft.App/containerApps" and container["name"] == "gis-api"
        and enabled == configured and unconfigured == "createArray()"
        and len(entries) == len(STAMP_API_ENV)
        and {entry["'name'"]: entry.get("'value'") for entry in entries}
        == {f"'{name}'": value for name, value in STAMP_API_ENV.items()},
        "the API must receive only the conditional passwordless DSN, real UAMI client ID and public JWT settings",
    )
    _require_arm(_stamp_config_is_absent(base_env), "bootstrap API env must not include production stamp inputs")
    for symbol, resource in resources.items():
        if symbol not in {"apiPostgresIdentity", "gisApiApp"}:
            _require_arm(_stamp_config_is_absent(resource), f"stamp API settings or identity leaked to {symbol}")
    _require_arm(
        _stamp_config_is_absent(api["properties"]["configuration"]),
        "the database identity must not be used for the registry or Container Apps secrets",
    )


def validate_module_arm_ast(arm_template: dict[str, Any], module_name: str) -> None:
    _validate_no_vault_role_assignments(arm_template, module_name)
    _validate_module_fabric_contract(arm_template, module_name)
    resources = _iter_arm_resources(arm_template)
    pg_servers = [
        r for r in resources if r.get("type") == POSTGRES_RESOURCE_TYPE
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

    _validate_module_database_outputs(arm_template, module_name)


def validate_acceptance_subnet_arm_ast(arm_template: dict[str, Any]) -> None:
    subnet_type = "Microsoft.Network/virtualNetworks/subnets"
    subnet_id = f"resourceId('{subnet_type}', parameters('vnetName'), 'snet-aca')"
    reuse = "parameters('reuseAcaSubnet')"
    resources = _iter_arm_resources(arm_template)
    subnets = [resource for resource in resources if resource.get("type") == subnet_type]
    environments = [resource for resource in resources if resource.get("type") == "Microsoft.App/managedEnvironments"]
    _require_arm(
        len(subnets) == 1 and subnets[0].get("condition") == f"[not({reuse})]",
        "private acceptance must not deploy a subnet when reuseAcaSubnet is true",
    )
    _require_arm(
        len(environments) == 1
        and environments[0]["properties"]["vnetConfiguration"]["infrastructureSubnetId"] == f"[{subnet_id}]"
        and f"[{subnet_id}]" in environments[0].get("dependsOn", []),
        "private acceptance must reference snet-aca in both modes and wait for it when creating it",
    )


def validate_acceptance_image_pull_arm_ast(arm_template: dict[str, Any]) -> None:
    mode = "parameters('useDockerHub')"
    pull_id = "resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', parameters('registryPullIdentityName'))"
    acr = "reference(resourceId('Microsoft.ContainerRegistry/registries', parameters('registryName')), '2023-07-01').loginServer"
    host = f"if({mode}, 'docker.io', {acr})"
    variables = arm_template["variables"]
    _require_arm(
        arm_template["parameters"]["useDockerHub"].get("defaultValue") is False,
        "private acceptance must preserve the existing ACR default",
    )
    _require_arm(
        _arm_args(variables.get("pullIdentities"), "if")
        == [mode, "createObject()", f"createObject(format('{{0}}', {pull_id}), createObject())"]
        and _arm_args(variables.get("pullIdentitySettings"), "if")
        == [mode, "createArray()", f"createArray(createObject('identity', {pull_id}, 'lifecycle', 'None'))"],
        "private acceptance must not attach ACR pull identities in Docker Hub mode",
    )
    workloads = {
        container["name"]: (resource, container)
        for resource in _iter_arm_resources(arm_template)
        if resource.get("type") in {"Microsoft.App/jobs", "Microsoft.App/containerApps"}
        for container in resource["properties"]["template"]["containers"]
    }
    _require_arm(set(workloads) == {"migrate", "api", "bff"}, "expected all three acceptance workloads")
    for name, (resource, container) in workloads.items():
        prefix = "bff" if name == "bff" else "api"
        _require_arm(
            _arm_args(container.get("image"), "format")
            == ["'{0}/{1}@{2}'", host, f"parameters('{prefix}ImageRepository')", f"parameters('{prefix}ImageDigest')"],
            f"{name} must pull a digest-pinned image from the selected registry",
        )
        config = resource["properties"]["configuration"]
        _require_arm(
            _arm_args(config.get("registries"), "if")
            == [mode, "createArray()", f"createArray(createObject('server', {host}, 'identity', {pull_id}))"]
            and config.get("identitySettings") == "[variables('pullIdentitySettings')]",
            f"{name} must omit registry credentials and registry identity settings in Docker Hub mode",
        )
        if name == "bff":
            _require_arm(
                _arm_args(resource.get("identity"), "if")
                == [mode, "createObject('type', 'None')",
                    "createObject('type', 'UserAssigned', 'userAssignedIdentities', variables('pullIdentities'))"],
                "BFF must not have a managed identity in Docker Hub mode",
            )
        else:
            role = resource["identity"]
            identities = _arm_args(role["userAssignedIdentities"], "union")
            workload_identity = (
                "format('id-gis-acc-migrate-{0}', parameters('nameSuffix'))" if name == "migrate"
                else "parameters('apiDatabaseIdentityName')"
            )
            _require_arm(
                role["type"] == "UserAssigned"
                and identities == [
                    "variables('pullIdentities')",
                    f"createObject(format('{{0}}', resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', {workload_identity})), createObject())",
                ],
                f"{name} must retain its dedicated database identity in both registry modes",
            )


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
    acceptance_arm = compile_bicep_to_arm(infra_dir / "acceptance-private.bicep")
    params_doc = json.loads((infra_dir / "main.parameters.json").read_text(encoding="utf-8"))
    fabric_sql = (infra_dir / "fabric" / "onelake-mirroring-rls.sql").read_text(encoding="utf-8")
    ai_sql = (infra_dir / "ai" / "005_ai_diskann.sql").read_text(encoding="utf-8")

    validate_main_arm_ast(main_arm, params_doc)
    validate_module_arm_ast(stamp_arm, "deployment-stamp.bicep")
    validate_module_arm_ast(rls_arm, "shared-rls-cluster.bicep")
    validate_acceptance_subnet_arm_ast(acceptance_arm)
    validate_acceptance_image_pull_arm_ast(acceptance_arm)
    validate_sql_governance(fabric_sql, ai_sql)

    return {
        "main_template_hash": main_arm.get("metadata", {}).get("_generator", {}).get("templateHash"),
        "bicep_version": main_arm.get("metadata", {}).get("_generator", {}).get("version"),
        "modules_verified": ["main.bicep", "deployment-stamp.bicep", "shared-rls-cluster.bicep", "acceptance-private.bicep"],
    }


def main() -> None:
    summary = validate_all(INFRA_DIR)
    print(
        f"INFRA AST VALIDATION PASSED (bicep {summary['bicep_version']}, hash {summary['main_template_hash']}): "
        "Deployment stamps, stamp API runtime isolation, acceptance subnet reuse and image pull, database output contracts, "
        "Fabric intent and SQL governance verified."
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"INFRA AST VALIDATION FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
