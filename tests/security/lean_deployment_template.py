"""Translate the shipped Bicep defaults and guards from the compiled, inline ARM AST.

Only the main template and its two inline modules, their inline image-lookup
resource inventories, and three literal values in main.parameters.json are input to the
proof. It interprets mode/Boolean conditions, optional server output branches,
and all possible stamp API environment branches for its default isolation mode.
It checks the declared transport, access, and authentication settings, Fabric
intent reporting and reads, and the exact resource type inventories, not other
resource payloads (e.g., diagnostic sinks). The ARM/Bicep compiler and translation
are trusted; provider defaults, deployed state, live connectivity and external
Fabric connectors, SQL RLS, other templates and unrelated azd inputs are not proved.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from infra.validate_infra import compile_bicep_to_arm

MAIN = "infra/main.bicep"
STAMP = "infra/modules/deployment-stamp.bicep"
SHARED = "infra/modules/shared-rls-cluster.bicep"
PARAMETERS = "infra/main.parameters.json"
VERIFIER = "VerifyDeploymentTemplate.lean"
SOURCES = (MAIN, STAMP, SHARED, PARAMETERS, "infra/validate_infra.py")
PROOF_SOURCES = {
    "deployment_isolation_refines_contract": SOURCES,
    "deployment_network_refines_contract": SOURCES,
    "deployment_export_refines_contract": (*SOURCES, "infra/modules/existing-container-image.bicep"),
}

_MODULE = "microsoft.resources/deployments"
_STORAGE = "microsoft.storage/storageaccounts"
_VAULT = "microsoft.keyvault/vaults"
_POSTGRES = "microsoft.dbforpostgresql/flexibleservers"
_VNET = "microsoft.network/virtualnetworks"
_APP = "microsoft.app/containerapps"
_ENVIRONMENT = "microsoft.app/managedenvironments"
_MODE = "tenantIsolationMode"
_PG = "deployPostgresFlexibleServer"
_FABRIC = "enableFabricMirroring"
_LITERAL = r"'(?:[^']|'')*'"
_DELIMITER = re.compile(rf"{_LITERAL}|['(),]")
_TOKENS = re.compile(rf"{_LITERAL}|\w+|\S")
_PARAMETER_USE = re.compile(rf"{_LITERAL}|\bparameters\s*\(", re.IGNORECASE)
_PARAMETER_ARG = re.compile(rf"\s*({_LITERAL})\s*\)")


def _string(value: Any) -> str:
    if type(value) is not str:
        raise ValueError("Expected literal deployment string")
    return json.dumps(value, ensure_ascii=False)


def _bool(value: Any) -> str:
    if type(value) is not bool:
        raise ValueError("Expected literal deployment Boolean")
    return "true" if value else "false"


def _list(terms: Iterable[str]) -> str:
    return "[" + ", ".join(terms) + "]"


def _strings(values: list[str]) -> str:
    return _list(_string(value) for value in values)


def _expression(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("[") and not value.startswith("[[") and value.endswith("]")


def _call(expr: str) -> tuple[str, list[str]]:
    head = re.fullmatch(r"(\w+)\s*\((.*)\)", expr.strip(), re.DOTALL)
    if head is None:
        raise ValueError(f"Unsupported deployment expression: {expr}")
    function, inner = head.groups()
    args = []
    start = depth = 0
    for token in _DELIMITER.finditer(inner):
        match token.group():
            case "(":
                depth += 1
            case ")":
                depth -= 1
            case "," if depth == 0:
                args.append(inner[start:token.start()].strip())
                start = token.end()
            case "'":
                raise ValueError("Unclosed ARM string literal")
        if depth < 0:
            raise ValueError("Unbalanced ARM expression")
    if depth != 0:
        raise ValueError("Unbalanced ARM expression")
    if inner.strip():
        args.append(inner[start:].strip())
    return function.casefold(), args


def _arm_string(expr: str) -> str:
    if re.fullmatch(_LITERAL, expr) is None:
        raise ValueError(f"Expected static ARM string: {expr}")
    return expr[1:-1].replace("''", "'")


def _parameter(expr: str) -> str:
    match _call(expr):
        case ("parameters", [name]):
            return _arm_string(name)
        case _:
            raise ValueError(f"Expected ARM parameter reference: {expr}")


def _predicate(expr: str) -> str:
    match _call(expr):
        case ("true", []):
            return "(.literal true)"
        case ("false", []):
            return "(.literal false)"
        case ("parameters", [name]):
            return f"(.flag {_string(_arm_string(name))})"
        case ("equals", [left, right]):
            if re.fullmatch(_LITERAL, left):
                left, right = right, left
            if _parameter(left) == _MODE:
                return f"(.modeEq {_string(_arm_string(right))})"
        case ("not", [test]):
            return f"(.neg {_predicate(test)})"
        case ("and", [left, right]):
            return f"(.both {_predicate(left)} {_predicate(right)})"
        case ("or", [left, right]):
            return f"(.either {_predicate(left)} {_predicate(right)})"
    raise ValueError(f"Unsupported deployment predicate: {expr}")


def _boolean_value(value: Any) -> str:
    return _predicate(value[1:-1]) if _expression(value) else f"(.literal {_bool(value)})"


def _export_expression(expr: str, server_reference: str | None) -> str:
    if server_reference and _TOKENS.findall(expr) == _TOKENS.findall(server_reference):
        return ".localFqdn"
    if re.fullmatch(_LITERAL, expr):
        return f"(.literal {_string(_arm_string(expr))})"
    match _call(expr):
        case ("parameters", [name]) if _arm_string(name) == _MODE:
            return ".mode"
        case ("if", [test, yes, no]):
            return (f"(.choose {_predicate(test)} {_export_expression(yes, server_reference)} "
                    f"{_export_expression(no, server_reference)})")
    raise ValueError(f"Unsupported deployment output: {expr}")


def _export_value(value: Any, server_reference: str | None = None) -> str:
    if _expression(value):
        return _export_expression(value[1:-1], server_reference)
    return f"(.literal {_string(value)})"


def _resources(template: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
    resources = template["resources"]
    if not isinstance(resources, dict | list):
        raise ValueError("Expected ARM resource array or symbol map")
    entries = list(resources.items()) if isinstance(resources, dict) else [(None, r) for r in resources]
    if any({"resources", "copy"} & resource.keys() for _, resource in entries):
        raise ValueError("Unmodeled ARM resource nesting or copy loop")
    return entries


def _by_type(template: dict[str, Any], kind: str) -> list[tuple[str | None, dict[str, Any]]]:
    return [(symbol, resource) for symbol, resource in _resources(template) if resource["type"].casefold() == kind]


def _one(template: dict[str, Any], kind: str) -> tuple[str | None, dict[str, Any]]:
    resources = _by_type(template, kind)
    if len(resources) != 1 or resources[0][1].get("existing", False):
        raise ValueError(f"Expected one declared {kind} resource")
    return resources[0]


def _child(resource: dict[str, Any]) -> dict[str, Any]:
    props = resource["properties"]
    if resource.get("existing", False) or "templateLink" in props or not isinstance(props.get("template"), dict):
        raise ValueError("Expected an inline ARM deployment")
    if props.get("expressionEvaluationOptions", {}).get("scope") != "inner":
        raise ValueError("Expected module parameters to use the module's own scope")
    return props["template"]


def _named_module(main: dict[str, Any], output: str) -> tuple[dict[str, Any], dict[str, Any]]:
    modules = [(resource, _child(resource)) for _, resource in _by_type(main, _MODULE)]
    matches = [(resource, child) for resource, child in modules if output in child["outputs"]]
    if len(matches) != 1:
        raise ValueError(f"Expected one inline module declaring {output}")
    return matches[0]


def _parameter_default(template: dict[str, Any], name: str, kind: str) -> Any:
    spec = template["parameters"][name]
    fields = {"type", "defaultValue", "metadata"}
    if kind == "string":
        fields.add("allowedValues")
    if spec.get("type") != kind or spec.keys() - fields:
        raise ValueError(f"Unsupported ARM parameter declaration: {name}")
    return spec["defaultValue"]


def _configured_value(parameters: dict[str, Any], name: str) -> Any:
    spec = parameters["parameters"][name]
    if spec.keys() != {"value"}:
        raise ValueError(f"Expected literal parameter-file value for {name}")
    return spec["value"]


def _output(template: dict[str, Any], name: str, kind: str) -> Any:
    output = template["outputs"][name]
    if output.get("type") != kind or {"copy", "condition"} & output.keys():
        raise ValueError(f"Unsupported ARM output declaration: {name}")
    return output["value"]


def _database(module: dict[str, Any], template: dict[str, Any], output: str) -> str:
    symbol, server = _one(template, _POSTGRES)
    if symbol is None:
        name = server["name"]
        name_expr = name[1:-1] if _expression(name) else "'" + name.replace("'", "''") + "'"
        ref = f"reference(resourceId('{server['type']}', {name_expr}), '{server['apiVersion']}')"
    else:
        ref = f"reference('{symbol}')"
    wire = module["properties"]["parameters"][_PG]
    if wire.keys() != {"value"}:
        raise ValueError("Expected value wiring for the PostgreSQL provisioning flag")
    return "\n".join([
        f"  defaultDeploy := {_bool(_parameter_default(template, _PG, 'bool'))}",
        f"  rootInput := {_boolean_value(wire['value'])}",
        f"  guard := {_boolean_value(server.get('condition', True))}",
        f"  fqdn := {_export_value(_output(template, output, 'string'), ref + '.fullyQualifiedDomainName')}",
    ])


def _acl(properties: dict[str, Any]) -> str:
    if "networkAcls" not in properties:
        return "none"
    acl = properties["networkAcls"]
    if not isinstance(acl, dict) or acl.keys() != {"defaultAction", "bypass"}:
        raise ValueError("Unsupported ARM network ACL declaration")
    return f"some ({_string(acl['defaultAction'])}, {_string(acl['bypass'])})"


def _network(template: dict[str, Any]) -> str:
    _, storage = _one(template, _STORAGE)
    _, vault = _one(template, _VAULT)
    _, postgres = _one(template, _POSTGRES)
    s, v, p = (resource["properties"] for resource in (storage, vault, postgres))
    fields = {
        "blobPublic": _bool(s["allowBlobPublicAccess"]),
        "storageSharedKey": _bool(s["allowSharedKeyAccess"]),
        "storageDefaultOAuth": _bool(s["defaultToOAuthAuthentication"]),
        "storageTls": _string(s["minimumTlsVersion"]),
        "storageHttpsOnly": _bool(s["supportsHttpsTrafficOnly"]),
        "vaultRBAC": _bool(v["enableRbacAuthorization"]),
        "vaultSoftDelete": _bool(v["enableSoftDelete"]),
        "vaultPurgeProtection": _bool(v["enablePurgeProtection"]),
        "postgresVersion": _string(p["version"]),
        "postgresEntraAuth": _string(p["authConfig"]["activeDirectoryAuth"]),
        "postgresPasswordAuth": _string(p["authConfig"]["passwordAuth"]),
        "postgresAvailability": _string(p["highAvailability"]["mode"]),
        "storageAcl": _acl(s),
        "vaultAcl": _acl(v),
    }
    return "\n".join(f"  {key} := {value}" for key, value in fields.items())


def _stamp_vnet(stamp: dict[str, Any]) -> str:
    _, vnet = _one(stamp, _VNET)
    properties = vnet["properties"]
    prefixes = _strings(sorted(properties["addressSpace"]["addressPrefixes"]))
    subnets = sorted((subnet["name"], subnet["properties"]["addressPrefix"]) for subnet in properties["subnets"])
    return f"({prefixes}, {_list(f'({_string(name)}, {_string(prefix)})' for name, prefix in subnets)})"


def _env_isolation_defaults(expr: str) -> list[list[str]]:
    # Consider both sides of any runtime conditional, independently of its predicate.
    match _call(expr):
        case ("concat", parts) if parts:
            paths: list[list[str]] = [[]]
            for part in parts:
                suffixes = _env_isolation_defaults(part)
                paths = [left + right for left in paths for right in suffixes]
            return paths
        case ("if", [_, yes, no]):
            return _env_isolation_defaults(yes) + _env_isolation_defaults(no)
        case ("createarray", entries):
            defaults = []
            for entry in entries:
                function, args = _call(entry)
                if function != "createobject":
                    raise ValueError("Expected an inlined stamp environment declaration")
                fields = {_arm_string(key): value for key, value in zip(args[::2], args[1::2], strict=True)}
                if len(fields) * 2 != len(args):
                    raise ValueError("Duplicate keys in stamp environment declaration")
                if _arm_string(fields["name"]) == "DEFAULT_ISOLATION_MODE":
                    defaults.append(_arm_string(fields["value"]))
            return [defaults]
    raise ValueError("Unsupported stamp API environment declaration")


def _stamp_app_declarations(stamp: dict[str, Any]) -> tuple[str, str]:
    records = []
    defaults = None
    for _, app in _by_type(stamp, _APP):
        if app.get("existing", False) or "condition" in app:
            raise ValueError("Expected declared, unconditional stamp Container Apps")
        props = app["properties"]
        (container,) = props["template"]["containers"]
        name = container["name"]
        if name == "gis-api":
            if defaults is not None:
                raise ValueError("Expected exactly one stamp API environment")
            env = container["env"]
            if _expression(env):
                defaults = _env_isolation_defaults(env[1:-1])
            elif isinstance(env, list):
                defaults = [[entry["value"] for entry in env if entry["name"] == "DEFAULT_ISOLATION_MODE"]]
            else:
                raise ValueError("Expected a stamp API environment array")
        ingress = props["configuration"]["ingress"]
        port = ingress["targetPort"]
        if type(port) is not int or port < 0:
            raise ValueError("Expected a literal stamp ingress port")
        records.append((_string(name), _bool(ingress["external"]), _bool(ingress["allowInsecure"]),
                        port, _string(ingress["transport"])))
    if defaults is None:
        raise ValueError("Missing stamp API environment")
    ingress_terms = _list(
        f"⟨{name}, {external}, {insecure}, {port}, {transport}⟩"
        for name, external, insecure, port, transport in sorted(records)
    )
    return ingress_terms, _list(_strings(path) for path in defaults)


def _network_overrides(stamp: dict[str, Any], shared: dict[str, Any]) -> list[str]:
    fields = {
        _STORAGE: ("publicNetworkAccess",),
        _VAULT: ("publicNetworkAccess",),
        _POSTGRES: ("network",),
        _ENVIRONMENT: ("publicNetworkAccess", "vnetConfiguration"),
    }
    return sorted(
        f"{scope}.{resource['type']}.{key}"
        for scope, template in (("stamp", stamp), ("shared", shared))
        for _, resource in _resources(template)
        for key in fields.get(resource["type"].casefold(), ())
        if key in resource["properties"]
    )


def _resource_types(template: dict[str, Any], *, nested: bool = True) -> Iterator[str]:
    for _, resource in _resources(template):
        kind = resource["type"].casefold()
        yield kind
        if kind == _MODULE and nested:
            yield from _resource_types(_child(resource))


def _fabric_declarations(template: dict[str, Any], prefix: str = "") -> Iterator[str]:
    for section in ("parameters", "outputs"):
        for name in template.get(section, {}):
            if "fabric" in name.casefold():
                yield f"{prefix}{section}.{name}"
    for index, (_, module) in enumerate(_by_type(template, _MODULE)):
        path = f"{prefix}module[{index}]."
        for name in module["properties"].get("parameters", {}):
            if "fabric" in name.casefold():
                yield f"{path}bindings.{name}"
        yield from _fabric_declarations(_child(module), path)


def _fabric_reads(node: Any, path: str = "") -> Iterator[str]:
    if _expression(node):
        for call in _PARAMETER_USE.finditer(node):
            if call.group().startswith("'"):
                continue
            argument = _PARAMETER_ARG.match(node, call.end())
            if argument is None:
                raise ValueError(f"Dynamic ARM parameter lookup is outside the export model: {path}")
            if _arm_string(argument[1]).casefold() == _FABRIC.casefold():
                yield path
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _fabric_reads(key, f"{path}.<key>")
            yield from _fabric_reads(value, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _fabric_reads(value, f"{path}[{index}]")


def declaration(main: dict[str, Any], parameters: dict[str, Any]) -> str:
    stamp_module, stamp = _named_module(main, "stampHorizonDbFqdn")
    shared_module, shared = _named_module(main, "sharedHorizonDbFqdn")
    stamp_ingress, api_defaults = _stamp_app_declarations(stamp)
    typed_values = {
        "runtimeIsolationDefault : String": _string(_parameter_default(main, _MODE, "string")),
        "runtimeIsolationConfigured : String": _string(_configured_value(parameters, _MODE)),
        "runtimeIsolationAllowed : List String": _strings(sorted(main["parameters"][_MODE]["allowedValues"])),
        "runtimeSelectedMode : ExportText": _export_value(_output(main, "selectedIsolationMode", "string")),
        "runtimeStampGuard : Predicate": _boolean_value(stamp_module.get("condition", True)),
        "runtimeSharedGuard : Predicate": _boolean_value(shared_module.get("condition", True)),
        "runtimeApiIsolationDefaults : List (List String)": api_defaults,
        "runtimeSharedRlsClaim : String": _string(_output(shared, "rlsPolicyEnforcement", "string")),
        "runtimePostgresDefault : Bool": _bool(_parameter_default(main, _PG, "bool")),
        "runtimePostgresConfigured : Bool": _bool(_configured_value(parameters, _PG)),
        "runtimeStampDatabase : Database": "\n" + _database(stamp_module, stamp, "stampHorizonDbFqdn"),
        "runtimeSharedDatabase : Database": "\n" + _database(shared_module, shared, "sharedHorizonDbFqdn"),
        "runtimeStampNetwork : ResourceNetwork": "\n" + _network(stamp),
        "runtimeSharedNetwork : ResourceNetwork": "\n" + _network(shared),
        "runtimeStampVnet : List String × List (String × String)": _stamp_vnet(stamp),
        "runtimeStampIngress : List Ingress": stamp_ingress,
        "runtimeProviderNetworkOverrides : List String": _strings(_network_overrides(stamp, shared)),
        "runtimeFabricDefault : Bool": _bool(_parameter_default(main, _FABRIC, "bool")),
        "runtimeFabricConfigured : Bool": _bool(_configured_value(parameters, _FABRIC)),
        "runtimeFabricEnabled : Predicate": _boolean_value(_output(main, "fabricMirroringEnabled", "bool")),
        "runtimeFabricRequested : Predicate": _boolean_value(_output(main, "fabricMirroringRequested", "bool")),
        "runtimeFabricDeclarations : List String": _strings(sorted(_fabric_declarations(main))),
        "runtimeFabricParameterReads : List String": _strings(sorted(_fabric_reads(main))),
        "runtimeRootResourceTypes : List String": _strings(sorted(_resource_types(main, nested=False))),
        "runtimeStampResourceTypes : List String": _strings(sorted(_resource_types(stamp))),
        "runtimeSharedResourceTypes : List String": _strings(sorted(_resource_types(shared))),
    }
    return "\n\n".join(
        f"private def {signature}{' where' if value.startswith(chr(10)) else ' := '}{value}"
        for signature, value in typed_values.items()
    )


def render_arm(root: Path, main: dict[str, Any], parameters: dict[str, Any]) -> str:
    verify = (root / "formal" / VERIFIER).read_text(encoding="utf-8")
    marker = "-- DEPLOYMENT_RUNTIME_DECLARATIONS"
    if verify.count(marker) != 1:
        raise ValueError("Expected one deployment proof insertion point")
    try:
        return verify.replace(marker, declaration(main, parameters))
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError(f"Unsupported compiled deployment declaration: {error}") from error


def render(root: Path) -> str:
    parameters = json.loads((root / PARAMETERS).read_text(encoding="utf-8"))
    return render_arm(root, compile_bicep_to_arm(root / MAIN), parameters)
