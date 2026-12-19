"""Check the wire representation of documented HTTP JSON successes."""

from functools import lru_cache
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry

_CONTRACTS = ("openapi-gis-v1.yaml", "openapi-cp-v1.yaml")
_CONTRACT_DIR = Path(__file__).resolve().parents[1] / "contracts"


@lru_cache(maxsize=1)
def response_validators() -> dict[tuple[str, int], Draft202012Validator]:
    validators = {}
    for filename in _CONTRACTS:
        doc = yaml.safe_load((_CONTRACT_DIR / filename).read_text(encoding="utf-8"))
        for path in doc["paths"].values():
            for method in ("get", "post"):
                if method not in path:
                    continue
                operation = path[method]
                for status, response in operation["responses"].items():
                    if not 200 <= int(status) < 300:
                        continue
                    content = response["content"]
                    if tuple(content) == ("application/vnd.mapbox-vector-tile",):
                        continue
                    schema = {**content["application/json"]["schema"], "components": doc["components"]}
                    key = (operation["operationId"], int(status))
                    if key in validators:
                        raise ValueError(f"Duplicate success response schema: {key}")
                    Draft202012Validator.check_schema(schema)
                    validators[key] = Draft202012Validator(schema, registry=Registry())
    return validators
