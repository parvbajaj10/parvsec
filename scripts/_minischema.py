"""Minimal pure-stdlib JSON Schema (draft-07 subset) validator.

Supports the constructs parvsec's own schemas use: type, required, properties,
enum, const, pattern, minLength, minimum, minimum, items, additionalProperties.
Deliberately narrow so we depend on nothing outside the stdlib.
"""
from __future__ import annotations

import re
from typing import Any


class SchemaError(ValueError):
    """Raised when data fails schema validation."""


_TYPE_MAP = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def _check_type(value: Any, expected) -> bool:
    if isinstance(expected, list):
        return any(_check_type(value, t) for t in expected)
    if expected not in _TYPE_MAP:
        return True
    py = _TYPE_MAP[expected]
    if expected == "integer" and isinstance(value, bool):
        return False
    if expected == "number" and isinstance(value, bool):
        return False
    return isinstance(value, py)


def validate(data: Any, schema: dict, path: str = "$") -> list[str]:
    """Return a list of validation errors. Empty list == valid."""
    errors: list[str] = []

    if "type" in schema and not _check_type(data, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']!r}, got {type(data).__name__}")
        return errors

    if "const" in schema and data != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {data!r}")

    if "enum" in schema and data not in schema["enum"]:
        errors.append(f"{path}: value {data!r} not in enum {schema['enum']}")

    if isinstance(data, str):
        if "pattern" in schema and not re.search(schema["pattern"], data):
            errors.append(f"{path}: string {data!r} does not match /{schema['pattern']}/")
        if "minLength" in schema and len(data) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength={schema['minLength']}")

    if isinstance(data, (int, float)) and not isinstance(data, bool):
        if "minimum" in schema and data < schema["minimum"]:
            errors.append(f"{path}: value {data} < minimum {schema['minimum']}")

    if isinstance(data, dict):
        required = schema.get("required", [])
        for key in required:
            if key not in data:
                errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties", {})
        for key, subschema in props.items():
            if key in data:
                errors.extend(validate(data[key], subschema, f"{path}.{key}"))
        ap = schema.get("additionalProperties")
        if ap is False:
            extra = set(data.keys()) - set(props.keys())
            for key in sorted(extra):
                errors.append(f"{path}: additional property {key!r} not allowed")
        elif isinstance(ap, dict):
            known = set(props.keys())
            for key in sorted(set(data.keys()) - known):
                errors.extend(validate(data[key], ap, f"{path}.{key}"))

    if isinstance(data, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(data):
                errors.extend(validate(item, item_schema, f"{path}[{i}]"))

    return errors


def validate_or_raise(data: Any, schema: dict) -> None:
    errs = validate(data, schema)
    if errs:
        raise SchemaError("\n".join(errs))
