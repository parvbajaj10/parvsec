"""Tests for scripts/_minischema.py."""
from __future__ import annotations

import _minischema as ms


def test_type_check_basic():
    assert ms.validate({"a": 1}, {"type": "object"}) == []
    errs = ms.validate(1, {"type": "object"})
    assert len(errs) == 1 and "expected type 'object'" in errs[0]


def test_required():
    schema = {"type": "object", "required": ["a", "b"]}
    assert ms.validate({"a": 1, "b": 2}, schema) == []
    errs = ms.validate({"a": 1}, schema)
    assert any("missing required property 'b'" in e for e in errs)


def test_enum_and_pattern():
    schema = {"type": "string", "enum": ["x", "y"], "pattern": "^[xy]$"}
    assert ms.validate("x", schema) == []
    errs = ms.validate("z", schema)
    assert any("not in enum" in e for e in errs)


def test_nested_items():
    schema = {"type": "array", "items": {"type": "integer"}}
    assert ms.validate([1, 2, 3], schema) == []
    errs = ms.validate([1, "two", 3], schema)
    assert any("[1]" in e for e in errs)


def test_nullable_type():
    schema = {"type": ["string", "null"]}
    assert ms.validate(None, schema) == []
    assert ms.validate("hello", schema) == []
    assert len(ms.validate(42, schema)) == 1


def test_additional_properties_false():
    schema = {
        "type": "object",
        "properties": {"a": {"type": "integer"}},
        "additionalProperties": False,
    }
    assert ms.validate({"a": 1}, schema) == []
    errs = ms.validate({"a": 1, "b": 2}, schema)
    assert any("additional property 'b' not allowed" in e for e in errs)


def test_additional_properties_schema():
    schema = {
        "type": "object",
        "properties": {"a": {"type": "integer"}},
        "additionalProperties": {"type": "string"},
    }
    assert ms.validate({"a": 1, "b": "hello"}, schema) == []
    errs = ms.validate({"a": 1, "b": 42}, schema)
    assert any("expected type 'string'" in e for e in errs)
