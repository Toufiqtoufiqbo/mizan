"""Direct unit tests for the engine's pure helpers."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from mizan.core import Violation
from mizan.engine import READ_METHOD
from mizan.engine_helpers import (
    contains_object,
    dedupe,
    identifiers_in,
    json_body,
    normalize_path,
    payload_digest,
    perturb,
    schema_properties,
    sentinel,
    truncate,
)


def test_read_method_constant_is_reexported_from_the_engine() -> None:
    assert READ_METHOD == "GET"


def test_contains_object_matches_by_value_at_any_nesting_level() -> None:
    assert contains_object({"document_key": "doc-1"}, "doc-1") is True
    assert contains_object([{"nested": [{"value": 7}]}], 7) is True
    assert contains_object({"id": "other"}, "doc-1") is False
    assert contains_object({"id": "doc-1"}, None) is False


def test_contains_object_ignores_booleans_and_stops_at_depth_limit() -> None:
    assert contains_object({"flag": True}, "1") is False
    deeply_nested: Any = "deep"
    for _ in range(7):
        deeply_nested = {"next": deeply_nested}
    assert contains_object(deeply_nested, "deep") is False
    assert contains_object({"items": ["deep"] * 55 + ["late"]}, "late") is False


def test_normalize_path_replaces_only_known_identifiers() -> None:
    assert normalize_path("/orders/abc/items/abc/other", {"abc"}) == "/orders/{id}/items/{id}/other"


def test_identifiers_in_recognizes_identity_fields_and_respects_limits() -> None:
    payload = {
        "id": "one",
        "order_id": 2,
        "user_id": "three",
        "uuid": "four",
        "items": [{"id": "five"}],
        "other": {"nested": {"id": "six"}},
    }
    assert identifiers_in(payload) == ["one", "2", "three", "four", "five", "six"]
    assert identifiers_in([{"id": "x"}] * 25) == ["x"] * 20
    assert identifiers_in({"id": {"not": "scalar"}}) == []


def test_identifiers_in_stops_at_depth_limit() -> None:
    deeply_nested: Any = {"id": "too-deep"}
    for _ in range(6):
        deeply_nested = {"next": deeply_nested}
    assert identifiers_in(deeply_nested) == []


def test_perturb_changes_scalar_values_and_keeps_containers() -> None:
    nested = {"keep": [1, 2]}
    assert perturb({"name": "alice", "active": True, "count": 2, "ratio": 1.5, "nested": nested, "none": None}) == {
        "name": "mizan-probe-name",
        "active": False,
        "count": 3,
        "ratio": 2.5,
        "nested": nested,
        "none": None,
    }
    assert perturb("not-a-dict") == "not-a-dict"


def test_json_body_returns_parsed_json_or_truncated_text() -> None:
    assert json_body(SimpleNamespace(json=lambda: {"ok": True})) == {"ok": True}
    text = "x" * 600
    fallback = json_body(SimpleNamespace(json=lambda: (_ for _ in ()).throw(ValueError()), text=text))
    assert fallback == text[:500]


def test_payload_digest_reads_only_object_responses() -> None:
    assert payload_digest({"digest": "abc"}) == "abc"
    assert payload_digest({"digest": 4}) == "4"
    assert payload_digest({"other": "abc"}) == ""
    assert payload_digest("abc") == ""


def test_dedupe_collapses_same_law_principal_and_resource() -> None:
    first = Violation(law="L2", title="one", detail="d", principal="bob", resource="orders:1", severity="high")
    duplicate = Violation(law="L2", title="two", detail="d", principal="bob", resource="orders:1", severity="high")
    other = Violation(law="L2", title="three", detail="d", principal="bob", resource="orders:2", severity="high")
    assert dedupe([first, duplicate, other]) == [first, other]


def test_truncate_sentinel_and_schema_properties() -> None:
    assert truncate("x" * 801).endswith("...")
    assert truncate("short") == "short"
    assert truncate(5) == 5
    assert sentinel("role") == "mizan-probe-role"
    schemas = {"User": {"properties": {"id": {}, "role": {}}}, "Alias": {"$ref": "#/components/schemas/User"}}
    assert schema_properties({"$ref": "#/components/schemas/Alias"}, schemas) == ["id", "role"]
    assert schema_properties({"properties": ["not", "a", "dict"]}, schemas) == []
    assert schema_properties(None, schemas) == []  # type: ignore[arg-type]
    loop: dict[str, Any] = {"$ref": "#/components/schemas/Loop"}
    assert schema_properties(loop, {"Loop": loop}) == []
