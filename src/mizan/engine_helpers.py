"""Pure helpers used by the Mizan engine probes and reports.

These functions never touch the network or the target: they normalize paths,
inspect response payloads and build probe values. Keeping them separate makes
the engine smaller and lets each rule be unit-tested directly.
"""

from __future__ import annotations

import re
from typing import Any

from mizan.core import Violation

#: The method the read probe sends. The evidence must always match it.
READ_METHOD = "GET"


def contains_object(payload: Any, resource_id: str | None) -> bool:
    """Whether a response body actually contains the given object.

    A `200` with an empty list is not a disclosure: the object was not
    returned. Without this check every successful request would look like a
    cross-identity read.

    The identifier is matched by *value*, not by a field called ``id``: an
    application is free to call its public identifier ``document_key``.
    """
    if resource_id is None:
        return False
    target = str(resource_id)

    def search(value: Any, depth: int) -> bool:
        if depth > 4:
            return False
        if isinstance(value, dict):
            return any(search(item, depth + 1) for item in value.values())
        if isinstance(value, (list, tuple)):
            return any(search(item, depth + 1) for item in value[:50])
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            return str(value) == target
        return False

    return search(payload, 0)


def normalize_path(path: str, identifiers: set[str]) -> str:
    """Replace the known identifiers in a path with a placeholder.

    Literal API version segments (``v1``, ``v2``, ``v1.0``) are never treated
    as identifiers even if a value happens to be named like one.
    """
    parts = path.split("/")
    return "/".join("{id}" if part in identifiers and not is_version_segment(part) else part for part in parts)


_VERSION_SEGMENT = re.compile(r"^[vV]\d+(?:\.\d+)*$")


def is_version_segment(segment: str) -> bool:
    """Whether a path segment is a conventional API version prefix (e.g. v1)."""
    return bool(_VERSION_SEGMENT.match(segment))


def collection_type_hint(template: str) -> str | None:
    """The collection segment that owns the first ``{id}`` in a path template.

    Walks back over conventional version segments so ``/books/v1/{id}`` yields
    ``books`` rather than ``v1``. Existing unversioned templates are unchanged.
    """
    prefix = template.split("{id}")[0].rstrip("/")
    segments = [segment for segment in prefix.split("/") if segment]
    while segments and is_version_segment(segments[-1]):
        segments.pop()
    return segments[-1] if segments else None


def identifiers_in(payload: Any, depth: int = 0) -> list[str]:
    """Identifiers found in a response body."""
    if depth > 4:
        return []
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in {"id", "order_id", "user_id", "uuid"} and isinstance(value, (str, int)):
                found.append(str(value))
            else:
                found.extend(identifiers_in(value, depth + 1))
    elif isinstance(payload, list):
        for item in payload[:20]:
            found.extend(identifiers_in(item, depth + 1))
    return found


def perturb(body: Any) -> Any:
    """Change the values of a request body, so the write becomes visible."""
    if not isinstance(body, dict):
        return body
    perturbed: dict[str, Any] = {}
    for key, value in body.items():
        if isinstance(value, str):
            perturbed[key] = f"mizan-probe-{key}"
        elif isinstance(value, bool):
            perturbed[key] = not value
        elif isinstance(value, int):
            perturbed[key] = value + 1
        elif isinstance(value, float):
            perturbed[key] = value + 1.0
        else:
            perturbed[key] = value
    return perturbed


def json_body(response: Any) -> Any:
    try:
        return response.json()
    except Exception:
        return getattr(response, "text", "")[:500]


def payload_digest(payload: Any) -> str:
    """The digest carried by a JSON object response, or empty when there is none."""
    if not isinstance(payload, dict):
        return ""
    return str(payload.get("digest", ""))


def dedupe(violations: list[Violation]) -> list[Violation]:
    """Drop duplicates: the same breach found by two different detectors."""
    seen: set[tuple[str, str | None, str | None]] = set()
    unique: list[Violation] = []
    for violation in violations:
        # The fixed probe and the data-level analyzer describe the same
        # breach with slightly different wording; the law, principal and
        # resource are what identify it.
        key = (violation.law, violation.principal, violation.resource)
        if key in seen:
            continue
        seen.add(key)
        unique.append(violation)
    return unique


def truncate(value: Any, limit: int = 800) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "..."
    return value


def sentinel(field_name: str) -> Any:
    return f"mizan-probe-{field_name}"


def schema_properties(schema: dict[str, Any], schemas: dict[str, Any], depth: int = 0) -> list[str]:
    """Resolve local `$ref`s and collect the property names of an object schema."""
    if depth > 5 or not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        name = schema["$ref"].split("/")[-1]
        return schema_properties(schemas.get(name, {}), schemas, depth + 1)
    properties = schema.get("properties")
    if isinstance(properties, dict):
        return list(properties)
    return []
