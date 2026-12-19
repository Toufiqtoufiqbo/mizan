"""Phase 3.1 L3 write-authorization soundness regressions.

These tests use a generalized account application with numeric surrogate keys,
unique natural keys (username/slug), HTTP 204 empty responses, path-only write
targets and several negative behaviours (self-service, rejected, no-op,
unrelated mutation, missing ownership, identity-anchor metadata).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from mizan.attribution import SqliteAttributor
from mizan.core import AuthorizationOutcome, Principal, Resource
from mizan.engine import Mizan, Target
from mizan.engine_helpers import collection_type_hint, normalize_path
from mizan.ownership import (
    Evidence,
    EvidenceState,
    OwnershipGraph,
    RelationshipContract,
    RelationshipType,
    _find_rows,
)
from mizan.taint import redact_sensitive_values, redacted_event_dict
from mizan.traffic import TrafficRecord, infer_resource, to_template
from mizan.validation import replay_finding, scan_application, validate_finding

APP = Path(__file__).resolve().parent / "fixtures" / "external_apps" / "account_store"


# --------------------------------------------------------------------------- #
# Path and natural-key helpers
# --------------------------------------------------------------------------- #


def test_version_segments_are_not_identifiers_or_resource_types() -> None:
    assert to_template("/books/v1/book-1") == "/books/v1/{id}"
    assert to_template("/users/v1/bob/password") == "/users/v1/bob/password"
    assert normalize_path("/books/v1/book-1", {"book-1", "v1"}) == "/books/v1/{id}"
    assert collection_type_hint("/users/v1/{id}/password") == "users"
    assert collection_type_hint("/orders/{id}/approve") == "orders"
    assert collection_type_hint("/scans/{id}/findings/{id}") == "scans"

    assert infer_resource(
        {"book_title": "book-1", "owner": "alice"},
        to_template("/books/v1/book-1"),
        path="/books/v1/book-1",
    ) == ("books", "book-1", "alice")
    assert infer_resource(
        {"username": "bob", "email": "bob@example.test"},
        to_template("/users/v1/bob"),
        path="/users/v1/bob",
    ) == ("users", "bob", None)


def _natural_key_db(tmp_path: Path) -> tuple[SqliteAttributor, dict]:
    database = tmp_path / "accounts.sqlite"
    connection = sqlite3.connect(database)
    with connection:
        connection.executescript(
            """
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE
            );
            CREATE TABLE archives (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                handle TEXT NOT NULL UNIQUE
            );
            INSERT INTO accounts (username, email) VALUES ('alice', 'alice@example.test');
            INSERT INTO accounts (username, email) VALUES ('bob', 'bob@example.test');
            INSERT INTO archives (handle) VALUES ('bob');
            """
        )
    connection.close()
    attributor = SqliteAttributor(database)
    schema = attributor.schema()
    rows = {name: attributor.rows(name) for name in schema.tables}
    return attributor, {"schema": schema, "rows": rows}


def test_natural_key_mapping_resolves_the_actual_primary_key(tmp_path: Path) -> None:
    _, data = _natural_key_db(tmp_path)
    # "alice" is only a unique natural key in accounts (archives has "bob").
    matches = _find_rows("alice", data["schema"], data["rows"])
    assert len(matches) == 1
    table, row, pk_values = matches[0]
    assert (table, row["username"], pk_values) == ("accounts", "alice", ("1",))
    # Similar strings are not prefix-matched.
    assert _find_rows("ali", data["schema"], data["rows"]) == []


def test_ambiguous_natural_key_maps_to_nothing(tmp_path: Path) -> None:
    _, data = _natural_key_db(tmp_path)
    matches = _find_rows("bob", data["schema"], data["rows"])
    assert len(matches) == 2, "the same value in two unique columns is ambiguous"


def test_composite_and_partial_unique_indexes_are_not_natural_keys(tmp_path: Path) -> None:
    database = tmp_path / "partial.sqlite"
    connection = sqlite3.connect(database)
    with connection:
        connection.executescript(
            """
            CREATE TABLE items (
                id INTEGER PRIMARY KEY,
                slug TEXT,
                a TEXT,
                b TEXT,
                UNIQUE(a, b)
            );
            CREATE UNIQUE INDEX partial_slug ON items(slug) WHERE slug IS NOT NULL;
            INSERT INTO items (slug, a, b) VALUES ('one', 'x', 'y');
            """
        )
    connection.close()
    attributor = SqliteAttributor(database)
    schema = attributor.schema()
    rows = {"items": attributor.rows("items")}
    assert _find_rows("one", schema, rows) == []


# --------------------------------------------------------------------------- #
# Candidate resolution, identity ownership and replay safety
# --------------------------------------------------------------------------- #


def test_l3_candidate_scope_uses_successful_concrete_targets_only() -> None:
    engine = Mizan(
        Target(
            base_url="http://example.test",
            principals=[Principal("alice", ("user",), "a"), Principal("bob", ("user",), "b")],
        )
    )
    engine.policy.resources["accounts:alice"] = Resource("accounts", "alice", owner="alice")
    engine.policy.resources["accounts:bob"] = Resource("accounts", "bob", owner="bob")
    engine.policy.resources["profiles:bob"] = Resource("profiles", "bob")
    records = [
        TrafficRecord(method="PUT", path="/accounts/bob/password", status=204, principal="alice", body={"x": 1}),
        TrafficRecord(method="PUT", path="/accounts/alice/password", status=403, principal="bob", body={"x": 1}),
        TrafficRecord(method="PUT", path="/accounts/unknown/password", status=204, principal="bob", body={"x": 1}),
        TrafficRecord(method="PUT", path="/accounts/bob/password", status=200, principal="bob", body={"x": 1}),
    ]
    candidates = engine._l3_candidate_urls("PUT", "/accounts/{id}/password", records)
    assert [(url.rsplit("/", 1)[-1], resource.key) for url, resource in candidates] == [("password", "accounts:bob")]
    # A template whose collection type does not match the resource yields none.
    assert engine._l3_candidate_urls("PUT", "/users/{id}/password", records) == []


def _identity_engine(tmp_path: Path, *, conflicting: bool = False) -> Mizan:
    database = tmp_path / f"identity-{conflicting}.sqlite"
    connection = sqlite3.connect(database)
    with connection:
        connection.executescript("CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);")
        connection.execute("INSERT INTO accounts VALUES (1, 'alice', 'old')")
        connection.execute("INSERT INTO accounts VALUES (2, 'bob', 'old')")
    connection.close()
    contract = RelationshipContract.from_dict(
        {"version": 1, "identity": {"endpoint": "/me", "field": "username"}}, strict=True
    )
    engine = Mizan(
        Target(
            base_url="http://example.test",
            principals=[Principal("alice", ("user",), "a"), Principal("bob", ("user",), "b")],
        ),
        attributor=SqliteAttributor(database),
        relationship_contract=contract,
    )
    graph = OwnershipGraph()
    graph.resource_rows["accounts:alice"] = ("accounts", ("1",))
    graph.resource_rows["accounts:bob"] = ("accounts", ("2",))
    for principal, value in (("alice", "alice"), ("bob", "bob")):
        evidence = graph.add_evidence(
            Evidence(source="identity_anchor", principal=principal, entity=f"accounts:username={value}")
        )
        graph.add_relationship(
            RelationshipType.MEMBER_OF,
            principal,
            f"accounts:username={value}",
            EvidenceState.CONFIRMED,
            [evidence],
        )
    if conflicting:
        evidence = graph.add_evidence(
            Evidence(source="identity_anchor", principal="alice", entity="accounts:username=bob")
        )
        graph.add_relationship(
            RelationshipType.MEMBER_OF,
            "alice",
            "accounts:username=bob",
            EvidenceState.CONFIRMED,
            [evidence],
        )
    engine.graph = graph
    engine.db_schema = engine.attributor.schema()
    engine.db_rows = {name: engine.attributor.rows(name) for name in engine.db_schema.tables}
    for principal in engine.target.principals:
        engine.policy.principals[principal.id] = principal
    return engine


def test_identity_write_owner_requires_a_unique_declared_anchor(tmp_path: Path) -> None:
    engine = _identity_engine(tmp_path)
    assert engine._identity_write_owner("accounts:bob") == "bob"
    assert engine._identity_write_owner("accounts:unknown") is None
    ambiguous = _identity_engine(tmp_path, conflicting=True)
    assert ambiguous._identity_write_owner("accounts:bob") is None


def test_identity_anchor_does_not_fabricate_read_ownership_or_l2_checks(tmp_path: Path) -> None:
    engine = _identity_engine(tmp_path)
    assert engine.graph.owner_of("accounts:bob") is None
    assert engine._identity_write_owner("accounts:bob") == "bob"


def _replay_finding_event(columns: dict) -> dict:
    return {
        "law": "L3",
        "principal": "alice",
        "resource": "accounts:2",
        "action": "write",
        "steps": [
            {
                "method": "PUT",
                "url": "http://127.0.0.1:9/accounts/bob/password",
                "headers": {"Authorization": "Bearer ${MIZAN_TOKEN_ALICE}"},
                "body": {"password": "[REDACTED]"},
                "status": 204,
            }
        ],
        "evidence": {
            "owner": "bob",
            "columns": ["password"],
            "event": {
                "table": "accounts",
                "row_key": "2",
                "columns": columns,
            },
        },
    }


class _FakeResponse:
    status_code = 204
    text = ""

    def json(self):
        raise ValueError("no content")


class _FakeAttributor:
    def __init__(self, events):
        self.events = events
        self.snapshots = 0

    def snapshot(self, *, principal: str = "", request_id: str = "") -> dict:
        self.snapshots += 1
        return {}

    def diff(self, before, *, principal, method, path, request_id="", source_fields=None):
        return list(self.events)


def test_database_diff_replay_confirms_only_matching_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    from mizan.taint import WriteEvent

    written = WriteEvent(
        ts=0.0,
        request_id="replay",
        principal="alice",
        method="PUT",
        path="/accounts/bob/password",
        table="accounts",
        row_id="2",
        row_key="2",
        columns={"password": "[REDACTED]"},
        source_fields={"password"},
    )
    monkeypatch.setattr("requests.request", lambda *a, **k: _FakeResponse())
    restores = []
    good = replay_finding(
        _replay_finding_event({"password": "[REDACTED]"}),
        "http://127.0.0.1:9",
        {"alice": "token-alice", "bob": "token-bob"},
        attributor=_FakeAttributor([written]),
        restore=lambda: restores.append(True),
    )
    assert good["reproduced"] is True
    assert "database table 'accounts'" in good["detail"]
    assert restores, "replay must restore its baseline before and after the mutation"
    assert "token-alice" not in json.dumps(good)

    wrong_row = WriteEvent(**{**written.to_dict(), "row_key": "1", "row_id": "1"})
    wrong_column = WriteEvent(**{**written.to_dict(), "columns": {"email": "x"}})
    rejected = WriteEvent(**{**written.to_dict(), "principal": "unknown", "attribution": "unconfirmed"})
    for events in ([], [wrong_row], [wrong_column], [rejected]):
        result = replay_finding(
            _replay_finding_event({"password": "[REDACTED]"}),
            "http://127.0.0.1:9",
            {"alice": "token-alice", "bob": "token-bob"},
            attributor=_FakeAttributor(events),
            restore=lambda: None,
        )
        assert result["reproduced"] is False, (events, result)


def test_credential_evidence_is_redacted_without_hiding_column_names() -> None:
    assert redact_sensitive_values(
        {"password": "plain", "api_key": "k", "status": "approved", "nested": {"token": "t"}}
    ) == {"password": "[REDACTED]", "api_key": "[REDACTED]", "status": "approved", "nested": {"token": "[REDACTED]"}}
    event = type(
        "E",
        (),
        {
            "to_dict": lambda self: {
                "table": "accounts",
                "columns": {"password": "plain", "email": "e"},
            }
        },
    )()
    redacted = redacted_event_dict(event)
    assert redacted["columns"] == {"password": "[REDACTED]", "email": "e"}


# --------------------------------------------------------------------------- #
# Generalized account-store fixture: positive and negative patterns
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def scans() -> dict[str, dict]:
    results = {}
    for variant in ("clean", "cross_write", "self_service", "noop", "unrelated", "no_owner"):
        result = scan_application(APP, variant=variant, budget=120, replay_findings=True)
        assert result.setup_error is None, (variant, result.setup_error)
        assert result.error is None, (variant, result.error)
        results[variant] = result.to_dict()
    return results


@pytest.fixture(scope="module")
def identity_scans(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict]:
    tmp = tmp_path_factory.mktemp("account-identity")
    fixture = tmp / "account_store"
    shutil.copytree(APP, fixture)
    (fixture / "mizan-relationships.json").write_text(
        json.dumps({"version": 1, "identity": {"endpoint": "/me", "field": "username"}}),
        encoding="utf-8",
    )
    results = {}
    for variant in ("no_owner", "no_owner_self"):
        result = scan_application(fixture, variant=variant, budget=120, replay_findings=True)
        assert result.setup_error is None, result.setup_error
        assert result.error is None, result.error
        results[variant] = result.to_dict()
    return results


def test_cross_user_natural_key_204_path_write_is_detected_and_replayed(scans: dict[str, dict]) -> None:
    variant = scans["cross_write"]
    assert variant["verdict"] == "FINDINGS"
    assert variant["law_types"] == ["L3"]
    assert variant["finding_count"] == 2
    assert variant["coverage"]["laws"]["L3"]["eligible"] == 2
    assert variant["coverage"]["laws"]["L3"]["attempted"] == 2
    assert variant["coverage"]["laws"]["L3"]["findings"] == 2
    assert variant["coverage"]["laws"]["L3"]["inconclusive"] == 0
    for finding in variant["findings"]:
        assert validate_finding(finding) == []
        assert finding["evidence"]["owner"] != finding["principal"]
        assert finding["evidence"]["attacker_status"] == 204
        assert finding["steps"][0]["status"] == 204
        mapping = finding["evidence"]["resource_mapping"]
        assert mapping["database_table"] == "accounts"
        assert mapping["api_resource"].startswith("accounts:")
        assert mapping["api_resource"].split(":", 1)[1] != finding["resource"].split(":", 1)[1]
    assert len(variant["replays"]) == 2
    assert all(replay["reproduced"] is True for replay in variant["replays"])
    assert all("database table 'accounts'" in replay["detail"] for replay in variant["replays"])


def test_evidence_never_exposes_plaintext_credentials(scans: dict[str, dict]) -> None:
    rendered = json.dumps(scans["cross_write"]["findings"], ensure_ascii=False)
    assert "alice-secret" not in rendered
    assert "bob-secret" not in rendered
    assert "mizan-probe-password" not in rendered
    for finding in scans["cross_write"]["findings"]:
        event_columns = finding["evidence"]["event"]["columns"]
        assert event_columns == {"password": "[REDACTED]"}
        assert finding["steps"][0]["body"] == {"password": "[REDACTED]"}


def test_rejected_cross_write_is_clean(scans: dict[str, dict]) -> None:
    variant = scans["clean"]
    assert variant["verdict"] == "CLEAN"
    assert variant["finding_count"] == 0
    assert variant["law_types"] == []
    assert variant["coverage"]["laws"]["L3"]["eligible"] == 2
    assert variant["coverage"]["laws"]["L3"]["decided"] == 2
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0


def test_self_service_password_update_is_not_an_l3_violation(scans: dict[str, dict]) -> None:
    variant = scans["self_service"]
    assert variant["verdict"] == "CLEAN"
    assert variant["finding_count"] == 0
    assert "L3" not in variant["law_types"]
    assert variant["coverage"]["laws"]["L3"]["decided"] == 2
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0


def test_http_204_without_mutation_is_not_an_l3_violation(scans: dict[str, dict]) -> None:
    variant = scans["noop"]
    assert variant["verdict"] == "CLEAN"
    assert variant["finding_count"] == 0
    assert variant["coverage"]["laws"]["L3"]["decided"] == 2
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0


def test_write_to_unrelated_resource_is_not_an_l3_violation(scans: dict[str, dict]) -> None:
    variant = scans["unrelated"]
    assert variant["verdict"] == "CLEAN"
    assert variant["finding_count"] == 0
    assert variant["coverage"]["laws"]["L3"]["decided"] == 2
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0


def test_missing_ownership_evidence_does_not_become_a_finding(scans: dict[str, dict]) -> None:
    variant = scans["no_owner"]
    assert variant["verdict"] == "INCONCLUSIVE"
    assert variant["finding_count"] == 0
    assert variant["law_types"] == []
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0
    assert variant["ownership"]["confirmed_ownership_edges"] == 0
    assert variant["ownership"]["inconclusive_checks"]


def test_declared_identity_anchor_enables_cross_identity_write_detection_and_replay(
    identity_scans: dict[str, dict],
) -> None:
    variant = identity_scans["no_owner"]
    assert variant["verdict"] == "FINDINGS"
    assert variant["law_types"] == ["L3"]
    assert variant["finding_count"] >= 1
    for finding in variant["findings"]:
        assert validate_finding(finding) == []
        assert finding["evidence"]["ownership_basis"] == "declared_identity_row"
        owner = finding["evidence"]["owner"]
        assert owner != finding["principal"]
        mapping = finding["evidence"]["resource_mapping"]
        assert mapping["api_resource"] == f"accounts:{owner}"
    assert variant["coverage"]["laws"]["L3"]["findings"] == variant["finding_count"]
    assert variant["coverage"]["laws"]["L3"]["inconclusive"] == 0
    assert variant["ownership"]["inconclusive_checks"] == []
    assert variant["replays"]
    assert all(replay["reproduced"] is True for replay in variant["replays"])
    assert all("database table 'accounts'" in replay["detail"] for replay in variant["replays"])


def test_declared_identity_anchor_self_service_is_clean(identity_scans: dict[str, dict]) -> None:
    variant = identity_scans["no_owner_self"]
    assert variant["verdict"] == "CLEAN"
    assert variant["finding_count"] == 0
    assert variant["law_types"] == []
    assert variant["coverage"]["laws"]["L3"]["decided"] == 1
    assert variant["coverage"]["laws"]["L3"]["findings"] == 0
    assert variant["ownership"]["inconclusive_checks"] == []
    assert variant["replays"] == []


def test_vampi_identity_contract_metadata_is_strict_and_declares_only_identity() -> None:
    contract_path = (
        Path(__file__).resolve().parents[1]
        / "benchmarks"
        / "external_validation"
        / "vampi"
        / "mizan-relationships.json"
    )
    contract = RelationshipContract.load(contract_path, strict=True)
    assert contract is not None
    assert contract.identity == ("/me", "data.username")
    assert contract.ownership == {}
    assert contract.sharing == {}
    assert contract.to_dict()["identity"] == {"endpoint": "/me", "field": "data.username"}


def test_identity_outcome_precedence_remains_violation_over_decided() -> None:
    # Guard the contract used by the generalized fixture: a self-service
    # DECIDED outcome can never downgrade a later proven VIOLATION.
    from mizan.engine import Mizan as Engine

    engine = Engine(Target(base_url="http://example.test"))
    engine._outcome("L3", "write", "accounts:bob", "alice", AuthorizationOutcome.DECIDED)
    engine._outcome("L3", "write", "accounts:bob", "alice", AuthorizationOutcome.VIOLATION)
    assert engine.outcomes[0]["outcome"] == AuthorizationOutcome.VIOLATION.value
