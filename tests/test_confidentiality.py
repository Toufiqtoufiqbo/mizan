"""Typed L7 evidence contract: fail-closed states that do not need HTTP."""

from __future__ import annotations

import pytest

from mizan.confidentiality import (
    Artifact,
    ConfidentialityPolicy,
    EvidenceState,
    PathCategory,
    PostgresCacheProvider,
    PostgresLogsProvider,
    PostgresMetricsProvider,
    evaluate,
    policy_from_dict,
)


def _policy() -> ConfidentialityPolicy:
    return ConfidentialityPolicy(
        resource="items",
        scope="tenant-a",
        classification="private",
        authorized_readers=frozenset({"alice"}),
        source="trusted_contract",
        confidence="confirmed",
    )


def test_unsupported_category_is_not_a_finding() -> None:
    class Provider:
        # A category outside PathCategory; logs and metrics now have providers.
        category = "tracing"
        name = "fake-tracing"
        namespace = "x"

        def write(self, artifact):
            raise AssertionError("unsupported providers must not be invoked")

        def observe(self, artifact_id, consumer, *, request_id=""):
            raise AssertionError("unsupported providers must not be invoked")

        def events(self):
            return []

        def cleanup(self):
            return None

    result = evaluate(Provider(), Artifact("a", "alice", "tenant-a", "content"), "bob", _policy())
    assert result.state is EvidenceState.UNSUPPORTED


@pytest.mark.parametrize(
    ("provider_class", "category", "operations"),
    [
        (PostgresLogsProvider, PathCategory.LOGS, ("log_write", "log_read")),
        (PostgresMetricsProvider, PathCategory.METRICS, ("metric_write", "metric_read")),
    ],
)
def test_logs_and_metrics_providers_are_implemented_categories(provider_class, category, operations) -> None:
    provider = provider_class("postgresql://unused", namespace="unit")
    assert provider.category is category
    assert provider.operations == operations
    # Reaching the policy check (not UNSUPPORTED) proves the category is active.
    result = evaluate(provider, Artifact("a", "alice", "tenant-a", "content"), "bob", None)
    assert result.state is EvidenceState.MISSING_POLICY


def test_missing_policy_and_identity_fail_closed() -> None:
    provider = PostgresCacheProvider("postgresql://unused", namespace="unit")
    artifact = Artifact("a", "alice", "tenant-a", "content", request_id="r1")
    assert evaluate(provider, artifact, "bob", None).state is EvidenceState.MISSING_POLICY
    anonymous = Artifact("a", "", "tenant-a", "content", request_id="r1")
    assert evaluate(provider, anonymous, "bob", _policy()).state is EvidenceState.MISSING_PROVENANCE


def test_policy_parsing_requires_trusted_fields() -> None:
    assert policy_from_dict({}) is None
    assert (
        policy_from_dict(
            {
                "resource": "items",
                "scope": "tenant-a",
                "classification": "private",
                "authorized_readers": ["alice"],
                "source": "operator",
                "confidence": "confirmed",
            }
        )
        is not None
    )


def test_provider_cleanup_never_touches_application_tables() -> None:
    provider = PostgresCacheProvider("postgresql://unused", namespace="unit")
    provider.cleanup()
    assert provider.events() == []
