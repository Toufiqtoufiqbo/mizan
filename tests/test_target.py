"""Target is a public engine import and a small standalone module."""

from __future__ import annotations

import mizan
from mizan import Target as PublicTarget
from mizan.core import Principal
from mizan.engine import Target as EngineTarget
from mizan.target import Target


def test_target_is_the_same_object_on_every_public_path() -> None:
    assert PublicTarget is Target
    assert EngineTarget is Target
    assert mizan.Target is Target


def test_target_custom_auth_header_and_scheme() -> None:
    alice = Principal(id="alice", roles=("user",), token="token-alice")
    target = Target(
        base_url="http://127.0.0.1:8000",
        principals=[alice],
        auth_header_name="X-Session",
        auth_scheme="Token",
    )
    session = target.session_for(alice)
    try:
        assert session.headers["X-Session"] == "Token token-alice"
        assert "Authorization" not in session.headers
    finally:
        session.close()


def test_target_finds_principals_and_builds_authenticated_sessions() -> None:
    alice = Principal(id="alice", roles=("user",), token="token-alice")
    anonymous = Principal(id="anonymous")
    target = Target(base_url="http://127.0.0.1:8000", principals=[alice, anonymous], timeout=5.0)
    assert target.principal("alice") is alice
    assert target.principal("nobody") is None
    assert target.timeout == 5.0
    authenticated = target.session_for(alice)
    anonymous_session = target.session_for(anonymous)
    try:
        assert authenticated.headers["Authorization"] == "Bearer token-alice"
        assert "Authorization" not in anonymous_session.headers
    finally:
        authenticated.close()
        anonymous_session.close()
