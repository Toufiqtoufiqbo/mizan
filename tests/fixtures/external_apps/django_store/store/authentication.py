"""Bearer token authentication implemented on top of DRF's own token model."""

from __future__ import annotations

from rest_framework.authentication import TokenAuthentication


class BearerTokenAuthentication(TokenAuthentication):
    """DRF TokenAuthentication with the contract's ``Bearer`` keyword."""

    keyword = "Bearer"
