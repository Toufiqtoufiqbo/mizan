"""Where to attack and with which identities."""

from __future__ import annotations

from dataclasses import dataclass, field

import requests

from mizan.core import Principal


@dataclass
class Target:
    """Where to attack and with which identities."""

    base_url: str
    principals: list[Principal] = field(default_factory=list)
    timeout: float = 20.0
    #: The header and optional scheme used to send a token. The defaults are
    #: the conventional bearer contract; a validation manifest may override
    #: them through its auth contract.
    auth_header_name: str = "Authorization"
    auth_scheme: str = "Bearer"

    def principal(self, principal_id: str) -> Principal | None:
        for principal in self.principals:
            if principal.id == principal_id:
                return principal
        return None

    def auth_value(self, token: str) -> str:
        return f"{self.auth_scheme} {token}" if self.auth_scheme else token

    def session_for(self, principal: Principal) -> requests.Session:
        session = requests.Session()
        if principal.token:
            session.headers[self.auth_header_name] = self.auth_value(principal.token)
        return session
