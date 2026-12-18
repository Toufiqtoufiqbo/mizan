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

    def principal(self, principal_id: str) -> Principal | None:
        for principal in self.principals:
            if principal.id == principal_id:
                return principal
        return None

    def session_for(self, principal: Principal) -> requests.Session:
        session = requests.Session()
        if principal.token:
            session.headers["Authorization"] = f"Bearer {principal.token}"
        return session
