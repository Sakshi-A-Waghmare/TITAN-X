from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List


@dataclass
class ScopeConfig:
    scope_id: str
    allowed_hosts: List[str]
    allowed_ports: List[int]
    expires_at_utc: datetime
    operator: str
    authorization_note: str


class ScopeValidator:
    def __init__(self, config: ScopeConfig) -> None:
        self.config = config

    def is_target_allowed(self, host: str, port: int) -> tuple[bool, str]:
        now = datetime.now(timezone.utc)
        if now > self.config.expires_at_utc:
            return False, "Scope time window has expired."

        if host not in self.config.allowed_hosts:
            return False, f"Host '{host}' is not in the approved allowlist."

        if port not in self.config.allowed_ports:
            return False, f"Port '{port}' is not in the approved port list."

        return True, "Target is within approved scope."