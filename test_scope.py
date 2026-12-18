from datetime import datetime, timedelta, timezone
from scope import ScopeConfig, ScopeValidator


def make_scope() -> ScopeConfig:
    return ScopeConfig(
        scope_id="LAB-SCOPE-01",
        allowed_hosts=["127.0.0.1", "localhost"],
        allowed_ports=[3000, 8000],
        expires_at_utc=datetime.now(timezone.utc) + timedelta(hours=4),
        operator="Sakshi",
        authorization_note="Isolated local lab only",
    )


def test_allowed_target():
    validator = ScopeValidator(make_scope())
    allowed, reason = validator.is_target_allowed("127.0.0.1", 3000)
    assert allowed is True
    assert "approved" in reason.lower()


def test_blocks_out_of_scope_host():
    validator = ScopeValidator(make_scope())
    allowed, reason = validator.is_target_allowed("192.168.1.50", 3000)
    assert allowed is False
    assert "allowlist" in reason.lower()