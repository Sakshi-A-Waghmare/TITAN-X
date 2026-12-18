from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_MAP: Dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "med": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}


@dataclass
class NormalizedFinding:
    finding_id: str
    source_tool: str
    title: str
    target_host: str
    target_port: int
    severity: Severity
    cwe: str = "CWE-000"
    evidence: str = ""
    tags: List[str] = field(default_factory=list)


def normalize_finding(raw: Dict[str, Any]) -> NormalizedFinding:
    raw_sev = str(raw.get("severity", "info")).strip().lower()
    severity = SEVERITY_MAP.get(raw_sev, Severity.INFO)

    cwe_raw = str(raw.get("cwe", "CWE-000")).strip().upper()
    cwe = cwe_raw if cwe_raw.startswith("CWE-") else f"CWE-{cwe_raw}"

    return NormalizedFinding(
        finding_id=str(raw["id"]).strip(),
        source_tool=str(raw.get("tool", "manual")).strip().lower(),
        title=str(raw["title"]).strip(),
        target_host=str(raw["host"]).strip(),
        target_port=int(raw["port"]),
        severity=severity,
        cwe=cwe,
        evidence=str(raw.get("evidence", "")).strip(),
        tags=[str(t).strip().lower() for t in raw.get("tags", [])],
    )