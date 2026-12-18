from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from fastapi import FastAPI, HTTPException
from graph import build_attack_graph, find_paths_to_target
from models import normalize_finding
from scope import ScopeConfig, ScopeValidator

app = FastAPI(title="TITAN-X", description="Attack Path Correlation & Scope Validator API")

DEFAULT_SCOPE = ScopeConfig(
    scope_id="LAB-SCOPE-01",
    allowed_hosts=["127.0.0.1", "localhost"],
    allowed_ports=[22, 3000, 8000],
    expires_at_utc=datetime.now(timezone.utc) + timedelta(hours=24),
    operator="Sakshi",
    authorization_note="Isolated local lab only",
)
validator = ScopeValidator(DEFAULT_SCOPE)


@app.get("/")
def health_check() -> Dict[str, str]:
    return {"status": "ok", "project": "TITAN-X"}


@app.post("/correlate")
def correlate_findings(payload: Dict[str, Any]) -> Dict[str, Any]:
    raw_findings: List[Dict[str, Any]] = payload.get("findings", [])
    target_node: str = payload.get("target_node", "")

    normalized = []
    for raw in raw_findings:
        host = str(raw.get("host", "")).strip()
        port = int(raw.get("port", 0))
        allowed, reason = validator.is_target_allowed(host, port)
        if not allowed:
            raise HTTPException(status_code=403, detail=f"Blocked out-of-scope target: {reason}")
        normalized.append(normalize_finding(raw))

    graph = build_attack_graph(normalized)
    paths = find_paths_to_target(graph, target_node) if target_node else []

    return {
        "total_findings": len(normalized),
        "nodes": list(graph.nodes()),
        "attack_paths": [list(p) for p in paths],
    }