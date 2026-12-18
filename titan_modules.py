from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_ALLOWLIST = ("127.0.0.1", "localhost")

CWE_INTEL: Dict[str, Dict[str, Any]] = {
    "CWE-284": {
        "name": "Improper Access Control",
        "base_cvss": 7.5,
        "attack_vector": "N",
        "privileges_required": "N",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "remediation": "Enforce authentication, RBAC, and API authorization checks on exposed endpoints.",
    },
    "CWE-798": {
        "name": "Use of Hard-coded Credentials",
        "base_cvss": 8.6,
        "attack_vector": "N",
        "privileges_required": "N",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1552.001 - Credentials In Files",
        "remediation": "Rotate exposed secrets immediately and store credentials in a vault or env store.",
    },
    "CWE-89": {
        "name": "SQL Injection",
        "base_cvss": 9.1,
        "attack_vector": "N",
        "privileges_required": "N",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059 - Command and Scripting Interpreter",
        "remediation": "Use parameterized queries/prepared statements and strict input validation.",
    },
    "CWE-306": {
        "name": "Missing Authentication for Critical Function",
        "base_cvss": 8.2,
        "attack_vector": "N",
        "privileges_required": "N",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1210 - Exploitation of Remote Services",
        "remediation": "Require MFA/token authentication and restrict management ports via firewall.",
    },
}


@dataclass
class Asset:
    host: str
    port: int
    service: str
    in_scope: bool
    tags: List[str]


@dataclass
class Vulnerability:
    finding_id: str
    host: str
    port: int
    title: str
    cwe: str
    severity: str
    cvss_score: float
    risk_tier: str
    mitre_tactic: str
    mitre_technique: str
    remediation: str


def _is_in_scope(host: str, port: int, allowlist: Tuple[str, ...]) -> bool:
    h = host.strip().lower()
    if h in allowlist:
        return port in (22, 80, 443, 3000, 8000, 8080)
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def discover_attack_surface(
    findings: List[Dict[str, Any]],
    allowlist: Tuple[str, ...] = DEFAULT_ALLOWLIST,
) -> Dict[str, Any]:
    """Module 1: Attack Surface Discovery."""
    assets_map: Dict[str, Asset] = {}
    out_of_scope_blocked: List[Dict[str, Any]] = []

    for f in findings:
        host = str(f.get("host", "127.0.0.1"))
        port = int(f.get("port", 8000))
        tags = list(f.get("tags", []))
        in_scope = _is_in_scope(host, port, allowlist)

        if not in_scope:
            out_of_scope_blocked.append({"host": host, "port": port, "finding_id": f.get("id", "UNKNOWN")})
            continue

        key = f"{host}:{port}"
        service = "http-api" if port in (80, 8000, 8080) else ("ssh" if port == 22 else "tcp-service")
        if key not in assets_map:
            assets_map[key] = Asset(host=host, port=port, service=service, in_scope=True, tags=tags)

    return {
        "in_scope_assets": [asdict(a) for a in assets_map.values()],
        "blocked_targets": out_of_scope_blocked,
        "asset_count": len(assets_map),
    }


def detect_vulnerabilities(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Module 2: Vulnerability Detection & Enrichment."""
    detected: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        cwe = str(f.get("cwe", "CWE-284")).upper()
        intel = CWE_INTEL.get(
            cwe,
            {
                "name": "General Security Weakness",
                "base_cvss": 5.5,
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046 - Network Service Discovery",
                "remediation": "Patch software, harden configuration, and monitor anomalous traffic.",
            },
        )
        detected.append(
            {
                "finding_id": str(f.get("id", f"F-{idx:03d}")),
                "tool": str(f.get("tool", "scanner")),
                "host": str(f.get("host", "127.0.0.1")),
                "port": int(f.get("port", 8000)),
                "title": str(f.get("title", intel["name"])),
                "cwe": cwe,
                "severity": str(f.get("severity", "medium")).lower(),
                "base_cvss": float(intel["base_cvss"]),
                "mitre_tactic": intel["mitre_tactic"],
                "mitre_technique": intel["mitre_technique"],
                "remediation": intel["remediation"],
            }
        )
    return detected


def prioritize_cvss_risk(vulns: List[Dict[str, Any]]) -> List[Vulnerability]:
    """Module 3: CVSS Risk Prioritization + Module 4: MITRE ATT&CK Mapping."""
    severity_bonus = {"critical": 1.0, "high": 0.5, "medium": 0.0, "low": -1.0}
    prioritized: List[Vulnerability] = []

    for v in vulns:
        raw_score = float(v["base_cvss"]) + severity_bonus.get(v["severity"], 0.0)
        score = round(max(0.0, min(10.0, raw_score)), 1)

        if score >= 9.0:
            tier = "CRITICAL"
        elif score >= 7.0:
            tier = "HIGH"
        elif score >= 4.0:
            tier = "MEDIUM"
        else:
            tier = "LOW"

        prioritized.append(
            Vulnerability(
                finding_id=v["finding_id"],
                host=v["host"],
                port=v["port"],
                title=v["title"],
                cwe=v["cwe"],
                severity=v["severity"],
                cvss_score=score,
                risk_tier=tier,
                mitre_tactic=v["mitre_tactic"],
                mitre_technique=v["mitre_technique"],
                remediation=v["remediation"],
            )
        )

    prioritized.sort(key=lambda x: x.cvss_score, reverse=True)
    return prioritized


def simulate_attack_chains(
    assets: List[Dict[str, Any]],
    prioritized_vulns: List[Vulnerability],
) -> List[Dict[str, Any]]:
    """Module 5: Attack Chain Simulation (safe, deterministic lab simulation)."""
    chains: List[Dict[str, Any]] = []
    if not assets or not prioritized_vulns:
        return chains

    for v in prioritized_vulns:
        target = f"{v.host}:{v.port}"
        steps = [
            f"1. Recon/Scope Check -> {target} (allowlisted)",
            f"2. Exploit ({v.finding_id} / {v.cwe}) -> {v.mitre_technique}",
            f"3. Impact Stage ({v.mitre_tactic}) -> Risk Tier: {v.risk_tier}",
            f"4. Containment -> {v.remediation}",
        ]
        chains.append(
            {
                "chain_id": f"CHAIN-{v.finding_id}",
                "target": target,
                "cvss_score": v.cvss_score,
                "risk_tier": v.risk_tier,
                "mitre_tactic": v.mitre_tactic,
                "mitre_technique": v.mitre_technique,
                "steps": steps,
            }
        )
    return chains


def generate_professional_report(
    output_dir: Path,
    surface: Dict[str, Any],
    prioritized_vulns: List[Vulnerability],
    chains: List[Dict[str, Any]],
) -> Tuple[Path, Path]:
    """Module 6: Professional Report Generation (Markdown + JSON)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    json_path = output_dir / "titan_x_report.json"
    md_path = output_dir / "titan_x_report.md"

    payload = {
        "project": "TITAN-X",
        "generated_at": timestamp,
        "surface": surface,
        "prioritized_vulnerabilities": [asdict(v) for v in prioritized_vulns],
        "attack_chains": chains,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        "# TITAN-X Security Assessment Report",
        f"- **Generated:** {timestamp}",
        f"- **In-Scope Assets:** {surface['asset_count']}",
        f"- **Blocked Out-of-Scope Targets:** {len(surface['blocked_targets'])}",
        "",
        "## Prioritized Vulnerabilities & MITRE ATT&CK Mapping",
        "| ID | Target | CWE | CVSS | Tier | MITRE Tactic | Technique |",
        "| :--- | :--- | :--- | :---: | :---: | :--- | :--- |",
    ]
    for v in prioritized_vulns:
        lines.append(
            f"| {v.finding_id} | {v.host}:{v.port} | {v.cwe} | {v.cvss_score} | {v.risk_tier} | {v.mitre_tactic} | {v.mitre_technique} |"
        )

    lines.extend(["", "## Simulated Attack Chains"])
    for c in chains:
        lines.append(f"### {c['chain_id']} ({c['target']} — CVSS {c['cvss_score']} / {c['risk_tier']})")
        for s in c["steps"]:
            lines.append(f"- {s}")
        lines.append("")

    lines.extend(["## Remediation Actions"])
    seen_rem = set()
    for v in prioritized_vulns:
        if v.remediation not in seen_rem:
            seen_rem.add(v.remediation)
            lines.append(f"- **{v.cwe}:** {v.remediation}")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


def run_all_modules(findings: List[Dict[str, Any]], reports_dir: str = "reports") -> Dict[str, Any]:
    surface = discover_attack_surface(findings)
    in_scope_findings = [
        f for f in findings if _is_in_scope(str(f.get("host", "")), int(f.get("port", 8000)), DEFAULT_ALLOWLIST)
    ]
    vulns = detect_vulnerabilities(in_scope_findings)
    prioritized = prioritize_cvss_risk(vulns)
    chains = simulate_attack_chains(surface["in_scope_assets"], prioritized)
    md_path, json_path = generate_professional_report(Path(reports_dir), surface, prioritized, chains)

    return {
        "assets_discovered": surface["asset_count"],
        "blocked_targets": len(surface["blocked_targets"]),
        "vulnerabilities_prioritized": len(prioritized),
        "attack_chains_simulated": len(chains),
        "markdown_report": str(md_path),
        "json_report": str(json_path),
    }