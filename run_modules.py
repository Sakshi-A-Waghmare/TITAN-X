import json
from titan_modules import run_all_modules

SAMPLE_FINDINGS = [
    {
        "id": "F-201",
        "tool": "nmap",
        "title": "Exposed HTTP Service",
        "host": "127.0.0.1",
        "port": 8000,
        "severity": "high",
        "cwe": "CWE-284",
        "tags": ["web", "api"],
    },
    {
        "id": "F-202",
        "tool": "nuclei",
        "title": "Hardcoded API Token",
        "host": "127.0.0.1",
        "port": 8000,
        "severity": "critical",
        "cwe": "CWE-798",
        "tags": ["secrets"],
    },
    {
        "id": "F-999",
        "tool": "nmap",
        "title": "Out-of-Scope Host",
        "host": "192.168.0.50",
        "port": 8000,
        "severity": "high",
        "cwe": "CWE-284",
        "tags": ["blocked"],
    },
]

if __name__ == "__main__":
    summary = run_all_modules(SAMPLE_FINDINGS, reports_dir="reports")
    print(json.dumps(summary, indent=2))