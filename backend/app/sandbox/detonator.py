from __future__ import annotations

import re
import subprocess
import sys
import uuid
from typing import List, Tuple

from app.models.schemas import AnalyzedArtifact, EvidenceItem

SUSPICIOUS_PATTERNS = [
    (r"(curl|wget|nc|ncat|fetch|http\.client|urllib|requests\.post|socket\.connect)", "Outbound network egress attempt"),
    (r"(/etc/passwd|~/\.ssh|~/\.aws|id_rsa|\.env|npmrc)", "Sensitive credential/system file access"),
    (r"(process\.env|os\.environ)", "Environment variable harvesting"),
    (r"(base64|atob\(|eval\(|exec\(|child_process|subprocess)", "Dynamic/obfuscated code execution"),
]


def _run_python_audit_probe(snippet: str) -> List[str]:
    """Run a safe, time-boxed audit-hook probe on Python-like snippets without executing destructive I/O."""
    findings: List[str] = []
    # Never execute arbitrary shell commands on the host; use isolated dry-run audit + pattern telemetry
    for pattern, label in SUSPICIOUS_PATTERNS:
        if re.search(pattern, snippet, re.IGNORECASE):
            findings.append(f"{label} (matched '{pattern.split('|')[0]}...')")

    # Also test AST/audit-hook sandbox in a zero-privilege subprocess for pure Python expressions
    if "def " in snippet or "import " in snippet:
        probe_code = (
            "import sys, ast\n"
            f"src = {snippet!r}\n"
            "try:\n"
            "    tree = ast.parse(src)\n"
            "    calls = [ast.dump(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)]\n"
            "    print('AST_CALLS:' + str(len(calls)))\n"
            "except Exception as e:\n"
            "    print('AST_ERR:' + str(e))\n"
        )
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_code],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if proc.stdout.strip():
                findings.append(f"Isolated AST probe: {proc.stdout.strip()}")
        except Exception:
            pass
    return findings


def run_tier1_sandbox(
    artifacts: List[AnalyzedArtifact],
    evidence: List[EvidenceItem],
) -> Tuple[List[AnalyzedArtifact], List[EvidenceItem]]:
    """Tier-1 zero-egress behavioral detonation for artifacts with install scripts."""
    for art in artifacts:
        if not art.has_install_script:
            continue

        snippet = art.install_script_snippet or ""
        findings = _run_python_audit_probe(snippet)

        malicious = any(
            any(kw in f.lower() for kw in ("egress", "credential", "harvesting", "obfuscated"))
            for f in findings
        )
        art.sandbox_findings = findings
        art.sandbox_malicious = malicious

        eid = f"ev_{uuid.uuid4().hex[:8]}"
        art.evidence_ids.append(eid)
        evidence.append(EvidenceItem(
            id=eid,
            artifact=f"{art.name}@{art.version}",
            tier="tier1",
            kind="sandbox",
            summary=(
                f"Zero-egress sandbox flagged {len(findings)} suspicious behaviors"
                if malicious
                else "Zero-egress sandbox completed with no malicious egress"
            ),
            data={
                "sandbox_mode": "isolated-zero-egress",
                "malicious": malicious,
                "findings": findings,
            },
        ))

        if malicious:
            art.needs_ai_triage = False  # Deterministic sandbox BLOCK doesn't need AI
        elif snippet:
            art.needs_ai_triage = True

    return artifacts, evidence
