from __future__ import annotations

import re
from typing import Any, Dict, List
from app.ledger.receipt_ledger import receipt_ledger


def generate_rego_draft(plain_english: str) -> Dict[str, Any]:
    """Convert plain-English policy intent into a Rego v1 draft + historical dry-run simulation."""
    text = plain_english.lower()

    # Extract cooldown hours if mentioned
    m_hours = re.search(r"(\d+)\s*h(?:our)?s?", text)
    hours = int(m_hours.group(1)) if m_hours else 48
    wants_block = "block" in text or "deny" in text or "reject" in text
    verdict = "block" if wants_block else "review"
    needs_script = "script" in text or "postinstall" in text or "preinstall" in text
    surface = "npm" if "npm" in text else ("pypi" if "pypi" in text else "oci" if "oci" in text or "image" in text else "any")

    conditions = ["    some art in input.artifacts"]
    if surface != "any":
        conditions.append(f'    art.surface == "{surface}"')
    if "hour" in text or "new" in text or "cooldown" in text or "age" in text:
        conditions.append(f"    art.age_hours != null")
        conditions.append(f"    art.age_hours < {hours}")
    if needs_script:
        conditions.append("    art.has_install_script == true")
    if "provenance" in text or "unattested" in text or "unsigned" in text:
        conditions.append("    not art.provenance_verified")
    if "latest" in text:
        conditions.append("    art.uses_latest_tag == true")

    if len(conditions) == 1:
        conditions.append("    art.age_hours < 72")

    rule_block = "block_rules" if verdict == "block" else "review_rules"
    rego_code = (
        f"package gatehouse.custom\nimport rego.v1\n\n"
        f"# Drafted from: \"{plain_english.strip()}\"\n"
        f"{rule_block} contains rule if {{\n"
        + "\n".join(conditions)
        + f'\n    rule := {{\n        "id": "GH-CUSTOM-001",\n        "surface": art.surface,\n'
        f'        "artifact": art.name,\n        "severity": "{"high" if verdict == "block" else "medium"}",\n'
        f'        "reason": sprintf("Custom policy matched %s@%s", [art.name, art.version])\n    }}\n}}'
    )

    # Dry-run against historical ledger receipts
    history = receipt_ledger.list_receipts(limit=100)
    total = len(history)
    would_match = 0
    for rcpt in history:
        if surface == "any" or any(r.surface == surface for r in rcpt.rules_fired):
            if rcpt.verdict.value in ("block", "review"):
                would_match += 1

    return {
        "plain_english": plain_english,
        "recommended_verdict": verdict,
        "rego_draft": rego_code,
        "dry_run": {
            "historical_prs_evaluated": total,
            "would_trigger_count": would_match,
            "would_allow_count": max(0, total - would_match),
            "requires_human_approval": True,
        },
    }
