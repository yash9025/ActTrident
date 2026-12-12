from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings
from app.models.schemas import AIAdvisory, AnalyzedArtifact, PolicyRuleHit, Verdict


class OPAEngine:
    """Policy Decision Point (PDP) backed by OPA/Rego with deterministic Python mirror fallback."""

    def __init__(self, policy_dir: Optional[str] = None, opa_bin: Optional[str] = None) -> None:
        self.policy_dir = Path(policy_dir or settings.policy_dir)
        self.opa_bin = opa_bin or settings.opa_binary_path

    def policy_bundle_sha256(self) -> str:
        h = hashlib.sha256()
        for rego in sorted(self.policy_dir.glob("*.rego")):
            if rego.name.endswith("_test.rego"):
                continue
            h.update(rego.name.encode("utf-8"))
            h.update(rego.read_bytes())
        return h.hexdigest()

    def is_opa_cli_available(self) -> bool:
        return shutil.which(self.opa_bin) is not None

    def evaluate(
        self,
        artifacts: List[AnalyzedArtifact],
        ai_advisory: Optional[AIAdvisory],
        ai_circuit_open: bool,
        needs_ai_triage: bool,
    ) -> Tuple[Verdict, List[PolicyRuleHit], str]:
        opa_input = {
            "artifacts": [a.model_dump(mode="json") for a in artifacts],
            "ai_advisory": ai_advisory.model_dump(mode="json") if ai_advisory else None,
            "ai_circuit_open": ai_circuit_open,
            "needs_ai_triage": needs_ai_triage,
        }

        if self.is_opa_cli_available():
            try:
                res = self._eval_via_opa_cli(opa_input)
                return res[0], res[1], "opa-cli"
            except Exception:
                pass

        verdict, hits = self._eval_python_mirror(opa_input)
        return verdict, hits, "python-rego-mirror"

    def _eval_via_opa_cli(self, opa_input: Dict[str, Any]) -> Tuple[Verdict, List[PolicyRuleHit]]:
        rego_file = self.policy_dir / "gatehouse.rego"
        proc = subprocess.run(
            [self.opa_bin, "eval", "-d", str(rego_file), "-I", "-f", "json", "data.gatehouse.policy.decision"],
            input=json.dumps(opa_input),
            text=True,
            capture_output=True,
            timeout=5,
            check=True,
        )
        out = json.loads(proc.stdout)
        dec = out["result"][0]["expressions"][0]["value"]
        verdict = Verdict(dec["verdict"])
        hits = [PolicyRuleHit(**r) for r in dec.get("rules_fired", [])]
        return verdict, hits

    def _eval_python_mirror(self, opa_input: Dict[str, Any]) -> Tuple[Verdict, List[PolicyRuleHit]]:
        block_rules: List[PolicyRuleHit] = []
        review_rules: List[PolicyRuleHit] = []
        warn_rules: List[PolicyRuleHit] = []

        for art in opa_input["artifacts"]:
            age = art.get("age_hours")
            has_script = art.get("has_install_script", False)
            prov = art.get("provenance_verified", False)
            ev_ids = art.get("evidence_ids", [])

            if age is not None and age < 72 and has_script and not prov:
                block_rules.append(PolicyRuleHit(
                    id="GH-BLK-001",
                    surface=art["surface"],
                    artifact=art["name"],
                    severity="critical",
                    reason=f"{art['name']}@{art['version']} is <72h old ({age:.1f}h), has an install script, and lacks verified provenance",
                    evidence_ids=ev_ids,
                ))
            elif age is not None and age < 72 and not has_script:
                review_rules.append(PolicyRuleHit(
                    id="GH-REV-001",
                    surface=art["surface"],
                    artifact=art["name"],
                    severity="medium",
                    reason=f"{art['name']}@{art['version']} is within 72h cooldown window ({age:.1f}h old)",
                    evidence_ids=ev_ids,
                ))

            for v in art.get("vulnerabilities", []):
                if v.get("severity") == "CRITICAL" and v.get("in_kev"):
                    block_rules.append(PolicyRuleHit(
                        id="GH-BLK-002",
                        surface=art["surface"],
                        artifact=art["name"],
                        severity="critical",
                        reason=f"{art['name']}@{art['version']} has CISA KEV vulnerability {v['id']}",
                        evidence_ids=ev_ids,
                    ))
                elif v.get("severity") in ("HIGH", "MEDIUM") and not v.get("in_kev"):
                    warn_rules.append(PolicyRuleHit(
                        id="GH-WRN-001",
                        surface=art["surface"],
                        artifact=art["name"],
                        severity="low",
                        reason=f"{art['name']}@{art['version']} has {v['severity']} vulnerability {v['id']} (non-KEV)",
                        evidence_ids=ev_ids,
                    ))

            ts_target = art.get("typosquat_target")
            ts_dist = art.get("typosquat_distance", 99)
            if ts_target and ts_dist <= 1:
                block_rules.append(PolicyRuleHit(
                    id="GH-BLK-003",
                    surface=art["surface"],
                    artifact=art["name"],
                    severity="critical",
                    reason=f"Suspected typosquat: '{art['name']}' is edit distance {ts_dist} from popular package '{ts_target}'",
                    evidence_ids=ev_ids,
                ))
            elif ts_target and ts_dist == 2:
                review_rules.append(PolicyRuleHit(
                    id="GH-REV-002",
                    surface=art["surface"],
                    artifact=art["name"],
                    severity="medium",
                    reason=f"'{art['name']}' is edit distance 2 from '{ts_target}' — manual verification recommended",
                    evidence_ids=ev_ids,
                ))

            if art.get("sandbox_malicious"):
                block_rules.append(PolicyRuleHit(
                    id="GH-BLK-004",
                    surface=art["surface"],
                    artifact=art["name"],
                    severity="critical",
                    reason=f"Sandbox detonation observed suspicious egress/file-read in {art['name']}@{art['version']}",
                    evidence_ids=ev_ids,
                ))

            if art.get("surface") == "oci" and art.get("uses_latest_tag") and not art.get("has_digest_pin"):
                block_rules.append(PolicyRuleHit(
                    id="GH-BLK-005",
                    surface="oci",
                    artifact=art["name"],
                    severity="high",
                    reason=f"Container image '{art['name']}' uses mutable :latest tag without a sha256 digest pin",
                    evidence_ids=ev_ids,
                ))

        ai_adv = opa_input.get("ai_advisory")
        if ai_adv and ai_adv.get("recommended_escalation") == "review" and ai_adv.get("cited_evidence_ids"):
            review_rules.append(PolicyRuleHit(
                id="GH-REV-AI",
                surface="ai_advisory",
                artifact="triage",
                severity="medium",
                reason=f"AI Advisor escalated to REVIEW: {ai_adv.get('summary', '')}",
                evidence_ids=ai_adv["cited_evidence_ids"],
            ))

        if opa_input.get("ai_circuit_open") and opa_input.get("needs_ai_triage"):
            review_rules.append(PolicyRuleHit(
                id="GH-REV-DEGRADED",
                surface="control_plane",
                artifact="circuit_breaker",
                severity="medium",
                reason="AI triage unavailable (circuit breaker OPEN) — routed to human REVIEW safely",
                evidence_ids=[],
            ))

        if block_rules:
            verdict = Verdict.BLOCK
        elif review_rules:
            verdict = Verdict.REVIEW
        elif warn_rules:
            verdict = Verdict.WARN
        else:
            verdict = Verdict.ALLOW

        return verdict, block_rules + review_rules + warn_rules


opa_engine = OPAEngine()
