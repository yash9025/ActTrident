from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Surface(str, Enum):
    NPM = "npm"
    PYPI = "pypi"
    OCI = "oci"


class Verdict(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    REVIEW = "review"
    BLOCK = "block"


class Vulnerability(BaseModel):
    id: str
    severity: str = "MEDIUM"
    summary: str = ""
    in_kev: bool = False


class EvidenceItem(BaseModel):
    id: str
    artifact: str
    tier: str  # "tier0", "tier1", "tier2"
    kind: str  # "osv", "cooldown", "typosquat", "install_script", "provenance", "sandbox", "oci_tag"
    summary: str
    data: Dict[str, Any] = Field(default_factory=dict)


class ArtifactInput(BaseModel):
    surface: Surface
    name: str
    version: str = "latest"
    digest: Optional[str] = None
    install_script: Optional[str] = None
    readme_text: Optional[str] = None
    # Optional overrides for deterministic testing / offline demo
    age_hours_override: Optional[float] = None
    provenance_verified_override: Optional[bool] = None


class AnalyzedArtifact(BaseModel):
    surface: Surface
    name: str
    version: str
    digest: str
    age_hours: Optional[float] = None
    has_install_script: bool = False
    install_script_snippet: Optional[str] = None
    provenance_verified: bool = False
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    typosquat_target: Optional[str] = None
    typosquat_distance: int = 99
    sandbox_malicious: bool = False
    sandbox_findings: List[str] = Field(default_factory=list)
    uses_latest_tag: bool = False
    has_digest_pin: bool = False
    readme_text: Optional[str] = None
    evidence_ids: List[str] = Field(default_factory=list)
    needs_ai_triage: bool = False


class AIAdvisory(BaseModel):
    recommended_escalation: str = "none"  # "none" | "review"
    summary: str = ""
    rationale: str = ""
    cited_evidence_ids: List[str] = Field(default_factory=list)
    remediation_suggestion: Optional[str] = None
    prompt_injection_detected: bool = False
    model_version: str = "none"
    redacted_fields_count: int = 0


class PolicyRuleHit(BaseModel):
    id: str
    surface: str
    artifact: str
    severity: str
    reason: str
    evidence_ids: List[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    repo: str = "agrawalyash994/demo-app"
    pr_number: int = 42
    actor: str = "developer"
    artifacts: List[ArtifactInput] = Field(default_factory=list)
    raw_manifest_text: Optional[str] = None
    manifest_type: Optional[Surface] = None
    skip_cache: bool = False


class SignedReceipt(BaseModel):
    receipt_id: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    repo: str
    pr_number: int
    verdict: Verdict
    policy_bundle_sha256: str
    opa_engine_mode: str  # "opa-cli" | "python-rego-mirror"
    artifact_digests: List[str]
    rules_fired: List[PolicyRuleHit]
    evidence_ids: List[str]
    model_version: str = "none"
    ai_invoked: bool = False
    ai_circuit_open: bool = False
    cache_hit: bool = False
    prev_hash: str
    entry_hash: str
    signature_ed25519: str
    public_key_pem: str


class ScanResponse(BaseModel):
    verdict: Verdict
    repo: str
    pr_number: int
    cache_hit: bool
    latency_ms: Dict[str, float]
    artifacts: List[AnalyzedArtifact]
    evidence: List[EvidenceItem]
    rules_fired: List[PolicyRuleHit]
    ai_advisory: Optional[AIAdvisory] = None
    receipt: SignedReceipt
