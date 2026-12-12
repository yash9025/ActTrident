from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.ai.circuit_breaker import llm_circuit_breaker
from app.ai.policy_studio import generate_rego_draft
from app.ai.triage_pipeline import run_tier2_ai_triage
from app.analyzers.tier0 import run_tier0_analysis
from app.cache.digest_cache import digest_cache
from app.config import settings
from app.ledger.receipt_ledger import receipt_ledger
from app.models.schemas import (
    AIAdvisory,
    AnalyzedArtifact,
    ArtifactInput,
    EvidenceItem,
    PolicyRuleHit,
    ScanRequest,
    ScanResponse,
    Surface,
    Verdict,
)
from app.policy.opa_engine import opa_engine
from app.resolvers.npm_resolver import compute_npm_digest, parse_npm_manifest
from app.resolvers.oci_resolver import compute_oci_digest, parse_oci_manifest
from app.resolvers.pypi_resolver import compute_pypi_digest, parse_pypi_manifest
from app.sandbox.detonator import run_tier1_sandbox

app = FastAPI(
    title="GATEHOUSE — Supply Chain Admission Control",
    description="AI advises. Policy decides. Every decision leaves a signed receipt.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChaosRequest(BaseModel):
    kill_llm: bool


class PolicyDraftRequest(BaseModel):
    plain_english: str


def _resolve_inputs(req: ScanRequest) -> List[ArtifactInput]:
    if req.artifacts:
        return req.artifacts
    if req.raw_manifest_text and req.manifest_type:
        if req.manifest_type == Surface.NPM:
            return parse_npm_manifest(req.raw_manifest_text)
        if req.manifest_type == Surface.PYPI:
            return parse_pypi_manifest(req.raw_manifest_text)
        if req.manifest_type == Surface.OCI:
            return parse_oci_manifest(req.raw_manifest_text)
    return []


def _precompute_digests(inputs: List[ArtifactInput]) -> List[str]:
    out: List[str] = []
    for a in inputs:
        if a.surface == Surface.NPM:
            out.append(compute_npm_digest(a))
        elif a.surface == Surface.PYPI:
            out.append(compute_pypi_digest(a))
        else:
            out.append(compute_oci_digest(a))
    return out


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "opa_cli_available": opa_engine.is_opa_cli_available(),
        "policy_bundle_sha256": opa_engine.policy_bundle_sha256(),
        "circuit_breaker": llm_circuit_breaker.status(),
        "cache": digest_cache.stats(),
    }


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan_artifacts(req: ScanRequest) -> ScanResponse:
    t0 = time.perf_counter()
    inputs = _resolve_inputs(req)
    if not inputs:
        raise HTTPException(status_code=400, detail="No artifacts or parseable manifest provided.")

    policy_hash = opa_engine.policy_bundle_sha256()
    pre_digests = _precompute_digests(inputs)
    cache_key = digest_cache.make_key(pre_digests, policy_hash)

    # Digest Cache Check
    if not req.skip_cache:
        cached = digest_cache.get(cache_key)
        if cached is not None:
            t_cache = round((time.perf_counter() - t0) * 1000, 2)
            verdict = Verdict(cached["verdict"])
            rules = [PolicyRuleHit(**r) for r in cached["rules_fired"]]
            artifacts = [AnalyzedArtifact(**a) for a in cached["artifacts"]]
            evidence = [EvidenceItem(**e) for e in cached["evidence"]]
            ai_adv = AIAdvisory(**cached["ai_advisory"]) if cached.get("ai_advisory") else None
            rcpt = receipt_ledger.append_receipt(
                repo=req.repo,
                pr_number=req.pr_number,
                verdict=verdict,
                policy_bundle_sha256=policy_hash,
                opa_engine_mode=cached["opa_engine_mode"],
                artifact_digests=pre_digests,
                rules_fired=rules,
                evidence_ids=[e.id for e in evidence],
                model_version=ai_adv.model_version if ai_adv else "none",
                ai_invoked=bool(ai_adv),
                ai_circuit_open=llm_circuit_breaker.is_open,
                cache_hit=True,
            )
            return ScanResponse(
                verdict=verdict,
                repo=req.repo,
                pr_number=req.pr_number,
                cache_hit=True,
                latency_ms={"total_ms": t_cache, "tier0_ms": 0.0, "tier1_ms": 0.0, "tier2_ms": 0.0, "opa_ms": 0.0},
                artifacts=artifacts,
                evidence=evidence,
                rules_fired=rules,
                ai_advisory=ai_adv,
                receipt=rcpt,
            )

    # Tier 0: Deterministic Analysis
    t_t0_start = time.perf_counter()
    artifacts, evidence = await run_tier0_analysis(inputs)
    t_t0 = round((time.perf_counter() - t_t0_start) * 1000, 2)

    # Tier 1: Zero-Egress Sandbox Detonation
    t_t1_start = time.perf_counter()
    artifacts, evidence = run_tier1_sandbox(artifacts, evidence)
    t_t1 = round((time.perf_counter() - t_t1_start) * 1000, 2)

    # Tier 2: Advisory AI Triage (Guardrailed + Circuit Breaker)
    t_t2_start = time.perf_counter()
    needs_ai = any(a.needs_ai_triage for a in artifacts)
    ai_adv = await run_tier2_ai_triage(artifacts, evidence)
    t_t2 = round((time.perf_counter() - t_t2_start) * 1000, 2)

    # OPA Policy Decision Point
    t_opa_start = time.perf_counter()
    verdict, rules_fired, opa_mode = opa_engine.evaluate(
        artifacts=artifacts,
        ai_advisory=ai_adv,
        ai_circuit_open=llm_circuit_breaker.is_open,
        needs_ai_triage=needs_ai,
    )
    t_opa = round((time.perf_counter() - t_opa_start) * 1000, 2)
    t_total = round((time.perf_counter() - t0) * 1000, 2)

    digests = [a.digest for a in artifacts]
    ev_ids = [e.id for e in evidence]

    # Store in Digest Cache (only when AI circuit wasn't degraded)
    if not llm_circuit_breaker.is_open:
        digest_cache.set(
            cache_key,
            {
                "verdict": verdict.value,
                "rules_fired": [r.model_dump(mode="json") for r in rules_fired],
                "artifacts": [a.model_dump(mode="json") for a in artifacts],
                "evidence": [e.model_dump(mode="json") for e in evidence],
                "ai_advisory": ai_adv.model_dump(mode="json") if ai_adv else None,
                "opa_engine_mode": opa_mode,
            },
        )

    rcpt = receipt_ledger.append_receipt(
        repo=req.repo,
        pr_number=req.pr_number,
        verdict=verdict,
        policy_bundle_sha256=policy_hash,
        opa_engine_mode=opa_mode,
        artifact_digests=digests,
        rules_fired=rules_fired,
        evidence_ids=ev_ids,
        model_version=ai_adv.model_version if ai_adv else "none",
        ai_invoked=bool(ai_adv),
        ai_circuit_open=llm_circuit_breaker.is_open,
        cache_hit=False,
    )

    return ScanResponse(
        verdict=verdict,
        repo=req.repo,
        pr_number=req.pr_number,
        cache_hit=False,
        latency_ms={"total_ms": t_total, "tier0_ms": t_t0, "tier1_ms": t_t1, "tier2_ms": t_t2, "opa_ms": t_opa},
        artifacts=artifacts,
        evidence=evidence,
        rules_fired=rules_fired,
        ai_advisory=ai_adv,
        receipt=rcpt,
    )


@app.get("/api/v1/receipts")
def get_receipts(limit: int = 50) -> Dict[str, Any]:
    items = receipt_ledger.list_receipts(limit=limit)
    return {"count": len(items), "receipts": [r.model_dump(mode="json") for r in items]}


@app.get("/api/v1/ledger/verify")
def verify_ledger() -> Dict[str, Any]:
    return receipt_ledger.verify_chain()


@app.get("/api/v1/chaos/llm")
def get_chaos() -> Dict[str, Any]:
    return llm_circuit_breaker.status()


@app.post("/api/v1/chaos/llm")
def set_chaos(req: ChaosRequest) -> Dict[str, Any]:
    return llm_circuit_breaker.set_chaos(req.kill_llm)


@app.post("/api/v1/policy/draft")
def draft_policy(req: PolicyDraftRequest) -> Dict[str, Any]:
    return generate_rego_draft(req.plain_english)


@app.get("/api/v1/policy/active")
def get_active_policy() -> Dict[str, Any]:
    from pathlib import Path
    rego_path = Path(settings.policy_dir) / "gatehouse.rego"
    return {
        "policy_bundle_sha256": opa_engine.policy_bundle_sha256(),
        "opa_cli_available": opa_engine.is_opa_cli_available(),
        "rego": rego_path.read_text(encoding="utf-8") if rego_path.exists() else "",
    }


@app.get("/api/v1/cache/stats")
def get_cache_stats() -> Dict[str, Any]:
    return digest_cache.stats()


@app.post("/webhooks/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(
        settings.github_webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not x_hub_signature_256 or not hmac.compare_digest(expected, x_hub_signature_256):
        raise HTTPException(status_code=401, detail="Invalid GitHub HMAC-SHA256 signature")

    payload = await request.json()
    repo = payload.get("repository", {}).get("full_name", "agrawalyash994/demo-app")
    pr_number = int(payload.get("number", 1))
    manifest_text = payload.get("manifest_text", "")
    surface = Surface(payload.get("surface", "npm"))

    scan_res = await scan_artifacts(ScanRequest(
        repo=repo,
        pr_number=pr_number,
        raw_manifest_text=manifest_text,
        manifest_type=surface,
    ))
    return {
        "check_run_conclusion": "failure" if scan_res.verdict == Verdict.BLOCK else ("neutral" if scan_res.verdict == Verdict.REVIEW else "success"),
        "verdict": scan_res.verdict.value,
        "receipt_id": scan_res.receipt.receipt_id,
        "pr_comment": f"GATEHOUSE Verdict: **{scan_res.verdict.value.upper()}** | Receipt: `{scan_res.receipt.receipt_id}`",
    }
