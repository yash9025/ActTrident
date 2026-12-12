from __future__ import annotations

import uuid
from typing import List, Tuple

from app.analyzers.osv_client import query_osv_batch
from app.analyzers.typosquat import check_typosquat
from app.models.schemas import AnalyzedArtifact, ArtifactInput, EvidenceItem, Surface
from app.resolvers.npm_resolver import compute_npm_digest, fetch_npm_metadata
from app.resolvers.oci_resolver import analyze_oci_reference, compute_oci_digest
from app.resolvers.pypi_resolver import compute_pypi_digest, fetch_pypi_metadata


def _ev_id() -> str:
    return f"ev_{uuid.uuid4().hex[:8]}"


async def run_tier0_analysis(inputs: List[ArtifactInput]) -> Tuple[List[AnalyzedArtifact], List[EvidenceItem]]:
    """Run deterministic Tier-0 checks across npm, PyPI, and OCI artifacts."""
    analyzed: List[AnalyzedArtifact] = []
    evidence: List[EvidenceItem] = []

    osv_queries = [
        {"surface": a.surface.value, "name": a.name, "version": a.version}
        for a in inputs
        if a.surface in (Surface.NPM, Surface.PYPI)
    ]
    osv_map = await query_osv_batch(osv_queries)

    for art in inputs:
        ev_ids: List[str] = []
        if art.surface == Surface.NPM:
            digest = compute_npm_digest(art)
            meta = await fetch_npm_metadata(art.name, art.version)
            age_hours = art.age_hours_override if art.age_hours_override is not None else meta["age_hours"]
            has_script = bool(art.install_script) or meta["has_install_script"]
            script_snippet = art.install_script or meta["install_script"]
            prov = art.provenance_verified_override if art.provenance_verified_override is not None else meta["provenance_verified"]
            oci_flags = {"uses_latest_tag": False, "has_digest_pin": False}
            readme = art.readme_text or meta.get("readme_text")
        elif art.surface == Surface.PYPI:
            digest = compute_pypi_digest(art)
            meta = await fetch_pypi_metadata(art.name, art.version)
            age_hours = art.age_hours_override if art.age_hours_override is not None else meta["age_hours"]
            has_script = bool(art.install_script) or meta["has_install_script"]
            script_snippet = art.install_script
            prov = art.provenance_verified_override if art.provenance_verified_override is not None else meta["provenance_verified"]
            oci_flags = {"uses_latest_tag": False, "has_digest_pin": False}
            readme = art.readme_text or meta.get("readme_text")
        else:
            digest = compute_oci_digest(art)
            age_hours = art.age_hours_override
            has_script = False
            script_snippet = None
            prov = art.provenance_verified_override if art.provenance_verified_override is not None else False
            oci_flags = analyze_oci_reference(art)
            readme = art.readme_text

        # Evidence: Provenance & Age
        if age_hours is not None and age_hours < 72:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}@{art.version}",
                tier="tier0",
                kind="cooldown",
                summary=f"Published {age_hours:.1f}h ago (< 72h cooldown window)",
                data={"age_hours": age_hours, "provenance_verified": prov},
            ))

        if has_script:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}@{art.version}",
                tier="tier0",
                kind="install_script",
                summary=f"Package defines install-time hook/script",
                data={"snippet": (script_snippet or "sdist setup.py")[:240]},
            ))

        # Evidence: Typosquatting
        ts_target, ts_dist = check_typosquat(art.surface, art.name)
        if ts_target:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}@{art.version}",
                tier="tier0",
                kind="typosquat",
                summary=f"Edit distance {ts_dist} from popular package '{ts_target}'",
                data={"target": ts_target, "distance": ts_dist},
            ))

        # Evidence: OSV Vulnerabilities
        vulns = osv_map.get(f"{art.name}@{art.version}", [])
        if vulns:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}@{art.version}",
                tier="tier0",
                kind="osv",
                summary=f"{len(vulns)} OSV advisories found ({vulns[0].id})",
                data={"vulns": [v.model_dump() for v in vulns]},
            ))

        # Evidence: OCI Tag
        if art.surface == Surface.OCI and oci_flags["uses_latest_tag"]:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}:{art.version}",
                tier="tier0",
                kind="oci_tag",
                summary="Uses mutable ':latest' tag without sha256 digest pin",
                data=oci_flags,
            ))

        # Baseline evidence if nothing else was emitted
        if not ev_ids:
            eid = _ev_id()
            ev_ids.append(eid)
            evidence.append(EvidenceItem(
                id=eid,
                artifact=f"{art.name}@{art.version}",
                tier="tier0",
                kind="provenance",
                summary="Tier-0 baseline checks passed (no KEV, no typosquat, outside cooldown)",
                data={"digest": digest, "provenance_verified": prov},
            ))

        needs_ai = bool(has_script or (ts_target and ts_dist == 2) or (readme and len(readme) > 20 and "ignore" in readme.lower()))

        analyzed.append(AnalyzedArtifact(
            surface=art.surface,
            name=art.name,
            version=art.version,
            digest=digest,
            age_hours=age_hours,
            has_install_script=has_script,
            install_script_snippet=script_snippet,
            provenance_verified=prov,
            vulnerabilities=vulns,
            typosquat_target=ts_target,
            typosquat_distance=ts_dist,
            uses_latest_tag=oci_flags["uses_latest_tag"],
            has_digest_pin=oci_flags["has_digest_pin"],
            readme_text=readme,
            evidence_ids=ev_ids,
            needs_ai_triage=needs_ai,
        ))

    return analyzed, evidence
