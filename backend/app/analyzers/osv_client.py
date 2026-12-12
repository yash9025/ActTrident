from __future__ import annotations

from typing import Dict, List
import httpx
from app.models.schemas import Surface, Vulnerability

# Known CISA KEV / high-profile supply-chain IDs for instant enrichment
KNOWN_KEV_IDS = {
    "CVE-2024-3094",   # xz-utils
    "CVE-2021-44228",  # log4j
    "CVE-2025-30066",  # tj-actions
    "GHSA-j8xg-fqg3-53r7",
}

ECOSYSTEM_MAP = {
    Surface.NPM: "npm",
    Surface.PYPI: "PyPI",
}


async def query_osv_batch(queries: List[Dict[str, str]]) -> Dict[str, List[Vulnerability]]:
    """Query OSV.dev batch API for npm/PyPI vulnerabilities. Returns map key 'name@version' -> list[Vulnerability]."""
    results: Dict[str, List[Vulnerability]] = {}
    if not queries:
        return results

    payload = {
        "queries": [
            {
                "package": {"name": q["name"], "ecosystem": ECOSYSTEM_MAP[Surface(q["surface"])]},
                **({"version": q["version"]} if q.get("version") and q["version"] != "latest" else {}),
            }
            for q in queries
            if Surface(q["surface"]) in ECOSYSTEM_MAP
        ]
    }
    if not payload["queries"]:
        return results

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post("https://api.osv.dev/v1/querybatch", json=payload)
            if resp.status_code != 200:
                return results
            data = resp.json()
            for q, res in zip(queries, data.get("results", [])):
                key = f"{q['name']}@{q['version']}"
                vulns: List[Vulnerability] = []
                for v in res.get("vulns", [])[:5]:
                    vid = v.get("id", "OSV-UNKNOWN")
                    sev = "MEDIUM"
                    db_sev = v.get("database_specific", {}).get("severity")
                    if isinstance(db_sev, str) and db_sev.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                        sev = db_sev.upper()
                    aliases = v.get("aliases", []) or []
                    in_kev = vid in KNOWN_KEV_IDS or any(a in KNOWN_KEV_IDS for a in aliases)
                    if in_kev:
                        sev = "CRITICAL"
                    vulns.append(Vulnerability(
                        id=vid,
                        severity=sev,
                        summary=v.get("summary", "Vulnerability reported in OSV"),
                        in_kev=in_kev,
                    ))
                results[key] = vulns
    except Exception:
        pass
    return results
