from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List
import httpx

from app.models.schemas import ArtifactInput, Surface


def parse_pypi_manifest(raw_text: str) -> List[ArtifactInput]:
    """Parse requirements.txt or pyproject.toml lines into ArtifactInput list."""
    artifacts: List[ArtifactInput] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        # Strip inline comments and quotes
        line = line.split("#")[0].strip().strip('",\'')
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.\-+]*)", line)
        if m:
            name = m.group(1)
            ver = m.group(2) or "latest"
            artifacts.append(ArtifactInput(surface=Surface.PYPI, name=name, version=ver))
    return artifacts


async def fetch_pypi_metadata(name: str, version: str) -> Dict[str, Any]:
    """Fetch PyPI JSON metadata with safe timeout fallback."""
    url = f"https://pypi.org/pypi/{name}/json" if version == "latest" else f"https://pypi.org/pypi/{name}/{version}/json"
    result: Dict[str, Any] = {
        "age_hours": None,
        "has_install_script": False,
        "provenance_verified": False,
        "readme_text": None,
        "registry_fetched": False,
    }
    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return result
            data = resp.json()
            result["registry_fetched"] = True
            info = data.get("info", {}) or {}
            urls = data.get("urls", []) or []
            if urls:
                upload_iso = urls[0].get("upload_time_iso_8601")
                if upload_iso:
                    pub_dt = datetime.fromisoformat(upload_iso.replace("Z", "+00:00"))
                    result["age_hours"] = round((datetime.now(timezone.utc) - pub_dt).total_seconds() / 3600.0, 2)
                # Source dist only (sdist without wheel often runs setup.py)
                has_wheel = any(u.get("packagetype") == "bdist_wheel" for u in urls)
                if not has_wheel:
                    result["has_install_script"] = True
                # PyPI PEP 740 / attestations check
                result["provenance_verified"] = any(bool(u.get("provenance")) for u in urls)
            if isinstance(info.get("description"), str):
                result["readme_text"] = info["description"][:1500]
    except Exception:
        pass
    return result


def compute_pypi_digest(art: ArtifactInput) -> str:
    if art.digest:
        return art.digest
    raw = f"pypi:{art.name}@{art.version}:{art.install_script or ''}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()
