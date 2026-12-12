from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import httpx

from app.models.schemas import ArtifactInput, Surface


def parse_npm_manifest(raw_text: str) -> List[ArtifactInput]:
    """Parse package.json or package-lock.json text into ArtifactInput list."""
    artifacts: List[ArtifactInput] = []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        # Line-based fallback: name@version
        for line in raw_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^(@?[\w.\-/]+)@([\w.\-+^~>=<]+)$", line)
            if m:
                artifacts.append(ArtifactInput(surface=Surface.NPM, name=m.group(1), version=m.group(2).lstrip("^~")))
        return artifacts

    deps: Dict[str, str] = {}
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])

    # package-lock.json v2/v3
    if not deps and isinstance(data.get("packages"), dict):
        for pkg_path, meta in data["packages"].items():
            if pkg_path.startswith("node_modules/") and isinstance(meta, dict):
                name = pkg_path.split("node_modules/")[-1]
                ver = meta.get("version", "latest")
                artifacts.append(ArtifactInput(
                    surface=Surface.NPM,
                    name=name,
                    version=ver,
                    digest=meta.get("integrity"),
                ))
        return artifacts

    for name, ver in deps.items():
        clean_ver = str(ver).lstrip("^~>=< ")
        artifacts.append(ArtifactInput(surface=Surface.NPM, name=name, version=clean_ver or "latest"))
    return artifacts


async def fetch_npm_metadata(name: str, version: str) -> Dict[str, Any]:
    """Fetch npm registry metadata with safe timeout fallback."""
    url = f"https://registry.npmjs.org/{name}"
    result: Dict[str, Any] = {
        "age_hours": None,
        "has_install_script": False,
        "install_script": None,
        "provenance_verified": False,
        "maintainers_count": 1,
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
            dist_tags = data.get("dist-tags", {})
            target_ver = version if version in data.get("versions", {}) else dist_tags.get("latest", version)
            ver_obj = data.get("versions", {}).get(target_ver, {})
            scripts = ver_obj.get("scripts", {}) or {}
            for hook in ("preinstall", "install", "postinstall"):
                if hook in scripts:
                    result["has_install_script"] = True
                    result["install_script"] = f"{hook}: {scripts[hook]}"
                    break
            dist = ver_obj.get("dist", {}) or {}
            if dist.get("attestations") or dist.get("signatures"):
                result["provenance_verified"] = bool(dist.get("attestations"))
            times = data.get("time", {}) or {}
            pub_iso = times.get(target_ver)
            if pub_iso:
                pub_dt = datetime.fromisoformat(pub_iso.replace("Z", "+00:00"))
                result["age_hours"] = round((datetime.now(timezone.utc) - pub_dt).total_seconds() / 3600.0, 2)
            result["maintainers_count"] = len(data.get("maintainers", []))
            if isinstance(data.get("readme"), str):
                result["readme_text"] = data["readme"][:1500]
    except Exception:
        pass
    return result


def compute_npm_digest(art: ArtifactInput) -> str:
    if art.digest:
        return art.digest
    raw = f"npm:{art.name}@{art.version}:{art.install_script or ''}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()
