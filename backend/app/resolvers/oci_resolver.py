from __future__ import annotations

import hashlib
import re
from typing import Dict, List
from app.models.schemas import ArtifactInput, Surface


def parse_oci_manifest(raw_text: str) -> List[ArtifactInput]:
    """Parse Dockerfile FROM lines or image references into ArtifactInput list."""
    artifacts: List[ArtifactInput] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.IGNORECASE)
        ref = m.group(1) if m else line
        if ref.lower() == "scratch":
            continue
        if "@sha256:" in ref:
            name_part, digest_part = ref.split("@", 1)
            name, ver = (name_part.rsplit(":", 1) + ["pinned"])[:2] if ":" in name_part else (name_part, "pinned")
            artifacts.append(ArtifactInput(surface=Surface.OCI, name=name, version=ver, digest=digest_part))
        elif ":" in ref:
            name, ver = ref.rsplit(":", 1)
            artifacts.append(ArtifactInput(surface=Surface.OCI, name=name, version=ver))
        else:
            artifacts.append(ArtifactInput(surface=Surface.OCI, name=ref, version="latest"))
    return artifacts


def analyze_oci_reference(art: ArtifactInput) -> Dict[str, bool]:
    uses_latest = art.version in ("latest", "") and not (art.digest and art.digest.startswith("sha256:"))
    has_digest_pin = bool(art.digest and art.digest.startswith("sha256:"))
    return {
        "uses_latest_tag": uses_latest,
        "has_digest_pin": has_digest_pin,
    }


def compute_oci_digest(art: ArtifactInput) -> str:
    if art.digest:
        return art.digest
    raw = f"oci:{art.name}:{art.version}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()
