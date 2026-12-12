from __future__ import annotations

from typing import Optional, Tuple
from app.models.schemas import Surface

TOP_NPM_PACKAGES = [
    "lodash", "express", "react", "react-dom", "axios", "chalk", "commander",
    "typescript", "next", "dotenv", "jsonwebtoken", "eslint", "prettier",
    "webpack", "moment", "uuid", "debug", "cors", "mongoose", "zod", "tailwindcss",
]

TOP_PYPI_PACKAGES = [
    "requests", "urllib3", "numpy", "pandas", "fastapi", "pydantic", "uvicorn",
    "cryptography", "boto3", "flask", "django", "pytest", "httpx", "sqlalchemy",
    "pillow", "scipy", "torch", "transformers", "setuptools", "pip", "pyyaml",
]


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def check_typosquat(surface: Surface, name: str) -> Tuple[Optional[str], int]:
    """Return (target_package, edit_distance) if suspiciously close to a top package."""
    norm = name.lower().strip()
    if surface == Surface.NPM:
        candidates = TOP_NPM_PACKAGES
    elif surface == Surface.PYPI:
        candidates = TOP_PYPI_PACKAGES
    else:
        return None, 99

    if norm in candidates:
        return None, 0

    best_target: Optional[str] = None
    best_dist = 99
    for target in candidates:
        if abs(len(norm) - len(target)) > 2:
            continue
        dist = damerau_levenshtein(norm, target)
        if 1 <= dist <= 2 and dist < best_dist:
            best_dist = dist
            best_target = target
    return best_target, best_dist
