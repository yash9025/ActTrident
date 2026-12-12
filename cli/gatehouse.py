#!/usr/bin/env python3
"""GATEHOUSE CLI — Local & CI/CD Supply Chain Admission Gate."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import httpx

DEFAULT_API = "http://127.0.0.1:8000"


def cmd_scan(args: argparse.Namespace) -> int:
    manifest_text = Path(args.file).read_text(encoding="utf-8")
    payload = {
        "repo": args.repo,
        "pr_number": args.pr,
        "manifest_type": args.surface,
        "raw_manifest_text": manifest_text,
        "skip_cache": args.no_cache,
    }
    resp = httpx.post(f"{args.api}/api/v1/scan", json=payload, timeout=15.0)
    resp.raise_for_status()
    data = resp.json()

    verdict = data["verdict"].upper()
    print(f"\n[GATEHOUSE] Verdict: {verdict} | Repo: {data['repo']} PR #{data['pr_number']} | Cache Hit: {data['cache_hit']}")
    print(f"Latency: {data['latency_ms']['total_ms']} ms | Receipt: {data['receipt']['receipt_id']}")
    if data["rules_fired"]:
        print("\nRules Fired:")
        for r in data["rules_fired"]:
            print(f"  - [{r['id']}] ({r['severity']}) {r['reason']}")
    if data.get("ai_advisory"):
        ai = data["ai_advisory"]
        print(f"\nAI Advisory ({ai['model_version']}): {ai['summary']}")
        print(f"  Cited Evidence: {ai['cited_evidence_ids']} | Redacted Secrets: {ai['redacted_fields_count']}")

    return 2 if verdict == "BLOCK" else 0


def cmd_verify(args: argparse.Namespace) -> int:
    resp = httpx.get(f"{args.api}/api/v1/ledger/verify", timeout=5.0)
    resp.raise_for_status()
    data = resp.json()
    print(json.dumps(data, indent=2))
    return 0 if data.get("valid") else 1


def cmd_chaos(args: argparse.Namespace) -> int:
    kill = args.kill_llm.lower() in ("true", "1", "yes", "on")
    resp = httpx.post(f"{args.api}/api/v1/chaos/llm", json={"kill_llm": kill}, timeout=5.0)
    resp.raise_for_status()
    print(json.dumps(resp.json(), indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="gatehouse", description="GATEHOUSE Supply Chain Admission CLI")
    parser.add_argument("--api", default=DEFAULT_API, help="Gatehouse API base URL")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan a manifest file (package.json, requirements.txt, Dockerfile)")
    p_scan.add_argument("--surface", required=True, choices=["npm", "pypi", "oci"])
    p_scan.add_argument("--file", required=True, help="Path to manifest file")
    p_scan.add_argument("--repo", default="agrawalyash994/local-cli")
    p_scan.add_argument("--pr", type=int, default=1)
    p_scan.add_argument("--no-cache", action="store_true")
    p_scan.set_defaults(func=cmd_scan)

    p_ver = sub.add_parser("verify", help="Verify cryptographic hash chain and Ed25519 signatures")
    p_ver.set_defaults(func=cmd_verify)

    p_chaos = sub.add_parser("chaos", help="Toggle Kill-the-LLM circuit breaker")
    p_chaos.add_argument("--kill-llm", required=True, help="true or false")
    p_chaos.set_defaults(func=cmd_chaos)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
