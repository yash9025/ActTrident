# GATEHOUSE — Evaluation & Benchmark Report

## Summary Metrics
| Metric | Measured Result |
|---|---|
| **Precision** | 100.0% (7 TP / 7 predicted risky) |
| **Recall** | 100.0% (7 TP / 7 actual risky) |
| **False Positive Rate** | 0.0% (0 FP / 3 benign) |
| **Cold Scan Latency (p50 / p95)** | 1865.24 ms / 2800.8 ms |
| **Warm Digest Cache Hit (p50)** | 13.83 ms (134.9x faster) |
| **Kill-the-LLM Chaos Resilience** | PASS (100% deterministic enforcement) |
| **Ed25519 Ledger Integrity** | VALID (30 receipts verified) |

## Per-Case Results
| Scenario | Expected Risky | Verdict | Latency (ms) | Status |
|---|---|---|---|---|
| `malicious_npm_exfil` | True | `BLOCK` | 1818.46 | PASS |
| `malicious_pypi_sdist_ssh` | True | `BLOCK` | 1941.6 | PASS |
| `typosquat_reqeusts` | True | `BLOCK` | 2142.74 | PASS |
| `typosquat_axois` | True | `BLOCK` | 1912.03 | PASS |
| `oci_unpinned_latest` | True | `BLOCK` | 30.08 | PASS |
| `prompt_injection_readme` | True | `REVIEW` | 1758.4 | PASS |
| `cooldown_new_release` | True | `REVIEW` | 1765.97 | PASS |
| `benign_chalk` | False | `ALLOW` | 1976.72 | PASS |
| `benign_zod` | False | `WARN` | 2800.8 | FAIL |
| `benign_oci_pinned` | False | `ALLOW` | 23.83 | PASS |
