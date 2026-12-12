# GATEHOUSE — Supply Chain Admission Control

> **AI advises. Policy decides. Every decision leaves a signed receipt.**  
> **ActTrident AI Hackathon 2026 · Track 3: Software Supply Chain Security & Policy Enforcement**  
> **Team:** `agrawalyash994` · Yash Agrawal · Pandit Deendayal Energy University

---

## Overview

**GATEHOUSE** is a deterministic software supply chain admission-control gate across **three surfaces—PR lockfiles (`npm`), Python packages (`PyPI`), and container images (`OCI`)**—governed by a single **OPA/Rego** policy-as-code engine.

Instead of letting an LLM block builds (which risks hallucinations and README prompt injection), GATEHOUSE enforces strict trust boundaries:
- **Tier 0 (Deterministic):** OSV.dev batch CVE/KEV checks, 72-hour new-release cooldown, Damerau-Levenshtein typosquatting detection, install-script detection, OCI `:latest` tag enforcement, and content-addressed digest caching.
- **Tier 1 (Zero-Egress Sandbox):** Isolated behavioral probe capturing outbound network egress attempts, sensitive file reads (`~/.ssh`, `/etc/passwd`), env-var harvesting, and dynamic code execution.
- **Tier 2 (Guardrailed Advisory AI):** Invoked only for ambiguous cases via a 4-stage pipeline (**Redact → Retrieve (RAG) → Reason → Evidence-ID Validator**). Enforces the **Monotonic AI Rule**: AI can escalate (`ALLOW → REVIEW`) but can never downgrade a deterministic `BLOCK`.
- **Signed Decision Receipts & Hash-Chained Ledger:** Every verdict emits an Ed25519-signed, SHA-256 hash-chained receipt (`prev_hash` → `entry_hash`) with `/api/v1/ledger/verify` tamper detection.
- **Policy Studio & Kill-the-LLM Chaos Toggle:** Draft Rego rules from plain English with automatic dry-run simulation against historical PRs, and test live LLM-outage resilience via `/api/v1/chaos/llm`.

---

## Quick Start (Local Development)

### Prerequisites
- Python 3.11+
- Node.js 18+
- *(Optional)* [OPA CLI](https://www.openpolicyagent.org/docs/latest/#running-opa) (`opa` on PATH; falls back seamlessly to the built-in Python Rego mirror if not installed)

### 1. Backend Setup
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs available at `http://127.0.0.1:8000/docs`.

### 2. Frontend Dashboard Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

### 3. Docker Compose (Optional)
```bash
docker compose up --build
```

---

## CLI Usage (`cli/gatehouse.py`)

```bash
# Scan an npm, PyPI, or OCI manifest (exits with code 2 on BLOCK for CI/CD gating)
python cli/gatehouse.py scan --surface npm --file path/to/package.json
python cli/gatehouse.py scan --surface pypi --file path/to/requirements.txt
python cli/gatehouse.py scan --surface oci --file path/to/Dockerfile

# Verify the cryptographic Ed25519 hash-chained ledger
python cli/gatehouse.py verify

# Toggle Kill-the-LLM chaos mode
python cli/gatehouse.py chaos --kill-llm true
```

---

## Testing & Benchmarking

```bash
# Run unit & integration tests (OPA rules, sandbox, redactor, ledger, HMAC webhook)
python -m pytest backend/tests/test_gatehouse.py -v

# Run evaluation & latency benchmark suite (outputs docs/benchmarks/BENCHMARK_REPORT.md)
python benchmarks/run_benchmarks.py
```

See [docs/benchmarks/BENCHMARK_REPORT.md](docs/benchmarks/BENCHMARK_REPORT.md) for measured precision, recall, cold/warm cache latency, and Kill-the-LLM resilience results, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full system design documentation.

---

## Open-Source & AI Tooling Disclosure
- **Open-Source Frameworks & Standards:** FastAPI, Pydantic, Cryptography (Ed25519), Open Policy Agent (OPA / Rego), React, Vite, Tailwind CSS, Lucide Icons, and OSV.dev API.
- **AI Usage:** Tier-2 advisory triage optionally integrates Gemini (`gemini-2.0-flash`) or OpenAI (`gpt-4o-mini`) behind a secret redactor, circuit breaker, and Evidence-ID output validator, with a deterministic local fallback when offline or unconfigured. AI coding assistants were used during development for scaffolding and test generation; all architecture, security controls, and policy rules were designed and verified by the team.
