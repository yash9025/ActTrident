from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.config import settings
from app.models.schemas import PolicyRuleHit, SignedReceipt, Verdict

GENESIS_HASH = "0" * 64


class ReceiptLedger:
    """Append-only, hash-chained SQLite ledger with Ed25519 signed in-toto-style receipts."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path or settings.ledger_db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path = self.db_path.parent / "gatehouse_ed25519.pem"
        self._private_key, self._public_key_pem = self._load_or_create_keypair()
        self._init_db()

    def _load_or_create_keypair(self) -> tuple[Ed25519PrivateKey, str]:
        if self.key_path.exists():
            priv = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
            assert isinstance(priv, Ed25519PrivateKey)
        else:
            priv = Ed25519PrivateKey.generate()
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self.key_path.write_bytes(pem)
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return priv, pub_pem

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_id TEXT UNIQUE NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    pr_number INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    policy_bundle_sha256 TEXT NOT NULL,
                    opa_engine_mode TEXT NOT NULL,
                    artifact_digests_json TEXT NOT NULL,
                    rules_fired_json TEXT NOT NULL,
                    evidence_ids_json TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    ai_invoked INTEGER NOT NULL,
                    ai_circuit_open INTEGER NOT NULL,
                    cache_hit INTEGER NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    signature_ed25519 TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL
                )
                """
            )

    def _last_hash(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT entry_hash FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    @staticmethod
    def _canonical_payload(
        receipt_id: str,
        timestamp_utc: str,
        repo: str,
        pr_number: int,
        verdict: str,
        policy_bundle_sha256: str,
        artifact_digests: List[str],
        rules_fired: List[Dict[str, Any]],
        evidence_ids: List[str],
        model_version: str,
        prev_hash: str,
    ) -> bytes:
        obj = {
            "receipt_id": receipt_id,
            "timestamp_utc": timestamp_utc,
            "repo": repo,
            "pr_number": pr_number,
            "verdict": verdict,
            "policy_bundle_sha256": policy_bundle_sha256,
            "artifact_digests": artifact_digests,
            "rules_fired": rules_fired,
            "evidence_ids": evidence_ids,
            "model_version": model_version,
            "prev_hash": prev_hash,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def append_receipt(
        self,
        repo: str,
        pr_number: int,
        verdict: Verdict,
        policy_bundle_sha256: str,
        opa_engine_mode: str,
        artifact_digests: List[str],
        rules_fired: List[PolicyRuleHit],
        evidence_ids: List[str],
        model_version: str,
        ai_invoked: bool,
        ai_circuit_open: bool,
        cache_hit: bool,
    ) -> SignedReceipt:
        receipt_id = f"rcpt_{uuid.uuid4().hex[:12]}"
        ts = datetime.now(timezone.utc).isoformat()
        rules_dicts = [r.model_dump(mode="json") for r in rules_fired]

        with self._connect() as conn:
            prev_hash = self._last_hash(conn)
            canonical = self._canonical_payload(
                receipt_id, ts, repo, pr_number, verdict.value,
                policy_bundle_sha256, artifact_digests, rules_dicts,
                evidence_ids, model_version, prev_hash,
            )
            entry_hash = hashlib.sha256(canonical).hexdigest()
            sig_bytes = self._private_key.sign(entry_hash.encode("utf-8"))
            sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

            conn.execute(
                """
                INSERT INTO receipts (
                    receipt_id, timestamp_utc, repo, pr_number, verdict,
                    policy_bundle_sha256, opa_engine_mode, artifact_digests_json,
                    rules_fired_json, evidence_ids_json, model_version,
                    ai_invoked, ai_circuit_open, cache_hit, prev_hash,
                    entry_hash, signature_ed25519, public_key_pem
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_id, ts, repo, pr_number, verdict.value,
                    policy_bundle_sha256, opa_engine_mode, json.dumps(artifact_digests),
                    json.dumps(rules_dicts), json.dumps(evidence_ids), model_version,
                    int(ai_invoked), int(ai_circuit_open), int(cache_hit),
                    prev_hash, entry_hash, sig_b64, self._public_key_pem,
                ),
            )

        return SignedReceipt(
            receipt_id=receipt_id,
            timestamp_utc=ts,
            repo=repo,
            pr_number=pr_number,
            verdict=verdict,
            policy_bundle_sha256=policy_bundle_sha256,
            opa_engine_mode=opa_engine_mode,
            artifact_digests=artifact_digests,
            rules_fired=rules_fired,
            evidence_ids=evidence_ids,
            model_version=model_version,
            ai_invoked=ai_invoked,
            ai_circuit_open=ai_circuit_open,
            cache_hit=cache_hit,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            signature_ed25519=sig_b64,
            public_key_pem=self._public_key_pem,
        )

    def list_receipts(self, limit: int = 50) -> List[SignedReceipt]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM receipts ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        out: List[SignedReceipt] = []
        for r in rows:
            out.append(SignedReceipt(
                receipt_id=r["receipt_id"],
                timestamp_utc=r["timestamp_utc"],
                repo=r["repo"],
                pr_number=r["pr_number"],
                verdict=Verdict(r["verdict"]),
                policy_bundle_sha256=r["policy_bundle_sha256"],
                opa_engine_mode=r["opa_engine_mode"],
                artifact_digests=json.loads(r["artifact_digests_json"]),
                rules_fired=[PolicyRuleHit(**x) for x in json.loads(r["rules_fired_json"])],
                evidence_ids=json.loads(r["evidence_ids_json"]),
                model_version=r["model_version"],
                ai_invoked=bool(r["ai_invoked"]),
                ai_circuit_open=bool(r["ai_circuit_open"]),
                cache_hit=bool(r["cache_hit"]),
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
                signature_ed25519=r["signature_ed25519"],
                public_key_pem=r["public_key_pem"],
            ))
        return out

    def verify_chain(self) -> Dict[str, Any]:
        """Cryptographically verify the entire hash chain and Ed25519 signatures."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM receipts ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {"valid": False, "checked": r["seq"], "broken_receipt_id": r["receipt_id"], "reason": "prev_hash mismatch"}
            canonical = self._canonical_payload(
                r["receipt_id"], r["timestamp_utc"], r["repo"], r["pr_number"], r["verdict"],
                r["policy_bundle_sha256"], json.loads(r["artifact_digests_json"]),
                json.loads(r["rules_fired_json"]), json.loads(r["evidence_ids_json"]),
                r["model_version"], r["prev_hash"],
            )
            calc_hash = hashlib.sha256(canonical).hexdigest()
            if calc_hash != r["entry_hash"]:
                return {"valid": False, "checked": r["seq"], "broken_receipt_id": r["receipt_id"], "reason": "entry_hash tampered"}

            try:
                pub = serialization.load_pem_public_key(r["public_key_pem"].encode("utf-8"))
                assert isinstance(pub, Ed25519PublicKey)
                pub.verify(base64.b64decode(r["signature_ed25519"]), r["entry_hash"].encode("utf-8"))
            except Exception:
                return {"valid": False, "checked": r["seq"], "broken_receipt_id": r["receipt_id"], "reason": "Ed25519 signature invalid"}

            expected_prev = r["entry_hash"]

        return {"valid": True, "total_receipts": len(rows), "head_hash": expected_prev}


receipt_ledger = ReceiptLedger()
