package gatehouse.policy

import rego.v1

# Default verdict is allow unless a rule triggers
default verdict := "allow"

# Monotonic AI Rule:
# - Deterministic BLOCK rules always win.
# - AI-only suspicion can escalate allow -> review, never downgrade block.

verdict := "block" if {
	count(block_rules) > 0
} else := "review" if {
	count(review_rules) > 0
} else := "warn" if {
	count(warn_rules) > 0
}

# ---------------------------------------------------------------------------
# Deterministic BLOCK Rules
# ---------------------------------------------------------------------------

# NPM-001 / PYPI-001: Brand-new unattested release (< 72h) with install script
block_rules contains rule if {
	some art in input.artifacts
	art.age_hours != null
	art.age_hours < 72
	art.has_install_script == true
	not art.provenance_verified
	rule := {
		"id": "GH-BLK-001",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "critical",
		"reason": sprintf("%s@%s is <72h old (%.1fh), has an install script, and lacks verified provenance", [art.name, art.version, art.age_hours]),
		"evidence_ids": art.evidence_ids,
	}
}

# GH-BLK-002: Critical/KEV vulnerability with known exploitability
block_rules contains rule if {
	some art in input.artifacts
	some vuln in art.vulnerabilities
	vuln.severity == "CRITICAL"
	vuln.in_kev == true
	rule := {
		"id": "GH-BLK-002",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "critical",
		"reason": sprintf("%s@%s has CISA KEV vulnerability %s", [art.name, art.version, vuln.id]),
		"evidence_ids": art.evidence_ids,
	}
}

# GH-BLK-003: High-confidence typosquatting against top ecosystem packages
block_rules contains rule if {
	some art in input.artifacts
	art.typosquat_target != null
	art.typosquat_distance <= 1
	rule := {
		"id": "GH-BLK-003",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "critical",
		"reason": sprintf("Suspected typosquat: '%s' is edit distance %d from popular package '%s'", [art.name, art.typosquat_distance, art.typosquat_target]),
		"evidence_ids": art.evidence_ids,
	}
}

# GH-BLK-004: Tier-1 Sandbox detected malicious network egress or sensitive file access
block_rules contains rule if {
	some art in input.artifacts
	art.sandbox_malicious == true
	rule := {
		"id": "GH-BLK-004",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "critical",
		"reason": sprintf("Sandbox detonation observed suspicious egress/file-read in %s@%s", [art.name, art.version]),
		"evidence_ids": art.evidence_ids,
	}
}

# OCI-001: Unpinned ':latest' tag or privileged root base image without digest
block_rules contains rule if {
	some art in input.artifacts
	art.surface == "oci"
	art.uses_latest_tag == true
	not art.has_digest_pin
	rule := {
		"id": "GH-BLK-005",
		"surface": "oci",
		"artifact": art.name,
		"severity": "high",
		"reason": sprintf("Container image '%s' uses mutable :latest tag without a sha256 digest pin", [art.name]),
		"evidence_ids": art.evidence_ids,
	}
}

# ---------------------------------------------------------------------------
# Deterministic & AI-Escalated REVIEW Rules
# ---------------------------------------------------------------------------

# GH-REV-001: New release (< 72h) cooldown without install script
review_rules contains rule if {
	some art in input.artifacts
	art.age_hours != null
	art.age_hours < 72
	not art.has_install_script
	rule := {
		"id": "GH-REV-001",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "medium",
		"reason": sprintf("%s@%s is within 72h cooldown window (%.1fh old)", [art.name, art.version, art.age_hours]),
		"evidence_ids": art.evidence_ids,
	}
}

# GH-REV-002: Moderate typosquatting (edit distance 2)
review_rules contains rule if {
	some art in input.artifacts
	art.typosquat_target != null
	art.typosquat_distance == 2
	rule := {
		"id": "GH-REV-002",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "medium",
		"reason": sprintf("'%s' is edit distance 2 from '%s' — manual verification recommended", [art.name, art.typosquat_target]),
		"evidence_ids": art.evidence_ids,
	}
}

# GH-REV-003: Advisory AI escalation (Monotonic: can escalate to REVIEW, never BLOCK alone)
review_rules contains rule if {
	input.ai_advisory != null
	input.ai_advisory.recommended_escalation == "review"
	count(input.ai_advisory.cited_evidence_ids) > 0
	rule := {
		"id": "GH-REV-AI",
		"surface": "ai_advisory",
		"artifact": "triage",
		"severity": "medium",
		"reason": sprintf("AI Advisor escalated to REVIEW: %s", [input.ai_advisory.summary]),
		"evidence_ids": input.ai_advisory.cited_evidence_ids,
	}
}

# GH-REV-004: Fail-safe REVIEW when Tier-2 AI was needed but circuit breaker was OPEN
review_rules contains rule if {
	input.ai_circuit_open == true
	input.needs_ai_triage == true
	rule := {
		"id": "GH-REV-DEGRADED",
		"surface": "control_plane",
		"artifact": "circuit_breaker",
		"severity": "medium",
		"reason": "AI triage unavailable (circuit breaker OPEN) — routed to human REVIEW safely",
		"evidence_ids": [],
	}
}

# ---------------------------------------------------------------------------
# WARN Rules
# ---------------------------------------------------------------------------

warn_rules contains rule if {
	some art in input.artifacts
	some vuln in art.vulnerabilities
	vuln.severity in {"HIGH", "MEDIUM"}
	not vuln.in_kev
	rule := {
		"id": "GH-WRN-001",
		"surface": art.surface,
		"artifact": art.name,
		"severity": "low",
		"reason": sprintf("%s@%s has %s vulnerability %s (non-KEV)", [art.name, art.version, vuln.severity, vuln.id]),
		"evidence_ids": art.evidence_ids,
	}
}

decision := {
	"verdict": verdict,
	"block_rules": block_rules,
	"review_rules": review_rules,
	"warn_rules": warn_rules,
	"rules_fired": array.concat(
		[r | some r in block_rules],
		array.concat([r | some r in review_rules], [r | some r in warn_rules]),
	),
}
