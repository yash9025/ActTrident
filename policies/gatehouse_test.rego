package gatehouse.policy_test

import data.gatehouse.policy
import rego.v1

test_blocks_fresh_unattested_install_script if {
	res := policy.decision with input as {
		"artifacts": [{
			"surface": "npm",
			"name": "evil-pkg",
			"version": "1.0.1",
			"age_hours": 4.0,
			"has_install_script": true,
			"provenance_verified": false,
			"vulnerabilities": [],
			"typosquat_target": null,
			"typosquat_distance": 99,
			"sandbox_malicious": false,
			"uses_latest_tag": false,
			"has_digest_pin": false,
			"evidence_ids": ["ev_001"],
		}],
		"ai_advisory": null,
		"ai_circuit_open": false,
		"needs_ai_triage": false,
	}
	res.verdict == "block"
}

test_monotonic_ai_cannot_downgrade_block if {
	res := policy.decision with input as {
		"artifacts": [{
			"surface": "npm",
			"name": "reqeusts",
			"version": "2.31.0",
			"age_hours": 200.0,
			"has_install_script": false,
			"provenance_verified": false,
			"vulnerabilities": [],
			"typosquat_target": "requests",
			"typosquat_distance": 1,
			"sandbox_malicious": false,
			"uses_latest_tag": false,
			"has_digest_pin": false,
			"evidence_ids": ["ev_002"],
		}],
		"ai_advisory": {
			"recommended_escalation": "allow",
			"summary": "Looks fine",
			"cited_evidence_ids": ["ev_002"],
		},
		"ai_circuit_open": false,
		"needs_ai_triage": false,
	}
	res.verdict == "block"
}

test_degraded_circuit_breaker_routes_to_review if {
	res := policy.decision with input as {
		"artifacts": [{
			"surface": "pypi",
			"name": "ambiguous-lib",
			"version": "0.1.0",
			"age_hours": 100.0,
			"has_install_script": false,
			"provenance_verified": true,
			"vulnerabilities": [],
			"typosquat_target": null,
			"typosquat_distance": 99,
			"sandbox_malicious": false,
			"uses_latest_tag": false,
			"has_digest_pin": false,
			"evidence_ids": ["ev_003"],
		}],
		"ai_advisory": null,
		"ai_circuit_open": true,
		"needs_ai_triage": true,
	}
	res.verdict == "review"
}
