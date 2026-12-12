from __future__ import annotations

import time
from typing import Dict, Any


class LLMCircuitBreaker:
    """Circuit breaker protecting Tier-2 AI calls with live chaos toggle for Kill-the-LLM demo."""

    def __init__(self, failure_threshold: int = 3, recovery_seconds: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self.failure_count = 0
        self.opened_at: float = 0.0
        self.chaos_forced_open: bool = False

    @property
    def is_open(self) -> bool:
        if self.chaos_forced_open:
            return True
        if self.failure_count >= self.failure_threshold:
            if time.time() - self.opened_at < self.recovery_seconds:
                return True
            # Half-open retry allowed
            self.failure_count = 0
        return False

    def record_success(self) -> None:
        self.failure_count = 0

    def record_failure(self) -> None:
        self.failure_count += 1
        if self.failure_count >= self.failure_threshold:
            self.opened_at = time.time()

    def set_chaos(self, kill_llm: bool) -> Dict[str, Any]:
        self.chaos_forced_open = kill_llm
        return self.status()

    def status(self) -> Dict[str, Any]:
        state = "OPEN" if self.is_open else "CLOSED"
        return {
            "state": state,
            "chaos_forced_open": self.chaos_forced_open,
            "failure_count": self.failure_count,
            "failure_threshold": self.failure_threshold,
        }


llm_circuit_breaker = LLMCircuitBreaker()
