"""RewriteEngine.

Pure-Python engine that decides what to do with a single outbound payload
given the current consent state. The engine does not know anything about
mitmproxy or HTTP flows directly. It takes bytes or str in, returns a
RewriteDecision out. The actual mitmproxy addon (future work) is a thin
adapter that pulls the payload out of a mitmproxy flow, calls the engine,
and applies the decision back to the flow.

Keeping the engine protocol-agnostic lets me unit-test every rewrite rule
without spinning up a proxy, and lets me reuse the same engine for pcap
replay-based analysis after the fact.
"""

from __future__ import annotations

from capture_pipeline import CanaryScanner

from .policy import RewritePolicy
from .types import (
    ConsentStateManager,
    RewriteAction,
    RewriteDecision,
)


# Placeholder string substituted in for every canary when the policy says
# REWRITE_PLACEHOLDER. Picked to be clearly non-canary (fails the scanner)
# but still shaped like something an app might treat as a valid identifier.
DEFAULT_PLACEHOLDER = "REDACTED-BY-REWRITE-PROXY"


class RewriteEngine:
    """One engine per consent state manager."""

    def __init__(
        self,
        policy: RewritePolicy,
        consent_manager: ConsentStateManager,
        scanner: CanaryScanner | None = None,
        placeholder: str = DEFAULT_PLACEHOLDER,
    ) -> None:
        self._policy = policy
        self._manager = consent_manager
        self._scanner = scanner or CanaryScanner()
        self._placeholder = placeholder

    def inspect(self, payload: str | bytes) -> RewriteDecision:
        """Decide what to do with one outbound payload.

        Short-circuits with a MONITOR / passthrough decision when the payload
        has no canary in it. That keeps the engine cheap on the hot path for
        the vast majority of requests apps make.
        """
        state = self._manager.current_state
        hits = self._scanner.scan(payload)

        if not hits:
            return RewriteDecision(
                action=RewriteAction.MONITOR,
                consent_state=state,
                reason="no canary in payload",
                canary_hits=(),
            )

        action = self._policy.action_for(state)
        hits_tuple = tuple(hits)

        if action is RewriteAction.MONITOR:
            return RewriteDecision(
                action=action,
                consent_state=state,
                reason=f"policy MONITOR for state {state.value}",
                canary_hits=hits_tuple,
            )

        if action is RewriteAction.BLOCK:
            return RewriteDecision(
                action=action,
                consent_state=state,
                reason=f"policy BLOCK for state {state.value}",
                canary_hits=hits_tuple,
            )

        # REWRITE_PLACEHOLDER: substitute every canary hit with the placeholder.
        rewritten = payload
        if isinstance(rewritten, bytes):
            new_body = rewritten
            for hit in hits:
                new_body = new_body.replace(hit.encode("ascii"), self._placeholder.encode("ascii"))
            rewritten = new_body
        else:
            for hit in hits:
                rewritten = rewritten.replace(hit, self._placeholder)

        return RewriteDecision(
            action=action,
            consent_state=state,
            reason=f"policy REWRITE_PLACEHOLDER for state {state.value}",
            rewritten_payload=rewritten,
            canary_hits=hits_tuple,
        )
