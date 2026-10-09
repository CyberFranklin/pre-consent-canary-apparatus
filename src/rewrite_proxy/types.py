"""Types shared by the Intent-Aware Rewrite Proxy.

Section 5.4 of the proposal defines the consent state model and names the
Rewrite Proxy as the component that acts on the current state to selectively
observe, rewrite, or block outbound requests. Keeping the vocabulary in one
module means the policy, the engine, and any future mitmproxy adapter all
speak the same language.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from canary_generator import ConsentState


class RewriteAction(str, Enum):
    """What the proxy decides to do with one outbound request.

    MONITOR            Let the request through unchanged. Observations still
                       flow to the capture pipeline, so this is the default
                       for data-collection runs where I want to see what the
                       app would actually leak.
    REWRITE_PLACEHOLDER Replace any canary substring with a non-canary
                       placeholder before letting the request through. Used in
                       experiments that measure whether the app depends on
                       seeing the exact identifier value back.
    BLOCK              Drop the request entirely. Used to measure whether the
                       app gracefully handles a missing endpoint or crashes.
    """

    MONITOR = "monitor"
    REWRITE_PLACEHOLDER = "rewrite_placeholder"
    BLOCK = "block"


@dataclass(frozen=True)
class RewriteDecision:
    """Outcome of inspecting one outbound request.

    ``rewritten_payload`` is only set when action is REWRITE_PLACEHOLDER. For
    MONITOR and BLOCK the original payload is left untouched or dropped.
    """

    action: RewriteAction
    consent_state: ConsentState
    reason: str
    rewritten_payload: str | bytes | None = None
    canary_hits: tuple[str, ...] = ()


@dataclass(frozen=True)
class StateTransition:
    """One row in the ConsentStateManager's history log."""

    from_state: ConsentState
    to_state: ConsentState
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    note: str | None = None


class ConsentStateManager:
    """Tracks the current consent state and every transition that got us here.

    The engine reads ``current_state`` to decide what to do with each request.
    The history log is kept so I can line transitions up against observations
    in the registry during analysis (did the app only start leaking after
    transition X, or had it been leaking all along).
    """

    def __init__(self, initial_state: ConsentState = ConsentState.PRE_CONSENT) -> None:
        self._state = initial_state
        self._history: list[StateTransition] = []

    @property
    def current_state(self) -> ConsentState:
        return self._state

    def transition_to(
        self,
        new_state: ConsentState,
        note: str | None = None,
    ) -> StateTransition:
        """Move to a new state and record the move.

        Transitions to the current state are allowed. They sometimes happen in
        experiments where I want a timestamped marker in the log even though
        nothing actually changed (for example, confirming the user tapped the
        consent dialog a second time).
        """
        transition = StateTransition(
            from_state=self._state,
            to_state=new_state,
            note=note,
        )
        self._history.append(transition)
        self._state = new_state
        return transition

    def history(self) -> list[StateTransition]:
        """Full transition history, oldest first."""
        return list(self._history)

    def snapshot(self) -> dict[str, Any]:
        """Serializable summary for logs and analysis exports."""
        return {
            "current_state": self._state.value,
            "transitions": [
                {
                    "from": t.from_state.value,
                    "to": t.to_state.value,
                    "at": t.at.isoformat(),
                    "note": t.note,
                }
                for t in self._history
            ],
        }
