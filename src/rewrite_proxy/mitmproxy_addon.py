"""mitmproxy addon that funnels every outbound request through the RewriteEngine.

This is the thin adapter promised in the Rewrite Proxy PR. It knows how to pull
a payload out of a mitmproxy flow, hand it to the engine, apply the engine's
decision back to the flow, and record what happened. The engine itself knows
nothing about mitmproxy, so the same engine is reusable for pcap replay and
unit tests without any adapter at all.

Live use from a terminal:

    mitmproxy -s src/rewrite_proxy/mitmproxy_addon.py

The addon reads its engine configuration from the environment so no code
changes are needed to switch policies between runs. See ``build_default_addon``
below for the exact env variables.

Programmatic use (what tests and the apparatus demo would do):

    from rewrite_proxy import ConsentStateManager, RewriteEngine
    from rewrite_proxy import monitor_everything_policy
    from rewrite_proxy.mitmproxy_addon import RewriteProxyAddon

    manager = ConsentStateManager()
    engine = RewriteEngine(policy=monitor_everything_policy(), consent_manager=manager)
    addon = RewriteProxyAddon(engine=engine)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from canary_generator import ConsentState

from .engine import RewriteEngine
from .policy import block_pre_consent_policy, monitor_everything_policy
from .types import ConsentStateManager, RewriteAction


@dataclass(frozen=True)
class AddonEvent:
    """One event the addon logged for a flow it processed."""

    url: str
    action: str
    consent_state: str
    canary_hits: int
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class RewriteProxyAddon:
    """mitmproxy addon wrapping a RewriteEngine.

    mitmproxy calls ``request(flow)`` on every intercepted request. The addon
    pulls the request body, asks the engine what to do, and applies the result
    back to the flow. Every decision is also appended to an in-memory event log
    so experiments can audit what the proxy did at the end of a run.

    The addon does nothing on responses, since the thesis measures outbound
    pre-consent exfiltration.
    """

    def __init__(self, engine: RewriteEngine) -> None:
        self._engine = engine
        self._events: list[AddonEvent] = []

    # ------------------------------------------------------------------
    # mitmproxy event hooks
    # ------------------------------------------------------------------

    def request(self, flow: Any) -> None:
        """Called by mitmproxy for every outbound request."""
        body = getattr(flow.request, "content", None)
        if body is None:
            # Nothing to scan. Still safe to let the flow continue untouched.
            return

        decision = self._engine.inspect(body)
        url = getattr(flow.request, "pretty_url", "<unknown>")
        self._events.append(
            AddonEvent(
                url=url,
                action=decision.action.value,
                consent_state=decision.consent_state.value,
                canary_hits=len(decision.canary_hits),
            )
        )

        if decision.action is RewriteAction.MONITOR:
            return

        if decision.action is RewriteAction.BLOCK:
            # mitmproxy drops the flow and returns a connection error to the
            # client. For the thesis this models the "proxy closes the channel"
            # behavior in RQ4 feasibility runs.
            flow.kill()
            return

        if decision.action is RewriteAction.REWRITE_PLACEHOLDER:
            new_body = decision.rewritten_payload
            if isinstance(new_body, str):
                new_body = new_body.encode("utf-8")
            if new_body is not None:
                flow.request.content = new_body

    # ------------------------------------------------------------------
    # Introspection helpers (not part of the mitmproxy addon API)
    # ------------------------------------------------------------------

    def events(self) -> list[AddonEvent]:
        """Everything the addon has logged since the last clear."""
        return list(self._events)

    def clear_events(self) -> None:
        self._events.clear()


# ---------------------------------------------------------------------- #
# Default addon factory for `mitmproxy -s this_file.py`
# ---------------------------------------------------------------------- #


def build_default_addon() -> RewriteProxyAddon:
    """Build an addon from environment variables.

    Env variables:
        REWRITE_PROXY_POLICY   "monitor" (default) or "block_pre_consent"
        REWRITE_PROXY_STATE    initial consent state name (default PRE_CONSENT)

    This factory is what the module-level ``addons`` list uses so that
    ``mitmproxy -s src/rewrite_proxy/mitmproxy_addon.py`` boots the proxy with
    a working engine without any additional wiring.
    """
    policy_name = os.environ.get("REWRITE_PROXY_POLICY", "monitor").strip().lower()
    if policy_name == "block_pre_consent":
        policy = block_pre_consent_policy()
    else:
        policy = monitor_everything_policy()

    state_name = os.environ.get("REWRITE_PROXY_STATE", "PRE_CONSENT").strip().upper()
    try:
        state = ConsentState(state_name)
    except ValueError:
        state = ConsentState.PRE_CONSENT

    manager = ConsentStateManager(initial_state=state)
    engine = RewriteEngine(policy=policy, consent_manager=manager)
    return RewriteProxyAddon(engine=engine)


# mitmproxy inspects a module-level ``addons`` list when loaded with -s.
addons = [build_default_addon()]
