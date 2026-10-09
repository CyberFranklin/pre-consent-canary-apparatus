"""RewritePolicy.

Maps consent state to a RewriteAction. The engine asks the policy for the
right action every time it sees an outbound request that contains at least
one canary. Policies with no entry for a given state fall back to the default
action, which keeps the engine from crashing on unexpected state transitions.
"""

from __future__ import annotations

from canary_generator import ConsentState

from .types import RewriteAction


class RewritePolicy:
    """Per-state action table with a safe default.

    Build a policy by mapping each consent state to the action the proxy
    should take when a canary is spotted in that state. ``default`` catches
    any state the caller forgot, which is almost always MONITOR (observe but
    do not interfere) during data-collection runs.
    """

    def __init__(
        self,
        rules: dict[ConsentState, RewriteAction],
        default: RewriteAction = RewriteAction.MONITOR,
    ) -> None:
        self._rules = dict(rules)
        self._default = default

    def action_for(self, state: ConsentState) -> RewriteAction:
        return self._rules.get(state, self._default)

    def rules(self) -> dict[ConsentState, RewriteAction]:
        """Copy of the configured rules. Useful for logging and tests."""
        return dict(self._rules)

    @property
    def default_action(self) -> RewriteAction:
        return self._default


def monitor_everything_policy() -> RewritePolicy:
    """Baseline policy for every data-collection run.

    All four consent states map to MONITOR. The proxy observes everything,
    rewrites nothing, blocks nothing. This is the policy used to answer RQ1
    (does the app leak at all) and RQ2 (which state leaks what) because any
    interference would contaminate the measurement.
    """
    return RewritePolicy(
        rules={
            ConsentState.PRE_CONSENT: RewriteAction.MONITOR,
            ConsentState.DECLINED: RewriteAction.MONITOR,
            ConsentState.ACCEPTED_NO_LINK: RewriteAction.MONITOR,
            ConsentState.ACCEPTED_LINKED: RewriteAction.MONITOR,
        },
        default=RewriteAction.MONITOR,
    )


def block_pre_consent_policy() -> RewritePolicy:
    """Experimental policy for RQ4 (functional feasibility).

    Blocks any pre-consent request containing a canary. Lets everything else
    through. Used to measure whether the app continues to function when the
    pre-consent exfiltration channel is closed.
    """
    return RewritePolicy(
        rules={
            ConsentState.PRE_CONSENT: RewriteAction.BLOCK,
            ConsentState.DECLINED: RewriteAction.BLOCK,
            ConsentState.ACCEPTED_NO_LINK: RewriteAction.MONITOR,
            ConsentState.ACCEPTED_LINKED: RewriteAction.MONITOR,
        },
        default=RewriteAction.MONITOR,
    )
