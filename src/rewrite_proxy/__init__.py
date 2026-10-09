"""Rewrite Proxy package.

Public surface for the intent-aware rewrite logic. The actual mitmproxy addon
adapter is scheduled for a follow-up module (``mitmproxy_addon.py``) once the
core engine proves out in experiments.
"""

from .engine import DEFAULT_PLACEHOLDER, RewriteEngine
from .policy import (
    RewritePolicy,
    block_pre_consent_policy,
    monitor_everything_policy,
)
from .types import (
    ConsentStateManager,
    RewriteAction,
    RewriteDecision,
    StateTransition,
)

__all__ = [
    "ConsentStateManager",
    "DEFAULT_PLACEHOLDER",
    "RewriteAction",
    "RewriteDecision",
    "RewriteEngine",
    "RewritePolicy",
    "StateTransition",
    "block_pre_consent_policy",
    "monitor_everything_policy",
]
