"""Rewrite Proxy package.

Public surface for the intent-aware rewrite logic. The actual mitmproxy addon
adapter is scheduled for a follow-up module (``mitmproxy_addon.py``) once the
core engine proves out in experiments.
"""

from .engine import DEFAULT_PLACEHOLDER, RewriteEngine
from .mitmproxy_addon import AddonEvent, RewriteProxyAddon, build_default_addon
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
    "AddonEvent",
    "ConsentStateManager",
    "DEFAULT_PLACEHOLDER",
    "RewriteAction",
    "RewriteDecision",
    "RewriteEngine",
    "RewritePolicy",
    "RewriteProxyAddon",
    "StateTransition",
    "block_pre_consent_policy",
    "build_default_addon",
    "monitor_everything_policy",
]
