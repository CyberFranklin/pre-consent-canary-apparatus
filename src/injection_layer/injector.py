"""Injector.

Orchestrates the three objects every injection depends on:

  1. CanaryGenerator issues the string (with HMAC provenance).
  2. Registry stores the full canary row so the verifier can rebuild the
     provenance tuple later.
  3. InjectionTarget plants the canary string somewhere the app under study
     will read it (Plaid Sandbox account, Yodlee FastLink user, fixture memory).

Keeping those three steps in one place guarantees the order is always
generate to record to inject. If a target call fails after the registry row is
written, the registry still has a canary that was never delivered, which is
easier to debug than a canary on the wire that nobody can verify.
"""

from __future__ import annotations

from typing import Any

from canary_generator import CanaryGenerator, ConsentState

from canary_registry import Registry

from .types import InjectionReceipt, InjectionTarget


class Injector:
    """Bind a generator, a registry, and one target together.

    Construct one Injector per (generator, registry, target) triple. The common
    pattern during experiments is one Injector per aggregator sandbox: one
    pointing at Plaid, one pointing at Yodlee, both sharing the same generator
    and registry so every canary ends up in the same analysis set.
    """

    def __init__(
        self,
        generator: CanaryGenerator,
        registry: Registry,
        target: InjectionTarget,
    ) -> None:
        self._generator = generator
        self._registry = registry
        self._target = target

    @property
    def target_kind(self) -> str:
        return self._target.kind

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def inject_identity_canary(
        self,
        app_name: str,
        consent_state: ConsentState,
        context: dict[str, Any] | None = None,
    ) -> InjectionReceipt:
        """Generate an identity canary, record it, and plant it in the target.

        ``context`` is a free-form dict the target may use to decide where to
        plant the canary (which synthetic account, which profile field). It is
        copied onto the receipt so later analysis can reconstruct the exact
        injection decision.
        """
        canary = self._generator.generate_identity(app_name, consent_state)
        self._registry.record_canary(canary, app_name=app_name)
        return self._target.inject_identity(canary, context or {})

    def inject_transaction_canary(
        self,
        app_name: str,
        consent_state: ConsentState,
        context: dict[str, Any] | None = None,
    ) -> InjectionReceipt:
        """Generate a transaction canary, record it, and plant it in the target."""
        canary = self._generator.generate_transaction(app_name, consent_state)
        self._registry.record_canary(canary, app_name=app_name)
        return self._target.inject_transaction(canary, context or {})
