"""Types shared by every injection target.

Section 5.1 of the proposal (Figure 1, online lane) names the Injection Layer as
the component that plants canaries inside the data flows apps actually read:
synthetic bank accounts via Plaid Sandbox and Yodlee FastLink Test, and (for
Phase 6) whatever surface a live app pulls from.

Different targets have very different APIs, but they share a shape: give the
layer a canary, tell it which app the canary is for, and get back a receipt
that proves delivery and ties the canary to the target-side identifier the
capture pipeline will eventually see. Keeping that shape as a Protocol lets me
swap targets without rewriting the Injector.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable

from canary_generator import Canary


@dataclass(frozen=True)
class InjectionReceipt:
    """Proof that a canary was delivered to a target.

    ``target_id`` is whatever string the target uses to identify the place the
    canary now lives: a Plaid access_token for Plaid Sandbox, a Yodlee account
    id for FastLink, an in-memory key for the fixture target. The capture
    pipeline cross-references the receipt against observations so sightings can
    be tied back to the specific sandbox account that held the bait.
    """

    canary: Canary
    target_kind: str
    target_id: str
    delivered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    context: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class InjectionTarget(Protocol):
    """What any injection target must implement.

    ``kind`` is a short string tag the Injector copies into the receipt so
    downstream analysis knows where the canary was planted. New targets just
    need to pick a unique ``kind`` and implement the two inject methods.
    """

    kind: str

    def inject_identity(self, canary: Canary, context: dict[str, Any]) -> InjectionReceipt:
        """Plant an identity canary in whatever the target treats as a user
        identity field (profile email, display name, etc.)."""
        ...

    def inject_transaction(
        self, canary: Canary, context: dict[str, Any]
    ) -> InjectionReceipt:
        """Plant a transaction canary as a merchant / payee string on a
        synthetic transaction inside this target."""
        ...
