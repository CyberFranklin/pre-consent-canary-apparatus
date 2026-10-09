"""FixtureInjectionTarget.

In-memory stand-in for a real aggregator sandbox. The real Plaid and Yodlee
targets make network calls that cost latency, need credentials, and sometimes
flake. The fixture target does none of that. It stores whatever the Injector
hands it in two lists so tests and bench demos can exercise the full apparatus
end to end without touching the network.

Also useful as a reference implementation. Anybody adding a new real target
(Plaid, Yodlee, MX, Finicity) can read this file to see exactly what the
Injector expects back from an inject call.
"""

from __future__ import annotations

import secrets
from typing import Any

from canary_generator import Canary

from .types import InjectionReceipt


class FixtureInjectionTarget:
    """Local-memory target. No network, deterministic, safe for tests."""

    kind = "fixture"

    def __init__(self) -> None:
        self._identities: list[InjectionReceipt] = []
        self._transactions: list[InjectionReceipt] = []

    # ------------------------------------------------------------------ #
    # InjectionTarget protocol
    # ------------------------------------------------------------------ #

    def inject_identity(
        self, canary: Canary, context: dict[str, Any]
    ) -> InjectionReceipt:
        target_id = f"fixture-identity-{secrets.token_hex(4)}"
        receipt = InjectionReceipt(
            canary=canary,
            target_kind=self.kind,
            target_id=target_id,
            context=dict(context),
        )
        self._identities.append(receipt)
        return receipt

    def inject_transaction(
        self, canary: Canary, context: dict[str, Any]
    ) -> InjectionReceipt:
        target_id = f"fixture-txn-{secrets.token_hex(4)}"
        receipt = InjectionReceipt(
            canary=canary,
            target_kind=self.kind,
            target_id=target_id,
            context=dict(context),
        )
        self._transactions.append(receipt)
        return receipt

    # ------------------------------------------------------------------ #
    # Inspection helpers (not part of the protocol)
    # ------------------------------------------------------------------ #

    def list_identities(self) -> list[InjectionReceipt]:
        return list(self._identities)

    def list_transactions(self) -> list[InjectionReceipt]:
        return list(self._transactions)

    def all_receipts(self) -> list[InjectionReceipt]:
        return list(self._identities) + list(self._transactions)

    def clear(self) -> None:
        self._identities.clear()
        self._transactions.clear()
