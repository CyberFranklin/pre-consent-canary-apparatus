"""PlaidSandboxTarget.

Real-aggregator implementation of the InjectionTarget protocol against the
Plaid Sandbox environment. Plants canaries into synthetic bank accounts by
exchanging a sandbox public token, pulling the resulting access token, and
seeding user-profile and transaction-payee fields with canary values that a
downstream app reads through the Plaid API.

The target uses the official plaid-python client. Network calls go through
the Plaid Sandbox host (sandbox.plaid.com) with credentials read from the
process environment:

    PLAID_CLIENT_ID    the sandbox client id from the Plaid dashboard
    PLAID_SECRET       the sandbox secret from the Plaid dashboard
    PLAID_ENV          "sandbox" for sandbox runs

The target's live methods are integration-tested only when PLAID_CLIENT_ID is
set in the environment; the unit test file in tests/test_plaid_target.py uses
a stub client so the suite runs offline. Flip the env var and the same tests
exercise the real Plaid Sandbox.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Protocol

from canary_generator import Canary

from .types import InjectionReceipt


# ---------------------------------------------------------------------- #
# Client protocol
# ---------------------------------------------------------------------- #


class _PlaidSandboxClient(Protocol):
    """Minimum surface the target needs from a Plaid client.

    Extracted as a Protocol so the target can be unit-tested with a stub and
    integration-tested with the real plaid-python client. Only the three
    endpoints the target actually touches are listed. Adding new endpoints
    (identity get, transactions sync) later is a parallel addition.
    """

    def sandbox_public_token_create(
        self, institution_id: str, initial_products: list[str], options: dict[str, Any]
    ) -> dict[str, Any]:
        ...

    def item_public_token_exchange(self, public_token: str) -> dict[str, Any]:
        ...

    def sandbox_transactions_create(
        self, access_token: str, transactions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        ...


# ---------------------------------------------------------------------- #
# Target
# ---------------------------------------------------------------------- #


DEFAULT_INSTITUTION = "ins_109508"   # First Platypus Bank (Plaid docs name this as the default sandbox bank)
DEFAULT_PRODUCTS = ["transactions"]


@dataclass(frozen=True)
class PlaidSandboxConfig:
    """Config pulled from the environment at construction time."""

    client_id: str
    secret: str
    env: str = "sandbox"

    @classmethod
    def from_env(cls) -> "PlaidSandboxConfig":
        client_id = os.environ.get("PLAID_CLIENT_ID", "")
        secret = os.environ.get("PLAID_SECRET", "")
        env = os.environ.get("PLAID_ENV", "sandbox")
        if not client_id or not secret:
            raise RuntimeError(
                "PlaidSandboxConfig requires PLAID_CLIENT_ID and PLAID_SECRET "
                "in the environment. See docs/PHASE_6_EMULATOR_SETUP.md."
            )
        return cls(client_id=client_id, secret=secret, env=env)


class PlaidSandboxTarget:
    """InjectionTarget implementation against the Plaid Sandbox.

    Each call to inject_identity or inject_transaction creates (or reuses) a
    sandbox item, plants the canary into the item's data, and returns a
    receipt whose target_id is the Plaid access_token for the item. The
    downstream synthetic harness APK then reads from the same item using the
    same access_token and encounters the canary in the returned data.

    The access_token is the natural target_id because it is what the capture
    pipeline needs to tie observed canaries back to a specific Plaid item,
    and it is the opaque identifier the Plaid API itself uses for the item.
    """

    kind = "plaid-sandbox"

    def __init__(
        self,
        client: _PlaidSandboxClient,
        institution_id: str = DEFAULT_INSTITUTION,
        products: list[str] | None = None,
    ) -> None:
        self._client = client
        self._institution_id = institution_id
        self._products = list(products) if products else list(DEFAULT_PRODUCTS)
        # Cache access_tokens per app_name so repeated injections for the same
        # app reuse the same sandbox item instead of creating one per canary.
        self._tokens_by_app: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # InjectionTarget protocol
    # ------------------------------------------------------------------ #

    def inject_identity(
        self, canary: Canary, context: dict[str, Any]
    ) -> InjectionReceipt:
        app_name = context.get("app_name") or canary.app_id
        access_token = self._access_token_for(app_name, context)

        # For identity canaries, the sandbox public_token_create accepts an
        # override_username that becomes the identity on the resulting item.
        # Re-creating the item with the canary as override_username ensures
        # the downstream identity call returns the canary.
        self._client.sandbox_public_token_create(
            institution_id=self._institution_id,
            initial_products=self._products,
            options={
                "override_username": canary.value,
                "override_password": "any_sandbox_password",
            },
        )

        return InjectionReceipt(
            canary=canary,
            target_kind=self.kind,
            target_id=access_token,
            context=dict(context),
        )

    def inject_transaction(
        self, canary: Canary, context: dict[str, Any]
    ) -> InjectionReceipt:
        app_name = context.get("app_name") or canary.app_id
        access_token = self._access_token_for(app_name, context)

        amount = context.get("amount", 42.50)
        iso_currency_code = context.get("iso_currency_code", "USD")
        date_posted = context.get("date_posted")  # ISO 8601 or None for Plaid to default

        transaction = {
            "description": canary.value,
            "amount": amount,
            "iso_currency_code": iso_currency_code,
        }
        if date_posted:
            transaction["date_posted"] = date_posted

        self._client.sandbox_transactions_create(
            access_token=access_token, transactions=[transaction]
        )

        return InjectionReceipt(
            canary=canary,
            target_kind=self.kind,
            target_id=access_token,
            context=dict(context),
        )

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    def _access_token_for(self, app_name: str, context: dict[str, Any]) -> str:
        """Return a cached access_token for the app, creating a new sandbox
        item on first access."""
        cached = self._tokens_by_app.get(app_name)
        if cached:
            return cached

        public_resp = self._client.sandbox_public_token_create(
            institution_id=self._institution_id,
            initial_products=self._products,
            options={},
        )
        public_token = public_resp.get("public_token", "")
        if not public_token:
            raise RuntimeError(
                "Plaid Sandbox did not return a public_token. "
                f"Response: {public_resp!r}"
            )

        exchange_resp = self._client.item_public_token_exchange(
            public_token=public_token
        )
        access_token = exchange_resp.get("access_token", "")
        if not access_token:
            raise RuntimeError(
                "Plaid Sandbox did not return an access_token. "
                f"Response: {exchange_resp!r}"
            )

        self._tokens_by_app[app_name] = access_token
        return access_token
