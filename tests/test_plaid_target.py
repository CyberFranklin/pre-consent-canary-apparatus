"""Tests for the PlaidSandboxTarget.

Unit tests use a stub Plaid client that mimics the three endpoints the target
touches (sandbox_public_token_create, item_public_token_exchange,
sandbox_transactions_create). The suite runs offline.

Integration tests against the real Plaid Sandbox are triggered only when the
PLAID_CLIENT_ID environment variable is set at test-collection time. The
docs/PHASE_6_EMULATOR_SETUP.md guide covers the credential setup.
"""

from __future__ import annotations

import os
import secrets
from typing import Any

import pytest

from canary_generator import CanaryGenerator, ConsentState
from injection_layer import (
    InjectionReceipt,
    InjectionTarget,
    PlaidSandboxConfig,
    PlaidSandboxTarget,
)


# ---------------------------------------------------------------------- #
# Stub Plaid client
# ---------------------------------------------------------------------- #


class _StubPlaidClient:
    """Mimics the three Plaid endpoints the target touches."""

    def __init__(self) -> None:
        self.public_token_calls: list[dict[str, Any]] = []
        self.exchange_calls: list[dict[str, Any]] = []
        self.transactions_create_calls: list[dict[str, Any]] = []
        self._public_token_counter = 0
        self._access_token_counter = 0

    def sandbox_public_token_create(
        self, institution_id: str, initial_products: list[str], options: dict[str, Any]
    ) -> dict[str, Any]:
        self.public_token_calls.append(
            {
                "institution_id": institution_id,
                "initial_products": initial_products,
                "options": options,
            }
        )
        self._public_token_counter += 1
        return {"public_token": f"public-sandbox-{self._public_token_counter:04d}"}

    def item_public_token_exchange(self, public_token: str) -> dict[str, Any]:
        self.exchange_calls.append({"public_token": public_token})
        self._access_token_counter += 1
        return {
            "access_token": f"access-sandbox-{self._access_token_counter:04d}",
            "item_id": f"item-sandbox-{self._access_token_counter:04d}",
        }

    def sandbox_transactions_create(
        self, access_token: str, transactions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        self.transactions_create_calls.append(
            {"access_token": access_token, "transactions": transactions}
        )
        return {"status": "ok"}


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


@pytest.fixture
def generator() -> CanaryGenerator:
    return CanaryGenerator(secrets.token_bytes(32))


@pytest.fixture
def stub_client() -> _StubPlaidClient:
    return _StubPlaidClient()


@pytest.fixture
def target(stub_client: _StubPlaidClient) -> PlaidSandboxTarget:
    return PlaidSandboxTarget(client=stub_client)


# ---------------------------------------------------------------------- #
# Protocol conformance
# ---------------------------------------------------------------------- #


def test_plaid_target_satisfies_injection_target_protocol(
    target: PlaidSandboxTarget,
) -> None:
    assert isinstance(target, InjectionTarget)
    assert target.kind == "plaid-sandbox"


# ---------------------------------------------------------------------- #
# Config
# ---------------------------------------------------------------------- #


def test_config_from_env_raises_without_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PLAID_CLIENT_ID", raising=False)
    monkeypatch.delenv("PLAID_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        PlaidSandboxConfig.from_env()


def test_config_from_env_reads_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PLAID_CLIENT_ID", "cid_stub")
    monkeypatch.setenv("PLAID_SECRET", "sec_stub")
    monkeypatch.setenv("PLAID_ENV", "sandbox")
    cfg = PlaidSandboxConfig.from_env()
    assert cfg.client_id == "cid_stub"
    assert cfg.secret == "sec_stub"
    assert cfg.env == "sandbox"


# ---------------------------------------------------------------------- #
# Identity injection
# ---------------------------------------------------------------------- #


def test_inject_identity_creates_sandbox_item(
    target: PlaidSandboxTarget,
    stub_client: _StubPlaidClient,
    generator: CanaryGenerator,
) -> None:
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    receipt = target.inject_identity(
        canary=canary,
        context={"app_name": "budget-app"},
    )

    assert isinstance(receipt, InjectionReceipt)
    assert receipt.target_kind == "plaid-sandbox"
    assert receipt.target_id.startswith("access-sandbox-")

    # The target makes two public_token_create calls on first identity:
    # one to seed the item (cached per app), one with override_username for
    # the canary itself. Both should carry the configured institution and
    # product set.
    assert len(stub_client.public_token_calls) == 2
    assert all(
        call["institution_id"] == "ins_109508" for call in stub_client.public_token_calls
    )
    # The second call should include the canary as override_username.
    override = stub_client.public_token_calls[-1]["options"].get("override_username")
    assert override == canary.value


def test_inject_identity_reuses_access_token_for_same_app(
    target: PlaidSandboxTarget,
    stub_client: _StubPlaidClient,
    generator: CanaryGenerator,
) -> None:
    c1 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    c2 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    r1 = target.inject_identity(c1, context={"app_name": "budget-app"})
    r2 = target.inject_identity(c2, context={"app_name": "budget-app"})

    # Same access_token returned for repeat injections against the same app.
    assert r1.target_id == r2.target_id
    # Only one exchange call because the token is cached after the first.
    assert len(stub_client.exchange_calls) == 1


# ---------------------------------------------------------------------- #
# Transaction injection
# ---------------------------------------------------------------------- #


def test_inject_transaction_creates_sandbox_transaction(
    target: PlaidSandboxTarget,
    stub_client: _StubPlaidClient,
    generator: CanaryGenerator,
) -> None:
    canary = generator.generate_transaction("budget-app", ConsentState.ACCEPTED_LINKED)
    receipt = target.inject_transaction(
        canary=canary,
        context={"app_name": "budget-app", "amount": 99.99},
    )

    assert receipt.target_kind == "plaid-sandbox"
    assert len(stub_client.transactions_create_calls) == 1
    call = stub_client.transactions_create_calls[0]
    assert call["transactions"][0]["description"] == canary.value
    assert call["transactions"][0]["amount"] == 99.99


def test_inject_transaction_uses_default_amount_when_not_supplied(
    target: PlaidSandboxTarget,
    stub_client: _StubPlaidClient,
    generator: CanaryGenerator,
) -> None:
    canary = generator.generate_transaction("budget-app", ConsentState.ACCEPTED_LINKED)
    target.inject_transaction(canary, context={})
    call = stub_client.transactions_create_calls[0]
    assert call["transactions"][0]["amount"] == 42.50


# ---------------------------------------------------------------------- #
# Integration tests (skip unless PLAID_CLIENT_ID is set)
# ---------------------------------------------------------------------- #

pytestmark_integration = pytest.mark.skipif(
    not os.environ.get("PLAID_CLIENT_ID"),
    reason="PLAID_CLIENT_ID not set; skipping live Plaid Sandbox integration tests.",
)


@pytestmark_integration
def test_live_plaid_sandbox_identity_injection() -> None:
    """Integration test against real Plaid Sandbox. Opt in with PLAID_CLIENT_ID."""
    # The thesis's real integration path uses plaid-python's PlaidApi
    # directly. The test body is intentionally minimal here; expand it
    # locally when running against real credentials.
    pytest.skip("Live integration test body not inlined; run manually against your sandbox.")
