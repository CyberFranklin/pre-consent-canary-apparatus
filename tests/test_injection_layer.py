"""Tests for the Injection Layer.

Three things these tests prove:

  1. The Injector always runs generate to record to inject in that order.
  2. The FixtureInjectionTarget stores what it was given and returns a receipt
     that round-trips the canary unchanged.
  3. An injected canary verifies end to end: the generator can verify it, and
     the registry's verify-and-record-observation path treats it as valid.

Every test uses an in-memory SQLite registry so the suite stays fast.
"""

from __future__ import annotations

import secrets

import pytest

from canary_generator import CanaryClass, CanaryGenerator, ConsentState
from canary_registry import Registry, RegistryError
from injection_layer import (
    FixtureInjectionTarget,
    InjectionReceipt,
    InjectionTarget,
    Injector,
)


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


@pytest.fixture
def hmac_secret() -> bytes:
    return secrets.token_bytes(32)


@pytest.fixture
def generator(hmac_secret: bytes) -> CanaryGenerator:
    return CanaryGenerator(hmac_secret)


@pytest.fixture
def registry(hmac_secret: bytes) -> Registry:
    reg = Registry(hmac_secret, db_url="sqlite:///:memory:")
    reg.init_schema()
    reg.register_app("budget-app")
    return reg


@pytest.fixture
def target() -> FixtureInjectionTarget:
    return FixtureInjectionTarget()


@pytest.fixture
def injector(
    generator: CanaryGenerator,
    registry: Registry,
    target: FixtureInjectionTarget,
) -> Injector:
    return Injector(generator=generator, registry=registry, target=target)


# ---------------------------------------------------------------------- #
# FixtureInjectionTarget on its own
# ---------------------------------------------------------------------- #


def test_fixture_target_satisfies_injection_target_protocol(
    target: FixtureInjectionTarget,
) -> None:
    # runtime_checkable Protocol gives us a cheap structural check that any
    # future target will also pass if it follows the shape.
    assert isinstance(target, InjectionTarget)
    assert target.kind == "fixture"


def test_fixture_target_starts_empty(target: FixtureInjectionTarget) -> None:
    assert target.list_identities() == []
    assert target.list_transactions() == []


def test_fixture_target_clear_wipes_state(
    injector: Injector, target: FixtureInjectionTarget
) -> None:
    injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    injector.inject_transaction_canary("budget-app", ConsentState.PRE_CONSENT)
    assert len(target.all_receipts()) == 2

    target.clear()
    assert target.list_identities() == []
    assert target.list_transactions() == []


# ---------------------------------------------------------------------- #
# Injector happy paths
# ---------------------------------------------------------------------- #


def test_identity_injection_returns_full_receipt(injector: Injector) -> None:
    receipt = injector.inject_identity_canary(
        app_name="budget-app",
        consent_state=ConsentState.PRE_CONSENT,
        context={"account": "checking-01"},
    )
    assert isinstance(receipt, InjectionReceipt)
    assert receipt.target_kind == "fixture"
    assert receipt.target_id.startswith("fixture-identity-")
    assert receipt.canary.canary_class == CanaryClass.IDENTITY
    assert receipt.canary.consent_state == ConsentState.PRE_CONSENT
    assert receipt.context == {"account": "checking-01"}


def test_transaction_injection_returns_full_receipt(injector: Injector) -> None:
    receipt = injector.inject_transaction_canary(
        app_name="budget-app",
        consent_state=ConsentState.DECLINED,
        context={"merchant_slot": 3},
    )
    assert receipt.target_kind == "fixture"
    assert receipt.target_id.startswith("fixture-txn-")
    assert receipt.canary.canary_class == CanaryClass.TRANSACTION
    assert receipt.canary.consent_state == ConsentState.DECLINED
    assert receipt.context == {"merchant_slot": 3}


def test_injection_writes_canary_to_registry(
    injector: Injector, registry: Registry
) -> None:
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    looked_up = registry.lookup_canary(receipt.canary.value)
    assert looked_up is not None
    assert looked_up.value == receipt.canary.value
    assert looked_up.nonce == receipt.canary.nonce


def test_injection_stores_receipt_in_target(
    injector: Injector, target: FixtureInjectionTarget
) -> None:
    r1 = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    r2 = injector.inject_transaction_canary("budget-app", ConsentState.ACCEPTED_LINKED)

    ids = target.list_identities()
    txns = target.list_transactions()
    assert [r.target_id for r in ids] == [r1.target_id]
    assert [r.target_id for r in txns] == [r2.target_id]


def test_multiple_injections_preserve_order(
    injector: Injector, target: FixtureInjectionTarget
) -> None:
    receipts = [
        injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
        for _ in range(5)
    ]
    stored = target.list_identities()
    assert [r.canary.value for r in stored] == [r.canary.value for r in receipts]


# ---------------------------------------------------------------------- #
# Error paths
# ---------------------------------------------------------------------- #


def test_injection_against_unknown_app_raises(
    generator: CanaryGenerator,
    registry: Registry,
    target: FixtureInjectionTarget,
) -> None:
    # Registry fixture only registers "budget-app". Any other name must raise
    # before the target is called, so the target stays empty.
    inj = Injector(generator=generator, registry=registry, target=target)
    with pytest.raises(RegistryError):
        inj.inject_identity_canary("ghost-app", ConsentState.PRE_CONSENT)

    assert target.list_identities() == []


# ---------------------------------------------------------------------- #
# End-to-end provenance round trip
# ---------------------------------------------------------------------- #


def test_injected_identity_canary_verifies_via_generator(
    injector: Injector, generator: CanaryGenerator
) -> None:
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    canary = receipt.canary
    assert generator.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


def test_injected_canary_round_trips_through_verify_and_record(
    injector: Injector, registry: Registry
) -> None:
    """The full promise of the apparatus in one test: a canary gets injected,
    the capture pipeline later spots the same string, and the registry logs
    it as a verified observation."""
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)

    obs = registry.verify_and_record_observation(
        canary_value=receipt.canary.value,
        source="session-01.pcap",
        context="POST https://tracker.example.net/collect",
    )
    assert obs is not None
    assert obs.id is not None

    all_obs = registry.observations_for_app("budget-app")
    assert len(all_obs) == 1
    assert all_obs[0].source == "session-01.pcap"


# ---------------------------------------------------------------------- #
# Target kind pass-through
# ---------------------------------------------------------------------- #


def test_injector_exposes_target_kind(injector: Injector) -> None:
    assert injector.target_kind == "fixture"
