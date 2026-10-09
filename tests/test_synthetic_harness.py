"""Tests for the Synthetic Harness.

Three concerns:

  1. Endpoint registration. Harness starts empty, specs can be added.
  2. Session execution. Only endpoints active in the current consent state
     fire, payload composition respects per-endpoint flags, canaries planted
     by the Injector flow through correctly.
  3. End-to-end apparatus flow. A harness session feeds the capture pipeline
     and the registry ends up with the right observations tied to the right
     endpoints and consent state.
"""

from __future__ import annotations

import secrets

import pytest

from canary_generator import CanaryGenerator, ConsentState
from canary_registry import Registry
from capture_pipeline import CapturePipeline
from injection_layer import FixtureInjectionTarget, Injector
from rewrite_proxy import ConsentStateManager
from synthetic_harness import EndpointSpec, SyntheticHarness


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


@pytest.fixture
def consent_manager() -> ConsentStateManager:
    return ConsentStateManager()


@pytest.fixture
def harness(
    consent_manager: ConsentStateManager, target: FixtureInjectionTarget
) -> SyntheticHarness:
    return SyntheticHarness(
        app_name="budget-app",
        consent_manager=consent_manager,
        target=target,
    )


# ---------------------------------------------------------------------- #
# Endpoint registration
# ---------------------------------------------------------------------- #


def test_harness_starts_with_no_endpoints(harness: SyntheticHarness) -> None:
    assert harness.endpoints() == []
    assert harness.app_name == "budget-app"


def test_register_endpoint_appends_to_endpoints(harness: SyntheticHarness) -> None:
    ep = EndpointSpec(
        name="ads-tracker",
        url="POST https://ads.example.net/collect",
        active_states=frozenset({ConsentState.PRE_CONSENT}),
        sends_identity=True,
    )
    harness.register_endpoint(ep)
    assert harness.endpoints() == [ep]


# ---------------------------------------------------------------------- #
# run_session: state gating
# ---------------------------------------------------------------------- #


def test_run_session_returns_empty_with_no_endpoints(
    harness: SyntheticHarness,
) -> None:
    assert harness.run_session() == []


def test_run_session_skips_endpoints_not_active_in_current_state(
    harness: SyntheticHarness,
    consent_manager: ConsentStateManager,
    injector: Injector,
) -> None:
    injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)

    # Endpoint only fires post-link. Current state is PRE_CONSENT by default.
    harness.register_endpoint(
        EndpointSpec(
            name="legit-analytics",
            url="POST https://metrics.example.org/collect",
            active_states=frozenset({ConsentState.ACCEPTED_LINKED}),
            sends_identity=True,
        )
    )
    assert harness.run_session() == []

    # Advance to the state the endpoint cares about and it should fire.
    consent_manager.transition_to(ConsentState.ACCEPTED_LINKED)
    events = harness.run_session()
    assert len(events) == 1


# ---------------------------------------------------------------------- #
# run_session: payload composition
# ---------------------------------------------------------------------- #


def test_run_session_payload_includes_injected_identity_canary(
    harness: SyntheticHarness,
    injector: Injector,
) -> None:
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    harness.register_endpoint(
        EndpointSpec(
            name="ads-tracker",
            url="POST https://ads.example.net/collect",
            active_states=frozenset({ConsentState.PRE_CONSENT}),
            sends_identity=True,
        )
    )
    events = harness.run_session()
    assert len(events) == 1
    assert receipt.canary.value in events[0].payload


def test_run_session_payload_omits_identity_when_endpoint_flag_false(
    harness: SyntheticHarness,
    injector: Injector,
) -> None:
    """An endpoint with sends_identity=False should not carry identity canaries
    even if some are planted. This models endpoints that only touch
    transaction data (merchant insights, categorization) and must not leak
    user identifiers."""
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    harness.register_endpoint(
        EndpointSpec(
            name="txn-categorizer",
            url="POST https://cat.example.org/classify",
            active_states=frozenset({ConsentState.PRE_CONSENT}),
            sends_identity=False,
            sends_transactions=True,
        )
    )
    events = harness.run_session()
    assert len(events) == 1
    assert receipt.canary.value not in events[0].payload


def test_run_session_payload_includes_transaction_canary(
    harness: SyntheticHarness,
    injector: Injector,
) -> None:
    receipt = injector.inject_transaction_canary(
        "budget-app", ConsentState.ACCEPTED_LINKED
    )
    harness.register_endpoint(
        EndpointSpec(
            name="txn-categorizer",
            url="POST https://cat.example.org/classify",
            active_states=frozenset({ConsentState.ACCEPTED_LINKED}),
            sends_transactions=True,
        )
    )
    harness._manager.transition_to(ConsentState.ACCEPTED_LINKED)  # type: ignore[attr-defined]
    events = harness.run_session()
    assert len(events) == 1
    assert receipt.canary.value in events[0].payload


def test_run_session_handles_multiple_endpoints_and_canaries(
    harness: SyntheticHarness,
    consent_manager: ConsentStateManager,
    injector: Injector,
) -> None:
    id_r = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    txn_r = injector.inject_transaction_canary(
        "budget-app", ConsentState.ACCEPTED_LINKED
    )

    harness.register_endpoint(
        EndpointSpec(
            name="ads-tracker",
            url="POST https://ads.example.net/collect",
            active_states=frozenset(
                {ConsentState.PRE_CONSENT, ConsentState.ACCEPTED_LINKED}
            ),
            sends_identity=True,
        )
    )
    harness.register_endpoint(
        EndpointSpec(
            name="txn-categorizer",
            url="POST https://cat.example.org/classify",
            active_states=frozenset({ConsentState.ACCEPTED_LINKED}),
            sends_transactions=True,
        )
    )

    # In PRE_CONSENT: only ads-tracker fires, carrying only the identity canary.
    pre_events = harness.run_session()
    assert len(pre_events) == 1
    assert id_r.canary.value in pre_events[0].payload
    assert txn_r.canary.value not in pre_events[0].payload

    # After full consent: both fire, each carrying only what its flags allow.
    consent_manager.transition_to(ConsentState.ACCEPTED_LINKED)
    post_events = harness.run_session()
    names = {e.source.split(":")[-1] for e in post_events}
    assert names == {"ads-tracker", "txn-categorizer"}


# ---------------------------------------------------------------------- #
# End-to-end apparatus flow
# ---------------------------------------------------------------------- #


def test_harness_session_feeds_pipeline_and_writes_observations(
    harness: SyntheticHarness,
    injector: Injector,
    registry: Registry,
) -> None:
    """The complete loop: Injector plants canary to Harness produces events
    containing it to Pipeline scans events and writes verified observations
    back to the Registry. This is the apparatus demo the committee will see.
    """
    injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    harness.register_endpoint(
        EndpointSpec(
            name="ads-tracker",
            url="POST https://ads.example.net/collect",
            active_states=frozenset({ConsentState.PRE_CONSENT}),
            sends_identity=True,
        )
    )
    events = harness.run_session()
    assert len(events) == 1

    pipeline = CapturePipeline(registry=registry)
    report = pipeline.process_events(events)
    assert report.events_processed == 1
    assert report.observations_written == 1

    observed = registry.observations_for_app("budget-app")
    assert len(observed) == 1
    assert "ads-tracker" in observed[0].source
    assert "ads.example.net" in observed[0].context
