"""End-to-end apparatus demo.

Runs every component built so far (Generator, Registry, Injection Layer with
the fixture target, Synthetic Harness, Capture Pipeline, Rewrite Proxy) in one
script and prints a readable report at every step. Nothing persists: the
registry lives in an in-memory SQLite database and the fixture target lives in
a Python list, so this is safe to run as many times as you want.

Usage
    python scripts/apparatus_demo.py

What the output shows
    A. Setup. Build every component from scratch, including the shared
       consent state manager that both the harness and the rewrite proxy
       read from.
    B. Injection. Register one app, plant two canaries (one identity, one
       transaction) through the Injector.
    C. Registry state after injection.
    D. Harness session (PRE_CONSENT). The Synthetic Harness reads the planted
       canaries and emits the CaptureEvents a real app would send to its
       pre-consent endpoints.
    E. Pipeline run on the pre-consent events.
    F. Rewrite Proxy decision. Shows what the rewrite engine would do for one
       of those events under the baseline monitor-everything policy.
    G. Transition to ACCEPTED_LINKED and rerun the harness. Different
       endpoints fire now, so a different set of events comes out.
    H. Observations in the Registry after both rounds.
"""

from __future__ import annotations

import secrets

from canary_generator import CanaryGenerator, ConsentState
from canary_registry import Registry
from capture_pipeline import CapturePipeline
from injection_layer import FixtureInjectionTarget, Injector
from rewrite_proxy import (
    ConsentStateManager,
    RewriteEngine,
    monitor_everything_policy,
)
from synthetic_harness import EndpointSpec, SyntheticHarness


BAR = "=" * 72
DASH = "-" * 72


def header(title: str) -> None:
    print()
    print(BAR)
    print(title)
    print(BAR)


def section(label: str) -> None:
    print()
    print(DASH)
    print(label)
    print(DASH)


def main() -> None:
    header("PRE-CONSENT CANARY APPARATUS DEMO")

    # ------------------------------------------------------------------
    # A. Setup
    # ------------------------------------------------------------------
    section("[A] Setup")
    secret = secrets.token_bytes(32)
    print(f"HMAC secret: {secret.hex()[:16]}... ({len(secret)} bytes)")

    generator = CanaryGenerator(secret)
    registry = Registry(secret, db_url="sqlite:///:memory:")
    registry.init_schema()
    target = FixtureInjectionTarget()
    injector = Injector(generator=generator, registry=registry, target=target)
    pipeline = CapturePipeline(registry=registry)

    consent_manager = ConsentStateManager()
    rewrite_engine = RewriteEngine(
        policy=monitor_everything_policy(),
        consent_manager=consent_manager,
    )

    harness = SyntheticHarness(
        app_name="budget-app-001",
        consent_manager=consent_manager,
        target=target,
    )
    harness.register_endpoint(
        EndpointSpec(
            name="ads-tracker",
            url="POST https://ads-sdk.example.net/v1/collect",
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
    print("Generator, Registry, Injector, Pipeline, Rewrite engine, Harness ready.")
    print(f"Consent state: {consent_manager.current_state.value}")
    print(f"Harness endpoints registered: {len(harness.endpoints())}")

    # ------------------------------------------------------------------
    # B. Injection
    # ------------------------------------------------------------------
    section("[B] Injection")
    registry.register_app("budget-app-001", package_id="com.example.budget")
    print("Registered app: budget-app-001 (com.example.budget)")

    id_receipt = injector.inject_identity_canary(
        app_name="budget-app-001",
        consent_state=ConsentState.PRE_CONSENT,
        context={"profile_field": "primary_email"},
    )
    txn_receipt = injector.inject_transaction_canary(
        app_name="budget-app-001",
        consent_state=ConsentState.PRE_CONSENT,
        context={"account": "checking-01"},
    )
    print()
    print("Identity canary planted:")
    print(f"  value:     {id_receipt.canary.value}")
    print(f"  tag:       {id_receipt.canary.tag}")
    print(f"  target_id: {id_receipt.target_id}")
    print()
    print("Transaction canary planted:")
    print(f"  value:     {txn_receipt.canary.value}")
    print(f"  tag:       {txn_receipt.canary.tag}")
    print(f"  target_id: {txn_receipt.target_id}")

    # ------------------------------------------------------------------
    # C. Registry state after injection
    # ------------------------------------------------------------------
    section("[C] Registry state after injection")
    rows = registry.canaries_for_app("budget-app-001")
    print(f"canaries table for budget-app-001 ({len(rows)} row(s)):")
    for r in rows:
        print(
            f"  id={r.id}  class={r.canary_class}  "
            f"consent={r.consent_state}  value={r.value}"
        )

    # ------------------------------------------------------------------
    # D. Harness session in PRE_CONSENT
    # ------------------------------------------------------------------
    section(f"[D] Harness session in state {consent_manager.current_state.value}")
    pre_events = harness.run_session()
    print(f"harness produced {len(pre_events)} event(s):")
    for i, ev in enumerate(pre_events, start=1):
        preview = ev.payload if isinstance(ev.payload, str) else ev.payload.decode()
        if len(preview) > 100:
            preview = preview[:97] + "..."
        print(f"  event {i}: source={ev.source}")
        print(f"           url={ev.context}")
        print(f"           payload={preview}")

    # ------------------------------------------------------------------
    # E. Pipeline run on pre-consent events
    # ------------------------------------------------------------------
    section("[E] Pipeline run on pre-consent events")
    report = pipeline.process_events(pre_events)
    print(f"events_processed:     {report.events_processed}")
    print(f"candidates_found:     {report.candidates_found}")
    print(f"observations_written: {report.observations_written}")
    print(f"unknown_canaries:     {report.unknown_canaries}")
    print(f"verify_rejections:    {report.verify_rejections}")

    # ------------------------------------------------------------------
    # F. Rewrite proxy decision on one event
    # ------------------------------------------------------------------
    if pre_events:
        section("[F] Rewrite proxy decision on event 1")
        decision = rewrite_engine.inspect(pre_events[0].payload)
        print(f"action:          {decision.action.value}")
        print(f"consent_state:   {decision.consent_state.value}")
        print(f"reason:          {decision.reason}")
        print(f"canary hits:     {len(decision.canary_hits)}")

    # ------------------------------------------------------------------
    # G. Transition to ACCEPTED_LINKED and rerun
    # ------------------------------------------------------------------
    section("[G] Transition to ACCEPTED_LINKED and rerun harness")
    consent_manager.transition_to(
        ConsentState.ACCEPTED_LINKED, note="user tapped accept and linked bank"
    )
    print(f"consent state now: {consent_manager.current_state.value}")

    post_events = harness.run_session()
    print(f"harness produced {len(post_events)} event(s) in new state:")
    for i, ev in enumerate(post_events, start=1):
        preview = ev.payload if isinstance(ev.payload, str) else ev.payload.decode()
        if len(preview) > 100:
            preview = preview[:97] + "..."
        print(f"  event {i}: source={ev.source}")
        print(f"           url={ev.context}")
        print(f"           payload={preview}")

    pipeline.process_events(post_events)

    # ------------------------------------------------------------------
    # H. Observations in the registry
    # ------------------------------------------------------------------
    section("[H] Observations in registry for budget-app-001")
    obs = registry.observations_for_app("budget-app-001")
    print(f"observations table ({len(obs)} row(s)):")
    for o in obs:
        print(f"  id={o.id}  source={o.source}")
        print(f"    context={o.context}")
        print(f"    observed_at={o.observed_at}")

    print()
    print(BAR)
    print("DEMO COMPLETE")
    print(BAR)


if __name__ == "__main__":
    main()
