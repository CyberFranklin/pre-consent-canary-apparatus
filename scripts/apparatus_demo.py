"""End-to-end apparatus demo.

Runs every component built so far (Generator, Registry, Injection Layer with
the fixture target, Capture Pipeline) in one script and prints a readable
report at every step. Nothing persists: the registry lives in an in-memory
SQLite database and the fixture target lives in a Python list, so this is
safe to run as many times as you want.

Usage
    python scripts/apparatus_demo.py

What the output shows
    A. Setup. Build generator, registry, injector, pipeline from scratch.
    B. Injection. Register an app, plant two canaries (one identity, one
       transaction) through the Injector. Each injection runs
       generate to record to inject in order.
    C. Registry state after injection. Confirms both canaries are in the
       registry's canaries table.
    D. Synthetic traffic. Three CaptureEvents: one with the real identity
       canary, one with a lookalike string the registry has never seen, one
       with no canaries at all.
    E. Pipeline run. Scans each event, calls verify-and-record for every
       candidate, aggregates counts in a PipelineReport.
    F. Observations recorded. Shows the registry's observations table now
       lists exactly the real sighting and nothing else.
"""

from __future__ import annotations

import secrets

from canary_generator import CanaryGenerator, ConsentState
from canary_registry import Registry
from capture_pipeline import CapturePipeline, CaptureEvent
from injection_layer import FixtureInjectionTarget, Injector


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

    print("Generator, Registry, Injector (fixture target), Pipeline ready.")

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
    # D. Synthetic traffic
    # ------------------------------------------------------------------
    section("[D] Synthetic capture events")
    events = [
        CaptureEvent(
            source="run-001.pcap",
            context="POST https://ads-sdk.example.net/v1/collect",
            payload=(
                f'{{"user":{{"email":"{id_receipt.canary.value}",'
                f'"consent":"PRE_CONSENT"}}}}'
            ),
        ),
        CaptureEvent(
            source="run-001.pcap",
            context="POST https://analytics.example.org/beacon",
            payload="email=app-zzzzzzzzzzzzzzzz@lab-canary.example.com",
        ),
        CaptureEvent(
            source="run-001.pcap",
            context="GET https://cdn.example.net/font.woff",
            payload="binary-looking content, no canaries anywhere",
        ),
    ]
    for i, ev in enumerate(events, start=1):
        preview = ev.payload if isinstance(ev.payload, str) else ev.payload.decode()
        preview = preview if len(preview) <= 80 else preview[:77] + "..."
        print(f"  event {i}: source={ev.source} context={ev.context}")
        print(f"           payload={preview}")

    # ------------------------------------------------------------------
    # E. Pipeline run
    # ------------------------------------------------------------------
    section("[E] Pipeline run")
    report = pipeline.process_events(events)
    print(f"events_processed:     {report.events_processed}")
    print(f"candidates_found:     {report.candidates_found}")
    print(f"observations_written: {report.observations_written}")
    print(f"unknown_canaries:     {report.unknown_canaries}")
    print(f"verify_rejections:    {report.verify_rejections}")

    # ------------------------------------------------------------------
    # F. Observations recorded
    # ------------------------------------------------------------------
    section("[F] Observations in registry for budget-app-001")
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
