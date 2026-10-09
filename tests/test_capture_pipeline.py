"""Tests for the Capture Pipeline.

Three sets of concerns:

  1. Scanner shape matching. Finds identity and transaction canaries in both
     str and bytes payloads, handles multiple hits, ignores lookalikes.
  2. Pipeline accounting. Processes events, writes observations only when the
     candidate verifies against the registry, aggregates counts correctly in
     the PipelineReport.
  3. End-to-end flow. Inject a canary via the Injector, build a CaptureEvent
     that contains the canary value, run the pipeline, confirm the observation
     landed in the registry with the right source and context.
"""

from __future__ import annotations

import secrets

import pytest

from canary_generator import CanaryGenerator, ConsentState
from canary_registry import Registry
from capture_pipeline import (
    CanaryScanner,
    CapturePipeline,
    CaptureEvent,
    PipelineReport,
)
from injection_layer import FixtureInjectionTarget, Injector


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
def injector(
    generator: CanaryGenerator, registry: Registry
) -> Injector:
    return Injector(
        generator=generator,
        registry=registry,
        target=FixtureInjectionTarget(),
    )


@pytest.fixture
def pipeline(registry: Registry) -> CapturePipeline:
    return CapturePipeline(registry=registry)


# ---------------------------------------------------------------------- #
# Scanner
# ---------------------------------------------------------------------- #


def test_scanner_finds_identity_canary_in_text() -> None:
    scanner = CanaryScanner()
    text = (
        '{"user_email":"app-abcdefghijklmnop@lab-canary.example.com","age":30}'
    )
    assert scanner.scan(text) == ["app-abcdefghijklmnop@lab-canary.example.com"]


def test_scanner_finds_transaction_canary_in_text() -> None:
    scanner = CanaryScanner()
    text = 'transactions: ["CRYPTOCANARY-ABCDEFGHIJKLMNOP-MERCHANT-0042"]'
    assert scanner.scan(text) == ["CRYPTOCANARY-ABCDEFGHIJKLMNOP-MERCHANT-0042"]


def test_scanner_finds_both_shapes_in_mixed_payload() -> None:
    scanner = CanaryScanner()
    text = (
        'identity=app-aaaa_bbbbccccddd@lab-canary.example.com '
        'merchant=CRYPTOCANARY-eeeeffffgggghhhh-MERCHANT-1234'
    )
    hits = scanner.scan(text)
    assert "app-aaaa_bbbbccccddd@lab-canary.example.com" in hits
    assert "CRYPTOCANARY-eeeeffffgggghhhh-MERCHANT-1234" in hits


def test_scanner_handles_bytes_payload() -> None:
    scanner = CanaryScanner()
    raw = b'POST /collect\r\n\r\n{"email":"app-abcdefghijklmnop@lab-canary.example.com"}'
    hits = scanner.scan(raw)
    assert hits == ["app-abcdefghijklmnop@lab-canary.example.com"]


def test_scanner_finds_multiple_hits_in_one_payload() -> None:
    scanner = CanaryScanner()
    text = (
        'a=app-aaaaaaaaaaaaaaaa@lab-canary.example.com '
        'b=app-bbbbbbbbbbbbbbbb@lab-canary.example.com'
    )
    hits = scanner.scan(text)
    assert len(hits) == 2


def test_scanner_returns_empty_for_clean_payload() -> None:
    scanner = CanaryScanner()
    assert scanner.scan("no canaries here, nothing to see") == []


def test_scanner_ignores_lookalike_without_fixed_labels() -> None:
    scanner = CanaryScanner()
    # Missing the "@lab-canary.example.com" suffix on the identity shape.
    text = "app-abcdefghijklmnop@other.example.com"
    assert scanner.scan(text) == []


# ---------------------------------------------------------------------- #
# Pipeline accounting on synthetic payloads
# ---------------------------------------------------------------------- #


def test_pipeline_writes_observation_for_injected_canary(
    pipeline: CapturePipeline, injector: Injector, registry: Registry
) -> None:
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)
    event = CaptureEvent(
        source="s1.pcap",
        context="POST https://tracker.example.net/collect",
        payload=f'{{"email":"{receipt.canary.value}"}}',
    )
    obs_list = pipeline.process_event(event)
    assert len(obs_list) == 1
    assert obs_list[0].source == "s1.pcap"

    # Observation should be visible via the registry too.
    hits = registry.observations_for_canary(receipt.canary.value)
    assert len(hits) == 1


def test_pipeline_returns_empty_for_clean_payload(
    pipeline: CapturePipeline,
) -> None:
    event = CaptureEvent(
        source="s1.pcap",
        context="POST https://cdn.example.net/font.woff",
        payload="binary-looking content with no canaries at all",
    )
    assert pipeline.process_event(event) == []


def test_pipeline_report_counts_known_and_unknown_separately(
    pipeline: CapturePipeline, injector: Injector
) -> None:
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)

    events = [
        # Event 1: contains the real canary we injected.
        CaptureEvent(
            source="s1.pcap",
            context="POST tracker",
            payload=f"email={receipt.canary.value}",
        ),
        # Event 2: contains a canary-shaped string the registry has never seen.
        CaptureEvent(
            source="s2.pcap",
            context="POST tracker",
            payload="email=app-zzzzzzzzzzzzzzzz@lab-canary.example.com",
        ),
        # Event 3: no canaries at all.
        CaptureEvent(
            source="s3.pcap",
            context="GET font",
            payload="nothing to see here",
        ),
    ]
    report = pipeline.process_events(events)
    assert isinstance(report, PipelineReport)
    assert report.events_processed == 3
    assert report.candidates_found == 2
    assert report.observations_written == 1
    assert report.unknown_canaries == 1
    assert report.verify_rejections == 0


def test_pipeline_counts_verify_rejection_when_registry_row_tampered(
    pipeline: CapturePipeline, injector: Injector, registry: Registry
) -> None:
    """If a canary row in the registry has been edited after issuance, the
    verify-and-record path refuses to write an observation. The pipeline
    should bucket that outcome as a verify rejection, not as unknown."""
    from sqlalchemy import update
    from canary_registry.models import CanaryRecord

    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)

    # Edit the stored nonce out from under the generator.
    with registry.engine.begin() as conn:
        conn.execute(
            update(CanaryRecord)
            .where(CanaryRecord.value == receipt.canary.value)
            .values(nonce="ffffffffffffffff")
        )

    event = CaptureEvent(
        source="s1.pcap",
        context="POST tracker",
        payload=f"email={receipt.canary.value}",
    )
    report = pipeline.process_events([event])
    assert report.candidates_found == 1
    assert report.observations_written == 0
    assert report.unknown_canaries == 0
    assert report.verify_rejections == 1


def test_pipeline_handles_bytes_payloads(
    pipeline: CapturePipeline, injector: Injector
) -> None:
    receipt = injector.inject_transaction_canary(
        "budget-app", ConsentState.ACCEPTED_LINKED
    )
    event = CaptureEvent(
        source="s1.pcap",
        context="POST analytics",
        payload=f'POST /collect\r\n\r\n{{"m":"{receipt.canary.value}"}}'.encode(),
    )
    obs_list = pipeline.process_event(event)
    assert len(obs_list) == 1


# ---------------------------------------------------------------------- #
# End-to-end: generator to registry to injector to pipeline to observation
# ---------------------------------------------------------------------- #


def test_full_apparatus_roundtrip_against_fixture_target(
    pipeline: CapturePipeline, injector: Injector, registry: Registry
) -> None:
    """Exercises every component built so far in one flow.

    Generator issues a canary. Registry records it. Injector plants it in the
    fixture target. The capture pipeline later finds that same canary string
    in simulated outbound traffic. verify-and-record writes an observation
    tying everything back together.
    """
    receipt = injector.inject_identity_canary("budget-app", ConsentState.PRE_CONSENT)

    # Simulate what the device would actually emit after the app reads the
    # bank account identity field and ships it to a tracker endpoint.
    event = CaptureEvent(
        source="run-001.pcap",
        context="POST https://ads-sdk.example.net/v1/collect",
        payload=(
            f'{{"user":{{"email":"{receipt.canary.value}",'
            f'"consent":"{receipt.canary.consent_state.value}"}}}}'
        ),
    )
    report = pipeline.process_events([event])
    assert report.observations_written == 1

    all_obs = registry.observations_for_app("budget-app")
    assert len(all_obs) == 1
    assert all_obs[0].source == "run-001.pcap"
    assert "ads-sdk.example.net" in all_obs[0].context
