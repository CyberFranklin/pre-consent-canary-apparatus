"""Tests for the mitmproxy addon adapter.

The engine itself has its own tests; this file only covers the adapter layer
that translates between mitmproxy's flow objects and the engine's inspect call.
I use duck-typed mock flows rather than real mitmproxy HTTPFlow objects so the
suite stays fast and does not need a running proxy.

Three sets of concerns:

  1. Addon handles mitmproxy's request() hook correctly for MONITOR, BLOCK,
     and REWRITE_PLACEHOLDER decisions.
  2. Event log is accurate and clearable.
  3. Default addon factory reads environment variables and builds an engine
     with the right policy and initial state.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field

import pytest

from canary_generator import CanaryGenerator, ConsentState
from rewrite_proxy import (
    AddonEvent,
    ConsentStateManager,
    DEFAULT_PLACEHOLDER,
    RewriteAction,
    RewriteEngine,
    RewritePolicy,
    RewriteProxyAddon,
    block_pre_consent_policy,
    build_default_addon,
    monitor_everything_policy,
)


# ---------------------------------------------------------------------- #
# Mock flow (duck-typed to match the attributes the addon reads/writes)
# ---------------------------------------------------------------------- #


@dataclass
class MockRequest:
    content: bytes | None
    pretty_url: str = "https://example.net/collect"


@dataclass
class MockFlow:
    request: MockRequest
    killed: bool = False

    def kill(self) -> None:
        self.killed = True


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


@pytest.fixture
def generator() -> CanaryGenerator:
    return CanaryGenerator(secrets.token_bytes(32))


@pytest.fixture
def canary_value(generator: CanaryGenerator) -> str:
    return generator.generate_identity("budget-app", ConsentState.PRE_CONSENT).value


@pytest.fixture
def monitor_addon() -> RewriteProxyAddon:
    manager = ConsentStateManager()
    engine = RewriteEngine(
        policy=monitor_everything_policy(), consent_manager=manager
    )
    return RewriteProxyAddon(engine=engine)


# ---------------------------------------------------------------------- #
# MONITOR path
# ---------------------------------------------------------------------- #


def test_addon_monitors_payload_without_canary(
    monitor_addon: RewriteProxyAddon,
) -> None:
    flow = MockFlow(request=MockRequest(content=b"nothing interesting here"))
    monitor_addon.request(flow)

    assert not flow.killed
    assert flow.request.content == b"nothing interesting here"
    assert len(monitor_addon.events()) == 1
    assert monitor_addon.events()[0].action == RewriteAction.MONITOR.value
    assert monitor_addon.events()[0].canary_hits == 0


def test_addon_monitors_canary_payload_under_monitor_policy(
    monitor_addon: RewriteProxyAddon, canary_value: str
) -> None:
    body = f'{{"email":"{canary_value}"}}'.encode()
    flow = MockFlow(request=MockRequest(content=body))
    monitor_addon.request(flow)

    assert not flow.killed
    assert flow.request.content == body  # unchanged
    assert monitor_addon.events()[0].canary_hits == 1


def test_addon_skips_flow_with_no_body(
    monitor_addon: RewriteProxyAddon,
) -> None:
    flow = MockFlow(request=MockRequest(content=None))
    monitor_addon.request(flow)

    assert not flow.killed
    assert monitor_addon.events() == []


# ---------------------------------------------------------------------- #
# BLOCK path
# ---------------------------------------------------------------------- #


def test_addon_kills_flow_when_policy_blocks(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()  # starts in PRE_CONSENT
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    addon = RewriteProxyAddon(engine=engine)

    body = f'{{"email":"{canary_value}"}}'.encode()
    flow = MockFlow(request=MockRequest(content=body))
    addon.request(flow)

    assert flow.killed is True
    assert addon.events()[0].action == RewriteAction.BLOCK.value
    assert addon.events()[0].consent_state == ConsentState.PRE_CONSENT.value


def test_addon_does_not_kill_flow_after_consent_under_block_policy(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()
    manager.transition_to(ConsentState.ACCEPTED_LINKED)
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    addon = RewriteProxyAddon(engine=engine)

    body = f'{{"email":"{canary_value}"}}'.encode()
    flow = MockFlow(request=MockRequest(content=body))
    addon.request(flow)

    assert flow.killed is False
    assert addon.events()[0].action == RewriteAction.MONITOR.value


# ---------------------------------------------------------------------- #
# REWRITE_PLACEHOLDER path
# ---------------------------------------------------------------------- #


def test_addon_rewrites_body_with_placeholder(canary_value: str) -> None:
    manager = ConsentStateManager()
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.REWRITE_PLACEHOLDER}
    )
    engine = RewriteEngine(policy=policy, consent_manager=manager)
    addon = RewriteProxyAddon(engine=engine)

    original = f'{{"email":"{canary_value}"}}'.encode()
    flow = MockFlow(request=MockRequest(content=original))
    addon.request(flow)

    assert not flow.killed
    assert flow.request.content != original
    assert canary_value.encode("ascii") not in flow.request.content
    assert DEFAULT_PLACEHOLDER.encode("ascii") in flow.request.content
    assert addon.events()[0].action == RewriteAction.REWRITE_PLACEHOLDER.value


# ---------------------------------------------------------------------- #
# Event log
# ---------------------------------------------------------------------- #


def test_events_accumulate_across_requests(
    monitor_addon: RewriteProxyAddon,
) -> None:
    for i in range(3):
        flow = MockFlow(request=MockRequest(content=f"body-{i}".encode()))
        monitor_addon.request(flow)
    assert len(monitor_addon.events()) == 3


def test_clear_events_wipes_log(monitor_addon: RewriteProxyAddon) -> None:
    monitor_addon.request(MockFlow(request=MockRequest(content=b"something")))
    assert len(monitor_addon.events()) == 1
    monitor_addon.clear_events()
    assert monitor_addon.events() == []


def test_event_records_url_and_consent_state(
    monitor_addon: RewriteProxyAddon,
) -> None:
    flow = MockFlow(
        request=MockRequest(
            content=b"plain body",
            pretty_url="https://ads.example.net/collect",
        )
    )
    monitor_addon.request(flow)
    ev = monitor_addon.events()[0]
    assert isinstance(ev, AddonEvent)
    assert ev.url == "https://ads.example.net/collect"
    assert ev.consent_state == ConsentState.PRE_CONSENT.value


# ---------------------------------------------------------------------- #
# Live state updates
# ---------------------------------------------------------------------- #


def test_addon_reads_live_state_between_requests(canary_value: str) -> None:
    manager = ConsentStateManager()
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    addon = RewriteProxyAddon(engine=engine)

    body = f'{{"email":"{canary_value}"}}'.encode()

    first = MockFlow(request=MockRequest(content=body))
    addon.request(first)
    assert first.killed is True

    manager.transition_to(ConsentState.ACCEPTED_LINKED)
    second = MockFlow(request=MockRequest(content=body))
    addon.request(second)
    assert second.killed is False


# ---------------------------------------------------------------------- #
# Default addon factory
# ---------------------------------------------------------------------- #


def test_build_default_addon_returns_working_addon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REWRITE_PROXY_POLICY", raising=False)
    monkeypatch.delenv("REWRITE_PROXY_STATE", raising=False)

    addon = build_default_addon()
    assert isinstance(addon, RewriteProxyAddon)
    # Default state is PRE_CONSENT and default policy is monitor.
    flow = MockFlow(request=MockRequest(content=b"plain body"))
    addon.request(flow)
    assert addon.events()[0].consent_state == ConsentState.PRE_CONSENT.value
    assert addon.events()[0].action == RewriteAction.MONITOR.value


def test_build_default_addon_honors_policy_env(
    monkeypatch: pytest.MonkeyPatch, canary_value: str
) -> None:
    monkeypatch.setenv("REWRITE_PROXY_POLICY", "block_pre_consent")
    monkeypatch.setenv("REWRITE_PROXY_STATE", "PRE_CONSENT")

    addon = build_default_addon()
    body = f'{{"email":"{canary_value}"}}'.encode()
    flow = MockFlow(request=MockRequest(content=body))
    addon.request(flow)
    assert flow.killed is True


def test_build_default_addon_falls_back_on_unknown_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REWRITE_PROXY_STATE", "NOT_A_REAL_STATE")
    addon = build_default_addon()
    flow = MockFlow(request=MockRequest(content=b"anything"))
    addon.request(flow)
    assert addon.events()[0].consent_state == ConsentState.PRE_CONSENT.value
