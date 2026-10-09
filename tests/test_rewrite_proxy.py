"""Tests for the Intent-Aware Rewrite Proxy.

Three concerns:

  1. ConsentStateManager tracks state and transitions correctly.
  2. RewritePolicy returns the right action per state, with a safe default.
  3. RewriteEngine composes the manager, policy, and scanner into a decision
     for one outbound payload. Covers MONITOR, REWRITE_PLACEHOLDER, and BLOCK
     outcomes against both canary-bearing and canary-free payloads.

Section 5.4 of the proposal defines the consent state model and the proxy
behavior these tests pin down.
"""

from __future__ import annotations

import secrets

import pytest

from canary_generator import CanaryGenerator, ConsentState
from rewrite_proxy import (
    ConsentStateManager,
    DEFAULT_PLACEHOLDER,
    RewriteAction,
    RewriteEngine,
    RewritePolicy,
    block_pre_consent_policy,
    monitor_everything_policy,
)


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


@pytest.fixture
def generator() -> CanaryGenerator:
    return CanaryGenerator(secrets.token_bytes(32))


@pytest.fixture
def canary_value(generator: CanaryGenerator) -> str:
    return generator.generate_identity("budget-app", ConsentState.PRE_CONSENT).value


# ---------------------------------------------------------------------- #
# ConsentStateManager
# ---------------------------------------------------------------------- #


def test_manager_starts_in_pre_consent_by_default() -> None:
    m = ConsentStateManager()
    assert m.current_state == ConsentState.PRE_CONSENT
    assert m.history() == []


def test_manager_accepts_initial_state() -> None:
    m = ConsentStateManager(initial_state=ConsentState.ACCEPTED_LINKED)
    assert m.current_state == ConsentState.ACCEPTED_LINKED


def test_manager_records_transitions_in_order() -> None:
    m = ConsentStateManager()
    m.transition_to(ConsentState.DECLINED, note="user tapped decline")
    m.transition_to(ConsentState.PRE_CONSENT, note="user reopened flow")
    m.transition_to(ConsentState.ACCEPTED_NO_LINK)
    m.transition_to(ConsentState.ACCEPTED_LINKED, note="plaid linked")

    history = m.history()
    assert len(history) == 4
    assert [t.to_state for t in history] == [
        ConsentState.DECLINED,
        ConsentState.PRE_CONSENT,
        ConsentState.ACCEPTED_NO_LINK,
        ConsentState.ACCEPTED_LINKED,
    ]
    assert history[0].note == "user tapped decline"
    assert m.current_state == ConsentState.ACCEPTED_LINKED


def test_manager_allows_self_transition_and_records_it() -> None:
    m = ConsentStateManager(initial_state=ConsentState.DECLINED)
    m.transition_to(ConsentState.DECLINED, note="confirmed decline a second time")
    assert len(m.history()) == 1
    assert m.history()[0].from_state == ConsentState.DECLINED
    assert m.history()[0].to_state == ConsentState.DECLINED


def test_manager_snapshot_is_serializable() -> None:
    m = ConsentStateManager()
    m.transition_to(ConsentState.ACCEPTED_LINKED, note="full consent")
    snap = m.snapshot()
    assert snap["current_state"] == "ACCEPTED_LINKED"
    assert len(snap["transitions"]) == 1
    assert snap["transitions"][0]["to"] == "ACCEPTED_LINKED"
    assert snap["transitions"][0]["note"] == "full consent"


# ---------------------------------------------------------------------- #
# RewritePolicy
# ---------------------------------------------------------------------- #


def test_policy_returns_rule_for_known_state() -> None:
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.BLOCK},
        default=RewriteAction.MONITOR,
    )
    assert policy.action_for(ConsentState.PRE_CONSENT) == RewriteAction.BLOCK


def test_policy_falls_back_to_default_for_unlisted_state() -> None:
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.BLOCK},
        default=RewriteAction.MONITOR,
    )
    assert policy.action_for(ConsentState.ACCEPTED_LINKED) == RewriteAction.MONITOR


def test_monitor_everything_policy_matches_proposal_baseline() -> None:
    policy = monitor_everything_policy()
    for state in ConsentState:
        assert policy.action_for(state) == RewriteAction.MONITOR


def test_block_pre_consent_policy_blocks_pre_and_declined_only() -> None:
    policy = block_pre_consent_policy()
    assert policy.action_for(ConsentState.PRE_CONSENT) == RewriteAction.BLOCK
    assert policy.action_for(ConsentState.DECLINED) == RewriteAction.BLOCK
    assert policy.action_for(ConsentState.ACCEPTED_NO_LINK) == RewriteAction.MONITOR
    assert policy.action_for(ConsentState.ACCEPTED_LINKED) == RewriteAction.MONITOR


# ---------------------------------------------------------------------- #
# RewriteEngine: no-canary fast path
# ---------------------------------------------------------------------- #


def test_engine_passes_through_payload_with_no_canary() -> None:
    manager = ConsentStateManager()
    engine = RewriteEngine(policy=monitor_everything_policy(), consent_manager=manager)
    decision = engine.inspect("plain json payload, no canary here")
    assert decision.action == RewriteAction.MONITOR
    assert decision.canary_hits == ()
    assert decision.consent_state == ConsentState.PRE_CONSENT
    assert decision.rewritten_payload is None


# ---------------------------------------------------------------------- #
# RewriteEngine: MONITOR
# ---------------------------------------------------------------------- #


def test_engine_monitors_canary_payload_under_monitor_policy(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()
    engine = RewriteEngine(policy=monitor_everything_policy(), consent_manager=manager)
    decision = engine.inspect(f'{{"email":"{canary_value}"}}')
    assert decision.action == RewriteAction.MONITOR
    assert decision.canary_hits == (canary_value,)
    assert decision.rewritten_payload is None


# ---------------------------------------------------------------------- #
# RewriteEngine: BLOCK
# ---------------------------------------------------------------------- #


def test_engine_blocks_pre_consent_canary_payload(canary_value: str) -> None:
    manager = ConsentStateManager()
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    decision = engine.inspect(f'{{"email":"{canary_value}"}}')
    assert decision.action == RewriteAction.BLOCK
    assert decision.consent_state == ConsentState.PRE_CONSENT
    assert decision.rewritten_payload is None


def test_engine_lets_canary_through_after_consent_under_block_policy(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    manager.transition_to(ConsentState.ACCEPTED_LINKED)
    decision = engine.inspect(f'{{"email":"{canary_value}"}}')
    assert decision.action == RewriteAction.MONITOR


# ---------------------------------------------------------------------- #
# RewriteEngine: REWRITE_PLACEHOLDER
# ---------------------------------------------------------------------- #


def test_engine_rewrites_canary_with_placeholder_in_str_payload(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.REWRITE_PLACEHOLDER}
    )
    engine = RewriteEngine(policy=policy, consent_manager=manager)
    body = f'{{"email":"{canary_value}"}}'

    decision = engine.inspect(body)
    assert decision.action == RewriteAction.REWRITE_PLACEHOLDER
    assert isinstance(decision.rewritten_payload, str)
    assert canary_value not in decision.rewritten_payload
    assert DEFAULT_PLACEHOLDER in decision.rewritten_payload
    assert decision.canary_hits == (canary_value,)


def test_engine_rewrites_canary_with_placeholder_in_bytes_payload(
    canary_value: str,
) -> None:
    manager = ConsentStateManager()
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.REWRITE_PLACEHOLDER}
    )
    engine = RewriteEngine(policy=policy, consent_manager=manager)
    body = f'POST /collect\r\n\r\n{{"email":"{canary_value}"}}'.encode()

    decision = engine.inspect(body)
    assert decision.action == RewriteAction.REWRITE_PLACEHOLDER
    assert isinstance(decision.rewritten_payload, bytes)
    assert canary_value.encode("ascii") not in decision.rewritten_payload
    assert DEFAULT_PLACEHOLDER.encode("ascii") in decision.rewritten_payload


def test_engine_rewrites_multiple_canaries_in_one_payload(
    generator: CanaryGenerator,
) -> None:
    c1 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT).value
    c2 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT).value

    manager = ConsentStateManager()
    policy = RewritePolicy(
        rules={ConsentState.PRE_CONSENT: RewriteAction.REWRITE_PLACEHOLDER}
    )
    engine = RewriteEngine(policy=policy, consent_manager=manager)
    body = f"a={c1} b={c2}"

    decision = engine.inspect(body)
    assert decision.action == RewriteAction.REWRITE_PLACEHOLDER
    assert c1 not in decision.rewritten_payload
    assert c2 not in decision.rewritten_payload
    assert decision.rewritten_payload.count(DEFAULT_PLACEHOLDER) == 2


# ---------------------------------------------------------------------- #
# Engine respects live state changes
# ---------------------------------------------------------------------- #


def test_engine_reads_live_state_from_manager(canary_value: str) -> None:
    """Changing the manager's state between inspect calls flips the engine's
    behavior without having to rebuild the engine. This is how experiments
    advance through consent states while the proxy runs."""
    manager = ConsentStateManager()
    engine = RewriteEngine(
        policy=block_pre_consent_policy(), consent_manager=manager
    )
    body = f'{{"email":"{canary_value}"}}'

    first = engine.inspect(body)
    assert first.action == RewriteAction.BLOCK

    manager.transition_to(ConsentState.ACCEPTED_LINKED)
    second = engine.inspect(body)
    assert second.action == RewriteAction.MONITOR
