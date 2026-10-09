"""Tests for the Canary Generator.

These verify the HMAC-SHA256 provenance protocol (Section 5.3 of the
proposal) behaves the way the methodology claims. Valid canaries verify,
tampered canaries do not, two different secrets do not cross-validate, and
each call yields a distinct value.

If the committee asks at defense how I know the protocol works, this file is
the literal answer. Every test maps to one of the protocol's claims.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

import pytest

from canary_generator import CanaryGenerator, CanaryClass, ConsentState


# ---------------------------------------------------------------------- #
# Fixtures
# ---------------------------------------------------------------------- #


@pytest.fixture
def hmac_secret() -> bytes:
    """A fresh 32-byte HMAC secret per test, matching production setup."""
    return secrets.token_bytes(32)


@pytest.fixture
def gen(hmac_secret: bytes) -> CanaryGenerator:
    return CanaryGenerator(hmac_secret)


# ---------------------------------------------------------------------- #
# Constructor input validation
# ---------------------------------------------------------------------- #


def test_constructor_rejects_empty_secret() -> None:
    with pytest.raises(ValueError):
        CanaryGenerator(b"")


def test_constructor_rejects_short_secret() -> None:
    # 31 bytes, one short of the SHA-256 design strength.
    with pytest.raises(ValueError):
        CanaryGenerator(secrets.token_bytes(31))


def test_constructor_accepts_exactly_32_byte_secret() -> None:
    # Boundary case. Should not raise.
    CanaryGenerator(secrets.token_bytes(32))


# ---------------------------------------------------------------------- #
# Identity canary shape and metadata
# ---------------------------------------------------------------------- #


def test_identity_canary_has_expected_email_shape(gen: CanaryGenerator) -> None:
    canary = gen.generate_identity("budget-app-001", ConsentState.PRE_CONSENT)
    assert canary.value.startswith("app-")
    assert canary.value.endswith("@lab-canary.example.com")
    assert canary.canary_class == CanaryClass.IDENTITY


def test_identity_canary_records_correct_metadata(gen: CanaryGenerator) -> None:
    canary = gen.generate_identity("budget-app-001", ConsentState.DECLINED)
    assert canary.app_id == "budget-app-001"
    assert canary.consent_state == ConsentState.DECLINED
    assert canary.canary_class == CanaryClass.IDENTITY
    assert canary.tag  # non-empty
    assert canary.nonce  # non-empty
    assert canary.issued_at.tzinfo is timezone.utc


# ---------------------------------------------------------------------- #
# Transaction canary shape and metadata
# ---------------------------------------------------------------------- #


def test_transaction_canary_has_expected_merchant_shape(gen: CanaryGenerator) -> None:
    canary = gen.generate_transaction("expense-app-007", ConsentState.ACCEPTED_LINKED)
    assert canary.value.startswith("CRYPTOCANARY-")
    assert "-MERCHANT-" in canary.value
    assert canary.canary_class == CanaryClass.TRANSACTION
    # Trailing four-digit merchant code keeps the string plausible.
    merchant_code = canary.value.rsplit("-", 1)[-1]
    assert merchant_code.isdigit()
    assert len(merchant_code) == 4


# ---------------------------------------------------------------------- #
# Verification: happy path
# ---------------------------------------------------------------------- #


def test_identity_canary_verifies_with_correct_provenance(
    gen: CanaryGenerator,
) -> None:
    canary = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert gen.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


def test_transaction_canary_verifies_with_correct_provenance(
    gen: CanaryGenerator,
) -> None:
    canary = gen.generate_transaction("expense-app", ConsentState.ACCEPTED_LINKED)
    assert gen.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


# ---------------------------------------------------------------------- #
# Verification: rejection cases
# ---------------------------------------------------------------------- #


def test_verify_rejects_wrong_app_id(gen: CanaryGenerator) -> None:
    canary = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert not gen.verify(
        canary.value,
        app_id="different-app",
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


def test_verify_rejects_wrong_consent_state(gen: CanaryGenerator) -> None:
    canary = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert not gen.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=ConsentState.ACCEPTED_LINKED,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


def test_verify_rejects_wrong_nonce(gen: CanaryGenerator) -> None:
    canary = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert not gen.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce="ffffffffffffffff",  # different nonce
    )


def test_verify_rejects_tampered_tag(gen: CanaryGenerator) -> None:
    """Flipping a character inside the tag should break verification."""
    canary = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    # Identity shape is app-<tag>@..., so position 4 is the first tag char.
    original = canary.value[4]
    replacement = "Z" if original != "Z" else "Y"
    tampered = canary.value[:4] + replacement + canary.value[5:]
    assert tampered != canary.value
    assert not gen.verify(
        tampered,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


def test_verify_rejects_garbage_input(gen: CanaryGenerator) -> None:
    bad_inputs = ["", "garbage", "app-@lab-canary.example.com", "CRYPTOCANARY-"]
    now = datetime.now(timezone.utc)
    for bad in bad_inputs:
        assert not gen.verify(
            bad,
            app_id="budget-app",
            consent_state=ConsentState.PRE_CONSENT,
            issued_at=now,
            nonce="0000000000000000",
        ), f"Verifier should reject malformed input: {bad!r}"


# ---------------------------------------------------------------------- #
# Cross-generator isolation
# ---------------------------------------------------------------------- #


def test_canary_from_one_secret_does_not_verify_under_another() -> None:
    """If somebody steals a canary value but not the registry secret, they
    cannot fake a valid verification under a different secret."""
    sec_a = secrets.token_bytes(32)
    sec_b = secrets.token_bytes(32)
    gen_a = CanaryGenerator(sec_a)
    gen_b = CanaryGenerator(sec_b)

    canary = gen_a.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert not gen_b.verify(
        canary.value,
        app_id=canary.app_id,
        consent_state=canary.consent_state,
        issued_at=canary.issued_at,
        nonce=canary.nonce,
    )


# ---------------------------------------------------------------------- #
# Uniqueness
# ---------------------------------------------------------------------- #


def test_repeated_calls_produce_distinct_canaries(gen: CanaryGenerator) -> None:
    """Same inputs, different output. The nonce guarantees this."""
    c1 = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    c2 = gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    assert c1.value != c2.value
    assert c1.nonce != c2.nonce
    assert c1.tag != c2.tag


# ---------------------------------------------------------------------- #
# Regression: transaction tag containing dashes must still verify
# ---------------------------------------------------------------------- #


def test_many_transaction_canaries_all_verify(gen: CanaryGenerator) -> None:
    """Base64url tags can contain '-' and '_'. Generating a batch and verifying
    every one guards against the earlier bug where _extract_tag split on '-'
    and silently failed when the tag itself contained a dash.
    """
    batch = [
        gen.generate_transaction("budget-app", ConsentState.ACCEPTED_LINKED)
        for _ in range(50)
    ]
    for canary in batch:
        assert gen.verify(
            canary.value,
            app_id=canary.app_id,
            consent_state=canary.consent_state,
            issued_at=canary.issued_at,
            nonce=canary.nonce,
        ), f"Transaction canary failed to verify: {canary.value}"


def test_many_identity_canaries_all_verify(gen: CanaryGenerator) -> None:
    """Same guard for identity canaries, which can also carry dashes in the tag."""
    batch = [
        gen.generate_identity("budget-app", ConsentState.PRE_CONSENT)
        for _ in range(50)
    ]
    for canary in batch:
        assert gen.verify(
            canary.value,
            app_id=canary.app_id,
            consent_state=canary.consent_state,
            issued_at=canary.issued_at,
            nonce=canary.nonce,
        ), f"Identity canary failed to verify: {canary.value}"
