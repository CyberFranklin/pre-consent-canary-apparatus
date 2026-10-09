"""Tests for the Canary Registry.

Covers the three things the registry has to get right:

  1. Schema shape. Apps, canaries, observations with their foreign keys and
     uniqueness constraints.
  2. CRUD paths. Register app, record canary, lookup, list by app.
  3. Verify-and-record. The only path the capture pipeline uses to log a
     sighting. Must accept valid canaries, reject tampered ones, reject
     unknown ones, and reject anything that fails HMAC verification.

Every test uses an in-memory SQLite database so the suite runs fast and leaves
no files behind. The ``registry`` fixture wires a fresh generator and registry
with a shared HMAC secret per test.
"""

from __future__ import annotations

import secrets

import pytest

from canary_generator import CanaryGenerator, ConsentState
from canary_registry import Registry, RegistryError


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
    return reg


# ---------------------------------------------------------------------- #
# Schema lifecycle
# ---------------------------------------------------------------------- #


def test_init_schema_is_idempotent(registry: Registry) -> None:
    # Calling twice should not raise. SQLAlchemy's create_all is a no-op if the
    # tables already exist, so this guards against regressions where we switch
    # to a stricter DDL path.
    registry.init_schema()
    registry.init_schema()


# ---------------------------------------------------------------------- #
# Apps
# ---------------------------------------------------------------------- #


def test_register_app_round_trips(registry: Registry) -> None:
    app = registry.register_app("budget-app-001", package_id="com.example.budget")
    assert app.id is not None
    assert app.name == "budget-app-001"
    assert app.package_id == "com.example.budget"

    fetched = registry.get_app("budget-app-001")
    assert fetched is not None
    assert fetched.id == app.id


def test_register_app_duplicate_name_raises(registry: Registry) -> None:
    registry.register_app("budget-app-001")
    with pytest.raises(RegistryError):
        registry.register_app("budget-app-001")


def test_list_apps_returns_in_insertion_order(registry: Registry) -> None:
    registry.register_app("a-app")
    registry.register_app("b-app")
    registry.register_app("c-app")
    names = [a.name for a in registry.list_apps()]
    assert names == ["a-app", "b-app", "c-app"]


# ---------------------------------------------------------------------- #
# Canary recording
# ---------------------------------------------------------------------- #


def test_record_canary_persists_full_provenance(
    registry: Registry, generator: CanaryGenerator
) -> None:
    registry.register_app("budget-app")
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    row = registry.record_canary(canary, app_name="budget-app")

    assert row.id is not None
    assert row.value == canary.value
    assert row.tag == canary.tag
    assert row.nonce == canary.nonce
    assert row.consent_state == ConsentState.PRE_CONSENT.value
    assert row.canary_class == canary.canary_class.value


def test_record_canary_unknown_app_raises(
    registry: Registry, generator: CanaryGenerator
) -> None:
    canary = generator.generate_identity("ghost-app", ConsentState.PRE_CONSENT)
    with pytest.raises(RegistryError):
        registry.record_canary(canary, app_name="ghost-app")


def test_record_canary_duplicate_value_raises(
    registry: Registry, generator: CanaryGenerator
) -> None:
    registry.register_app("budget-app")
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    registry.record_canary(canary, app_name="budget-app")
    with pytest.raises(RegistryError):
        registry.record_canary(canary, app_name="budget-app")


def test_lookup_canary_returns_none_for_unknown_value(registry: Registry) -> None:
    assert registry.lookup_canary("not-a-real-canary@lab-canary.example.com") is None


def test_canaries_for_app_filters_correctly(
    registry: Registry, generator: CanaryGenerator
) -> None:
    registry.register_app("app-a")
    registry.register_app("app-b")

    c_a1 = generator.generate_identity("app-a", ConsentState.PRE_CONSENT)
    c_a2 = generator.generate_transaction("app-a", ConsentState.DECLINED)
    c_b1 = generator.generate_identity("app-b", ConsentState.ACCEPTED_LINKED)

    registry.record_canary(c_a1, app_name="app-a")
    registry.record_canary(c_a2, app_name="app-a")
    registry.record_canary(c_b1, app_name="app-b")

    a_vals = {c.value for c in registry.canaries_for_app("app-a")}
    b_vals = {c.value for c in registry.canaries_for_app("app-b")}

    assert a_vals == {c_a1.value, c_a2.value}
    assert b_vals == {c_b1.value}


# ---------------------------------------------------------------------- #
# verify_and_record_observation: happy path
# ---------------------------------------------------------------------- #


def test_verify_and_record_writes_observation_for_valid_canary(
    registry: Registry, generator: CanaryGenerator
) -> None:
    registry.register_app("budget-app")
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    registry.record_canary(canary, app_name="budget-app")

    obs = registry.verify_and_record_observation(
        canary_value=canary.value,
        source="session-01.pcap",
        context="POST https://tracker.example.net/collect",
        raw_snippet='{"email":"app-...@lab-canary.example.com"}',
    )
    assert obs is not None
    assert obs.id is not None
    assert obs.source == "session-01.pcap"

    hits = registry.observations_for_canary(canary.value)
    assert len(hits) == 1
    assert hits[0].id == obs.id


def test_verify_and_record_populates_observations_for_app(
    registry: Registry, generator: CanaryGenerator
) -> None:
    registry.register_app("budget-app")
    c1 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    c2 = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    registry.record_canary(c1, app_name="budget-app")
    registry.record_canary(c2, app_name="budget-app")

    registry.verify_and_record_observation(c1.value, source="s1.pcap")
    registry.verify_and_record_observation(c2.value, source="s2.pcap")

    hits = registry.observations_for_app("budget-app")
    assert {h.source for h in hits} == {"s1.pcap", "s2.pcap"}


# ---------------------------------------------------------------------- #
# verify_and_record_observation: rejection paths
# ---------------------------------------------------------------------- #


def test_verify_and_record_rejects_unknown_canary(registry: Registry) -> None:
    # Value never registered. Should return None and write nothing.
    result = registry.verify_and_record_observation(
        canary_value="app-aaaaaaaaaaaaaaaa@lab-canary.example.com",
        source="session-01.pcap",
    )
    assert result is None


def test_verify_and_record_rejects_tampered_registry_row(
    registry: Registry, generator: CanaryGenerator
) -> None:
    """If someone edits a canary row in the database after it was issued, the
    HMAC verify step will fail and the observation will not be recorded.

    This proves verify_and_record_observation is not just doing a SELECT. It
    actually re-runs the HMAC against the stored provenance tuple.
    """
    registry.register_app("budget-app")
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    registry.record_canary(canary, app_name="budget-app")

    # Flip the stored nonce to simulate tampering of the registry row.
    from sqlalchemy import update
    from canary_registry.models import CanaryRecord

    with registry.engine.begin() as conn:
        conn.execute(
            update(CanaryRecord)
            .where(CanaryRecord.value == canary.value)
            .values(nonce="ffffffffffffffff")
        )

    result = registry.verify_and_record_observation(
        canary_value=canary.value,
        source="session-01.pcap",
    )
    assert result is None
    assert registry.observations_for_canary(canary.value) == []


def test_verify_and_record_is_idempotent_on_duplicate_sightings(
    registry: Registry, generator: CanaryGenerator
) -> None:
    """Two identical sightings (same canary, same source, same timestamp)
    should not create two observation rows."""
    from datetime import datetime, timezone

    registry.register_app("budget-app")
    canary = generator.generate_identity("budget-app", ConsentState.PRE_CONSENT)
    registry.record_canary(canary, app_name="budget-app")

    fixed_time = datetime.now(timezone.utc)

    first = registry.verify_and_record_observation(
        canary_value=canary.value,
        source="session-01.pcap",
        observed_at=fixed_time,
    )
    second = registry.verify_and_record_observation(
        canary_value=canary.value,
        source="session-01.pcap",
        observed_at=fixed_time,
    )
    assert first is not None
    assert second is not None
    assert first.id == second.id
    assert len(registry.observations_for_canary(canary.value)) == 1


# ---------------------------------------------------------------------- #
# Cross-registry isolation
# ---------------------------------------------------------------------- #


def test_canary_from_one_secret_does_not_record_under_another_registry() -> None:
    """A canary issued by one HMAC secret should never record as an observation
    under a registry holding a different secret. Mirrors the generator-side
    cross-secret isolation test."""
    sec_a = secrets.token_bytes(32)
    sec_b = secrets.token_bytes(32)

    gen_a = CanaryGenerator(sec_a)
    reg_b = Registry(sec_b, db_url="sqlite:///:memory:")
    reg_b.init_schema()
    reg_b.register_app("budget-app")

    canary = gen_a.generate_identity("budget-app", ConsentState.PRE_CONSENT)

    # Pretend an operator imported the canary row into reg_b. The row verifies
    # against sec_a but not sec_b, so the observation path refuses to log.
    from canary_registry.models import App, CanaryRecord

    with reg_b.engine.begin() as conn:
        from sqlalchemy import select as sa_select

        app_row = conn.execute(sa_select(App).where(App.name == "budget-app")).first()
        assert app_row is not None
        conn.execute(
            CanaryRecord.__table__.insert().values(
                value=canary.value,
                tag=canary.tag,
                app_id=app_row.id,
                consent_state=canary.consent_state.value,
                canary_class=canary.canary_class.value,
                nonce=canary.nonce,
                issued_at=canary.issued_at,
            )
        )

    result = reg_b.verify_and_record_observation(canary.value, source="s.pcap")
    assert result is None
