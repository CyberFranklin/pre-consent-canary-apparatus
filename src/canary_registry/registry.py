"""Canary Registry.

A thin wrapper over SQLAlchemy that gives the rest of the apparatus three jobs
it needs the registry to do:

  1. Remember which apps I am studying.
  2. Record every canary the generator produced, with full provenance.
  3. Record every time the capture pipeline sees one of those canaries on the
     wire, verifying provenance at write time so I never log a false sighting.

The registry owns the HMAC secret the same way the generator does. That lets
``verify_and_record_observation`` recompute the tag from stored provenance and
confirm it against the observed canary string before writing an observation
row. Any failure returns None and writes nothing.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from canary_generator import Canary, CanaryGenerator, ConsentState

from .models import App, Base, CanaryRecord, Observation


DEFAULT_SQLITE_URL = "sqlite:///data/canary_registry.sqlite"


class RegistryError(RuntimeError):
    """Raised for registry-level problems that are not database errors."""


class Registry:
    """Facade around the three registry tables.

    Construct with a SQLAlchemy URL and the same HMAC secret the generator is
    using. Call ``init_schema`` once to create tables (idempotent). Everything
    else is a short method that opens a session, does one thing, commits, and
    closes.
    """

    def __init__(self, hmac_secret: bytes, db_url: str = DEFAULT_SQLITE_URL) -> None:
        self._engine: Engine = create_engine(db_url, future=True)
        self._Session = sessionmaker(bind=self._engine, expire_on_commit=False)
        # Reuse the same generator the apparatus uses so the verifier logic
        # cannot drift. If the protocol changes, both sides change at once.
        self._generator = CanaryGenerator(hmac_secret)

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    def init_schema(self) -> None:
        """Create every table that does not already exist."""
        Base.metadata.create_all(self._engine)

    def drop_schema(self) -> None:
        """Drop every table. Only used by tests."""
        Base.metadata.drop_all(self._engine)

    # ------------------------------------------------------------------ #
    # Apps
    # ------------------------------------------------------------------ #

    def register_app(
        self,
        name: str,
        package_id: str | None = None,
        notes: str | None = None,
    ) -> App:
        """Create a new app row. Fails if the name already exists."""
        with self._Session() as s:
            app = App(name=name, package_id=package_id, notes=notes)
            s.add(app)
            try:
                s.commit()
            except IntegrityError as exc:
                s.rollback()
                raise RegistryError(f"App with name {name!r} already exists.") from exc
            s.refresh(app)
            return app

    def get_app(self, name: str) -> App | None:
        with self._Session() as s:
            return s.scalar(select(App).where(App.name == name))

    def list_apps(self) -> list[App]:
        with self._Session() as s:
            return list(s.scalars(select(App).order_by(App.id)))

    # ------------------------------------------------------------------ #
    # Canaries
    # ------------------------------------------------------------------ #

    def record_canary(self, canary: Canary, app_name: str) -> CanaryRecord:
        """Store a canary issued by the generator.

        The ``app_name`` must already be registered via ``register_app``. I
        chose the name as the public key rather than exposing numeric ids on
        the API, since names are what the rest of my code already uses.
        """
        with self._Session() as s:
            app = s.scalar(select(App).where(App.name == app_name))
            if app is None:
                raise RegistryError(f"Unknown app name {app_name!r}. Register it first.")

            record = CanaryRecord(
                value=canary.value,
                tag=canary.tag,
                app_id=app.id,
                consent_state=canary.consent_state.value,
                canary_class=canary.canary_class.value,
                nonce=canary.nonce,
                issued_at=canary.issued_at,
            )
            s.add(record)
            try:
                s.commit()
            except IntegrityError as exc:
                s.rollback()
                raise RegistryError(
                    f"Canary value {canary.value!r} is already recorded."
                ) from exc
            s.refresh(record)
            return record

    def lookup_canary(self, value: str) -> CanaryRecord | None:
        """Fetch a canary row by its on-wire value, or None if unknown."""
        with self._Session() as s:
            return s.scalar(select(CanaryRecord).where(CanaryRecord.value == value))

    def canaries_for_app(self, app_name: str) -> list[CanaryRecord]:
        with self._Session() as s:
            app = s.scalar(select(App).where(App.name == app_name))
            if app is None:
                return []
            return list(
                s.scalars(
                    select(CanaryRecord)
                    .where(CanaryRecord.app_id == app.id)
                    .order_by(CanaryRecord.issued_at)
                )
            )

    # ------------------------------------------------------------------ #
    # Observations
    # ------------------------------------------------------------------ #

    def verify_and_record_observation(
        self,
        canary_value: str,
        source: str,
        context: str | None = None,
        raw_snippet: str | None = None,
        observed_at: datetime | None = None,
    ) -> Observation | None:
        """Record a sighting after confirming the HMAC tag.

        Looks the canary up by value, rebuilds the provenance tuple from the
        stored row, and runs the generator's own verify. If verification fails,
        or the canary is not in the registry at all, nothing is written and the
        method returns None. If it passes, the Observation row is inserted and
        returned.

        This is the only path the capture pipeline should take to log a hit. It
        guarantees the registry never records a false positive just because
        some string happened to look canary-shaped.
        """
        with self._Session() as s:
            record = s.scalar(
                select(CanaryRecord).where(CanaryRecord.value == canary_value)
            )
            if record is None:
                return None

            consent_state = ConsentState(record.consent_state)
            # SQLite drops the tzinfo on DateTime round-trips. The generator
            # always issues UTC, so re-attach it before passing to verify or
            # the isoformat string won't match what the HMAC was built over.
            issued_at = record.issued_at
            if issued_at.tzinfo is None:
                issued_at = issued_at.replace(tzinfo=timezone.utc)
            ok = self._generator.verify(
                canary_value=record.value,
                app_id=self._app_name_for(s, record.app_id),
                consent_state=consent_state,
                issued_at=issued_at,
                nonce=record.nonce,
            )
            if not ok:
                return None

            obs = Observation(
                canary_id=record.id,
                source=source,
                context=context,
                raw_snippet=raw_snippet,
            )
            if observed_at is not None:
                obs.observed_at = observed_at
            s.add(obs)
            try:
                s.commit()
            except IntegrityError:
                # Same (canary, source, observed_at) was already recorded.
                # Treat it as a dup and return the existing row rather than
                # erroring out.
                s.rollback()
                return s.scalar(
                    select(Observation).where(
                        Observation.canary_id == record.id,
                        Observation.source == source,
                        Observation.observed_at == obs.observed_at,
                    )
                )
            s.refresh(obs)
            return obs

    def observations_for_canary(self, canary_value: str) -> list[Observation]:
        with self._Session() as s:
            record = s.scalar(
                select(CanaryRecord).where(CanaryRecord.value == canary_value)
            )
            if record is None:
                return []
            return list(
                s.scalars(
                    select(Observation)
                    .where(Observation.canary_id == record.id)
                    .order_by(Observation.observed_at)
                )
            )

    def observations_for_app(self, app_name: str) -> list[Observation]:
        with self._Session() as s:
            app = s.scalar(select(App).where(App.name == app_name))
            if app is None:
                return []
            canary_ids = list(
                s.scalars(
                    select(CanaryRecord.id).where(CanaryRecord.app_id == app.id)
                )
            )
            if not canary_ids:
                return []
            return list(
                s.scalars(
                    select(Observation)
                    .where(Observation.canary_id.in_(canary_ids))
                    .order_by(Observation.observed_at)
                )
            )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _app_name_for(session: Session, app_id: int) -> str:
        """Lookup app name for the verifier call. Kept internal to the Registry."""
        app = session.get(App, app_id)
        if app is None:
            raise RegistryError(f"Dangling canary row: app_id {app_id} not found.")
        return app.name

    @property
    def engine(self) -> Engine:
        """Expose the engine for ad-hoc inspection in notebooks and scripts."""
        return self._engine

    def bulk_canaries(self, values: Iterable[str]) -> list[CanaryRecord]:
        """Look up a batch of canary values at once. Returns only the hits."""
        values = list(values)
        if not values:
            return []
        with self._Session() as s:
            return list(
                s.scalars(select(CanaryRecord).where(CanaryRecord.value.in_(values)))
            )
