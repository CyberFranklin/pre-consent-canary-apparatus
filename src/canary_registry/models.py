"""SQLAlchemy schema for the Canary Registry.

Three tables, matching the apparatus diagram in Section 5.1 of the proposal
(Figure 1, Canary Registry component):

  apps          one row per app under study (synthetic harness or Phase 6 live app)
  canaries      one row per canary issued by the generator
  observations  one row per time the capture pipeline sees a canary on the wire

The schema is deliberately small. Everything the verifier needs to rebuild the
HMAC input lives on the canaries row (app_id, consent_state, nonce, issued_at),
so observations only need to point at the canary and record where/when it was
seen. If I later need richer context (full request headers, body bytes), I will
add a separate table rather than widen this one.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    """Timezone-aware UTC default for created_at / observed_at columns.

    SQLite does not store timezones, but keeping the Python-side value tz-aware
    means every datetime coming out of the ORM is unambiguous. The isoformat
    string the HMAC uses also stays stable this way.
    """
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Shared declarative base for every registry table."""


class App(Base):
    """An app under study.

    For synthetic experiments this is my harness, keyed by a short name I pick.
    For Phase 6 live-app validation the ``package_id`` holds the Android package
    name pulled from the APK manifest so I can tie observations back to a real
    Play Store listing.
    """

    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    package_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    notes: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    canaries: Mapped[list["CanaryRecord"]] = relationship(
        back_populates="app", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"App(id={self.id}, name={self.name!r})"


class CanaryRecord(Base):
    """One canary the generator produced.

    Columns mirror the ``Canary`` dataclass in canary_generator.types. I store
    the value as unique so a double-record of the same canary string is a hard
    schema error instead of a silent bug. The nonce is kept so the verifier can
    reconstruct the HMAC input without rerunning the generator.
    """

    __tablename__ = "canaries"

    id: Mapped[int] = mapped_column(primary_key=True)
    value: Mapped[str] = mapped_column(String(256), unique=True, index=True)
    tag: Mapped[str] = mapped_column(String(32))
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id"), index=True)
    consent_state: Mapped[str] = mapped_column(String(32), index=True)
    canary_class: Mapped[str] = mapped_column(String(32))
    nonce: Mapped[str] = mapped_column(String(32))
    issued_at: Mapped[datetime] = mapped_column(DateTime)

    app: Mapped[App] = relationship(back_populates="canaries")
    observations: Mapped[list["Observation"]] = relationship(
        back_populates="canary", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return (
            f"CanaryRecord(id={self.id}, value={self.value!r}, "
            f"consent_state={self.consent_state!r})"
        )


class Observation(Base):
    """One instance of the capture pipeline seeing a canary on the wire.

    ``source`` is where the sighting came from, usually the pcap filename or
    the mitmproxy session id. ``context`` is the destination the canary was
    heading to, usually a host plus path. ``raw_snippet`` keeps a short slice
    of the surrounding bytes so I can audit false positives later.
    """

    __tablename__ = "observations"
    __table_args__ = (
        UniqueConstraint(
            "canary_id", "source", "observed_at",
            name="uq_observation_source_time",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    canary_id: Mapped[int] = mapped_column(ForeignKey("canaries.id"), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    source: Mapped[str] = mapped_column(String(256))
    context: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    raw_snippet: Mapped[str | None] = mapped_column(String(2048), nullable=True)

    canary: Mapped[CanaryRecord] = relationship(back_populates="observations")

    def __repr__(self) -> str:
        return (
            f"Observation(id={self.id}, canary_id={self.canary_id}, "
            f"source={self.source!r})"
        )
