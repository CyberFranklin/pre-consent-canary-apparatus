"""Types shared by the Capture Pipeline.

Section 5.1 of the proposal (Figure 1, online lane) names the Capture Pipeline
as the component built on PCAPdroid, FriTap, and mitmproxy that records every
outbound request from the device under study. Downstream analysis then scans
those captures for canary values.

In code those captures all look the same: a chunk of text or bytes with some
provenance metadata attached (which capture file it came from, which host and
URL it was going to, when it was seen). ``CaptureEvent`` is that shape. The
pipeline consumes a stream of them and does not care whether they came from a
pcap, an mitmproxy flow dump, or a unit test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class CaptureEvent:
    """One observed outbound chunk from the device under study.

    ``source`` identifies the capture file or session the chunk came from.
    ``context`` describes where the chunk was going (host + path, usually).
    ``payload`` is the raw bytes or decoded text to scan. Keeping both bytes
    and str acceptable means the pipeline works equally well with PCAPdroid
    hex dumps and mitmproxy flow bodies.
    """

    source: str
    context: str
    payload: str | bytes
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class ScanResult:
    """Output of running the scanner over one event."""

    event: CaptureEvent
    candidates: list[str]


@dataclass(frozen=True)
class PipelineReport:
    """Summary of a pipeline run.

    ``observations_written`` is the only count that corresponds to confirmed
    leaks. The rejection counts are kept so I can audit false positives and
    tune the scanner regex if a production app ever emits enough lookalike
    strings to drown out real sightings.
    """

    events_processed: int = 0
    candidates_found: int = 0
    observations_written: int = 0
    unknown_canaries: int = 0  # candidate not in registry at all
    verify_rejections: int = 0  # in registry but HMAC verify failed
