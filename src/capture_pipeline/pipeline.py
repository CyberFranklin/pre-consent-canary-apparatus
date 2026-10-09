"""CapturePipeline.

The pipeline takes a stream of CaptureEvents (from pcap replays, mitmproxy
flow dumps, or test fixtures) and does three things for each one:

  1. Scan the payload for canary-shaped substrings.
  2. For each candidate, call the registry's verify_and_record_observation.
     That path re-runs HMAC verification against stored provenance, so a
     candidate that is not actually a legitimate canary is quietly dropped.
  3. Count every outcome in the PipelineReport so the whole run can be
     summarized afterwards.

The scanner is swappable mostly so future work can plug in different detector
strategies (NDPI hints, entropy filters) without rewriting the pipeline.
"""

from __future__ import annotations

from typing import Iterable

from canary_registry import Observation, Registry

from .scanner import CanaryScanner
from .types import CaptureEvent, PipelineReport, ScanResult


class CapturePipeline:
    """Wire a scanner, a registry, and an event stream together."""

    def __init__(
        self,
        registry: Registry,
        scanner: CanaryScanner | None = None,
    ) -> None:
        self._registry = registry
        self._scanner = scanner or CanaryScanner()

    def scan_event(self, event: CaptureEvent) -> ScanResult:
        """Run the scanner once and return the raw candidates. No side effects."""
        candidates = self._scanner.scan(event.payload)
        return ScanResult(event=event, candidates=candidates)

    def process_event(self, event: CaptureEvent) -> list[Observation]:
        """Scan one event and record every candidate that verifies.

        Returns the list of observations that were actually written. Unknown
        canaries and verify failures are counted at the aggregate level (via
        process_events) rather than returned here, since the caller usually
        only cares about the hits.
        """
        result = self.scan_event(event)
        observations: list[Observation] = []
        for value in result.candidates:
            obs = self._registry.verify_and_record_observation(
                canary_value=value,
                source=event.source,
                context=event.context,
                observed_at=event.observed_at,
            )
            if obs is not None:
                observations.append(obs)
        return observations

    def process_events(self, events: Iterable[CaptureEvent]) -> PipelineReport:
        """Process a stream of events and return an aggregated report."""
        events_processed = 0
        candidates_found = 0
        observations_written = 0
        unknown_canaries = 0
        verify_rejections = 0

        for event in events:
            events_processed += 1
            result = self.scan_event(event)
            for value in result.candidates:
                candidates_found += 1
                known = self._registry.lookup_canary(value)
                if known is None:
                    unknown_canaries += 1
                    continue
                obs = self._registry.verify_and_record_observation(
                    canary_value=value,
                    source=event.source,
                    context=event.context,
                    observed_at=event.observed_at,
                )
                if obs is None:
                    verify_rejections += 1
                else:
                    observations_written += 1

        return PipelineReport(
            events_processed=events_processed,
            candidates_found=candidates_found,
            observations_written=observations_written,
            unknown_canaries=unknown_canaries,
            verify_rejections=verify_rejections,
        )
