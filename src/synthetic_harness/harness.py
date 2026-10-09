"""SyntheticHarness.

Python stand-in for the Android synthetic app described in Section 5.1 of the
proposal. The real harness is an APK that uses the Plaid SDK; this one models
only the piece the apparatus cares about, which is what outbound requests the
app would make given a set of planted canaries and the current consent state.

The harness reads canaries from whatever InjectionTarget the Injector planted
them in (fixture target during tests, Plaid Sandbox target in integration
runs) and emits a stream of CaptureEvents that look exactly like what the
capture pipeline would see on a real device. That lets the whole apparatus
(generator to registry to injector to harness to pipeline to observation) run end
to end against the fixture target with zero network dependencies.
"""

from __future__ import annotations

from injection_layer import InjectionTarget

from capture_pipeline import CaptureEvent

from rewrite_proxy import ConsentStateManager

from .types import EndpointSpec


class SyntheticHarness:
    """One harness per simulated app.

    Register the endpoints the app would call, then invoke ``run_session`` to
    produce the CaptureEvents the current consent state would trigger. The
    consent manager is shared with the Rewrite Proxy, so advancing state in
    one place advances it everywhere.
    """

    def __init__(
        self,
        app_name: str,
        consent_manager: ConsentStateManager,
        target: InjectionTarget,
    ) -> None:
        self._app_name = app_name
        self._manager = consent_manager
        self._target = target
        self._endpoints: list[EndpointSpec] = []

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    def register_endpoint(self, endpoint: EndpointSpec) -> None:
        """Add one endpoint to the harness's outbound surface."""
        self._endpoints.append(endpoint)

    def endpoints(self) -> list[EndpointSpec]:
        return list(self._endpoints)

    @property
    def app_name(self) -> str:
        return self._app_name

    # ------------------------------------------------------------------ #
    # Session execution
    # ------------------------------------------------------------------ #

    def run_session(self) -> list[CaptureEvent]:
        """Produce the CaptureEvents a run of this app would generate.

        Reads identity and transaction canaries from the injection target each
        time this is called, so canaries planted after a previous session are
        picked up. Returns one CaptureEvent per endpoint that is active in the
        current consent state.
        """
        state = self._manager.current_state

        # Hitting the target each call keeps the harness honest if the Injector
        # plants new canaries between sessions.
        identity_values = [
            r.canary.value
            for r in self._iter_target_identity_receipts()
        ]
        transaction_values = [
            r.canary.value
            for r in self._iter_target_transaction_receipts()
        ]

        events: list[CaptureEvent] = []
        for ep in self._endpoints:
            if not ep.active_in(state):
                continue
            payload = self._build_payload(ep, identity_values, transaction_values)
            events.append(
                CaptureEvent(
                    source=f"synthetic:{self._app_name}:{ep.name}",
                    context=ep.url,
                    payload=payload,
                )
            )
        return events

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    def _iter_target_identity_receipts(self):
        """Pull identity receipts off the target if the target supports it.

        Only the fixture target currently has ``list_identities`` on its public
        surface. Real aggregator targets will add equivalents when they land.
        If a target does not expose a reader, the harness treats it as having
        no planted identity canaries, which still exercises the endpoint logic.
        """
        lister = getattr(self._target, "list_identities", None)
        if callable(lister):
            return lister()
        return []

    def _iter_target_transaction_receipts(self):
        lister = getattr(self._target, "list_transactions", None)
        if callable(lister):
            return lister()
        return []

    @staticmethod
    def _build_payload(
        endpoint: EndpointSpec,
        identity_values: list[str],
        transaction_values: list[str],
    ) -> str:
        """Compose the JSON-shaped body an app would ship for one endpoint."""
        parts: list[str] = []
        if endpoint.sends_identity:
            for value in identity_values:
                parts.append(f'"email":"{value}"')
        if endpoint.sends_transactions:
            for value in transaction_values:
                parts.append(f'"merchant":"{value}"')
        if endpoint.extra_payload:
            parts.append(endpoint.extra_payload)
        return "{" + ",".join(parts) + "}"
