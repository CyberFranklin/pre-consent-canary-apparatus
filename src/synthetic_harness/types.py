"""Types shared by the Synthetic Harness.

Section 5.1 of the proposal (Figure 1, test targets lane) names the Synthetic
Harness as the controlled fake consumer finance app I drive against the
apparatus before Phase 6 live-app runs. On the Android side the harness is a
real APK that pulls bank data through the Plaid SDK. In this repo the harness
is a Python stand-in that produces the same shape of outbound traffic that a
real app would, so unit tests and bench demos can exercise the full pipeline
without an emulator.

An EndpointSpec is one outbound endpoint the harness app calls. The spec
captures three things that matter for the thesis measurements: which URL the
request goes to, which consent states the endpoint is active in, and which
canary classes (identity, transactions) ride in the body.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import FrozenSet

from canary_generator import ConsentState


@dataclass(frozen=True)
class EndpointSpec:
    """One outbound endpoint the harness app contacts.

    ``active_states`` lets me model endpoints that only fire in certain states.
    A pre-consent exfiltration endpoint lists {PRE_CONSENT, DECLINED}; a
    legitimate post-consent endpoint lists {ACCEPTED_LINKED}. Together the
    specs describe the entire outbound surface of the simulated app.
    """

    name: str
    url: str
    active_states: FrozenSet[ConsentState]
    sends_identity: bool = False
    sends_transactions: bool = False
    extra_payload: str = ""  # anything the harness should always include

    def active_in(self, state: ConsentState) -> bool:
        return state in self.active_states
