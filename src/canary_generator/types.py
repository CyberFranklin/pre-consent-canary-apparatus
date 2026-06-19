"""Types and enums for the canary generator.

The proposal pins down four consent states and two canary classes. Capturing
those as enums here means downstream code (registry schema, proxy rules,
analysis notebooks) cannot accidentally drift into ad-hoc string values.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class ConsentState(str, Enum):
    """Four consent states tracked by the apparatus.

    Section 5.4 of the proposal defines these. The rewrite proxy keys its
    behavior on the current state, the registry records the state at every
    canary injection, and analysis splits results by state.
    """

    PRE_CONSENT = "PRE_CONSENT"
    DECLINED = "DECLINED"
    ACCEPTED_NO_LINK = "ACCEPTED_NO_LINK"
    ACCEPTED_LINKED = "ACCEPTED_LINKED"


class CanaryClass(str, Enum):
    """Two classes of canary the protocol supports.

    Identity canaries get planted as user-identifier fields (email, first
    name, last name). Transaction canaries get planted as merchant payee
    strings inside Plaid Sandbox or Yodlee FastLink Test fake accounts.
    Both classes carry the same HMAC tag structure but use different string
    shapes so they look like the kind of data they replace.
    """

    IDENTITY = "identity"
    TRANSACTION = "transaction"


@dataclass(frozen=True)
class Canary:
    """A generated canary with its full provenance metadata.

    The ``value`` field is the string that actually ends up on the wire (an
    email or a merchant name). The other fields are what get logged into the
    Canary Registry so the verifier can rebuild the HMAC input later. The
    dataclass is frozen because once a canary is issued it should never
    mutate. Any change becomes a new canary record.
    """

    value: str
    tag: str
    app_id: str
    consent_state: ConsentState
    canary_class: CanaryClass
    issued_at: datetime
    nonce: str
