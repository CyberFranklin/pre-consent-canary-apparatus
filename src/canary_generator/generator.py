"""Canary Generator.

Produces HMAC-tagged identity and transaction canaries for the Cryptographic
Canary Provenance Protocol described in Section 5.3 of the thesis proposal.

The protocol embeds an HMAC-SHA256 tag directly into each canary string.
That means a downstream observer (the capture pipeline scanning network
traffic, or a future investigator reading a leaked email log) can extract
the tag and verify provenance using only the registry's secret key. No
external lookup, no separate signature file, no dependency on the canary
showing up in the registry's hot set. The tag travels with the canary.

The HMAC input is the provenance tuple (app_id, consent_state, issued_at
isoformat, nonce). The secret key is loaded from .env and lives only in
the developer's working environment. Anyone with the key can verify a
canary, but only someone with the key can forge one.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone

from common.crypto import compute_hmac_tag, verify_hmac_tag

from .types import Canary, CanaryClass, ConsentState


# Domain used inside identity canary email addresses. The "lab-canary"
# subdomain is intentionally a label that makes the canary obvious if I
# ever spot one in a real inbox by accident. Using example.com per RFC 2606
# guarantees nobody can register and intercept these.
IDENTITY_DOMAIN = "lab-canary.example.com"

# Minimum acceptable HMAC secret length. The thesis design uses 32 random
# bytes (.env carries 64 hex chars from secrets.token_hex(32)). Anything
# shorter than 32 bytes weakens the protocol below SHA-256's design
# strength, so I reject those at construction time.
MIN_SECRET_BYTES = 32

# Expected tag length. Matches common.crypto.DEFAULT_TAG_LENGTH. Kept as a
# local constant so the extractor can validate without a cross-module import.
DEFAULT_TAG_LENGTH = 16

# Suffix that terminates a transaction canary: "-MERCHANT-" followed by a
# four-digit code at end of string. Pulled out as a module-level compiled
# pattern so _extract_tag is cheap on the hot path.
TRANSACTION_SUFFIX_PATTERN = re.compile(r"-MERCHANT-\d{4}$")


class CanaryGenerator:
    """Generate HMAC-tagged canaries for either identity or transaction use.

    Construct once per registry secret. The instance has no other state.
    Each call to ``generate_identity`` or ``generate_transaction`` produces
    a fresh canary with a new nonce and a fresh timestamp, so repeated calls
    with the same arguments still yield distinct strings.
    """

    def __init__(self, hmac_secret: bytes) -> None:
        if not hmac_secret:
            raise ValueError("HMAC secret cannot be empty.")
        if len(hmac_secret) < MIN_SECRET_BYTES:
            raise ValueError(
                f"HMAC secret must be at least {MIN_SECRET_BYTES} bytes; got "
                f"{len(hmac_secret)}."
            )
        self._secret = hmac_secret

    def generate_identity(self, app_id: str, consent_state: ConsentState) -> Canary:
        """Generate an identity canary.

        Output value shape: ``app-<tag>@lab-canary.example.com``.

        The local part (the bit before the @) carries the HMAC tag. The
        domain is fixed so the capture pipeline can grep for it cheaply
        when scanning network traffic.
        """
        return self._generate(app_id, consent_state, CanaryClass.IDENTITY)

    def generate_transaction(self, app_id: str, consent_state: ConsentState) -> Canary:
        """Generate a transaction canary.

        Output value shape: ``CRYPTOCANARY-<tag>-MERCHANT-<NNNN>``.

        Plaid Sandbox and Yodlee FastLink Test let me write fake transaction
        payee strings, so I plant these as the merchant name on synthetic
        transactions. The trailing four-digit number makes it look like a
        merchant code, which keeps the string plausible if a human ever
        inspects the sandbox account.
        """
        return self._generate(app_id, consent_state, CanaryClass.TRANSACTION)

    def verify(
        self,
        canary_value: str,
        app_id: str,
        consent_state: ConsentState,
        issued_at: datetime,
        nonce: str,
    ) -> bool:
        """Verify a canary string against its claimed provenance.

        The capture pipeline calls this when it spots a candidate canary in
        observed traffic. The registry hands over the metadata that should
        have produced this canary, and ``verify`` confirms the embedded tag
        matches what the protocol would produce for that input. If the value
        is not a well-formed canary, or if any provenance field is wrong, or
        if the value has been tampered with, the function returns False.
        """
        tag = self._extract_tag(canary_value)
        if tag is None:
            return False
        parts = self._provenance_parts(app_id, consent_state, issued_at, nonce)
        return verify_hmac_tag(self._secret, tag, *parts)

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    def _generate(
        self,
        app_id: str,
        consent_state: ConsentState,
        canary_class: CanaryClass,
    ) -> Canary:
        issued_at = datetime.now(timezone.utc)
        nonce = secrets.token_hex(8)
        parts = self._provenance_parts(app_id, consent_state, issued_at, nonce)
        tag = compute_hmac_tag(self._secret, *parts)

        if canary_class is CanaryClass.IDENTITY:
            value = f"app-{tag}@{IDENTITY_DOMAIN}"
        else:
            merchant_suffix = secrets.randbelow(10_000)
            value = f"CRYPTOCANARY-{tag}-MERCHANT-{merchant_suffix:04d}"

        return Canary(
            value=value,
            tag=tag,
            app_id=app_id,
            consent_state=consent_state,
            canary_class=canary_class,
            issued_at=issued_at,
            nonce=nonce,
        )

    @staticmethod
    def _provenance_parts(
        app_id: str,
        consent_state: ConsentState,
        issued_at: datetime,
        nonce: str,
    ) -> tuple[str, str, str, str]:
        """Build the HMAC input tuple in a single canonical place.

        Both ``_generate`` and ``verify`` go through this helper. If the
        protocol ever changes (extra field, different timestamp format),
        editing it here updates both sides at once.
        """
        return (app_id, consent_state.value, issued_at.isoformat(), nonce)

    @staticmethod
    def _extract_tag(canary_value: str) -> str | None:
        """Pull the HMAC tag out of either canary shape.

        Returns None for any input that does not match the identity or
        transaction format. The caller treats None as a verification
        failure, which means malformed strings cannot accidentally pass.
        """
        if canary_value.startswith("app-") and "@" in canary_value:
            local_part = canary_value.split("@", 1)[0]
            return local_part[len("app-"):] or None

        if canary_value.startswith("CRYPTOCANARY-"):
            # Format: CRYPTOCANARY-<16-char-tag>-MERCHANT-<4-digit-code>
            # The tag is 16 base64url chars, alphabet [A-Za-z0-9_-], so it can
            # legitimately contain "-". A naive split("-") breaks apart tags
            # with dashes in them. Peel the fixed suffix off from the right
            # with a regex instead, then take the chunk between prefix and
            # suffix as the tag.
            suffix = TRANSACTION_SUFFIX_PATTERN.search(canary_value)
            if suffix:
                tag = canary_value[len("CRYPTOCANARY-"):suffix.start()]
                return tag if len(tag) == DEFAULT_TAG_LENGTH else None

        return None
