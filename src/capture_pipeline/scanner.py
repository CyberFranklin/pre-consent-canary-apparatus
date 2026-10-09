"""Canary scanner.

Given a chunk of text or bytes, pull out every string that matches either
canary shape the generator produces. The scanner is only responsible for shape
matching. Verifying the HMAC provenance is the registry's job, so the scanner
is allowed to be loose: it is fine to flag a lookalike that fails verify later.
Being tight here instead would risk missing real canaries if the on-wire bytes
pick up any weird quoting.
"""

from __future__ import annotations

import re


# The canary generator emits a 16-char base64-urlsafe tag, which uses the
# alphabet [A-Za-z0-9_-]. Both patterns anchor on the fixed labels around the
# tag so the scanner cannot drift onto random strings that happen to look like
# the tag alphabet.
IDENTITY_PATTERN = re.compile(
    rb"app-[A-Za-z0-9_\-]{16}@lab-canary\.example\.com"
)
TRANSACTION_PATTERN = re.compile(
    rb"CRYPTOCANARY-[A-Za-z0-9_\-]{16}-MERCHANT-\d{4}"
)


class CanaryScanner:
    """Shape-only scanner. Verification happens downstream in the registry."""

    def scan(self, payload: str | bytes) -> list[str]:
        """Return every canary-shaped substring found in ``payload``.

        Decodes str inputs to utf-8 bytes internally so the regex only ever
        runs against bytes. That avoids surprises if payloads sometimes arrive
        as bytes (pcap) and sometimes as str (mitmproxy decoded text).
        """
        if isinstance(payload, str):
            data = payload.encode("utf-8", errors="replace")
        else:
            data = payload

        hits = []
        for match in IDENTITY_PATTERN.findall(data):
            hits.append(match.decode("ascii"))
        for match in TRANSACTION_PATTERN.findall(data):
            hits.append(match.decode("ascii"))
        return hits
