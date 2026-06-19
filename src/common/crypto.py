"""HMAC-SHA256 helpers for the Cryptographic Canary Provenance Protocol.

These are the only crypto primitives the generator and verifier need. Keeping
them in src/common/ so the registry and the rewrite proxy can reuse them
without pulling in the whole canary_generator package.
"""

from __future__ import annotations

import base64
import hashlib
import hmac


# Number of base64 characters from the HMAC digest that go into the canary
# string itself. 16 chars of urlsafe base64 carries about 96 bits of entropy,
# enough to make collisions essentially impossible across the experiment scale
# I expect (a few thousand canaries per run, a few thousand runs total).
DEFAULT_TAG_LENGTH = 16

# Separator joins the provenance tuple before hashing. The "|" character does
# not appear inside any of the tuple values (app_id, consent state enum,
# isoformat timestamp, hex nonce), so this is unambiguous.
TUPLE_SEPARATOR = "|"


def compute_hmac_tag(
    secret: bytes,
    *parts: str,
    length: int = DEFAULT_TAG_LENGTH,
) -> str:
    """Compute a base64-truncated HMAC-SHA256 tag over the given parts.

    The protocol joins each part with "|" and runs HMAC-SHA256 with the secret
    key. The full digest is 32 bytes. I base64-encode it with the URL-safe
    alphabet (no padding) so the tag is safe to drop inside an email local
    part or a transaction-merchant string without quoting issues. Then I trim
    to ``length`` characters.

    Verification uses the same function to recompute the expected tag, so any
    drift here automatically propagates to both sides.
    """
    message = TUPLE_SEPARATOR.join(parts).encode("utf-8")
    digest = hmac.new(secret, message, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return encoded[:length]


def verify_hmac_tag(
    secret: bytes,
    tag: str,
    *parts: str,
    length: int = DEFAULT_TAG_LENGTH,
) -> bool:
    """Constant-time check that ``tag`` matches the HMAC for ``parts``.

    Returns True only if the recomputed tag equals the provided tag. Uses
    hmac.compare_digest under the hood so timing differences do not leak
    information about how many leading characters matched. This matters if
    a future attacker probes verification by submitting many forged tags.
    """
    expected = compute_hmac_tag(secret, *parts, length=length)
    return hmac.compare_digest(expected, tag)
