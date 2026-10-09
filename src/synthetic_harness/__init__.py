"""Synthetic Harness package.

Public surface used by tests, bench demos, and the eventual Android-side
driver script that pulls canaries into the real APK.
"""

from .harness import SyntheticHarness
from .types import EndpointSpec

__all__ = [
    "SyntheticHarness",
    "EndpointSpec",
]
