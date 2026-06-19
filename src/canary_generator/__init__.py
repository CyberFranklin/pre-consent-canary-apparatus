"""Canary Generator public API.

Import surface for downstream packages. Anything not exported here is
considered internal and may change without warning.
"""

from .generator import CanaryGenerator
from .types import Canary, CanaryClass, ConsentState

__all__ = [
    "CanaryGenerator",
    "Canary",
    "CanaryClass",
    "ConsentState",
]
