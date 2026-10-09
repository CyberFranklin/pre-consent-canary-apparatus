"""Injection Layer package.

Public surface for the rest of the apparatus. Real-aggregator targets (Plaid
Sandbox, Yodlee FastLink Test) land in follow-up modules alongside the
fixture target already here.
"""

from .fixture_target import FixtureInjectionTarget
from .injector import Injector
from .types import InjectionReceipt, InjectionTarget

__all__ = [
    "FixtureInjectionTarget",
    "Injector",
    "InjectionReceipt",
    "InjectionTarget",
]
