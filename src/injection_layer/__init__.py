"""Injection Layer package.

Public surface for the rest of the apparatus. Real-aggregator targets (Plaid
Sandbox, Yodlee FastLink Test) land in follow-up modules alongside the
fixture target already here.
"""

from .fixture_target import FixtureInjectionTarget
from .injector import Injector
from .plaid_target import (
    DEFAULT_INSTITUTION as PLAID_DEFAULT_INSTITUTION,
    DEFAULT_PRODUCTS as PLAID_DEFAULT_PRODUCTS,
    PlaidSandboxConfig,
    PlaidSandboxTarget,
)
from .types import InjectionReceipt, InjectionTarget

__all__ = [
    "FixtureInjectionTarget",
    "Injector",
    "InjectionReceipt",
    "InjectionTarget",
    "PLAID_DEFAULT_INSTITUTION",
    "PLAID_DEFAULT_PRODUCTS",
    "PlaidSandboxConfig",
    "PlaidSandboxTarget",
]
