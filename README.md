# Pre-Consent Canary Apparatus

> Cryptographic canary protocol and intent-aware proxy for measuring pre-consent data exfiltration in consumer finance mobile applications.

Master's Thesis
Software Engineering
Central Connecticut State University

**Author:** Davonne Franklin
**Advisor:** Dr. Ramyapandian Vijayakanthan

## Overview

This repo holds the apparatus for my Master's thesis on pre-consent data leakage in consumer finance mobile apps. The two main pieces are an HMAC-SHA256 canary provenance protocol (Section 5.3 of the proposal) and a consent-state-keyed rewrite proxy (Section 5.4). The apparatus runs synthetic experiments against the Plaid Sandbox and Yodlee FastLink Test environments, and a Phase 6 validation phase against live commercial Android apps from the Google Play Store.

## Apparatus components

Six components make up the apparatus, mirroring Figure 1 of the proposal. All six are implemented in Python with pytest coverage.

| Component          | Location                       | What it does                                                                 |
|--------------------|--------------------------------|------------------------------------------------------------------------------|
| Canary Generator   | `src/canary_generator/`        | Produces identity and transaction canaries with HMAC-SHA256 provenance tags  |
| Canary Registry    | `src/canary_registry/`         | SQLAlchemy-backed store for apps, canaries, and verified observations        |
| Injection Layer    | `src/injection_layer/`         | Protocol + fixture target that plants canaries into a data source            |
| Capture Pipeline   | `src/capture_pipeline/`        | Scans outbound traffic for canary values and records verified sightings      |
| Rewrite Proxy      | `src/rewrite_proxy/`           | Intent-aware engine that acts on outbound traffic based on consent state     |
| Synthetic Harness  | `src/synthetic_harness/`       | Python stand-in for the consumer finance app under study                     |

Real-world adapters (Plaid Sandbox client, Yodlee FastLink Test client, mitmproxy addon, pcap reader, Android APK) plug into these abstractions in follow-up work.

## Setup

Requires Python 3.12 and `uv`.

```
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install pip
uv pip install -e ".[dev]"
```

Copy `.env.example` to `.env` and fill in Plaid Sandbox, Yodlee FastLink Test, and the HMAC secret values. The HMAC secret should be 32 random bytes rendered as 64 hex characters (from `python -c "import secrets; print(secrets.token_hex(32))"`).

## Running the tests

```
pytest -v
```

The full suite is in-memory and finishes in under a second.

## Running the apparatus demo

```
python scripts/apparatus_demo.py
```

Walks through every built component in sequence: builds a fresh registry, plants canaries through the Injector, runs a Synthetic Harness session that produces outbound capture events, scans those events through the Pipeline, and prints the observations the Registry ends up with. No network, nothing persists.

## Where the data comes from

Every string in the apparatus is produced from one of four sources, all of which can be audited in the source tree:

1. Constants defined in the methodology (`app-`, `@lab-canary.example.com`, `CRYPTOCANARY-`, `-MERCHANT-`, the four `ConsentState` enum values).
2. Cryptographic randomness from the OS (`secrets.token_bytes` and `secrets.token_hex`, which read from `/dev/urandom`).
3. The system clock (`datetime.now(timezone.utc)`).
4. Deterministic HMAC-SHA256 output over the above (RFC 2104, FIPS 198-1).

No external service, no bank API, and no synthetic data generator sits anywhere in the pipeline. The Plaid Sandbox and Yodlee FastLink Test adapters come in follow-up PRs and will plant canaries into real sandbox accounts without changing the apparatus abstractions.

## Repository layout

```
src/                       apparatus component packages
  canary_generator/
  canary_registry/
  injection_layer/
  capture_pipeline/
  rewrite_proxy/
  synthetic_harness/
  common/                  shared crypto helpers
tests/                     pytest suite, one file per component
scripts/                   runnable scripts (apparatus_demo.py, etc.)
notebooks/                 analysis notebooks
docs/                      project documentation (not the thesis itself)
thesis/                    thesis chapters and figures
data/                      experimental artifacts (gitignored)
results/                   analysis outputs (gitignored)
```

## License

All rights reserved during thesis development. The apparatus will be released under a permissive open-source license after the defense.
