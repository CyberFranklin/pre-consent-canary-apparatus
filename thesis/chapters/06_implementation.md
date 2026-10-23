# Chapter 6. Implementation

## 6.1 Chapter overview

This chapter walks through the apparatus I built to carry out the measurements described in Chapters 4 and 5. The design decisions, protocols, and research questions are all stated in the proposal. This chapter is about the code: how each component maps to the figure, where it lives in the repository, how I verified it works, and what remains before Phase 6 live-app validation.

I wrote the apparatus in Python 3.12 so I could keep the entire stack in one language, including the Rewrite Proxy's mitmproxy addon and the Capture Pipeline's analysis logic. Every component ships with pytest coverage, uses a shared set of enums and crypto helpers, and plugs into every other component through small, explicit protocols rather than global state. The repository is at `github.com/CyberFranklin/pre-consent-canary-apparatus` under a feature-branch workflow with conventional commit messages.

The chapter is organized around Figure 1 of the proposal. Section 6.2 covers the project scaffolding. Sections 6.3 through 6.8 cover each of the six apparatus components in the order they execute during a run. Section 6.9 describes the end-to-end apparatus demo that drives all six components from one command. Section 6.10 describes the testing strategy. Section 6.11 explains how a reader can reproduce every result in this chapter on their own machine.

## 6.2 Repository and tooling

The repository uses a `src/` layout so Python cannot accidentally import the project working directory. Each component lives in its own package under `src/`, with a matching test file under `tests/`. The structure is:

```
src/
  canary_generator/
  canary_registry/
  injection_layer/
  capture_pipeline/
  rewrite_proxy/
  synthetic_harness/
  common/
tests/
scripts/
thesis/
  chapters/
  figures/
notebooks/
```

I use `uv` as the package manager because it is faster than `pip` and reproducible across machines. The project is installed in editable mode (`uv pip install -e .[dev]`), so changes to the source code are picked up by both pytest and the demo script without a reinstall. Dependencies are pinned in `pyproject.toml` and include `sqlalchemy`, `cryptography`, `plaid-python`, `requests`, `python-dotenv`, `pyyaml`, and `mitmproxy`. The dev-only extras add `pytest`, `pytest-cov`, `ruff`, and `ipython`.

The HMAC secret and the aggregator credentials live in `.env`, which is gitignored. The repo includes a `.env.example` so a reader knows which variables are expected. The HMAC secret is 32 random bytes rendered as 64 hex characters, generated once with `python -c "import secrets; print(secrets.token_hex(32))"`.

## 6.3 Canary Generator

The Canary Generator is the implementation of the Cryptographic Canary Provenance Protocol from Section 5.3 of the proposal. It lives in `src/canary_generator/` and exposes a single class, `CanaryGenerator`, plus two enums and a frozen dataclass.

A canary is a short string that looks like normal user data (an email address or a merchant name) but carries a cryptographic tag embedded directly in it. The tag is a 16-character base64-urlsafe truncation of an HMAC-SHA256 output over a four-tuple: the app ID the canary was issued for, the consent state at issuance time, the UTC timestamp of issuance, and an 8-byte random nonce. HMAC-SHA256 is a FIPS-approved standard specified in RFC 2104 and FIPS 198-1. The protocol input tuple joins its four parts with the literal `|` character, which does not appear inside any of them, so the join is unambiguous.

The generator supports two canary classes. Identity canaries have the shape `app-<tag>@lab-canary.example.com`. The `example.com` domain is reserved by RFC 2606, so no third party can register it or receive mail at it. Transaction canaries have the shape `CRYPTOCANARY-<tag>-MERCHANT-<NNNN>` where the four-digit code is a random merchant-code suffix that keeps the string plausible to a casual human inspector.

Verification is the inverse operation. Given a candidate string, the stored provenance tuple, and the secret key, the generator extracts the tag, recomputes the expected tag, and uses `hmac.compare_digest` for a constant-time comparison. The constant-time comparison matters because a leaky verifier could let an attacker learn how many tag characters matched by timing the response.

One early bug worth noting: the first version of the transaction tag extractor used `str.split("-")` and expected exactly four segments. Base64-urlsafe tags can contain `-` characters, so roughly one in eight transaction canaries failed to verify silently. I replaced the splitter with a regex that peels the fixed `-MERCHANT-NNNN` suffix off the right and keeps whatever is between the prefix and that suffix as the tag. A 50-canary batch verification test for both canary classes was added to catch any regression.

Test coverage is in `tests/test_canary_generator.py`: 17 pytest cases covering constructor validation, both canary shapes, round-trip verification, rejection of tampered tags and incorrect provenance fields, cross-secret isolation, and the 50-canary batch regression tests.

## 6.4 Canary Registry

The Canary Registry stores every canary the generator produced, every app the apparatus is studying, and every verified sighting of a canary on the wire. It is defined in `src/canary_registry/` and backed by SQLAlchemy. The experimental runs use SQLite for portability; the schema is dialect-agnostic and will work against PostgreSQL if a future deployment needs it.

Three tables model the apparatus state. The `apps` table holds one row per app under study, with a human-chosen `name` and an optional Android `package_id`. The `canaries` table holds one row per canary issued, with the full provenance tuple plus the tag and the canary value. The `observations` table holds one row per verified sighting, with a foreign key to the canary and columns for the capture source, the destination context, and a short raw-byte snippet for later audit. A composite uniqueness constraint on (`canary_id`, `source`, `observed_at`) keeps duplicate sightings of the same event from double-counting.

The Registry's public API is the `Registry` class, which exposes `register_app`, `record_canary`, `lookup_canary`, `canaries_for_app`, `verify_and_record_observation`, and a few helper queries. The most important method is `verify_and_record_observation`. The capture pipeline calls it for every canary-shaped substring it finds in observed traffic. The method looks up the canary row, reconstructs the provenance tuple, re-runs the generator's verify path, and writes an observation only if the HMAC check passes. If the row has been tampered with in the database, verification fails and no observation is written. The capture pipeline cannot plant a false sighting even if its scanner is loose.

One implementation detail worth noting: SQLite's `DATETIME` columns do not preserve timezone information. The generator always issues UTC-aware timestamps, so the registry re-attaches `timezone.utc` to the stored timestamp before passing it to the verifier. Without this, the stored timestamp's ISO 8601 string would differ by the `+00:00` suffix and HMAC would fail.

Test coverage is in `tests/test_canary_registry.py`: 15 pytest cases covering schema initialization, app registration, canary recording, the verify-and-record happy path, rejection of unknown and tampered canaries, cross-secret isolation, and the duplicate-sighting idempotency check.

## 6.5 Injection Layer

The Injection Layer is the component that plants canaries into a data source the app under study will read. It is defined in `src/injection_layer/`. Different targets (Plaid Sandbox, Yodlee FastLink Test, the Phase 6 harness APK) share a common `InjectionTarget` protocol with just two methods: `inject_identity` and `inject_transaction`. Each returns an `InjectionReceipt` carrying the canary, the target's identifier for the planted canary, and a copy of the context dict the caller passed in.

The layer ships one concrete target today: `FixtureInjectionTarget`. It stores receipts in two in-memory lists and returns deterministic identifiers. The purpose is to let the full apparatus run end to end in unit tests and bench demos without any network dependency. The real Plaid and Yodlee targets are scheduled for follow-up PRs and will implement the same `InjectionTarget` protocol with no changes required to the Injector itself.

The `Injector` class binds a generator, a registry, and one target together. Its `inject_identity_canary` and `inject_transaction_canary` methods always run three steps in order: generate the canary, record it to the registry, hand it to the target. The order matters. If a target call fails after the registry row is written, the registry still has a row for a canary that was never delivered, which is easier to debug than a canary on the wire with no corresponding registry entry.

Test coverage is in `tests/test_injection_layer.py`: 12 pytest cases covering the fixture target's protocol conformance, the injector's error paths (unknown app, missing registry row), order of operations, context pass-through to receipts, and the end-to-end verify-record roundtrip through the registry.

## 6.6 Capture Pipeline

The Capture Pipeline is the component that scans outbound device traffic for canary values and asks the registry to verify every candidate. It lives in `src/capture_pipeline/`. The design keeps the scanning and the verification cleanly separate: the scanner only knows about canary string shapes, the registry handles cryptographic verification.

The `CanaryScanner` class uses two compiled regular expressions, one per canary class. Both patterns anchor on the fixed labels around the 16-character tag position (`app-...@lab-canary.example.com` for identity, `CRYPTOCANARY-...-MERCHANT-NNNN` for transaction). The scanner handles both `str` and `bytes` payloads, decoding bytes internally with `errors="replace"` to tolerate the binary noise that shows up in pcap payloads. False positives are tolerated at this layer because the registry's verify-and-record path drops any candidate that fails HMAC verification.

The `CapturePipeline` class accepts a stream of `CaptureEvent` objects (each with a `source`, a `context`, a `payload`, and an `observed_at` timestamp) and runs each one through the scanner, then through the registry's verify-and-record path. It returns a `PipelineReport` with five counters: events processed, candidates found, observations written, unknown canaries (candidates not in the registry at all), and verify rejections (candidates in the registry but failing HMAC). Keeping unknown and verify-rejected candidates in separate buckets makes it possible to audit false positives after a run.

Test coverage is in `tests/test_capture_pipeline.py`: 13 pytest cases covering the scanner across str and bytes payloads, the pipeline's accounting across all five outcomes, the verify-rejection bookkeeping, and the full apparatus roundtrip from Injector through Pipeline back to a registry observation.

## 6.7 Rewrite Proxy

The Rewrite Proxy is the implementation of the intent-aware consent-state-keyed rewrite logic from Section 5.4 of the proposal. It is defined in `src/rewrite_proxy/`. The core engine is pure Python and knows nothing about mitmproxy or any specific network stack. A separate adapter module wraps the engine for live use with mitmproxy.

The `ConsentStateManager` holds the current consent state and a full transition history. The engine reads it on every inspect call so that advancing state in one place (for example, when the Synthetic Harness simulates the user tapping the consent dialog) propagates everywhere else without manual rewiring. The transition log timestamps every change so I can later correlate observations against state changes in analysis.

The `RewriteAction` enum has three values. `MONITOR` lets a request through unchanged, which is the default for data-collection runs because any interference would contaminate the measurement. `REWRITE_PLACEHOLDER` replaces every canary substring in the payload with a non-canary placeholder, used in experiments that measure whether the app depends on receiving the exact identifier back. `BLOCK` drops the request entirely, used to answer RQ4 by measuring whether the app continues to function when the pre-consent exfiltration channel is closed.

The `RewritePolicy` class maps consent states to actions, with a safe default for any state not explicitly listed. The module ships two prebuilt policies: `monitor_everything_policy` (the baseline for RQ1 and RQ2) and `block_pre_consent_policy` (for RQ4).

The `RewriteEngine` composes the manager, the policy, and the scanner into one `inspect(payload)` call that returns a `RewriteDecision`. The decision carries the action, the current consent state, a short reason string, the list of canary hits, and (if the action is `REWRITE_PLACEHOLDER`) the rewritten payload.

The mitmproxy addon adapter (`src/rewrite_proxy/mitmproxy_addon.py`) implements mitmproxy's `request(flow)` hook, pulls the body out, calls the engine, and applies the decision back to the flow (`flow.kill()` for BLOCK, `flow.request.content = ...` for REWRITE_PLACEHOLDER). It also keeps an in-memory event log of every decision for post-run audit. A `build_default_addon` factory reads `REWRITE_PROXY_POLICY` and `REWRITE_PROXY_STATE` from the environment so the addon can be launched with `mitmproxy -s src/rewrite_proxy/mitmproxy_addon.py` without any code changes.

Test coverage is in `tests/test_rewrite_proxy.py` (17 cases on the engine and policy) and `tests/test_mitmproxy_addon.py` (12 cases on the adapter, using duck-typed mock flows that satisfy the same shape mitmproxy's real `HTTPFlow` does). The mock flows let the suite exercise MONITOR, BLOCK, and REWRITE_PLACEHOLDER paths plus live state transitions without starting a proxy.

## 6.8 Synthetic Harness

The Synthetic Harness is the Python stand-in for the consumer finance app under study. It lives in `src/synthetic_harness/`. On the Android side the harness will become a real APK that pulls bank data through the Plaid SDK, but for apparatus-level testing the Python version models only the piece that matters: what outbound requests the app would make given a set of planted canaries and the current consent state.

The `EndpointSpec` dataclass describes one outbound endpoint the harness app contacts: its name, its URL, the set of consent states it is active in, whether it sends identity data, whether it sends transaction data, and an optional `extra_payload` string. The `active_states` field models the per-endpoint behavior of a real app: a pre-consent exfiltration endpoint lists `{PRE_CONSENT, DECLINED}`, a legitimate post-consent endpoint lists `{ACCEPTED_LINKED}`.

The `SyntheticHarness` class takes an app name, a `ConsentStateManager`, and an `InjectionTarget`. Endpoints are registered on it. The `run_session()` method reads planted canaries from the target each time it is called, consults the current consent state, and emits one `CaptureEvent` per endpoint active in that state. The emitted payload embeds the appropriate canary values in a JSON-shaped string that models what a real app's outbound body would look like. Because the harness shares a `ConsentStateManager` with the Rewrite Proxy, advancing state in one place changes behavior in both.

Test coverage is in `tests/test_synthetic_harness.py`: 9 pytest cases covering endpoint registration, state-gated activation, identity-vs-transaction payload composition, multi-endpoint runs, and the full apparatus roundtrip (Injector to Harness to Pipeline to Registry observation).

## 6.9 End-to-end apparatus demo

The script `scripts/apparatus_demo.py` runs every component in sequence and prints a readable report at every step. One command executes the entire apparatus from a cold start:

```
python scripts/apparatus_demo.py
```

The script prints eight sections. Section A builds the generator, the registry (in-memory SQLite), the injector (fixture target), the pipeline, the consent state manager, the rewrite engine (monitor-everything policy), and the harness with two registered endpoints. Section B registers one app and plants two canaries. Section C confirms both canary rows exist. Section D runs the harness in PRE_CONSENT; only the ads-tracker endpoint fires. Section E runs the pipeline on that output and writes one observation. Section F shows the rewrite engine's MONITOR decision for the pre-consent event. Section G transitions state to ACCEPTED_LINKED and reruns the harness; both endpoints fire now. Section H lists the three verified observations the registry ends up with.

Nothing persists between runs. The script is safe to run as many times as needed and is the primary artifact I show at biweekly advisor meetings.

## 6.10 Testing strategy

Every apparatus component has a dedicated test file in `tests/`. The suite as of this writing has 96 pytest cases that run in under one second. Three design choices keep the suite fast and the components honest.

First, every test uses in-memory SQLite for the registry (`sqlite:///:memory:`) and the `FixtureInjectionTarget` for the injection target. No network, no file I/O, no persistence. Each test owns its own fresh database and target.

Second, cross-component tests exist for the end-to-end flow (Injector to Harness to Pipeline to Registry) but each component also has unit tests that cover its invariants in isolation. If a cross-component test fails, the unit tests tell me which component's contract was broken.

Third, every component tests both the happy path and the error path. Verify tests confirm that the registry rejects canaries with wrong app IDs, wrong consent states, wrong nonces, tampered tags, and completely garbage input. The pipeline accounting tests confirm that unknown canaries and verify-rejected canaries are counted in separate buckets.

The full suite is invoked with `pytest -v` from the project root. Test discovery is configured in `pyproject.toml` with `testpaths = ["tests"]` and `pythonpath = ["src"]` so running the tests picks up the editable install automatically.

## 6.11 Reproducibility

Any reader can reproduce every result in this chapter on a Mac or Linux machine with Python 3.12 and `uv` installed. The steps are:

```
git clone https://github.com/CyberFranklin/pre-consent-canary-apparatus.git
cd pre-consent-canary-apparatus
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install pip
uv pip install -e ".[dev]"
cp .env.example .env   # then set CANARY_HMAC_SECRET to a 64-hex-char value
pytest -v
python scripts/apparatus_demo.py
```

The pytest run completes in under one second and prints `96 passed`. The demo run completes in under one second and prints the eight-section walkthrough described in 6.9.

The repository uses conventional-commit messages (feat, fix, test, chore, docs) and a feature-branch workflow with pull requests merging into main. Every merged PR corresponds to one logical unit of work. A reader auditing the implementation can walk the commit history and see each component appear exactly where this chapter describes it. At the time of writing, ten pull requests have landed.
