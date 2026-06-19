Thought process
Thought process
Here's a clean version that follows standard README practices but reads in your voice. No em-dashes, first person where natural, no AI-flavor phrases.

Paste this into README.md (remove the backslashes when pasting — same as before):

# Pre-Consent Canary Apparatus

> Cryptographic canary protocol and intent-aware proxy for measuring pre-consent data exfiltration in consumer finance mobile applications.

Master's Thesis 
Software Engineering 
Central Connecticut State University.

**Author:** Davonne Franklin
**Advisor:** Dr. Ramyapandian Vijayakanthan

## Overview

The repo has the apparatus for my Master's thesis on pre-consent data leakage in consumer finance mobile apps. The two main pieces are an HMAC-SHA256 canary provenance protocol and a consent-state-keyed mitmproxy rewrite addon. I run synthetic experiments in Plaid Sandbox and Yodlee FastLink Test, and a validation phase against live commercial Android apps from the Play Store.
For the full plain-language walkthrough, see docs/PROJECT_OVERVIEW.docx.

## Setup

Requires Python 3.12 and uv. Create the venv, install pip, install the project in editable mode with dev dependencies:

uv venv .venv --python 3.12
source .venv/bin/activate.fish
uv pip install pip
uv pip install -e ".[dev]"

Copy .env.example to .env and fill in Plaid Sandbox, Yodlee FastLink Test, and the HMAC secret values.

## Layout

Source code lives under src organized by apparatus component. Tests under tests. Jupyter analysis notebooks under notebooks. Written thesis chapters and figures under thesis.

## License

All rights reserved during thesis development. The apparatus will be released under a permissive open-source license after the defense.

