# Phase 6 Emulator Setup Guide

This guide covers everything needed to run the Phase 6 live-app measurement campaign described in Chapter 9 Section 9.5 of the thesis. It assumes a macOS host; Linux steps are analogous.

## Scope

Phase 6 is the first field application of the apparatus against commercial Android applications running in an Android Virtual Device (AVD). The guide covers environment setup, synthetic harness APK build, AVD configuration, mitmproxy certificate install, app screening, and the three-stage experimental protocol.

## 1. Host-side environment

### 1.1 Required tools

- **Android Studio** from `developer.android.com/studio`. Needed for the AVD Manager and the Android SDK.
- **Python 3.12** and **uv** from `github.com/astral-sh/uv`. The thesis repository uses both.
- **mitmproxy** from `mitmproxy.org`. Install via `brew install mitmproxy` on macOS.
- **adb** (Android Debug Bridge). Ships with the Android SDK Platform Tools.
- **Frida** from `frida.re`. Install the Python package with `pip install frida-tools`.
- **Objection** from `github.com/sensepost/objection`. Install with `pip install objection`.
- Optional: **friTap** from `github.com/fkie-cad/friTap` for apps that resist mitmproxy interception.

### 1.2 Plaid credentials

Create a Plaid developer account at `dashboard.plaid.com/signup`. Note the sandbox `client_id` and `sandbox` secret. Add them to the thesis repository's `.env` file:

```
PLAID_CLIENT_ID=your_sandbox_client_id
PLAID_SECRET=your_sandbox_secret
PLAID_ENV=sandbox
CANARY_HMAC_SECRET=your_64_hex_char_secret
```

## 2. AVD creation

### 2.1 Pick the right system image

In Android Studio's AVD Manager, create a new virtual device with:

- **Device**: Pixel 6 (or similar phone profile)
- **System Image**: API 33 (Android 13) or API 34 (Android 14)
- **System Image variant**: Google APIs x86_64 (NOT Google Play). The Google APIs variant has root access by default on `adb root`; the Google Play variant locks root for Play Protect compliance.
- **Graphics**: Hardware - GLES 2.0
- **RAM**: 4096 MB or higher

The Google APIs variant is the critical choice. Without root, you cannot install the mitmproxy CA cert as a system CA and TLS interception will fail.

### 2.2 Boot and verify root

Start the emulator from AVD Manager. In a terminal:

```
adb root
adb remount
```

`adb root` restarts adbd with root privileges. `adb remount` mounts the system partition as writable. Both must succeed. If `adb root` says "adbd cannot run as root in production builds," you have the Google Play image and need to recreate the AVD with the Google APIs image.

## 3. mitmproxy CA cert install

### 3.1 Export the CA cert

Start mitmproxy once on the host so it generates its CA:

```
mitmproxy
```

Press `q` to quit. The CA cert is now at `~/.mitmproxy/mitmproxy-ca-cert.pem`.

### 3.2 Convert to Android format

Android needs the cert in a specific subject-hash-named DER file.

```
cd ~/.mitmproxy
openssl x509 -in mitmproxy-ca-cert.pem -out mitmproxy-ca-cert.cer -outform DER
HASH=$(openssl x509 -inform PEM -subject_hash_old -in mitmproxy-ca-cert.pem | head -1)
cp mitmproxy-ca-cert.cer "${HASH}.0"
```

### 3.3 Push to system CA store

```
adb root
adb remount
adb push "${HASH}.0" /system/etc/security/cacerts/
adb shell chmod 644 /system/etc/security/cacerts/${HASH}.0
adb reboot
```

After reboot, open the AVD's Settings app and navigate to Security > Encryption & credentials > Trusted credentials > System. The mitmproxy CA should be listed.

## 4. Point the AVD at mitmproxy

### 4.1 Start mitmproxy

On the host:

```
mitmproxy -s ~/Desktop/pre-consent-canary-apparatus/src/rewrite_proxy/mitmproxy_addon.py --listen-port 8080
```

The `-s` flag loads the thesis apparatus's Rewrite Proxy addon. The addon reads its policy from environment variables (see Chapter 6 Section 6.7 and the module docstring):

```
REWRITE_PROXY_POLICY=monitor mitmproxy -s ...     # baseline for data collection
REWRITE_PROXY_POLICY=block_pre_consent mitmproxy -s ...     # RQ4 feasibility runs
```

### 4.2 Point the AVD at the host proxy

In the AVD, long-press the WiFi icon in Quick Settings and edit the AndroidWifi network. Set the proxy to Manual, host to `10.0.2.2` (the AVD's loopback to the host), port to `8080`. Save.

Open the AVD's browser and visit any HTTPS site. The mitmproxy terminal should show the flow with no certificate error. If you see "untrusted certificate," repeat the CA install steps.

## 5. Synthetic harness APK

### 5.1 Fork the Plaid sample

Clone the official Plaid Android sample:

```
git clone https://github.com/plaid/plaid-link-android.git
cd plaid-link-android
```

The license is MIT (verified against the repository's LICENSE file). Create a new branch for the harness:

```
git checkout -b thesis-canary-harness
```

### 5.2 Add canary injection hooks

The harness needs three additions to the sample app:

1. A dependency on the thesis's apparatus. Add the canary generator's HMAC implementation inline (it is 30 lines of Kotlin). Alternatively, call the Python generator through a backend API you spin up locally; this is slower but keeps the APK thin.

2. Canary injection hooks in the Link flow. Before `createPlaidLinkSession` is called, generate one identity canary and one transaction canary for the current session's `app_id` (set to your thesis test identifier) and consent state (read from a local state manager that mirrors the Python ConsentStateManager).

3. Outbound HTTP instrumentation. Add two stub endpoints the harness pings during the pre-consent window: an ads-tracker endpoint that carries the identity canary, and a transaction-categorizer endpoint active only in ACCEPTED_LINKED that carries the transaction canary. The endpoints point at domains you control (your own server, or httpbin.org for one-off testing).

4. Signing. Build a debug-signed APK. Phase 6 does not require production signing.

### 5.3 Install

```
./gradlew assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

The harness APK is now installed in the AVD.

## 6. Experimental protocol

### 6.1 Stage A. Controlled-app baseline

With mitmproxy running under `monitor_everything_policy`:

1. Launch the synthetic harness APK.
2. Step through all four consent states in order: PRE_CONSENT, DECLINED, PRE_CONSENT, ACCEPTED_NO_LINK, ACCEPTED_LINKED. The harness's internal state machine handles the transitions.
3. At each state, the harness reads planted canaries from the Plaid Sandbox account (populated by `PlaidSandboxTarget`) and makes outbound calls through the stubbed endpoints.
4. mitmproxy captures every flow. The addon's event log records every decision.
5. After the last state, export the mitmproxy flow dump to a pcap file: `w +~/thesis-captures/stage_a_$(date +%Y%m%d_%H%M%S).pcap`.
6. Run the pcap reader (from `src/capture_pipeline/pcap_reader.py`) against the dump to emit CaptureEvents, pipe them through the pipeline, and observations land in the registry.

Expected result: one or more observations per active endpoint per state, with per-state attribution preserved in the Registry's observations table.

### 6.2 Stage B. Commercial-app pilot

Pre-screen candidate apps. Install 10-15 small-to-midsize consumer finance apps from the Google Play Store in the AVD. For each:

1. Attempt to launch. Note apps that crash at startup (likely Play Integrity detection).
2. Attempt to navigate the signup flow. Note apps that detect proxy and refuse to connect.
3. Attempt to link a Plaid-aggregated bank. Note apps that use Yodlee or MX instead (defer those to a future YodleeFastLinkTarget run).

Apps that survive all three screens are the Stage B set. For each surviving app, link it to a Plaid Sandbox account you have pre-populated with canaries through `PlaidSandboxTarget`, then step through the four consent states as in Stage A.

### 6.3 Stage C. Functional feasibility (RQ4)

Repeat Stage B with the Rewrite Proxy configured to `block_pre_consent_policy`. For each app in the Stage B set:

1. Launch the app with the proxy actively blocking any canary-bearing pre-consent request.
2. Observe behavior: does the app continue to function, degrade gracefully, hang, or crash?
3. Record the outcome per app in a results table.

## 7. Analysis

Analysis happens in Python against the Registry database. The thesis repository includes a scripts directory for analysis helpers; add one per Phase 6 stage as needed.

Typical analyses:

- Per-state observation count per app
- Destination host frequency table
- Host-to-SDK-owner mapping (built from public SDK ownership databases)
- Per-app functional feasibility table from Stage C notes

## 8. Troubleshooting

**mitmproxy shows "no handshake" on every request.** The CA cert was not installed correctly. Repeat Section 3. Verify with Settings > Trusted credentials > System.

**App ignores system CA (certificate pinning).** Use Objection to bypass:

```
objection --gadget com.target.package explore
android sslpinning disable
```

If Objection fails, try Frida with a custom pinning-bypass script. If that fails, use friTap to extract TLS keys post-hoc.

**App detects emulator and refuses to run.** Try Magisk with a Play Integrity Fix module on a physical device. For the thesis's defendable scope, note the app as "not emulator-compatible" and exclude it from Stage B.

**pcap reader throws on a specific flow.** The flow may use HTTP/3 (QUIC), which neither mitmproxy nor standard pcap parsers handle well. Note and skip.

## 9. Reproducibility

The full Phase 6 campaign is reproducible from this guide plus the thesis repository plus a Plaid sandbox account. Everything is deterministic given the same HMAC secret, the same set of candidate apps, and the same emulator snapshot. Take an AVD snapshot after Section 3 completes so the mitmproxy CA state can be rolled back cleanly between runs.
