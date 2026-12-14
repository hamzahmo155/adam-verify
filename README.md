# 🛡️ ADAM Verify & Watch

[![CI](https://github.com/hamzahmo155/adam-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/hamzahmo155/adam-verify/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

**Local-First, Zero-ADB Android QA Automation, 24/7 Synthetic App Monitoring, Deep Performance/APK Profiler, and Executive Studio — with Tamper-Evident SHA-256 & JUnit XML Reports.**

> **Zero cloud device farms. Zero root. Zero flaky LLM pixel guessing. Zero npm runtime dependencies.**
> Run deterministic QA flows, 24/7 live app monitoring, and on-device privacy/security hygiene audits directly on any Android 11+ device, generating standalone HTML reports with before/after screenshots and cryptographic `SHA-256` evidence.

---

## 🔥 Live Benchmark: 8 Major AI Android Apps Audited On-Device

Using `npm run benchmark -- --preset ai-apps`, we ran a **100% read-only local `PackageManager` audit** on 8 popular AI Android apps installed from Google Play on a physical Android 14 device:

| # | App | Version | Hygiene Score | Dangerous Permissions | `allowBackup` | Cleartext HTTP | Exported (No Perm) | Notable Public Manifest Facts |
|---:|---|---|---:|---:|:---:|:---:|---:|---|
| 1 | **Gemini** | `1.0.1029085851` | **91/100 (A)** | **0** | `false` | `false` | `8` (3 app / 5 SDK) | Delegates permissions via Google app |
| 2 | **DeepSeek** | `2.10.2` | **91/100 (A)** | **3** | `false` | `false` | `4` (3 app / 1 SDK) | Only `CAMERA`, `READ_MEDIA_IMAGES`, `RECORD_AUDIO` |
| 3 | **Grok** | `1.2.63` | **85/100 (A)** | **5** | `false` | `false` | `7` (6 app / 1 SDK) | Requests `READ_CONTACTS` alongside Camera/Audio/Location |
| 4 | **Qwen Studio** | `2.12.0` | **81/100 (B)** | **7** | `false` | `false` | `3` (3 app / 0 SDK) | Smallest exported surface, 7 dangerous perms |
| 5 | **MiniMax Code** | `4.25.1` | **78/100 (B)** | **6** | `false` | `false` | `7` (4 app / 3 SDK) | Includes `READ_PHONE_STATE` + external storage |
| 6 | **Claude** | `1.261209.19` | **75/100 (B)** | **3** | **`true` ⚠️** | `false` | `8` (7 app / 1 SDK) | **Only app among the 8 with `android:allowBackup="true"`** |
| 7 | **Kimi** | `3.2.1` | **75/100 (B)** | **7** | `false` | `false` | `9` (9 app / 0 SDK) | Requests fine location + `READ_PHONE_STATE` |
| 8 | **ChatGPT** | `1.2026.335` | **75/100 (B)** | **10 ⚠️** | `false` | `false` | **18** (15 app / 3 SDK) | Declares `READ_SMS`, `SEND_SMS`, `CALL_PHONE`, `READ_CALL_LOG`, `READ_CONTACTS` |

> **Methodology & Fairness Note:** This benchmark inspects **only** public local Android `PackageManager` metadata already on the device (declared permissions, manifest flags, signing certificates, and exported components). No remote servers are contacted, and exported components (such as Deep Link activities) are reported objectively as manifest attack surface—not verified exploits. Reproduce it yourself on your own phone in 2 minutes below.

---

## ✨ What ADAM Verify & Watch Does

1. **Deterministic Android UI QA (`ADAM Verify`):**
   - Runs declarative JSON UI suites (`launchApp`, `tap`, `typeText`, `scroll`, `scrollUntilVisible`, `waitFor`, `waitForGone`, `assertVisible`, `assertNotVisible`, `navigateBack`, `navigateHome`) on real Android devices—works across **Native, Jetpack Compose, WebView, and Flutter** apps (including full **Arabic / RTL** support).
   - **Strict Fail-Closed Ledger (`NativeActionEvidenceLedger`):** Every physical action is tracked (`RECEIVED → VALID → INVOKED → ACKNOWLEDGED / UNKNOWN`). **`EXECUTION_UNKNOWN` ALWAYS fails closed**—no fake green builds.
   - **Automatic Secret Redaction:** `${ENV_VAR}` inputs are resolved at runtime and always masked as `***REDACTED***` in `EVIDENCE.json` and `REPORT.html`.
   - **Unexpected Crash Detection (`APP_CRASH_OR_EXIT`):** Immediately flags if the app exits unexpectedly to the launcher mid-flow.

2. **24/7 Real-Device Synthetic Monitoring (`ADAM Watch`):**
   - Runs your critical app flows periodically (`--interval-min 30`) on a dedicated Android phone.
   - Tracks rolling uptime (`HISTORY.json`), archives failed runs under `incidents/`, and dispatches **deduplicated failure & recovery alerts** via **Telegram Bot API** and/or **Generic Webhook** (Slack, Discord, n8n, WhatsApp gateway).

3. **Client-Side OWASP MASVS Static Bytecode (CFG + Taint) & Runtime Privacy Auditor:**
   - **Pure-JS Dalvik CFG + Inter-Procedural Taint + Binary AXML + `resources.arsc` Analyzer (`ApkStaticAnalyzer` + `DexBytecodeAnalyzer` + `ManifestAuditor`):** Builds Basic-Block Control Flow Graphs with fixed-point register joins, tracks 1-hop inter-procedural taint (`Intent`, `Uri`, `Bundle`, `EditText`/`TextView` → `WebView.loadUrl`, `SQLiteDatabase.rawQuery/execSQL`, `Runtime.exec`, `File(parent, child)`), resolves compile-time argument values (`setAllowFileAccessFromFileURLs(true)` vs `(false)`, `Cipher.getInstance("AES/ECB/...")`, constant keys into `SecretKeySpec`), separates app callers from bundled libraries, decodes Binary AXML `AndroidManifest.xml` (including obfuscated manifests via `RES_XML_RESOURCE_MAP_TYPE 0x0180`) and `network_security_config.xml` (`CDATA` domains & pin hashes), and inspects Split APKs.
   - **Hardened Least-Privilege Bridge APK:** Requests **zero dangerous runtime permissions** (only `INTERNET`, `ACCESS_NETWORK_STATE`, and `AccessibilityService`), scopes cleartext HTTP strictly to loopback (`127.0.0.1` / `localhost`) via `network_security_config.xml`, uses a bounded worker pool (`8` threads / `16` max sockets), constant-time `MessageDigest.isEqual` Bearer auth, and `429` brute-force rate limiting.
   - **Hardened Studio & ADB Boundaries:** `StudioServer` enforces strict loopback `Host` (DNS-rebinding defense), `Origin`/`Sec-Fetch-Site` CSRF defense, per-session random `X-Studio-Token` verified with `crypto.timingSafeEqual`, and HTML escaping; `SafeAdb` validates all package names, device paths, and serials against strict allowlists before `adb shell`.

---

## 📊 Measured Static Analyzer Accuracy & Documented Limitations

To avoid unverified claims, we benchmarked `ApkStaticAnalyzer` + `DexBytecodeAnalyzer` against open-source intentionally vulnerable apps (with source-derived ground truth written *before* running the analyzer) and 10 clean open-source F-Droid release APKs:

| Benchmark Set | Scope | Precision | Recall | Notes |
|---|---|---:|---:|---|
| **Baseline v3.1.0** (DEX string-pool only) | OVAA 1.0.0 + InsecureBankv2 | `25.0%` | `6.7%` | Missed manifest & bytecode issues; 3 library FPs from AdMob |
| **Held-Out v3.2.0** (Frozen rules, Dalvik bytecode + Manifest) | InsecureShop v1.0 + AndroGoat v2.0.1 | **`100.0%`** (`12 TP / 0 FP`) | **`100.0%`** (`12 TP / 0 FN`) | Unseen bytecode before rule freeze; 14/14 true negatives |
| **Extended Unseen Vulnerable APKs** (Frozen rules) | AllSafe, OWASP MSTG Hacking Playground, InjuredAndroid, Vuldroid | — | — | Pinpointed exact challenge classes/methods (e.g., `AllSafe/WeakCryptography->encrypt`, `SQLInjection`, `ObjectSerialization`, `VulnerableWebView`, `NSC: infosecadventures.io`; `OMTG_CODING_003/004`, `OMTG_DATAST_001/002`, `OMTG_ENV_005`; `InjuredAndroid/RCEActivity`) |
| **10 Clean F-Droid Open-Source Apps** (FP Stress Test) | Aegis, KeePassDX, Droid-ify, Feeder, AntennaPod, Material Files, Fossify Notes/Clock/Calendar/Contacts | — | — | **`0` CRITICAL**, **`4` HIGH** (all 4 verified real code/manifest features across Feeder & Fossify Contacts; **`8/10` apps had `0` CRITICAL/HIGH**; `500+` library hits suppressed). Remaining MEDIUM noise: XML/microformat URLs (`microformats.org`) and R8-obfuscated third-party libraries. |

### Honest Limitations & Feature Maturity
- **Static Bytecode Scope:** `DexBytecodeAnalyzer` performs intra-procedural constant/taint tracking plus DEX-wide constant fields (`static_values`, `<clinit>`, `<init>`) and 1-hop crypto key helper summaries. Register state resets conservatively at branch targets; catch handlers, array elements, and multi-hop inter-procedural flows are not modeled. In heavily R8-obfuscated release APKs, third-party libraries renamed into short top-level packages cannot always be distinguished from first-party code.
- **iOS (`IosWdaAdapter` / `IpaStaticAnalyzer`) — ⚠️ Experimental:** Covered by unit tests with mocked WebDriverAgent responses and synthetic `.ipa` archives; **not yet verified on a physical macOS/iOS host**.
- **Multi-Device Fleet (`MultiDeviceOrchestrator`) — ⚠️ Experimental:** Parallel orchestration and `FLEET_REPORT.html` generation are covered by unit tests; single-device live execution has been verified on Xiaomi Android 14 and Android Emulator CI (API 30).
- **Testing & CI:** `33` zero-dependency Node.js unit tests (`83%` line coverage, enforced ≥ `75%` gate in CI on Node 22) + `12` Android Java JUnit 4 tests (`TargetNodeValidatorTest`, `BridgeAuthGuardTest`, `ActionExecutionLedgerTest`) + live Android Emulator API 30 integration test (`scripts/ci-emulator-smoke.mjs`) running in GitHub Actions on every push.

4. **Standalone Tamper-Evident Reports (`REPORT.html` + `EVIDENCE.json` + `EVIDENCE.sha256`):**
   - Generates a single self-contained HTML audit report with embedded before/after JPEG screenshots (each SHA-256 hashed), RAM/battery telemetry, security scorecards, and cryptographic integrity proof.

---

## 🏗️ Architecture

```mermaid
flowchart LR
  CLI["CLI (Node.js 20+, Zero Deps)<br/>verify | watch | inspect | benchmark"]
  BRIDGE["ADAM Native Bridge APK<br/>127.0.0.1:8765 (Bearer Token)"]
  ACC["AdamAccessibilityService<br/>UI Tree + Snapshots + Screenshots"]
  SEC["AppSecurityAuditor<br/>Local PackageManager OWASP v2"]
  OUT["Tamper-Evident Artifacts<br/>REPORT.html + EVIDENCE.json + SHA-256"]
  ALERT["Alerts (Optional)<br/>Telegram / Webhook"]

  CLI -- "Loopback HTTP + Bearer" --> BRIDGE
  BRIDGE --> ACC
  BRIDGE --> SEC
  CLI --> OUT
  CLI -- "On Incident / Recovery" --> ALERT
```

---

## 🚀 Quick Start (3 Minutes)

### Prerequisites
- **Node.js `>= 20`** (zero `npm install` needed!)
- **Android 11+ device** (Android 11+ required for native `AccessibilityService.takeScreenshot`)
- **Gradle / JDK 17** (only to build `android-native` APK once)

### 1. Build & Install the Native Bridge APK
```bash
cd android-native
gradle assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
Open **ADAM Native Bridge** on the phone, enable **ADAM Accessibility Service**, open **Settings (⚙️)** inside the app to copy the device-local Bearer token, and forward the loopback port if running from your PC (or run directly inside Termux on the phone with **zero ADB**):
```bash
adb forward tcp:8765 tcp:8765
```

### 2. Configure `.env`
```bash
cp .env.example .env
# Paste your ANDROID_BRIDGE_TOKEN into .env
```

### 3. Run Your First Audit, Inspector, Monitor, or Benchmark
```bash
# Inspect the live phone screen and auto-generate ready-to-paste JSON selectors
npm run inspect

# Run a universal QA + Security + Screenshot audit on Android Settings
npm run verify -- suites/example-android-settings.json --out reports/settings-audit

# Run the reproducible 8-AI-Apps On-Device Security & Privacy Benchmark
npm run benchmark -- --preset ai-apps --out reports/ai-apps-benchmark

# Track Play Store updates & release-over-release permission/security diffs (Release Diff Radar)
npm run release-diff -- com.android.settings --out reports/release-radar

# Deep static APK (DEX string-pool + Binary AXML network_security_config) or iOS IPA audit
npm run apk-audit -- --apk path/to/app.apk
npm run apk-audit -- --ipa path/to/app.ipa

# Parallel multi-device fleet execution (auto-discovers connected ADB devices)
npm run fleet -- suites/example-android-settings.json --out reports/fleet-run

# Compare two EVIDENCE.json runs for latency, Frame Jank, PSS memory & security regressions
npm run quality-diff -- reports/run-old/EVIDENCE.json reports/run-new/EVIDENCE.json --out reports/diff

# Launch ADAM Verify Studio (Executive Web Dashboard + No-Code Visual Suite Builder on 127.0.0.1:4100)
npm run studio

# Start 24/7 Synthetic App Monitoring (every 30 minutes)
npm run watch -- suites/example-android-settings.json --interval-min 30 --out reports/watch-live

# Run unit tests (30 Node.js tests, zero external dependencies)
npm test
```

---

## 🇸🇦 نبذة سريعة بالعربية

**`ADAM Verify & Watch`** أداة مفتوحة المصدر تعمل محلياً بالكامل (بدون سحابة وبدون روت) لاختبار ومراقبة تطبيقات أندرويد على أجهزة حقيقية:
- **اختبار واجهات حتمي (`Verify`):** نقر، كتابة، تمرير ذكي، كشف انهيار فوري، إخفاء تلقائي للأسرار، ومنع النجاح الوهمي (`EXECUTION_UNKNOWN` يفشل دائماً).
- **مراقبة حية 24/7 (`Watch`):** تشغيل دوري على هاتف حقيقي مع سجل توفر (`Uptime`) وتنبيهات فورية عبر تليجرام أو Webhook عند التعطل والتعافي.
- **تدقيق أمان وخصوصية محلي (`OWASP MASVS v2`):** فحص الأذونات الحساسة، التشفير، النسخ الاحتياطي، التوقيع الرقمي، المكونات المكشوفة بالاسم، وفحص حقول كلمات المرور والحافظة أثناء التشغيل الحي — وتوليد تقرير `REPORT.html` بالصور وبصمة `SHA-256`.

---

## 📄 License & Ethics
Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
