# Security Policy & Ethical Usage

## Scope & Design Philosophy
**ADAM Verify** is a **defensive, local-first Android QA, synthetic monitoring, and client-side privacy/security hygiene tool**.

- **Loopback-only bridge:** The Android Native Bridge (`android-native`) binds exclusively to `127.0.0.1:8765` and requires a device-local 192-bit random Bearer token for every non-`/health` endpoint.
- **Zero server probing:** `AppSecurityAuditor` inspects **only** local public Android `PackageManager` metadata (permissions, manifest flags, signing certificate, and exported components) already present on the user's own device.
- **Automatic secret redaction:** Any `typeText` step using `${ENV_VAR}` or `"secret": true` is masked as `***REDACTED***` in `EVIDENCE.json` and `REPORT.html`.

## Ethical Usage Rules
1. **Only run automated UI write flows on apps you own or have explicit written authorization to test.**
2. **Never use this tool to submit fake orders, spam OTPs, bypass authentication, or violate third-party Terms of Service.**
3. **Public benchmarks** must present local `PackageManager` metadata objectively as factual manifest surface area—never misrepresenting routine configurations (such as Deep Link Activities) as verified exploits.
4. **Coordinated disclosure:** If you uncover a genuine security vulnerability in any third-party app, report it privately through the vendor's official security contact or Bug Bounty program.

## Reporting a Security Issue in ADAM Verify
If you discover a security vulnerability in ADAM Verify itself, please open a private security advisory on GitHub rather than posting exploit details publicly.
