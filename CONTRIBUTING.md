# Contributing to ADAM Verify

Contributions that improve reliability, fail-closed guarantees, OWASP MASVS accuracy, or cross-device compatibility are welcome!

## Core Engineering Invariants (Non-Negotiable)
1. **Fail closed on `EXECUTION_UNKNOWN`:** Ambiguous execution outcomes must never pass silently.
2. **Zero external runtime dependencies in Node core:** Keep `src/verify/` and `scripts/` lightweight using Node.js 20+ built-ins.
3. **Never leak secrets into evidence artifacts:** Keep `${ENV_VAR}` redaction intact across JSON, HTML, and stdout.
4. **Tests required:** Run `npm test` (or `node --test test/*.test.js`) and ensure 100% pass before opening a PR.
