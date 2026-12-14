/**
 * AdamVerifyRunner — Evidence-driven Android QA & App Verification Runner.
 *
 * Executes a declarative natural-language QA suite against an ADAM v4 Gateway
 * (:3100) and optional Native Bridge (:8765), enforcing zero-fake-pass rules:
 * - EXECUTION_UNKNOWN always fails closed.
 * - Independent before/after screenshots & device telemetry are hashed (SHA-256).
 * - Produces tamper-evident EVIDENCE.json + EVIDENCE.sha256 + REPORT.html.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { renderHtmlAuditReport } from './HtmlReportGenerator.js';
import { renderJUnitXml } from './JUnitReportGenerator.js';
import { executeUiFlow } from './DeterministicUiFlowExecutor.js';
import { executeIosWdaFlow, captureWdaScreenshot } from './IosWdaAdapter.js';
import { scanScreenNodesForPrivacy, summarizeRuntimePrivacy } from './RuntimePrivacyAuditor.js';
import { resetGfxProfiler, collectDeepDeviceProfile } from './DeepDeviceProfiler.js';
import { analyzeInstalledPackageApk } from './ApkStaticAnalyzer.js';

function sha256Text(text) {
  return createHash('sha256').update(String(text)).digest('hex');
}

export function evaluateCaseExpectations(testCase, result, durationMs = null) {
  const failures = [];
  const expect = testCase.expect || { status: 'completed', verified: true };

  // Non-negotiable ADAM Verify invariant: UNKNOWN execution can NEVER pass.
  if (result?.executionStatus === 'EXECUTION_UNKNOWN' || result?.executed === 'unknown') {
    failures.push('EXECUTION_UNKNOWN is fail-closed and cannot pass');
  }

  if (expect.status !== undefined && result?.status !== expect.status) {
    failures.push(`status expected "${expect.status}", got "${result?.status}"`);
  }

  if (expect.verified !== undefined && Boolean(result?.verified) !== Boolean(expect.verified)) {
    failures.push(`verified expected ${Boolean(expect.verified)}, got ${Boolean(result?.verified)}`);
  }

  if (expect.executed !== undefined && Boolean(result?.executed) !== Boolean(expect.executed)) {
    failures.push(`executed expected ${Boolean(expect.executed)}, got ${Boolean(result?.executed)}`);
  }

  if (Number.isInteger(expect.minSteps)) {
    const stepCount = Array.isArray(result?.steps) ? result.steps.length : (result?.operation ? 1 : 0);
    if (stepCount < expect.minSteps) {
      failures.push(`expected at least ${expect.minSteps} steps, got ${stepCount}`);
    }
  }

  if (typeof expect.contains === 'string' && expect.contains.length > 0) {
    const resp = String(result?.response || '');
    if (!resp.includes(expect.contains)) {
      failures.push(`response missing expected substring "${expect.contains}"`);
    }
  }

  if (Number.isFinite(expect.maxDurationMs) && Number.isFinite(durationMs) && durationMs > expect.maxDurationMs) {
    failures.push(`SLA latency exceeded: ${durationMs}ms > max ${expect.maxDurationMs}ms`);
  }

  return {
    passed: failures.length === 0,
    failures
  };
}

export default class AdamVerifyRunner {
  constructor(options = {}) {
    this.gatewayUrl = String(options.gatewayUrl || process.env.ADAM_V4_URL || 'http://127.0.0.1:3100').replace(/\/$/, '');
    this.bridgeUrl = String(options.bridgeUrl || process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765').replace(/\/$/, '');
    this.wdaUrl = String(options.wdaUrl || process.env.IOS_WDA_URL || 'http://127.0.0.1:8100').replace(/\/$/, '');
    this.token = String(options.token || process.env.ANDROID_BRIDGE_TOKEN || '');
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.timeoutMs = Number(options.timeoutMs || 45000);
    // Android 11+ AccessibilityService.takeScreenshot enforces a 1s interval
    // (ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT = 3). Pace consecutive captures.
    this.screenshotMinIntervalMs = options.screenshotMinIntervalMs ?? (options.fetchImpl ? 0 : 1150);
    this._lastShotAt = 0;
  }

  async captureScreenshot() {
    if (!this.bridgeUrl || !this.token) {
      return { ok: false, error: 'BRIDGE_NOT_CONFIGURED' };
    }
    if (this.screenshotMinIntervalMs > 0 && this._lastShotAt > 0) {
      const waitMs = this.screenshotMinIntervalMs - (Date.now() - this._lastShotAt);
      if (waitMs > 0) {
        await new Promise(resolve => setTimeout(resolve, waitMs));
      }
    }
    this._lastShotAt = Date.now();
    try {
      const res = await this.fetchImpl(`${this.bridgeUrl}/screen/screenshot`, {
        method: 'GET',
        headers: { authorization: `Bearer ${this.token}` },
        signal: AbortSignal.timeout(8000)
      });
      if (!res.ok) return { ok: false, error: `BRIDGE_HTTP_${res.status}` };
      const data = await res.json();
      return data?.ok ? data : { ok: false, error: data?.error || 'SCREENSHOT_UNAVAILABLE' };
    } catch (e) {
      return { ok: false, error: e?.message || 'SCREENSHOT_FETCH_ERROR' };
    }
  }

  async readTelemetry() {
    if (!this.bridgeUrl || !this.token) return null;
    const snap = {};
    for (const section of ['battery', 'memory']) {
      try {
        const res = await this.fetchImpl(`${this.bridgeUrl}/device/info?section=${section}`, {
          method: 'GET',
          headers: { authorization: `Bearer ${this.token}` },
          signal: AbortSignal.timeout(4000)
        });
        if (res.ok) {
          const data = await res.json();
          if (data?.ok) snap[section] = data;
        }
      } catch {}
    }
    return Object.keys(snap).length ? snap : null;
  }

  async readClipboard() {
    if (!this.bridgeUrl || !this.token) return null;
    try {
      const res = await this.fetchImpl(`${this.bridgeUrl}/clipboard/get`, {
        method: 'GET',
        headers: { authorization: `Bearer ${this.token}` },
        signal: AbortSignal.timeout(4000)
      });
      if (!res.ok) return null;
      const data = await res.json();
      return data?.ok ? String(data.text ?? '') : null;
    } catch {
      return null;
    }
  }

  async readScreenState() {
    if (!this.bridgeUrl || !this.token) return null;
    try {
      const res = await this.fetchImpl(`${this.bridgeUrl}/screen/state`, {
        method: 'GET',
        headers: { authorization: `Bearer ${this.token}` },
        signal: AbortSignal.timeout(4000)
      });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }

  async readSecurityAudit(packageName) {
    if (!this.bridgeUrl || !this.token || !packageName) return null;
    try {
      const res = await this.fetchImpl(
        `${this.bridgeUrl}/app/security-audit?packageName=${encodeURIComponent(packageName)}`,
        {
          method: 'GET',
          headers: { authorization: `Bearer ${this.token}` },
          signal: AbortSignal.timeout(8000)
        }
      );
      if (!res.ok) return { ok: false, error: `BRIDGE_HTTP_${res.status}` };
      return await res.json();
    } catch (e) {
      return { ok: false, error: e?.message || 'SECURITY_AUDIT_FETCH_ERROR' };
    }
  }

  async submitTask(goal, sessionId, taskId) {
    const res = await this.fetchImpl(`${this.gatewayUrl}/tasks`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(this.token ? { authorization: `Bearer ${this.token}` } : {})
      },
      body: JSON.stringify({ goal, sessionId, taskId }),
      signal: AbortSignal.timeout(this.timeoutMs)
    });
    const text = await res.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = { status: 'failed', error: 'INVALID_JSON', raw: text }; }
    return { httpStatus: res.status, body: parsed };
  }

  async runSuite(suite, options = {}) {
    if (!suite || !Array.isArray(suite.cases) || suite.cases.length === 0) {
      throw new Error('Suite must contain at least one test case');
    }

    const runId = options.runId || `verify-${Date.now()}`;
    const sessionId = `adam_verify_${runId}`;
    const startedAt = new Date().toISOString();
    const startMs = Date.now();
    const isIos = suite.platform === 'ios';
    const captureScreens = suite.captureScreenshots !== false;
    const captureTelemetry = !isIos && suite.captureDeviceTelemetry !== false;
    const runSecAudit = !isIos && Boolean(suite.appPackage) && suite.runSecurityAudit !== false;
    const runDeepProfile = !isIos && Boolean(suite.appPackage) && suite.deepProfile !== false && !options.disableDeepProfile && this.fetchImpl === globalThis.fetch;
    if (runDeepProfile) {
      resetGfxProfiler(suite.appPackage);
    }
    const securityAudit = runSecAudit ? await this.readSecurityAudit(suite.appPackage) : null;
    const beforeClipboardText = runSecAudit ? await this.readClipboard() : null;
    const runtimeUiIssues = [];
    let screensScanned = 0;
    let screenshotsCaptured = 0;
    let screenshotsBlocked = 0;

    const results = [];
    for (const tc of suite.cases) {
      const taskId = `${runId}-${tc.id}-${randomUUID().slice(0, 8)}`;
      const caseStart = Date.now();

      const beforeShot = captureScreens
        ? (isIos ? await captureWdaScreenshot({ wdaUrl: this.wdaUrl, fetchImpl: this.fetchImpl }) : await this.captureScreenshot())
        : null;
      const beforeTelemetry = captureTelemetry ? await this.readTelemetry() : null;

      let response;
      let transportError = null;
      try {
        if (isIos) {
          const iosBody = await executeIosWdaFlow(tc.steps || [], {
            wdaUrl: this.wdaUrl,
            fetchImpl: this.fetchImpl,
            pollIntervalMs: options.pollIntervalMs,
            env: options.env || process.env
          });
          response = { httpStatus: 200, body: iosBody };
        } else if (tc.mode === 'ui-flow' || Array.isArray(tc.steps)) {
          const flowBody = await executeUiFlow(tc.steps || [], {
            bridgeUrl: this.bridgeUrl,
            token: this.token,
            fetchImpl: this.fetchImpl,
            pollIntervalMs: options.pollIntervalMs,
            expectedPackage: tc.expectedPackage || suite.appPackage || null,
            env: options.env || process.env
          });
          response = { httpStatus: 200, body: flowBody };
        } else {
          response = await this.submitTask(tc.goal, sessionId, taskId);
        }
      } catch (e) {
        transportError = e?.message || 'TRANSPORT_ERROR';
        response = { httpStatus: 0, body: { status: 'failed', verified: false, executed: false, error: transportError } };
      }

      const afterShot = captureScreens
        ? (isIos ? await captureWdaScreenshot({ wdaUrl: this.wdaUrl, fetchImpl: this.fetchImpl }) : await this.captureScreenshot())
        : null;
      const afterTelemetry = captureTelemetry ? await this.readTelemetry() : null;

      if (captureScreens) {
        for (const shot of [beforeShot, afterShot]) {
          if (shot?.ok) screenshotsCaptured++;
          else if (shot?.error && String(shot.error).startsWith('SCREENSHOT_FAILED')) screenshotsBlocked++;
        }
      }
      if (runSecAudit) {
        const postScreen = await this.readScreenState();
        if (postScreen?.ok) {
          screensScanned++;
          runtimeUiIssues.push(...scanScreenNodesForPrivacy(postScreen));
        }
      }

      const caseDurationMs = Date.now() - caseStart;
      const evaluation = evaluateCaseExpectations(tc, response.body, caseDurationMs);
      const record = {
        id: tc.id,
        title: tc.title || tc.id,
        goal: tc.goal,
        taskId,
        expect: tc.expect || { status: 'completed', verified: true },
        passed: evaluation.passed,
        failures: evaluation.failures,
        httpStatus: response.httpStatus,
        transportError,
        durationMs: caseDurationMs,
        result: {
          status: response.body?.status || 'failed',
          verified: response.body?.verified === true,
          executed: response.body?.executed ?? false,
          executionStatus: response.body?.executionStatus || null,
          operation: response.body?.operation || null,
          steps: response.body?.steps || null,
          error: response.body?.error || null,
          response: response.body?.response || ''
        },
        telemetry: {
          before: beforeTelemetry,
          after: afterTelemetry
        },
        screenshots: {
          before: beforeShot?.ok ? { mimeType: beforeShot.mimeType, sha256: beforeShot.sha256, width: beforeShot.width, height: beforeShot.height, base64: beforeShot.base64 } : { ok: false, error: beforeShot?.error || 'skipped' },
          after: afterShot?.ok ? { mimeType: afterShot.mimeType, sha256: afterShot.sha256, width: afterShot.width, height: afterShot.height, base64: afterShot.base64 } : { ok: false, error: afterShot?.error || 'skipped' }
        }
      };
      results.push(record);
      options.onCaseComplete?.(record);
    }

    const passedCount = results.filter(r => r.passed).length;
    const failedCount = results.length - passedCount;
    const unknownCount = results.filter(r => r.result.executionStatus === 'EXECUTION_UNKNOWN').length;
    const afterClipboardText = runSecAudit ? await this.readClipboard() : null;
    const deepProfile = options.deepProfileOverride
      ?? (runDeepProfile ? collectDeepDeviceProfile(suite.appPackage) : null);
    let apkStaticAudit = options.apkStaticAuditOverride ?? null;
    if (!apkStaticAudit && runDeepProfile && suite.apkStaticAudit === true) {
      try {
        apkStaticAudit = analyzeInstalledPackageApk(suite.appPackage);
      } catch (e) {
        apkStaticAudit = { ok: false, error: e?.message || 'APK_STATIC_AUDIT_FAILED' };
      }
    }
    const runtimePrivacyAudit = runSecAudit
      ? summarizeRuntimePrivacy({
          screensScanned,
          uiIssues: runtimeUiIssues,
          beforeClipboardText,
          afterClipboardText,
          screenshotsCaptured,
          screenshotsBlocked
        })
      : null;

    const report = {
      schema: 'adam.verify.report.v1',
      runId,
      suiteName: suite.name || 'ADAM Verify QA Suite',
      appUnderTest: suite.appUnderTest || 'Android Device',
      appPackage: suite.appPackage || null,
      executiveNote: suite.executiveNote || null,
      securityAudit: securityAudit?.ok ? securityAudit : (securityAudit ? { ok: false, error: securityAudit.error || 'UNAVAILABLE' } : null),
      runtimePrivacyAudit,
      deepProfile,
      apkStaticAudit,
      startedAt,
      finishedAt: new Date().toISOString(),
      totalDurationMs: Date.now() - startMs,
      gatewayUrl: this.gatewayUrl,
      summary: {
        total: results.length,
        passed: passedCount,
        failed: failedCount,
        passRate: Number(((passedCount / results.length) * 100).toFixed(1)),
        unknownExecutions: unknownCount,
        verdict: failedCount === 0 ? 'PASS_VERIFIED' : 'FAIL'
      },
      cases: results
    };

    const evidenceJson = JSON.stringify(report, null, 2) + '\n';
    const evidenceSha256 = sha256Text(evidenceJson);

    let outputDir = null;
    if (options.outputDir) {
      outputDir = path.resolve(options.outputDir);
      fs.mkdirSync(outputDir, { recursive: true });
      fs.writeFileSync(path.join(outputDir, 'EVIDENCE.json'), evidenceJson, 'utf8');
      fs.writeFileSync(path.join(outputDir, 'EVIDENCE.sha256'), `${evidenceSha256}\n`, 'utf8');
      const html = renderHtmlAuditReport(report, evidenceSha256);
      fs.writeFileSync(path.join(outputDir, 'REPORT.html'), html, 'utf8');
      fs.writeFileSync(path.join(outputDir, 'JUNIT.xml'), renderJUnitXml(report, evidenceSha256), 'utf8');
    }

    return { report, evidenceSha256, outputDir };
  }
}
