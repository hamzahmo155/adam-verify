#!/usr/bin/env node
/**
 * ci-emulator-smoke.mjs — Real Android Emulator end-to-end integration test for ADAM Verify & Native Bridge.
 *
 * Expects:
 *   - Android emulator running and visible to `adb`
 *   - `com.adam.nativebridge` debug APK installed, MainActivity launched, AccessibilityService enabled
 *   - `adb forward tcp:8765 tcp:8765` active (or sets it up automatically)
 *
 * Verifies:
 *   1. Unauthenticated access to protected endpoints fails closed (HTTP 401).
 *   2. GET /health, GET /device/info?section=battery, GET /app/security-audit?packageName=com.adam.nativebridge.
 *   3. Live GET /screen/state returns accessibilityReady=true with real UI nodes.
 *   4. Live POST /input/element with a drifted fingerprint fails closed with STALE_TARGET & operationInvoked=false.
 *   5. Full AdamVerifyRunner.runSuite() executes against the live emulator and writes valid SHA-256 + JUnit + HTML artifacts.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import AdamVerifyRunner from '../src/verify/AdamVerifyRunner.js';

const adb = process.env.ADB_PATH || 'adb';
const port = Number(process.env.ADAM_BRIDGE_PORT || 8765);
const base = `http://127.0.0.1:${port}`;

function adbRun(args) {
  return execFileSync(adb, args, { encoding: 'utf8', timeout: 15000 }).trim();
}

function readEmulatorToken() {
  if (process.env.ANDROID_BRIDGE_TOKEN) return process.env.ANDROID_BRIDGE_TOKEN.trim();
  const xml = adbRun(['shell', 'run-as', 'com.adam.nativebridge', 'cat', 'shared_prefs/adam_bridge.xml']);
  const m = xml.match(/<string\s+name="token">([^<]+)<\/string>/);
  if (!m) throw new Error('BRIDGE_TOKEN_NOT_FOUND_IN_SHARED_PREFS');
  return m[1].trim();
}

async function waitForHealth(timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${base}/health`, { signal: AbortSignal.timeout(2000) });
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('BRIDGE_HEALTH_TIMEOUT');
}

async function waitForScreenState(headers, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${base}/screen/state`, { headers, signal: AbortSignal.timeout(3000) });
      last = await r.json();
      if (last?.ok && Array.isArray(last.nodes) && last.nodes.length > 0) return last;
    } catch {}
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`SCREEN_STATE_TIMEOUT: ${JSON.stringify(last)}`);
}

adbRun(['forward', `tcp:${port}`, 'tcp:8765']);

const health = await waitForHealth(25000);
assert.equal(health.ok, true);
assert.equal(health.service, 'ADAM Native Bridge');
console.log('1/6 PASS: GET /health ->', health.service);

// 2. Unauthenticated request must fail closed with 401
const unauth = await fetch(`${base}/screen/state`);
assert.equal(unauth.status, 401);
console.log('2/6 PASS: unauthenticated /screen/state rejected with HTTP 401');

const token = readEmulatorToken();
const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };

// 3. Device info & on-device PackageManager + ZIP security audit
const bat = await (await fetch(`${base}/device/info?section=battery`, { headers })).json();
assert.equal(bat.ok, true);
const sec = await (await fetch(`${base}/app/security-audit?packageName=com.adam.nativebridge`, { headers })).json();
assert.equal(sec.ok, true);
assert.equal(sec.packageName, 'com.adam.nativebridge');
assert.ok(typeof sec.score === 'number');
assert.ok(sec.apkStructure?.dexCount >= 1);
console.log(`3/6 PASS: /device/info & /app/security-audit (score=${sec.score}/${sec.grade}, dex=${sec.apkStructure.dexCount})`);

// 4. Live Accessibility screen state
const screen = await waitForScreenState(headers, 25000);
assert.equal(screen.ok, true);
assert.equal(screen.accessibilityReady, true);
assert.ok(screen.nodes.length > 0);
console.log(`4/6 PASS: /screen/state (pkg=${screen.packageName}, windowId=${screen.windowId}, nodes=${screen.nodes.length})`);

// 5. Real TargetNodeValidator fail-closed STALE_TARGET contract check
const sampleNode = screen.nodes.find((n) => n.visible && !n.password) || screen.nodes[0];
const staleResp = await (await fetch(`${base}/input/element`, {
  method: 'POST',
  headers,
  body: JSON.stringify({
    action: 'tap',
    target: {
      packageName: screen.packageName,
      windowId: screen.windowId,
      nodeId: sampleNode.nodeId,
      className: sampleNode.className,
      resourceId: sampleNode.resourceId || '',
      text: '__CI_INTENTIONALLY_STALE_TEXT__',
      description: sampleNode.contentDescription || ''
    }
  })
})).json();
assert.equal(staleResp.ok, false);
assert.equal(staleResp.error, 'STALE_TARGET');
assert.equal(staleResp.executionEvidence?.executionStatus, 'EXECUTION_REJECTED');
assert.equal(staleResp.executionEvidence?.operationInvoked, false);
assert.equal(staleResp.executionEvidence?.failureCode, 'STALE_TARGET');
console.log('5/6 PASS: live /input/element STALE_TARGET pre-invocation contract verified');

// 6. Full AdamVerifyRunner end-to-end suite against the live emulator
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-emu-smoke-'));
try {
  const runner = new AdamVerifyRunner({ bridgeUrl: base, token });
  const visibleNode = screen.nodes.find((n) => n.visible && (n.text || n.resourceId)) || sampleNode;
  const selector = visibleNode.resourceId
    ? { resourceId: visibleNode.resourceId }
    : visibleNode.text
      ? { text: visibleNode.text }
      : { className: visibleNode.className };

  const { report, evidenceSha256 } = await runner.runSuite({
    name: 'CI Android Emulator Integration Smoke',
    appUnderTest: 'ADAM Native Bridge',
    appPackage: 'com.adam.nativebridge',
    captureScreenshots: false,
    captureDeviceTelemetry: true,
    deepProfile: false,
    cases: [
      {
        id: 'emu-01',
        title: 'Assert live UI node visible via AccessibilityService',
        mode: 'ui-flow',
        steps: [{ op: 'assertVisible', selector, timeoutMs: 5000 }],
        expect: { status: 'completed', verified: true, minSteps: 1 }
      }
    ]
  }, { runId: 'ci-emu-smoke', outputDir: tmpDir, disableDeepProfile: true });

  assert.equal(report.summary.verdict, 'PASS_VERIFIED');
  assert.ok(evidenceSha256 && evidenceSha256.length === 64);
  assert.equal(fs.existsSync(path.join(tmpDir, 'EVIDENCE.json')), true);
  assert.equal(fs.existsSync(path.join(tmpDir, 'EVIDENCE.sha256')), true);
  assert.equal(fs.existsSync(path.join(tmpDir, 'JUNIT.xml')), true);
  assert.equal(fs.existsSync(path.join(tmpDir, 'REPORT.html')), true);
  console.log(`6/6 PASS: AdamVerifyRunner live emulator suite PASS_VERIFIED (sha256=${evidenceSha256.slice(0, 12)}...)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
