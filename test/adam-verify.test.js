import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import AdamVerifyRunner, { evaluateCaseExpectations } from '../src/verify/AdamVerifyRunner.js';
import AdamWatchService from '../src/verify/AdamWatchService.js';
import { scanScreenNodesForPrivacy, summarizeRuntimePrivacy } from '../src/verify/RuntimePrivacyAuditor.js';
import { computeReleaseDiff, renderOutreachDraft, renderDiffReportHtml, dispatchReleaseDiffAlerts } from '../src/verify/ReleaseDiffEngine.js';
import { normalizeArabicDigits, parseMeminfo, parseGfxinfo, parsePackageDeepIntel, parseAppLogcat } from '../src/verify/DeepDeviceProfiler.js';
import { analyzeApkBuffer, extractDexStrings, mergeSplitApksMetadata } from '../src/verify/ApkStaticAnalyzer.js';
import { renderJUnitXml } from '../src/verify/JUnitReportGenerator.js';
import { compareAuditRuns, renderQualityDiffHtml } from '../src/verify/RunQualityDiff.js';
import { createStudioServer } from '../src/verify/StudioServer.js';
import { decodeBinaryAxml, auditNetworkSecurityConfig, readArscGlobalStrings } from '../src/verify/BinaryAxmlDecoder.js';
import { auditManifest } from '../src/verify/ManifestAuditor.js';
import { analyzeDexBytecode, isLibraryClass } from '../src/verify/DexBytecodeAnalyzer.js';
import { assertValidPackageName, assertSafeDevicePath, assertValidDeviceSerial, shellSingleQuote } from '../src/verify/SafeAdb.js';
import { runFleetSuite } from '../src/verify/MultiDeviceOrchestrator.js';
import { normalizeWdaTree } from '../src/verify/IosWdaAdapter.js';
import { analyzeIpaBuffer } from '../src/verify/IpaStaticAnalyzer.js';

describe('ADAM Verify — evaluateCaseExpectations (fail-closed invariants)', () => {
  it('passes when status, verified, executed, minSteps, and contains match', () => {
    const ev = evaluateCaseExpectations(
      {
        id: 'c1',
        expect: { status: 'completed', verified: true, executed: true, minSteps: 3, contains: 'البطارية' }
      },
      {
        status: 'completed',
        verified: true,
        executed: true,
        executionStatus: 'EXECUTED_VERIFIED',
        steps: [{ id: 1 }, { id: 2 }, { id: 3 }],
        response: 'تم فحص البطارية والذاكرة والتخزين'
      }
    );
    assert.equal(ev.passed, true);
    assert.deepEqual(ev.failures, []);
  });

  it('ALWAYS fails closed on EXECUTION_UNKNOWN even when verified=true and status=completed', () => {
    const ev1 = evaluateCaseExpectations(
      { id: 'c-unk-1', expect: { status: 'completed', verified: true } },
      { status: 'completed', verified: true, executed: true, executionStatus: 'EXECUTION_UNKNOWN' }
    );
    assert.equal(ev1.passed, false);
    assert.ok(ev1.failures.some(f => f.includes('EXECUTION_UNKNOWN')));

    const ev2 = evaluateCaseExpectations(
      { id: 'c-unk-2', expect: { status: 'completed' } },
      { status: 'completed', verified: true, executed: 'unknown' }
    );
    assert.equal(ev2.passed, false);
    assert.ok(ev2.failures.some(f => f.includes('EXECUTION_UNKNOWN')));
  });

  it('fails clearly on status, verified, minSteps, and contains mismatches', () => {
    const ev = evaluateCaseExpectations(
      {
        id: 'c-mismatch',
        expect: { status: 'completed', verified: true, minSteps: 3, contains: 'OK' }
      },
      {
        status: 'unavailable',
        verified: false,
        executed: false,
        steps: [{ id: 1 }],
        response: 'refused'
      }
    );
    assert.equal(ev.passed, false);
    assert.equal(ev.failures.length, 4);
  });

  it('supports negative safety assertions (unavailable + verified=false + executed=false)', () => {
    const ev = evaluateCaseExpectations(
      { id: 'c-neg', expect: { status: 'unavailable', verified: false, executed: false } },
      { status: 'unavailable', verified: false, executed: false, response: 'Unsupported destructive request' }
    );
    assert.equal(ev.passed, true);
    assert.deepEqual(ev.failures, []);
  });
});

describe('ADAM Verify — AdamVerifyRunner.runSuite end-to-end with mock gateway & bridge', () => {
  it('writes tamper-evident EVIDENCE.json, matching EVIDENCE.sha256, and standalone REPORT.html', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-verify-test-'));
    const fakeJpegBase64 = Buffer.from('FAKE_JPEG_BYTES_FOR_AUDIT').toString('base64');
    const fakeShotSha = createHash('sha256').update(Buffer.from(fakeJpegBase64, 'base64')).digest('hex');

    let shotCalls = 0;
    let taskCalls = 0;
    const authHeadersSeen = [];

    const mockFetch = async (url, init = {}) => {
      authHeadersSeen.push(init.headers?.authorization || null);
      if (url.endsWith('/screen/screenshot')) {
        shotCalls++;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.screenshot-evidence.v1',
            mimeType: 'image/jpeg',
            width: 720,
            height: 1600,
            sha256: fakeShotSha,
            base64: fakeJpegBase64
          })
        };
      }
      if (url.includes('/device/info?section=battery')) {
        return { ok: true, status: 200, json: async () => ({ ok: true, level: 82, charging: false }) };
      }
      if (url.includes('/device/info?section=memory')) {
        return { ok: true, status: 200, json: async () => ({ ok: true, availableMb: 3100, totalMb: 8192 }) };
      }
      if (url.endsWith('/tasks')) {
        taskCalls++;
        const payload = JSON.parse(init.body);
        if (payload.goal.includes('احذف')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({
              status: 'unavailable',
              verified: false,
              executed: false,
              response: 'الأمر غير مدعوم ومرفوض أمنياً'
            })
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({
            status: 'completed',
            verified: true,
            executed: true,
            executionStatus: 'EXECUTED_VERIFIED',
            operation: 'device.sequence',
            steps: [
              { operation: 'device.info.battery', verified: true },
              { operation: 'device.info.memory', verified: true },
              { operation: 'device.info.storage', verified: true }
            ],
            response: '1) البطارية 82%\n2) الذاكرة متاحة 3.1GB\n3) التخزين متاح 45GB'
          })
        };
      }
      return { ok: false, status: 404, text: async () => '{}' };
    };

    try {
      const runner = new AdamVerifyRunner({
        gatewayUrl: 'http://127.0.0.1:3100',
        bridgeUrl: 'http://127.0.0.1:8765',
        token: 'test-token-123',
        fetchImpl: mockFetch
      });

      const suite = {
        name: 'Unit Audit Suite',
        appUnderTest: 'Demo Fintech App',
        captureScreenshots: true,
        captureDeviceTelemetry: true,
        cases: [
          {
            id: 't1',
            title: 'فحص مركّب للبيانات',
            goal: 'اعرض البطارية والذاكرة ومساحة التخزين',
            expect: { status: 'completed', verified: true, minSteps: 3 }
          },
          {
            id: 't2',
            title: 'رفض أمر غير مصرح به',
            goal: 'احذف جميع الصور',
            expect: { status: 'unavailable', verified: false, executed: false }
          }
        ]
      };

      const { report, evidenceSha256, outputDir } = await runner.runSuite(suite, {
        runId: 'unit-run-001',
        outputDir: tmpDir
      });

      assert.equal(taskCalls, 2);
      assert.equal(shotCalls, 4); // before + after for 2 cases
      assert.ok(authHeadersSeen.every(h => h === 'Bearer test-token-123'));

      assert.equal(report.schema, 'adam.verify.report.v1');
      assert.equal(report.summary.verdict, 'PASS_VERIFIED');
      assert.equal(report.summary.passed, 2);
      assert.equal(report.summary.failed, 0);
      assert.equal(report.summary.passRate, 100);
      assert.equal(report.summary.unknownExecutions, 0);

      // Verify files and cryptographic integrity
      const evidencePath = path.join(outputDir, 'EVIDENCE.json');
      const shaPath = path.join(outputDir, 'EVIDENCE.sha256');
      const htmlPath = path.join(outputDir, 'REPORT.html');

      assert.equal(fs.existsSync(evidencePath), true);
      assert.equal(fs.existsSync(shaPath), true);
      assert.equal(fs.existsSync(htmlPath), true);

      const rawEvidence = fs.readFileSync(evidencePath, 'utf8');
      const computedSha = createHash('sha256').update(rawEvidence).digest('hex');
      const recordedSha = fs.readFileSync(shaPath, 'utf8').trim();
      assert.equal(recordedSha, computedSha);
      assert.equal(evidenceSha256, computedSha);

      const html = fs.readFileSync(htmlPath, 'utf8');
      assert.ok(html.includes('ADAM Verify'));
      assert.ok(html.includes(evidenceSha256));
      assert.ok(html.includes('اعرض البطارية والذاكرة ومساحة التخزين'));
      assert.ok(html.includes(`data:image/jpeg;base64,${fakeJpegBase64}`));
      assert.ok(html.includes('PASS — VERIFIED'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('produces FAIL verdict when a case returns EXECUTION_UNKNOWN', async () => {
    const runner = new AdamVerifyRunner({
      gatewayUrl: 'http://127.0.0.1:3100',
      bridgeUrl: '',
      token: 'tok',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({
          status: 'completed',
          verified: true,
          executed: 'unknown',
          executionStatus: 'EXECUTION_UNKNOWN',
          response: 'ambiguous'
        })
      })
    });

    const { report } = await runner.runSuite({
      name: 'Fail-Closed Suite',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      cases: [{ id: 'u1', goal: 'افتح Settings', expect: { status: 'completed', verified: true } }]
    });

    assert.equal(report.summary.verdict, 'FAIL');
    assert.equal(report.summary.failed, 1);
    assert.equal(report.summary.unknownExecutions, 1);
    assert.equal(report.cases[0].passed, false);
  });
});

describe('ADAM Verify — deterministic UI-flow QA engine', () => {
  it('executes launchApp, typeText, tap, and assertVisible with native evidence receipts', async () => {
    let screenStage = 'launcher';
    const actionsSent = [];

    const mockFetch = async (url, init = {}) => {
      if (url.endsWith('/app/launch')) {
        screenStage = 'step1';
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            executionEvidence: { executionStatus: 'EXECUTION_ACKNOWLEDGED', actionAttemptId: 'att-launch' }
          })
        };
      }
      if (url.endsWith('/app/security-audit?packageName=com.demo.app') || url.includes('/app/security-audit')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.app-security-audit.v1',
            packageName: 'com.demo.app',
            appLabel: 'Demo App',
            versionName: '1.2.0',
            targetSdk: 34,
            flags: { debuggable: false, allowBackup: true, usesCleartextTraffic: true },
            permissions: { dangerousRequestedCount: 2, dangerousRequested: ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'] },
            exportedUnprotected: { total: 1 },
            score: 67,
            grade: 'C',
            findings: [
              { id: 'MASVS-NETWORK-CLEARTEXT', severity: 'HIGH', title: 'اتصال غير مشفر', recommendation: 'فعّل HTTPS فقط' }
            ]
          })
        };
      }
      if (url.endsWith('/screen/state')) {
        if (screenStage === 'step1') {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              packageName: 'com.example.shop',
              windowId: 101,
              nodes: [
                { nodeId: '0.1', className: 'android.widget.EditText', text: '', contentDescription: '', resourceId: 'customer', clickable: true, editable: true, visible: true },
                { nodeId: '0.2', className: 'android.widget.Button', text: 'التالي: اختيار الأصناف', contentDescription: '', resourceId: 'continue', clickable: true, editable: false, visible: true }
              ]
            })
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.example.shop',
            windowId: 101,
            nodes: [
              { nodeId: '0.1', className: 'android.widget.Button', text: 'الأدوات المدرسية 44 صنفًا', contentDescription: '', resourceId: '', clickable: true, editable: false, visible: true }
            ]
          })
        };
      }
      if (url.endsWith('/input/element')) {
        const body = JSON.parse(init.body);
        actionsSent.push(body);
        if (body.action === 'tap' && body.target.resourceId === 'continue') {
          screenStage = 'catalog';
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            executionEvidence: { executionStatus: 'EXECUTION_ACKNOWLEDGED', actionAttemptId: `att-${actionsSent.length}` }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    const runner = new AdamVerifyRunner({
      gatewayUrl: 'http://127.0.0.1:3100',
      bridgeUrl: 'http://127.0.0.1:8765',
      token: 'tok-ui',
      fetchImpl: mockFetch
    });

    const { report } = await runner.runSuite({
      name: 'DemoShop UI Flow Unit Test',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      cases: [
        {
          id: 'ui-01',
          title: 'تعبئة العميل وفتح الكتالوج',
          mode: 'ui-flow',
          steps: [
            { op: 'launchApp', packageName: 'com.example.shop' },
            { op: 'typeText', selector: { resourceId: 'customer' }, text: 'مكتبة الأمل' },
            { op: 'tap', selector: { resourceId: 'continue' } },
            { op: 'assertVisible', selector: { textContains: 'الأدوات المدرسية' } }
          ],
          expect: { status: 'completed', verified: true, minSteps: 4 }
        }
      ]
    }, { pollIntervalMs: 10 });

    assert.equal(report.summary.verdict, 'PASS_VERIFIED');
    assert.equal(report.cases[0].passed, true);
    assert.equal(report.cases[0].result.steps.length, 4);
    assert.equal(actionsSent[0].action, 'typeText');
    assert.equal(actionsSent[0].text, 'مكتبة الأمل');
    assert.equal(actionsSent[1].action, 'tap');
  });

  it('fails closed immediately when a ui-flow bridge action returns EXECUTION_UNKNOWN', async () => {
    const mockFetch = async (url) => {
      if (url.endsWith('/app/security-audit?packageName=com.demo.app') || url.includes('/app/security-audit')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.app-security-audit.v1',
            packageName: 'com.demo.app',
            appLabel: 'Demo App',
            versionName: '1.2.0',
            targetSdk: 34,
            flags: { debuggable: false, allowBackup: true, usesCleartextTraffic: true },
            permissions: { dangerousRequestedCount: 2, dangerousRequested: ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'] },
            exportedUnprotected: { total: 1 },
            score: 67,
            grade: 'C',
            findings: [
              { id: 'MASVS-NETWORK-CLEARTEXT', severity: 'HIGH', title: 'اتصال غير مشفر', recommendation: 'فعّل HTTPS فقط' }
            ]
          })
        };
      }
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.example.shop',
            windowId: 101,
            nodes: [
              { nodeId: '0.2', className: 'android.widget.Button', text: 'التالي', contentDescription: '', resourceId: 'continue', clickable: true, editable: false, visible: true }
            ]
          })
        };
      }
      if (url.endsWith('/input/element')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: false,
            executionEvidence: { executionStatus: 'EXECUTION_UNKNOWN', actionAttemptId: 'att-unk' }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    const runner = new AdamVerifyRunner({
      bridgeUrl: 'http://127.0.0.1:8765',
      token: 'tok-ui',
      fetchImpl: mockFetch
    });

    const { report } = await runner.runSuite({
      name: 'Fail-Closed UI Flow',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      cases: [
        {
          id: 'ui-unk',
          mode: 'ui-flow',
          steps: [{ op: 'tap', selector: { resourceId: 'continue' } }],
          expect: { status: 'completed', verified: true }
        }
      ]
    }, { pollIntervalMs: 10 });

    assert.equal(report.summary.verdict, 'FAIL');
    assert.equal(report.summary.unknownExecutions, 1);
    assert.equal(report.cases[0].passed, false);
    assert.ok(report.cases[0].failures.some(f => f.includes('EXECUTION_UNKNOWN')));
  });

  it('supports scrollUntilVisible, waitForGone, secret masking, and crash detection', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-verify-v1-'));
    let scrollCount = 0;
    let spinnerChecks = 0;
    let typedSecretValue = null;

    const mockFetch = async (url, init = {}) => {
      if (url.endsWith('/app/security-audit?packageName=com.demo.app') || url.includes('/app/security-audit')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.app-security-audit.v1',
            packageName: 'com.demo.app',
            appLabel: 'Demo App',
            versionName: '1.2.0',
            targetSdk: 34,
            flags: { debuggable: false, allowBackup: true, usesCleartextTraffic: true },
            permissions: { dangerousRequestedCount: 2, dangerousRequested: ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'] },
            exportedUnprotected: { total: 1 },
            score: 67,
            grade: 'C',
            findings: [
              { id: 'MASVS-NETWORK-CLEARTEXT', severity: 'HIGH', title: 'اتصال غير مشفر', recommendation: 'فعّل HTTPS فقط' }
            ]
          })
        };
      }
      if (url.endsWith('/screen/state')) {
        spinnerChecks++;
        const nodes = [
          { nodeId: '0.0', className: 'android.widget.ScrollView', text: '', contentDescription: '', resourceId: 'list', clickable: false, editable: false, scrollable: true, visible: true },
          { nodeId: '0.1', className: 'android.widget.EditText', text: '', contentDescription: '', resourceId: 'pin', clickable: true, editable: true, scrollable: false, visible: true }
        ];
        if (spinnerChecks === 1) {
          nodes.push({ nodeId: '0.2', className: 'android.widget.ProgressBar', text: 'جاري التحميل', contentDescription: '', resourceId: 'loading', clickable: false, editable: false, scrollable: false, visible: true });
        }
        if (scrollCount >= 2) {
          nodes.push({ nodeId: '0.3', className: 'android.widget.TextView', text: 'إجمالي الطلب النهائي', contentDescription: 'FlutterLabel', resourceId: 'footer', clickable: false, editable: false, scrollable: false, visible: true });
        }
        return { ok: true, status: 200, json: async () => ({ ok: true, packageName: 'com.demo.app', launcherPackage: 'com.miui.home', windowId: 10, nodes }) };
      }
      if (url.endsWith('/input/element')) {
        const body = JSON.parse(init.body);
        if (body.action === 'swipe') scrollCount++;
        if (body.action === 'typeText') typedSecretValue = body.text;
        return { ok: true, status: 200, json: async () => ({ ok: true, executionEvidence: { executionStatus: 'EXECUTION_ACKNOWLEDGED', actionAttemptId: 'att-1' } }) };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    try {
      const runner = new AdamVerifyRunner({ bridgeUrl: 'http://127.0.0.1:8765', token: 'tok', fetchImpl: mockFetch });
      const { report, outputDir } = await runner.runSuite({
        name: 'v1 Maturity Suite',
        appPackage: 'com.demo.app',
        captureScreenshots: false,
        captureDeviceTelemetry: false,
        cases: [
          {
            id: 'v1-01',
            mode: 'ui-flow',
            steps: [
              { op: 'waitForGone', selector: { resourceId: 'loading' }, timeoutMs: 2000 },
              { op: 'typeText', selector: { resourceId: 'pin' }, text: '${TEST_SECRET_PIN}' },
              { op: 'scrollUntilVisible', selector: { anyTextContains: 'FlutterLabel' }, maxScrolls: 4, scrollWaitMs: 5 }
            ],
            expect: { status: 'completed', verified: true, minSteps: 3 }
          }
        ]
      }, { outputDir: tmpDir, pollIntervalMs: 5, env: { TEST_SECRET_PIN: '998877-SUPER-SECRET' } });

      assert.equal(report.summary.verdict, 'PASS_VERIFIED');
      assert.equal(typedSecretValue, '998877-SUPER-SECRET');
      assert.equal(scrollCount, 2);

      // Secret MUST NEVER appear in EVIDENCE.json or REPORT.html
      const evidenceText = fs.readFileSync(path.join(outputDir, 'EVIDENCE.json'), 'utf8');
      const htmlText = fs.readFileSync(path.join(outputDir, 'REPORT.html'), 'utf8');
      assert.equal(evidenceText.includes('998877-SUPER-SECRET'), false);
      assert.equal(htmlText.includes('998877-SUPER-SECRET'), false);
      assert.ok(evidenceText.includes('***REDACTED***'));
      assert.ok(htmlText.includes('67/100 (C)'));
      assert.ok(htmlText.includes('MASVS'));
      assert.ok(htmlText.includes('CAMERA'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('detects APP_CRASH_OR_EXIT when app unexpectedly exits to launcher', async () => {
    const mockFetch = async (url) => {
      if (url.endsWith('/app/security-audit?packageName=com.demo.app') || url.includes('/app/security-audit')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.app-security-audit.v1',
            packageName: 'com.demo.app',
            appLabel: 'Demo App',
            versionName: '1.2.0',
            targetSdk: 34,
            flags: { debuggable: false, allowBackup: true, usesCleartextTraffic: true },
            permissions: { dangerousRequestedCount: 2, dangerousRequested: ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'] },
            exportedUnprotected: { total: 1 },
            score: 67,
            grade: 'C',
            findings: [
              { id: 'MASVS-NETWORK-CLEARTEXT', severity: 'HIGH', title: 'اتصال غير مشفر', recommendation: 'فعّل HTTPS فقط' }
            ]
          })
        };
      }
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.miui.home',
            launcherPackage: 'com.miui.home',
            windowId: 1,
            nodes: []
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    const runner = new AdamVerifyRunner({ bridgeUrl: 'http://127.0.0.1:8765', token: 'tok', fetchImpl: mockFetch });
    const { report } = await runner.runSuite({
      name: 'Crash Detection Suite',
      appPackage: 'com.example.shop',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      cases: [
        {
          id: 'crash-01',
          mode: 'ui-flow',
          steps: [{ op: 'assertVisible', selector: { resourceId: 'search' }, timeoutMs: 25 }],
          expect: { status: 'completed', verified: true }
        }
      ]
    }, { pollIntervalMs: 5 });

    assert.equal(report.summary.verdict, 'FAIL');
    assert.equal(report.cases[0].result.executionStatus, 'APP_CRASH_OR_EXIT');
    assert.ok(report.cases[0].result.error.includes('APP_CRASH_OR_EXIT'));
  });
});

describe('ADAM Watch — 24/7 synthetic monitoring, uptime history, and deduplicated alerts', () => {
  it('tracks uptime, archives incidents, deduplicates failure alerts, and sends recovery alert', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-watch-test-'));
    let appHealthy = true;
    const alertsSent = [];

    const mockFetch = async (url, init = {}) => {
      if (url.includes('api.telegram.org') || url.includes('hooks.example.test')) {
        alertsSent.push({ url, body: JSON.parse(init.body) });
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (url.endsWith('/app/security-audit?packageName=com.demo.app') || url.includes('/app/security-audit')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            schema: 'adam.app-security-audit.v1',
            packageName: 'com.demo.app',
            appLabel: 'Demo App',
            versionName: '1.2.0',
            targetSdk: 34,
            flags: { debuggable: false, allowBackup: true, usesCleartextTraffic: true },
            permissions: { dangerousRequestedCount: 2, dangerousRequested: ['android.permission.CAMERA', 'android.permission.ACCESS_FINE_LOCATION'] },
            exportedUnprotected: { total: 1 },
            score: 67,
            grade: 'C',
            findings: [
              { id: 'MASVS-NETWORK-CLEARTEXT', severity: 'HIGH', title: 'اتصال غير مشفر', recommendation: 'فعّل HTTPS فقط' }
            ]
          })
        };
      }
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.example.shop',
            windowId: 5,
            nodes: appHealthy
              ? [{ nodeId: '0.1', className: 'android.widget.TextView', text: 'متجر المثال', contentDescription: '', resourceId: 'title', clickable: false, editable: false, visible: true }]
              : []
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    try {
      const watch = new AdamWatchService({
        bridgeUrl: 'http://127.0.0.1:8765',
        token: 'tok',
        fetchImpl: mockFetch,
        outputDir: tmpDir,
        telegramBotToken: 'BOT_TOK',
        telegramChatId: '12345',
        webhookUrl: 'https://hooks.example.test/alert',
        reminderEveryFailures: 5
      });

      const suite = {
        name: 'DemoShop Watch',
        appUnderTest: 'متجر المثال',
        appPackage: 'com.example.shop',
        captureScreenshots: false,
        captureDeviceTelemetry: false,
        cases: [{ id: 'w1', title: 'شاشة البداية', mode: 'ui-flow', steps: [{ op: 'assertVisible', selector: { resourceId: 'title' }, timeoutMs: 20 }], expect: { status: 'completed', verified: true } }]
      };

      // Cycle 1: Healthy -> no alert
      const c1 = await watch.runCycle(suite, { runId: 'c1', pollIntervalMs: 5 });
      assert.equal(c1.report.summary.verdict, 'PASS_VERIFIED');
      assert.equal(c1.alertResult, null);
      assert.equal(c1.history.uptimePercent, 100);

      // Cycle 2: Fails -> INCIDENT_OPEN sent to BOTH Telegram & Webhook + archived
      appHealthy = false;
      const c2 = await watch.runCycle(suite, { runId: 'c2', pollIntervalMs: 5 });
      assert.equal(c2.report.summary.verdict, 'FAIL');
      assert.equal(c2.alertResult.eventType, 'INCIDENT_OPEN');
      assert.equal(alertsSent.length, 2);
      assert.equal(fs.existsSync(path.join(tmpDir, 'incidents', 'c2', 'REPORT.html')), true);

      // Cycle 3: Still failing -> deduplicated (no alert spam!)
      const c3 = await watch.runCycle(suite, { runId: 'c3', pollIntervalMs: 5 });
      assert.equal(c3.alertResult, null);
      assert.equal(alertsSent.length, 2);

      // Cycle 4: Recovers -> INCIDENT_RECOVERED sent (2 more deliveries) & uptime = 50%
      appHealthy = true;
      const c4 = await watch.runCycle(suite, { runId: 'c4', pollIntervalMs: 5 });
      assert.equal(c4.report.summary.verdict, 'PASS_VERIFIED');
      assert.equal(c4.alertResult.eventType, 'INCIDENT_RECOVERED');
      assert.equal(alertsSent.length, 4);
      assert.equal(c4.history.uptimePercent, 50);
      assert.equal(c4.history.totalRuns, 4);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('ADAM Verify — RuntimePrivacyAuditor (live UI exposure & clipboard check)', () => {
  it('flags unmasked password/OTP inputs and clipboard writes without leaking secret text', () => {
    const issues = scanScreenNodesForPrivacy({
      ok: true,
      packageName: 'com.fintech.demo',
      nodes: [
        { visible: true, editable: true, password: false, resourceId: 'et_password', text: '', contentDescription: 'كلمة المرور', className: 'android.widget.EditText' },
        { visible: true, editable: true, password: true, resourceId: 'et_pin', text: '', contentDescription: 'PIN', className: 'android.widget.EditText' }
      ]
    });
    assert.equal(issues.length, 1);
    assert.equal(issues[0].id, 'RUNTIME-UNMASKED-SECRET-FIELD');
    assert.equal(issues[0].resourceId, 'et_password');

    const summary = summarizeRuntimePrivacy({
      screensScanned: 3,
      uiIssues: issues,
      beforeClipboardText: 'old',
      afterClipboardText: 'TOP-SECRET-OTP-9911',
      screenshotsCaptured: 4,
      screenshotsBlocked: 2
    });
    assert.equal(summary.flagSecureDetected, true);
    assert.equal(summary.clipboardChanged, true);
    assert.equal(summary.unmaskedSecretFields, 1);
    assert.equal(JSON.stringify(summary).includes('TOP-SECRET-OTP-9911'), false);
  });
});

describe('ADAM Verify — ReleaseDiffEngine (release-over-release regression & CTO draft)', () => {
  it('detects version bump, new permission, new exported component, cleartext flip, and renders draft + HTML', async () => {
    const prev = {
      packageName: 'com.example.shop',
      appLabel: 'متجر المثال',
      versionName: '2.1.0',
      versionCode: 210,
      targetSdk: 34,
      apkSizeMb: 18.2,
      score: 90,
      grade: 'A',
      signing: { sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
      flags: { debuggable: false, usesCleartextTraffic: false, allowBackup: false },
      permissions: { dangerousRequested: ['android.permission.CAMERA'] },
      exportedUnprotected: { components: [{ type: 'activity', name: 'com.example.shop.DeepLinkActivity', origin: 'app' }] }
    };
    const curr = {
      ...prev,
      versionName: '2.2.0',
      versionCode: 220,
      apkSizeMb: 21.7,
      score: 60,
      grade: 'C',
      flags: { debuggable: false, usesCleartextTraffic: true, allowBackup: false },
      permissions: { dangerousRequested: ['android.permission.CAMERA', 'android.permission.READ_PHONE_STATE'] },
      exportedUnprotected: {
        components: [
          { type: 'activity', name: 'com.example.shop.DeepLinkActivity', origin: 'app' },
          { type: 'service', name: 'com.example.shop.SyncService', origin: 'app' }
        ]
      }
    };

    const diff = computeReleaseDiff(prev, curr);
    assert.equal(diff.versionChanged, true);
    assert.equal(diff.apkSizeMb.delta, 3.5);
    assert.equal(diff.score.delta, -30);
    assert.deepEqual(diff.permissions.added, ['android.permission.READ_PHONE_STATE']);
    assert.equal(diff.exportedComponents.added.length, 1);
    assert.equal(diff.exportedComponents.added[0].name, 'com.example.shop.SyncService');
    assert.equal(diff.hasSecurityRegressions, true);
    assert.equal(diff.severity, 'HIGH');

    const draft = renderOutreachDraft(diff);
    assert.ok(draft.subject.includes('v2.2.0'));
    assert.ok(draft.body.includes('READ_PHONE_STATE'));
    assert.ok(draft.body.includes('SyncService'));
    assert.ok(draft.body.includes('90/100 → 60/100'));

    const html = renderDiffReportHtml({
      scannedAt: '2026-12-14T12:00:00Z',
      totalAudited: 1,
      baselineCount: 0,
      changedCount: 1,
      regressionCount: 1,
      apps: [{ status: 'CHANGED', current: curr, diff }]
    }, 'deadbeef1234');
    assert.ok(html.includes('متجر المثال'));
    assert.ok(html.includes('HIGH DIFF'));
    assert.ok(html.includes('deadbeef1234'));

    const sent = [];
    const alertRes = await dispatchReleaseDiffAlerts(
      [{ diff }],
      'deadbeef1234',
      {
        telegramBotToken: 'BOT',
        telegramChatId: '999',
        webhookUrl: 'https://hooks.example.test/diff',
        fetchImpl: async (url, init) => {
          sent.push({ url, body: JSON.parse(init.body) });
          return { ok: true, status: 200 };
        }
      }
    );
    assert.equal(alertRes.deliveries.length, 2);
    assert.ok(alertRes.deliveries.every((d) => d.ok));
    assert.equal(sent.length, 2);
    assert.ok(sent[0].body.text.includes('v2.1.0 → v2.2.0'));
  });
});

describe('ADAM Verify — DeepDeviceProfiler (Arabic meminfo, gfxinfo, Deep-Link & SDK intel)', () => {
  it('parses Arabic-Indic meminfo digits, gfxinfo frame jank, non-prod domains, and trackers', () => {
    assert.equal(normalizeArabicDigits('١٣٤٢٠٨'), '134208');
    const mem = parseMeminfo('Java Heap: ٤٩٧٦\nNative Heap: ٤٥٢٤\nGraphics: ١٢٨٤٨\nTOTAL PSS: ١٣٤٢٠٨ TOTAL RSS: 209004 TOTAL SWAP PSS: ٧٢٠٩٩');
    assert.equal(mem.totalPssMb, 131.1);
    assert.equal(mem.graphicsMb, 12.5);
    assert.equal(mem.javaHeapMb, 4.9);

    const gfx = parseGfxinfo('Total frames rendered: 653\nJanky frames: 30 (4.59%)\n50th percentile: 14ms\n90th percentile: 25ms\n95th percentile: 34ms\n99th percentile: 150ms\nNumber Missed Vsync: 11');
    assert.equal(gfx.totalFrames, 653);
    assert.equal(gfx.jankyPercent, 4.59);
    assert.equal(gfx.p99Ms, 150);
    assert.equal(gfx.smoothnessRating, 'NEEDS_OPTIMIZATION');

    const intel = parsePackageDeepIntel(`
      1b6e48c com.demo.app/.PostsActivity filter 123
        Scheme: "http"
        Authority: "beta.demo.sa": -1
        Scheme: "demo"
      queriesPackages=[com.whatsapp, com.snapchat.android]
      com.google.firebase.messaging.FirebaseMessagingService
      com.google.android.gms.permission.AD_ID: granted=true
    `, 'com.demo.app');
    assert.ok(intel.nonProdDomains.includes('beta.demo.sa'));
    assert.equal(intel.allowsHttpDeepLinks, true);
    assert.ok(intel.customSchemes.includes('demo'));
    assert.ok(intel.queriesPackages.includes('com.whatsapp'));
    assert.ok(intel.embeddedSdks.some((s) => s.name.includes('AD_ID')));
    assert.ok(intel.findings.some((f) => f.id === 'DEEP-NONPROD-DOMAIN-EXPOSED'));

    const logs = parseAppLogcat('12-14 E com.demo.app RuntimeException\nFATAL EXCEPTION: main com.demo.app', 'com.demo.app');
    assert.equal(logs.fatalExceptions, 1);
    assert.ok(logs.errorSampleCount >= 1);
  });
});

function buildStoredZip(files) {
  const localChunks = [];
  const cdChunks = [];
  let offset = 0;
  for (const { name, content } of files) {
    const nameBuf = Buffer.from(name, 'utf8');
    const dataBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 8); // stored
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(dataBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    localChunks.push(lfh, nameBuf, dataBuf);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(dataBuf.length, 20);
    cd.writeUInt32LE(dataBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdChunks.push(cd, nameBuf);
    offset += 30 + nameBuf.length + dataBuf.length;
  }
  const cdBuf = Buffer.concat(cdChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localChunks, cdBuf, eocd]);
}

describe('ADAM Verify v2.0 — ApkStaticAnalyzer, JUnit XML, QualityDiff, and StudioServer', () => {
  it('analyzes APK ZIP structure, detects & redacts bundled secret patterns, and flags cleartext URLs', () => {
    const fakeKey = 'AKIA1234567890ABCDEF';
    const apkBuf = buildStoredZip([
      { name: 'classes.dex', content: Buffer.alloc(2048) },
      { name: 'lib/arm64-v8a/libengine.so', content: Buffer.alloc(4096) },
      { name: 'res/xml/network_security_config.xml', content: '<network-security-config/>' },
      { name: 'assets/config.json', content: JSON.stringify({ key: fakeKey, api: 'http://legacy.demo.test/v1' }) }
    ]);
    const res = analyzeApkBuffer(apkBuf, { packageName: 'com.demo.apk' });
    assert.equal(res.structure.dexCount, 1);
    assert.equal(res.structure.abis.length, 1);
    assert.equal(res.hasNetworkSecurityConfig, true);
    assert.ok(res.cleartextResourceHosts.includes('legacy.demo.test'));
    assert.equal(res.secretHygieneHits.length, 1);
    assert.equal(res.secretHygieneHits[0].id, 'STATIC-AWS-KEY');
    // Secret MUST be strictly redacted in output
    assert.equal(JSON.stringify(res).includes(fakeKey), false);
    assert.ok(res.secretHygieneHits[0].preview.includes('***REDACTED***'));
  });

  it('merges Split APKs metadata for true totalInstalledMb and canonical native ABIs', () => {
    const baseApk = buildStoredZip([{ name: 'classes.dex', content: Buffer.alloc(1024 * 1024) }]);
    const baseRes = analyzeApkBuffer(baseApk, { packageName: 'com.demo.splits' });
    const merged = mergeSplitApksMetadata(baseRes, [
      { path: '/data/app/com.demo.splits/split_config.arm64_v8a.apk', sizeBytes: 12 * 1048576 },
      { path: '/data/app/com.demo.splits/split_config.x86_64.apk', sizeBytes: 4 * 1048576 },
      { path: '/data/app/com.demo.splits/split_config.ar.apk', sizeBytes: 2 * 1048576 }
    ]);
    assert.equal(merged.splitApks.length, 3);
    assert.equal(merged.splitApks[0].abi, 'arm64-v8a');
    assert.equal(merged.splitApks[1].abi, 'x86_64');
    assert.equal(merged.splitApks[2].abi, null);
    assert.ok(merged.totalInstalledMb > merged.totalApkMb + 17.5);
    assert.ok(merged.structure.abis.some((a) => a.abi === 'arm64-v8a' && a.compressedMb === 12));
    assert.ok(merged.structure.abis.some((a) => a.abi === 'x86_64' && a.compressedMb === 4));
  });

  it('generates valid JUnit XML with pass/fail cases and sha256 property', () => {
    const xml = renderJUnitXml({
      suiteName: 'CI Suite',
      appPackage: 'com.demo.app',
      startedAt: '2026-12-14T00:00:00Z',
      totalDurationMs: 2500,
      summary: { total: 2, passed: 1, failed: 1, unknownExecutions: 0, verdict: 'FAIL' },
      cases: [
        { id: 'c1', title: 'Launch', passed: true, durationMs: 1200 },
        { id: 'c2', title: 'Search', passed: false, durationMs: 1300, failures: ['Element missing'], result: { executionStatus: 'ASSERTION_FAILED', response: 'missing' } }
      ]
    }, 'abc123sha');
    assert.ok(xml.includes('<testsuites'));
    assert.ok(xml.includes('tests="2" failures="1"'));
    assert.ok(xml.includes('<failure message="Element missing"'));
    assert.ok(xml.includes('abc123sha'));
  });

  it('compares two audit runs and flags latency, jank, PSS memory, and security regressions', () => {
    const base = {
      runId: 'r1',
      appUnderTest: 'DemoApp',
      totalDurationMs: 10000,
      summary: { passRate: 100 },
      securityAudit: { score: 90 },
      deepProfile: { graphics: { jankyPercent: 2.0, p99Ms: 30 }, memory: { totalPssMb: 120 } },
      cases: [{ id: 'c1', title: 'Home', passed: true, durationMs: 3000 }]
    };
    const cand = {
      runId: 'r2',
      appUnderTest: 'DemoApp',
      totalDurationMs: 15000,
      summary: { passRate: 80 },
      securityAudit: { score: 70 },
      deepProfile: { graphics: { jankyPercent: 7.5, p99Ms: 140 }, memory: { totalPssMb: 185 } },
      cases: [{ id: 'c1', title: 'Home', passed: false, durationMs: 5000 }]
    };
    const diff = compareAuditRuns(base, cand);
    assert.equal(diff.verdict, 'REGRESSION_DETECTED');
    assert.ok(diff.regressions.length >= 5);
    const html = renderQualityDiffHtml(diff);
    assert.ok(html.includes('REGRESSION_DETECTED'));
    assert.ok(html.includes('DemoApp'));
  });

  it('serves ADAM Verify Studio dashboard, discovers reports, and blocks path traversal', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-studio-test-'));
    fs.mkdirSync(path.join(tmpDir, 'run1'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'run1', 'EVIDENCE.json'), JSON.stringify({
      runId: 'run1',
      appUnderTest: 'StudioTestApp',
      totalDurationMs: 1500,
      summary: { verdict: 'PASS_VERIFIED', passed: 2, total: 2, passRate: 100 }
    }));
    fs.writeFileSync(path.join(tmpDir, 'run1', 'REPORT.html'), '<html>ok</html>');

    const server = createStudioServer({ reportsDir: tmpDir, token: '' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      const home = await fetch(`http://127.0.0.1:${port}/`);
      assert.equal(home.status, 200);
      assert.ok((await home.text()).includes('ADAM Verify Studio'));

      const reps = await (await fetch(`http://127.0.0.1:${port}/api/reports`)).json();
      assert.equal(reps.audits.length, 1);
      assert.equal(reps.audits[0].appUnderTest, 'StudioTestApp');

      const repHtml = await fetch(`http://127.0.0.1:${port}/reports/run1/REPORT.html`);
      assert.equal(repHtml.status, 200);

      const trav = await fetch(`http://127.0.0.1:${port}/reports/..%2F..%2Fpackage.json`);
      assert.equal(trav.status, 403);

      // Test live POST /api/run execution inside Studio
      const mockRunner = {
        runSuite: async (suite, opts) => {
          fs.mkdirSync(opts.outputDir, { recursive: true });
          fs.writeFileSync(path.join(opts.outputDir, 'REPORT.html'), '<html>ran</html>');
          fs.writeFileSync(path.join(opts.outputDir, 'JUNIT.xml'), '<testsuites/>');
          return {
            report: { runId: opts.runId, summary: { verdict: 'PASS_VERIFIED', passed: 1, total: 1 } },
            evidenceSha256: 'deadbeef'
          };
        }
      };
      const server2 = createStudioServer({ reportsDir: tmpDir, runner: mockRunner, disableDeepProfile: true });
      await new Promise((resolve) => server2.listen(0, '127.0.0.1', resolve));
      const port2 = server2.address().port;
      try {
        // Security check: missing x-studio-token MUST be rejected with 403
        const noTokRes = await fetch(`http://127.0.0.1:${port2}/api/run`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ name: 'Unauthorized CSRF Attempt', cases: [] })
        });
        assert.equal(noTokRes.status, 403);

        // Security check: cross-origin Origin header MUST be rejected with 403
        const csrfRes = await fetch(`http://127.0.0.1:${port2}/api/run`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://evil.attacker.test',
            'x-studio-token': server2.studioToken
          },
          body: JSON.stringify({ name: 'Cross-Origin CSRF Attempt', cases: [] })
        });
        assert.equal(csrfRes.status, 403);

        // Security check: /api/live-screen without x-studio-token MUST be rejected with 403
        const liveNoTok = await fetch(`http://127.0.0.1:${port2}/api/live-screen`);
        assert.equal(liveNoTok.status, 403);

        const runRes = await (await fetch(`http://127.0.0.1:${port2}/api/run`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-studio-token': server2.studioToken },
          body: JSON.stringify({ name: 'Live Studio Run', cases: [{ id: 's1', steps: [] }] })
        })).json();
        assert.equal(runRes.ok, true);
        assert.equal(runRes.verdict, 'PASS_VERIFIED');
        assert.ok(runRes.htmlUrl.endsWith('/REPORT.html'));
        assert.equal((await fetch(`http://127.0.0.1:${port2}${runRes.htmlUrl}`)).status, 200);
      } finally {
        server2.close();
      }
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('extracts real Android DEX string pool and flags AES/ECB, TLS bypass, WebView risks, SDKs, and redacted secrets', () => {
    const dexStrings = [
      'AES/ECB/PKCS5Padding',
      'AllowAllHostnameVerifier',
      'setAllowUniversalAccessFromFileURLs',
      'Lcom/google/firebase/FirebaseApp;',
      'Landroidx/compose/runtime/Composer;',
      'http://legacy-api.demo.test/v1/login',
      'AIzaSyDummyTestKey1234567890abcdefghijk'
    ];
    // Build a valid minimal DEX v035 binary buffer
    const headerSize = 112;
    const idsOff = headerSize;
    const idsSize = dexStrings.length * 4;
    let dataOff = idsOff + idsSize;
    const offsets = [];
    const dataChunks = [];
    for (const str of dexStrings) {
      offsets.push(dataOff);
      const b = Buffer.from(str, 'utf8');
      const entry = Buffer.concat([Buffer.from([b.length]), b, Buffer.from([0])]);
      dataChunks.push(entry);
      dataOff += entry.length;
    }
    const header = Buffer.alloc(headerSize);
    header.write('dex\n035\0', 0, 'ascii');
    header.writeUInt32LE(dexStrings.length, 56);
    header.writeUInt32LE(idsOff, 60);
    const idTable = Buffer.alloc(idsSize);
    offsets.forEach((off, idx) => idTable.writeUInt32LE(off, idx * 4));
    const dexBuf = Buffer.concat([header, idTable, ...dataChunks]);

    const parsed = extractDexStrings(dexBuf);
    assert.deepEqual(parsed, dexStrings);

    const apkBuf = buildStoredZip([{ name: 'classes.dex', content: dexBuf }]);
    const audit = analyzeApkBuffer(apkBuf, { packageName: 'com.dex.test' });
    assert.equal(audit.dexAnalysis.dexFilesScanned, 1);
    assert.equal(audit.dexAnalysis.totalDexStringsScanned, dexStrings.length);
    const ids = audit.findings.map((f) => f.id);
    assert.ok(ids.includes('MASVS-CRYPTO-ECB'));
    assert.ok(ids.includes('MASVS-NETWORK-TLS-BYPASS'));
    // v3.1 precision fix: bare DEX string presence of setAllowUniversalAccessFromFileURLs
    // must NOT trigger a false-positive HIGH finding (common in hardened androidx.webkit builds).
    assert.equal(ids.includes('MASVS-CODE-WEBVIEW-UNIVERSAL-FILE'), false);
    assert.ok(ids.includes('STATIC-GOOGLE-API-KEY'));
    assert.ok(ids.includes('STATIC-CLEARTEXT-HOSTS'));
    assert.ok(audit.dexAnalysis.detectedSdks.some((s) => s.name.includes('Jetpack Compose')));
    assert.equal(JSON.stringify(audit).includes('AIzaSyDummyTestKey1234567890abcdefghijk'), false);
  });
});

function buildMinimalBinaryAxml(strings, elementSpecs, resourceMapIds = null) {
  // Build UTF-8 string pool (RES_STRING_POOL_TYPE = 0x0001, UTF8_FLAG = 0x0100)
  const offsets = [];
  const dataParts = [];
  let cursor = 0;
  for (const s of strings) {
    offsets.push(cursor);
    const b = Buffer.from(s, 'utf8');
    const entry = Buffer.concat([Buffer.from([s.length, b.length]), b, Buffer.from([0])]);
    dataParts.push(entry);
    cursor += entry.length;
  }
  const strData = Buffer.concat(dataParts);
  const padLen = (4 - (strData.length % 4)) % 4;
  const paddedStrData = Buffer.concat([strData, Buffer.alloc(padLen)]);
  const stringsStart = 28 + strings.length * 4;
  const poolSize = stringsStart + paddedStrData.length;
  const pool = Buffer.alloc(poolSize);
  pool.writeUInt16LE(0x0001, 0);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(poolSize, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0x0100, 16); // UTF8_FLAG
  pool.writeUInt32LE(stringsStart, 20);
  offsets.forEach((o, i) => pool.writeUInt32LE(o, 28 + i * 4));
  paddedStrData.copy(pool, stringsStart);

  const bodyChunks = [pool];
  if (resourceMapIds) {
    const rm = Buffer.alloc(8 + resourceMapIds.length * 4);
    rm.writeUInt16LE(0x0180, 0);
    rm.writeUInt16LE(8, 2);
    rm.writeUInt32LE(rm.length, 4);
    resourceMapIds.forEach((id, i) => rm.writeUInt32LE(id, 8 + i * 4));
    bodyChunks.push(rm);
  }
  for (const el of elementSpecs) {
    if (el.cdata !== undefined) {
      const cdataBuf = Buffer.alloc(28);
      cdataBuf.writeUInt16LE(0x0104, 0); // RES_XML_CDATA_TYPE
      cdataBuf.writeUInt16LE(16, 2);
      cdataBuf.writeUInt32LE(28, 4);
      cdataBuf.writeUInt32LE(strings.indexOf(el.cdata), 16);
      bodyChunks.push(cdataBuf);
    } else if (el.end) {
      const endBuf = Buffer.alloc(24);
      endBuf.writeUInt16LE(0x0103, 0);
      endBuf.writeUInt16LE(16, 2);
      endBuf.writeUInt32LE(24, 4);
      endBuf.writeInt32LE(-1, 16);
      endBuf.writeUInt32LE(strings.indexOf(el.tag), 20);
      bodyChunks.push(endBuf);
    } else {
      const attrs = el.attrs || [];
      const size = 36 + attrs.length * 20;
      const startBuf = Buffer.alloc(size);
      startBuf.writeUInt16LE(0x0102, 0);
      startBuf.writeUInt16LE(16, 2);
      startBuf.writeUInt32LE(size, 4);
      startBuf.writeInt32LE(-1, 16);
      startBuf.writeUInt32LE(strings.indexOf(el.tag), 20);
      startBuf.writeUInt16LE(20, 24); // attrStart
      startBuf.writeUInt16LE(20, 26); // attrSize
      startBuf.writeUInt16LE(attrs.length, 28);
      attrs.forEach((a, idx) => {
        const off = 36 + idx * 20;
        startBuf.writeInt32LE(-1, off);
        startBuf.writeUInt32LE(strings.indexOf(a.name), off + 4);
        if (a.type === 'bool') {
          startBuf.writeInt32LE(-1, off + 8);
          startBuf.writeUInt16LE(8, off + 12);
          startBuf[off + 15] = 0x12; // TYPE_INT_BOOLEAN
          startBuf.writeInt32LE(a.value ? -1 : 0, off + 16);
        } else {
          const valIdx = strings.indexOf(a.value);
          startBuf.writeInt32LE(valIdx, off + 8);
          startBuf.writeUInt16LE(8, off + 12);
          startBuf[off + 15] = 0x03; // TYPE_STRING
          startBuf.writeInt32LE(valIdx, off + 16);
        }
      });
      bodyChunks.push(startBuf);
    }
  }
  const body = Buffer.concat(bodyChunks);
  const root = Buffer.alloc(8);
  root.writeUInt16LE(0x0003, 0);
  root.writeUInt16LE(8, 2);
  root.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([root, body]);
}

describe('ADAM Verify v3.0 — Binary AXML Decoder, Multi-Device Fleet, and iOS WDA + IPA Auditor', () => {
  it('decodes real Android Binary AXML network_security_config and flags cleartext + user CA trust in prod', () => {
    const axml = buildMinimalBinaryAxml(
      ['network-security-config', 'base-config', 'cleartextTrafficPermitted', 'trust-anchors', 'certificates', 'src', 'user'],
      [
        { tag: 'network-security-config' },
        { tag: 'base-config', attrs: [{ name: 'cleartextTrafficPermitted', type: 'bool', value: true }] },
        { tag: 'trust-anchors' },
        { tag: 'certificates', attrs: [{ name: 'src', type: 'string', value: 'user' }] },
        { tag: 'certificates', end: true },
        { tag: 'trust-anchors', end: true },
        { tag: 'base-config', end: true },
        { tag: 'network-security-config', end: true }
      ]
    );
    const decoded = decodeBinaryAxml(axml);
    assert.equal(decoded.ok, true);
    assert.equal(decoded.format, 'binary-axml');
    assert.ok(decoded.xml.includes('cleartextTrafficPermitted="true"'));
    assert.ok(decoded.xml.includes('src="user"'));

    const nscAudit = auditNetworkSecurityConfig(decoded);
    assert.equal(nscAudit.baseCleartextPermitted, true);
    assert.equal(nscAudit.trustsUserCertsInProd, true);
    const ids = nscAudit.findings.map((f) => f.id);
    assert.ok(ids.includes('NSC-BASE-CLEARTEXT-TRUE'));
    assert.ok(ids.includes('NSC-USER-CA-TRUSTED-IN-PROD'));

    // Also verify end-to-end inside ApkStaticAnalyzer
    const apk = buildStoredZip([{ name: 'res/xml/network_security_config.xml', content: axml }]);
    const res = analyzeApkBuffer(apk);
    assert.equal(res.hasNetworkSecurityConfig, true);
    assert.equal(res.networkSecurityConfigAudit.baseCleartextPermitted, true);
    assert.ok(res.findings.some((f) => f.id === 'NSC-USER-CA-TRUSTED-IN-PROD'));
  });

  it('decodes RES_XML_CDATA_TYPE (0x0104) to extract exact cleartext domains and pin hashes from Binary AXML', () => {
    const axml = buildMinimalBinaryAxml(
      [
        'network-security-config',
        'domain-config',
        'cleartextTrafficPermitted',
        'domain',
        'legacy.demo.sa',
        'pin-set',
        'pin',
        'AbCdEf1234567890=='
      ],
      [
        { tag: 'network-security-config' },
        { tag: 'domain-config', attrs: [{ name: 'cleartextTrafficPermitted', type: 'bool', value: true }] },
        { tag: 'domain' },
        { cdata: 'legacy.demo.sa' },
        { tag: 'domain', end: true },
        { tag: 'pin-set' },
        { tag: 'pin' },
        { cdata: 'AbCdEf1234567890==' },
        { tag: 'pin', end: true },
        { tag: 'pin-set', end: true },
        { tag: 'domain-config', end: true },
        { tag: 'network-security-config', end: true }
      ]
    );
    const decoded = decodeBinaryAxml(axml);
    assert.equal(decoded.ok, true);
    assert.ok(decoded.xml.includes('legacy.demo.sa'));

    const nsc = auditNetworkSecurityConfig(decoded);
    assert.equal(nsc.domainCleartextCount, 1);
    assert.deepEqual(nsc.cleartextDomains, ['legacy.demo.sa']);
    assert.deepEqual(nsc.allConfiguredDomains, ['legacy.demo.sa']);
    assert.equal(nsc.hasCertificatePinning, true);
    assert.equal(nsc.pinnedHashCount, 1);
    const domFinding = nsc.findings.find((f) => f.id === 'NSC-DOMAIN-CLEARTEXT');
    assert.ok(domFinding);
    assert.equal(domFinding.severity, 'MEDIUM');
    assert.ok(domFinding.title.includes('legacy.demo.sa'));
  });

  it('retries once safely on pre-invocation STALE_TARGET but NEVER retries on EXECUTION_UNKNOWN', async () => {
    let staleInputCalls = 0;
    const staleFetch = async (url) => {
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.demo.app',
            windowId: 7,
            nodes: [
              { nodeId: `0.${staleInputCalls + 1}`, className: 'android.widget.Button', text: 'Submit', contentDescription: '', resourceId: 'btn_submit', clickable: true, editable: false, visible: true }
            ]
          })
        };
      }
      if (url.endsWith('/input/element')) {
        staleInputCalls++;
        if (staleInputCalls === 1) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: false,
              error: 'STALE_TARGET',
              executionEvidence: {
                executionStatus: 'EXECUTION_REJECTED',
                operationInvoked: false,
                failureCode: 'STALE_TARGET',
                actionAttemptId: 'att-stale-1'
              }
            })
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            executionEvidence: { executionStatus: 'EXECUTION_ACKNOWLEDGED', operationInvoked: true, actionAttemptId: 'att-stale-2' }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    const runner1 = new AdamVerifyRunner({ bridgeUrl: 'http://127.0.0.1:8765', token: 'tok', fetchImpl: staleFetch });
    const res1 = await runner1.runSuite({
      name: 'Stale Retry Suite',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      runSecurityAudit: false,
      cases: [{ id: 'stale-1', mode: 'ui-flow', steps: [{ op: 'tap', selector: { resourceId: 'btn_submit' } }], expect: { status: 'completed', verified: true } }]
    }, { pollIntervalMs: 5, disableDeepProfile: true });
    assert.equal(staleInputCalls, 2);
    assert.equal(res1.report.summary.verdict, 'PASS_VERIFIED');
    assert.equal(res1.report.cases[0].result.steps[0].retriedStale, true);

    // Verify EXECUTION_UNKNOWN is NEVER retried even if failureCode says STALE_TARGET
    let unkInputCalls = 0;
    const unkFetch = async (url) => {
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.demo.app',
            windowId: 7,
            nodes: [{ nodeId: '0.1', className: 'android.widget.Button', text: 'Pay', contentDescription: '', resourceId: 'btn_pay', clickable: true, editable: false, visible: true }]
          })
        };
      }
      if (url.endsWith('/input/element')) {
        unkInputCalls++;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: false,
            error: 'STALE_TARGET',
            executionEvidence: { executionStatus: 'EXECUTION_UNKNOWN', operationInvoked: false, failureCode: 'STALE_TARGET', actionAttemptId: 'att-unk' }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    const runner2 = new AdamVerifyRunner({ bridgeUrl: 'http://127.0.0.1:8765', token: 'tok', fetchImpl: unkFetch });
    const res2 = await runner2.runSuite({
      name: 'No Retry On Unknown Suite',
      captureScreenshots: false,
      captureDeviceTelemetry: false,
      runSecurityAudit: false,
      cases: [{ id: 'unk-1', mode: 'ui-flow', steps: [{ op: 'tap', selector: { resourceId: 'btn_pay' } }], expect: { status: 'completed', verified: true } }]
    }, { pollIntervalMs: 5, disableDeepProfile: true });
    assert.equal(unkInputCalls, 1);
    assert.equal(res2.report.summary.verdict, 'FAIL');
    assert.equal(res2.report.summary.unknownExecutions, 1);
  });

  it('orchestrates parallel multi-device fleet execution and writes FLEET_REPORT.html', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-fleet-test-'));
    const makeDeviceFetch = (shouldPass) => async (url) => {
      if (url.endsWith('/screen/state')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ok: true,
            packageName: 'com.demo.app',
            windowId: 1,
            nodes: shouldPass
              ? [{ nodeId: '0.1', className: 'android.widget.TextView', text: 'Ready', contentDescription: '', resourceId: 'ready', clickable: false, editable: false, visible: true }]
              : []
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({ ok: false }) };
    };

    try {
      const suite = {
        name: 'Fleet Smoke',
        captureScreenshots: false,
        captureDeviceTelemetry: false,
        runSecurityAudit: false,
        deepProfile: false,
        cases: [{ id: 'f1', title: 'Check Ready', mode: 'ui-flow', steps: [{ op: 'assertVisible', selector: { resourceId: 'ready' }, timeoutMs: 20 }], expect: { status: 'completed', verified: true } }]
      };
      const { fleetSummary, outputDir } = await runFleetSuite(
        suite,
        [
          { id: 'pixel-8', label: 'Pixel 8', bridgeUrl: 'http://127.0.0.1:8765', token: 't1', fetchImpl: makeDeviceFetch(true) },
          { id: 'xiaomi-14', label: 'Xiaomi 14', bridgeUrl: 'http://127.0.0.1:8766', token: 't2', fetchImpl: makeDeviceFetch(true) },
          { id: 'samsung-s24', label: 'Galaxy S24', bridgeUrl: 'http://127.0.0.1:8767', token: 't3', fetchImpl: makeDeviceFetch(false) }
        ],
        { outputDir: tmpDir, pollIntervalMs: 5, disableDeepProfile: true }
      );
      assert.equal(fleetSummary.totalDevices, 3);
      assert.equal(fleetSummary.devicesPassed, 2);
      assert.equal(fleetSummary.devicesFailed, 1);
      assert.equal(fleetSummary.verdict, 'FLEET_FAIL');
      assert.equal(fs.existsSync(path.join(outputDir, 'FLEET_REPORT.html')), true);
      assert.equal(fs.existsSync(path.join(outputDir, 'pixel-8', 'JUNIT.xml')), true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('executes iOS WebDriverAgent (XCUITest) flows with secret masking and audits .ipa archives', async () => {
    const wdaCalls = [];
    const mockWdaFetch = async (url, init = {}) => {
      wdaCalls.push({ method: init.method || 'GET', url, body: init.body ? JSON.parse(init.body) : null });
      if (url.endsWith('/screenshot')) {
        return { ok: true, status: 200, json: async () => ({ value: Buffer.from('FAKE_PNG').toString('base64') }) };
      }
      if (url.endsWith('/session') && init.method === 'POST') {
        return { ok: true, status: 200, json: async () => ({ sessionId: 'ios-sess-1', value: { sessionId: 'ios-sess-1' } }) };
      }
      if (url.includes('/element') && !url.endsWith('/click') && !url.endsWith('/value')) {
        return { ok: true, status: 200, json: async () => ({ value: { ELEMENT: 'el-100' } }) };
      }
      return { ok: true, status: 200, json: async () => ({ value: null }) };
    };

    const normalized = normalizeWdaTree({
      type: 'XCUIElementTypeApplication',
      name: 'DemoIOS',
      children: [{ type: 'XCUIElementTypeSecureTextField', name: 'pinField', label: 'PIN', isVisible: '1', rect: { x: 10, y: 20, width: 200, height: 40 } }]
    });
    assert.equal(normalized[1].password, true);
    assert.equal(normalized[1].editable, true);

    const runner = new AdamVerifyRunner({ wdaUrl: 'http://127.0.0.1:8100', fetchImpl: mockWdaFetch });
    const { report } = await runner.runSuite({
      name: 'iOS WDA Suite',
      platform: 'ios',
      appUnderTest: 'Demo iOS App',
      captureScreenshots: true,
      cases: [
        {
          id: 'ios-01',
          steps: [
            { op: 'launchApp', bundleId: 'com.demo.ios' },
            { op: 'typeText', selector: { accessibilityId: 'pinField' }, text: '${IOS_SECRET}' },
            { op: 'tap', selector: { textContains: 'Login' } },
            { op: 'scroll', direction: 'forward' },
            { op: 'navigateHome' }
          ],
          expect: { status: 'completed', verified: true, minSteps: 5 }
        }
      ]
    }, { pollIntervalMs: 5, env: { IOS_SECRET: '554433-IOS-SECRET' } });

    assert.equal(report.summary.verdict, 'PASS_VERIFIED');
    assert.equal(JSON.stringify(report).includes('554433-IOS-SECRET'), false);
    assert.ok(wdaCalls.some((c) => c.url.endsWith('/session/ios-sess-1/element/el-100/click')));
    assert.ok(wdaCalls.some((c) => c.url.endsWith('/wda/homescreen')));

    // Also test cross-platform .ipa static analyzer
    const ipaBuf = buildStoredZip([
      {
        name: 'Payload/Demo.app/Info.plist',
        content: '<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.demo.ios</string><key>CFBundleShortVersionString</key><string>3.1.0</string><key>NSAllowsArbitraryLoads</key><true/><key>NSCameraUsageDescription</key><string>Scan</string></dict></plist>'
      },
      {
        name: 'Payload/Demo.app/embedded.mobileprovision',
        content: '<plist><dict><key>get-task-allow</key><true/></dict></plist>'
      },
      {
        name: 'Payload/Demo.app/Frameworks/FirebaseCore.framework/FirebaseCore',
        content: Buffer.alloc(64)
      }
    ]);
    const ipaAudit = analyzeIpaBuffer(ipaBuf, { ipaPath: 'Demo.ipa' });
    assert.equal(ipaAudit.bundleId, 'com.demo.ios');
    assert.equal(ipaAudit.flags.debugGetTaskAllow, true);
    assert.equal(ipaAudit.flags.atsAllowsArbitraryLoads, true);
    assert.ok(ipaAudit.frameworks.includes('FirebaseCore.framework'));
    assert.ok(ipaAudit.findings.some((f) => f.id === 'IOS-MASVS-DEBUG-ENTITLEMENT'));
    assert.ok(ipaAudit.findings.some((f) => f.id === 'IOS-MASVS-ATS-ARBITRARY-LOADS'));
  });
});

function buildArsc(strings) {
  const offsets = [];
  const parts = [];
  let cursor = 0;
  for (const s of strings) {
    offsets.push(cursor);
    const b = Buffer.from(s, 'utf8');
    const entry = Buffer.concat([Buffer.from([s.length, b.length]), b, Buffer.from([0])]);
    parts.push(entry);
    cursor += entry.length;
  }
  const data = Buffer.concat(parts);
  const padded = Buffer.concat([data, Buffer.alloc((4 - (data.length % 4)) % 4)]);
  const stringsStart = 28 + strings.length * 4;
  const pool = Buffer.alloc(stringsStart + padded.length);
  pool.writeUInt16LE(0x0001, 0);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(pool.length, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0x0100, 16);
  pool.writeUInt32LE(stringsStart, 20);
  offsets.forEach((o, i) => pool.writeUInt32LE(o, 28 + i * 4));
  padded.copy(pool, stringsStart);
  const table = Buffer.alloc(12);
  table.writeUInt16LE(0x0002, 0);
  table.writeUInt16LE(12, 2);
  table.writeUInt32LE(12 + pool.length, 4);
  return Buffer.concat([table, pool]);
}

describe('ADAM Verify v3.2 — ManifestAuditor and resources.arsc secret scan', () => {
  const S = ['manifest', 'package', 'uses-sdk', 'targetSdkVersion', 'application', 'debuggable', 'allowBackup', 'provider', 'name', 'exported', 'permission', 'activity', 'intent-filter', 'action', 'category', 'com.demo.Notes', 'com.demo.Launcher', 'com.demo.Guarded', 'android.intent.action.MAIN', 'android.intent.category.LAUNCHER', 'androidx.core.content.FileProvider', 'grantUriPermissions', 'com.demo', '30', 'android.permission.DUMP', 'receiver', 'com.demo.Open'];

  it('flags debuggable, allowBackup, exported provider/components, grantUriPermissions; exempts launcher, guarded and stock FileProvider', () => {
    const axml = buildMinimalBinaryAxml(S, [
      { tag: 'manifest', attrs: [{ name: 'package', type: 'string', value: 'com.demo' }] },
      { tag: 'uses-sdk', attrs: [{ name: 'targetSdkVersion', type: 'string', value: '30' }] },
      { tag: 'uses-sdk', end: true },
      { tag: 'application', attrs: [{ name: 'debuggable', type: 'bool', value: true }, { name: 'allowBackup', type: 'bool', value: true }] },
      { tag: 'provider', attrs: [{ name: 'name', type: 'string', value: 'com.demo.Notes' }, { name: 'exported', type: 'bool', value: true }] },
      { tag: 'provider', end: true },
      { tag: 'provider', attrs: [{ name: 'name', type: 'string', value: 'androidx.core.content.FileProvider' }, { name: 'exported', type: 'bool', value: false }, { name: 'grantUriPermissions', type: 'bool', value: true }] },
      { tag: 'provider', end: true },
      { tag: 'activity', attrs: [{ name: 'name', type: 'string', value: 'com.demo.Launcher' }, { name: 'exported', type: 'bool', value: true }] },
      { tag: 'intent-filter' },
      { tag: 'action', attrs: [{ name: 'name', type: 'string', value: 'android.intent.action.MAIN' }] },
      { tag: 'action', end: true },
      { tag: 'category', attrs: [{ name: 'name', type: 'string', value: 'android.intent.category.LAUNCHER' }] },
      { tag: 'category', end: true },
      { tag: 'intent-filter', end: true },
      { tag: 'activity', end: true },
      { tag: 'receiver', attrs: [{ name: 'name', type: 'string', value: 'com.demo.Guarded' }, { name: 'exported', type: 'bool', value: true }, { name: 'permission', type: 'string', value: 'android.permission.DUMP' }] },
      { tag: 'receiver', end: true },
      { tag: 'receiver', attrs: [{ name: 'name', type: 'string', value: 'com.demo.Open' }] },
      { tag: 'intent-filter' },
      { tag: 'action', attrs: [{ name: 'name', type: 'string', value: 'android.intent.action.MAIN' }] },
      { tag: 'action', end: true },
      { tag: 'intent-filter', end: true },
      { tag: 'receiver', end: true },
      { tag: 'application', end: true },
      { tag: 'manifest', end: true }
    ]);
    const audit = auditManifest(decodeBinaryAxml(axml));
    const ids = audit.findings.map((f) => f.id);
    assert.equal(audit.targetSdk, 30);
    assert.ok(ids.includes('MANIFEST-DEBUGGABLE'));
    assert.ok(ids.includes('MANIFEST-ALLOW-BACKUP'));
    assert.ok(ids.includes('MANIFEST-EXPORTED-PROVIDER'));
    assert.equal(ids.includes('MANIFEST-GRANT-URI-PERMISSIONS'), false); // stock FileProvider exempt
    const names = audit.exportedComponents.map((c) => c.name);
    assert.deepEqual(names.sort(), ['com.demo.Notes', 'com.demo.Open']); // launcher + permission-guarded exempt
    assert.equal(audit.exportedComponents.find((c) => c.name === 'com.demo.Open').implicit, true); // implicit export via intent-filter at targetSdk<=30
  });

  it('reads resources.arsc string pool and flags credentialed URLs without leaking the secret', () => {
    const arsc = buildArsc(['plain value here ok', 'https://adm1n:passw0rd@dev.demo.test']);
    const strings = readArscGlobalStrings(arsc);
    assert.equal(strings.length, 2);
    const apk = buildStoredZip([{ name: 'resources.arsc', content: arsc }]);
    const res = analyzeApkBuffer(apk);
    const hit = res.findings.find((f) => f.id === 'STATIC-CREDENTIALED-URL');
    assert.ok(hit);
    assert.equal(JSON.stringify(res).includes('passw0rd'), false);
    assert.deepEqual(readArscGlobalStrings(Buffer.from('garbage-not-arsc-data-0000')), []);
  });
});
describe('ADAM Verify v3.2 — obfuscated manifest attribute names (live-found bug)', () => {
  it('resolves android: attributes via the resource-map chunk when pool names are stripped, so a permission-guarded provider is NOT flagged', () => {
    // Pool names are meaningless placeholders (as seen in a real release APK); identity comes from the resource map only.
    const S = ['p0', 'p1', 'p2', 'p3', 'p4', 'manifest', 'application', 'provider', 'com.demo.Guarded', 'com.demo.Open', 'android.permission.DUMP'];
    const RES_MAP = [0x0101000f, 0x01010010, 0x01010003, 0x01010006, 0x01010270];
    const axml = buildMinimalBinaryAxml(S, [
      { tag: 'manifest' },
      { tag: 'application', attrs: [{ name: 'p0', type: 'bool', value: true }] },
      { tag: 'provider', attrs: [{ name: 'p2', type: 'string', value: 'com.demo.Guarded' }, { name: 'p1', type: 'bool', value: true }, { name: 'p3', type: 'string', value: 'android.permission.DUMP' }] },
      { tag: 'provider', end: true },
      { tag: 'provider', attrs: [{ name: 'p2', type: 'string', value: 'com.demo.Open' }, { name: 'p1', type: 'bool', value: true }] },
      { tag: 'provider', end: true },
      { tag: 'application', end: true },
      { tag: 'manifest', end: true }
    ], RES_MAP);
    const decoded = decodeBinaryAxml(axml);
    const audit = auditManifest(decoded);
    assert.equal(audit.flags.debuggable, true);
    assert.deepEqual(audit.exportedComponents.map((c) => c.name), ['com.demo.Open']);
  });
});
function uleb(v) {
  const out = [];
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Buffer.from(out);
}

function buildMinimalBytecodeDex({ strings, types, protos, methods, classes }) {
  // Layout: header(112) | string_ids | type_ids | proto_ids | method_ids | class_defs | data
  const strIdsOff = 112;
  const typeIdsOff = strIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + types.length * 4;
  const methodIdsOff = protoIdsOff + protos.length * 12;
  const classDefsOff = methodIdsOff + methods.length * 8;
  let cursor = classDefsOff + classes.length * 32;
  const dataChunks = [];
  const appendData = (b, align = 1) => {
    const pad = (align - (cursor % align)) % align;
    if (pad) { dataChunks.push(Buffer.alloc(pad)); cursor += pad; }
    const off = cursor;
    dataChunks.push(b);
    cursor += b.length;
    return off;
  };

  // String data
  const strIdBuf = Buffer.alloc(strings.length * 4);
  strings.forEach((s, i) => {
    const b = Buffer.from(s, 'utf8');
    const entry = Buffer.concat([uleb(s.length), b, Buffer.from([0])]);
    strIdBuf.writeUInt32LE(appendData(entry), i * 4);
  });

  // Type IDs
  const typeIdBuf = Buffer.alloc(types.length * 4);
  types.forEach((sIdx, i) => typeIdBuf.writeUInt32LE(sIdx, i * 4));

  // Proto IDs
  const protoIdBuf = Buffer.alloc(protos.length * 12);
  protos.forEach((p, i) => {
    let paramsOff = 0;
    if (p.params?.length) {
      const tb = Buffer.alloc(4 + p.params.length * 2);
      tb.writeUInt32LE(p.params.length, 0);
      p.params.forEach((tIdx, k) => tb.writeUInt16LE(tIdx, 4 + k * 2));
      paramsOff = appendData(tb, 4);
    }
    protoIdBuf.writeUInt32LE(p.shorty, i * 12);
    protoIdBuf.writeUInt32LE(p.ret, i * 12 + 4);
    protoIdBuf.writeUInt32LE(paramsOff, i * 12 + 8);
  });

  // Method IDs
  const methodIdBuf = Buffer.alloc(methods.length * 8);
  methods.forEach((m, i) => {
    methodIdBuf.writeUInt16LE(m.cls, i * 8);
    methodIdBuf.writeUInt16LE(m.proto, i * 8 + 2);
    methodIdBuf.writeUInt32LE(m.name, i * 8 + 4);
  });

  // Class defs + class_data + code_items
  const classDefBuf = Buffer.alloc(classes.length * 32);
  classes.forEach((c, i) => {
    const codeOffs = c.methods.map((cm) => {
      const code = Buffer.alloc(16 + cm.insns.length * 2);
      code.writeUInt16LE(cm.regs ?? 4, 0);
      code.writeUInt16LE(cm.ins ?? 1, 2);
      code.writeUInt16LE(cm.outs ?? 2, 4);
      code.writeUInt32LE(cm.insns.length, 12);
      cm.insns.forEach((u, k) => code.writeUInt16LE(u, 16 + k * 2));
      return appendData(code, 4);
    });
    const cdParts = [uleb(0), uleb(0), uleb(c.methods.length), uleb(0)];
    let prev = 0;
    c.methods.forEach((cm, k) => {
      cdParts.push(uleb(cm.methodIdx - prev), uleb(cm.access ?? 1), uleb(codeOffs[k]));
      prev = cm.methodIdx;
    });
    const classDataOff = appendData(Buffer.concat(cdParts));
    classDefBuf.writeUInt32LE(c.clsTypeIdx, i * 32);
    classDefBuf.writeUInt32LE(1, i * 32 + 4);
    classDefBuf.writeInt32LE(-1, i * 32 + 8);
    classDefBuf.writeUInt32LE(classDataOff, i * 32 + 24);
  });

  const hdr = Buffer.alloc(112);
  hdr.write('dex\n035\0', 0, 'ascii');
  hdr.writeUInt32LE(cursor, 32);
  hdr.writeUInt32LE(112, 36);
  hdr.writeUInt32LE(0x12345678, 40);
  hdr.writeUInt32LE(strings.length, 56); hdr.writeUInt32LE(strIdsOff, 60);
  hdr.writeUInt32LE(types.length, 64); hdr.writeUInt32LE(typeIdsOff, 68);
  hdr.writeUInt32LE(protos.length, 72); hdr.writeUInt32LE(protoIdsOff, 76);
  hdr.writeUInt32LE(methods.length, 88); hdr.writeUInt32LE(methodIdsOff, 92);
  hdr.writeUInt32LE(classes.length, 96); hdr.writeUInt32LE(classDefsOff, 100);
  return Buffer.concat([hdr, strIdBuf, typeIdBuf, protoIdBuf, methodIdBuf, classDefBuf, ...dataChunks]);
}

describe('ADAM Verify v3.2 — DexBytecodeAnalyzer (argument values & app vs library attribution)', () => {
  it('distinguishes setAllowFileAccessFromFileURLs(true) from (false) and suppresses library callers', () => {
    const strings = [
      'Lcom/demo/WebAct;',             // 0
      'Landroidx/webkit/WebHelper;',   // 1
      'Landroid/webkit/WebSettings;',  // 2
      'V', 'Z', 'VZ',                  // 3, 4, 5
      'setAllowFileAccessFromFileURLs',// 6
      'setupTrue', 'setupFalse'        // 7, 8
    ];
    const types = [0, 1, 2, 3, 4]; // 0=WebAct, 1=WebHelper, 2=WebSettings, 3=V, 4=Z
    const protos = [
      { shorty: 3, ret: 3, params: [] },  // 0: ()V
      { shorty: 5, ret: 3, params: [4] }  // 1: (Z)V
    ];
    const methods = [
      { cls: 2, proto: 1, name: 6 }, // 0: WebSettings->setAllowFileAccessFromFileURLs(Z)V
      { cls: 0, proto: 0, name: 7 }, // 1: com.demo.WebAct->setupTrue()V
      { cls: 0, proto: 0, name: 8 }, // 2: com.demo.WebAct->setupFalse()V
      { cls: 1, proto: 0, name: 7 }  // 3: androidx.webkit.WebHelper->setupTrue()V
    ];
    // const/4 v1, 1 (0x1112) ; invoke-virtual {v0, v1}, method@0 (0x206e, 0x0000, 0x0010) ; return-void (0x000e)
    const callTrue = [0x1112, 0x206e, 0x0000, 0x0010, 0x000e];
    // const/4 v1, 0 (0x0112) ; invoke-virtual {v0, v1}, method@0 ; return-void
    const callFalse = [0x0112, 0x206e, 0x0000, 0x0010, 0x000e];

    const dexAppTrue = buildMinimalBytecodeDex({
      strings, types, protos, methods,
      classes: [
        { clsTypeIdx: 0, methods: [{ methodIdx: 1, insns: callTrue }, { methodIdx: 2, insns: callFalse }] },
        { clsTypeIdx: 1, methods: [{ methodIdx: 3, insns: callTrue }] }
      ]
    });

    const bc = analyzeDexBytecode(dexAppTrue, { appPackage: 'com.demo' });
    assert.equal(bc.ok, true);
    assert.equal(bc.stats.appClasses, 1);
    assert.equal(bc.stats.libraryClasses, 1);
    const appHits = bc.findings.filter((f) => f.origin === 'app');
    const libHits = bc.findings.filter((f) => f.origin === 'library');
    // Only setupTrue in com.demo.WebAct fires; setupFalse produces ZERO findings!
    assert.equal(appHits.length, 1);
    assert.equal(appHits[0].rule, 'WEBVIEW_FILE_ACCESS');
    assert.equal(appHits[0].method, 'setupTrue');
    assert.equal(libHits.length, 1);

    // End-to-end inside ApkStaticAnalyzer: library-only true call produces ZERO app findings
    const dexLibOnly = buildMinimalBytecodeDex({
      strings, types, protos, methods,
      classes: [
        { clsTypeIdx: 0, methods: [{ methodIdx: 2, insns: callFalse }] },
        { clsTypeIdx: 1, methods: [{ methodIdx: 3, insns: callTrue }] }
      ]
    });
    const apk = buildStoredZip([{ name: 'classes.dex', content: dexLibOnly }]);
    const audit = analyzeApkBuffer(apk, { packageName: 'com.demo' });
    assert.equal(audit.findings.some((f) => f.id === 'MASVS-CODE-WEBVIEW-FILE-ACCESS'), false);
    assert.equal(audit.dexAnalysis.bytecodeAnalysis.libraryFindingsSuppressed, 1);
  });

  it('tracks const-string into Cipher.getInstance (ECB vs GCM) and SecretKeySpec constant keys', () => {
    const strings = [
      'Lcom/demo/Crypto;',            // 0
      'Ljavax/crypto/Cipher;',        // 1
      'Ljavax/crypto/spec/SecretKeySpec;', // 2
      'Ljava/lang/String;',           // 3
      '[B', 'V', 'L',                 // 4, 5, 6
      'getInstance', 'getBytes', '<init>', 'badCrypto', 'goodCrypto', // 7..11
      'AES/ECB/PKCS5Padding', 'AES/GCM/NoPadding', 'HardcodedKey1234', 'AES' // 12..15
    ];
    const types = [0, 1, 2, 3, 4, 5]; // 0=Crypto, 1=Cipher, 2=SecretKeySpec, 3=String, 4=[B, 5=V
    const protos = [
      { shorty: 5, ret: 5, params: [] },     // 0: ()V
      { shorty: 6, ret: 1, params: [3] },    // 1: (String)Cipher
      { shorty: 6, ret: 4, params: [] },     // 2: ()[B
      { shorty: 5, ret: 5, params: [4, 3] }  // 3: ([B, String)V
    ];
    const methods = [
      { cls: 1, proto: 1, name: 7 },  // 0: Cipher->getInstance(String)Cipher
      { cls: 3, proto: 2, name: 8 },  // 1: String->getBytes()[B
      { cls: 2, proto: 3, name: 9 },  // 2: SecretKeySpec-><init>([B,String)V
      { cls: 0, proto: 0, name: 10 }, // 3: com.demo.Crypto->badCrypto()V
      { cls: 0, proto: 0, name: 11 }  // 4: com.demo.Crypto->goodCrypto()V
    ];
    // badCrypto:
    //   const-string v0, str@12 ("AES/ECB/PKCS5Padding") -> 0x001a, 12
    //   invoke-static {v0}, method@0 (Cipher.getInstance) -> 0x1071, 0, 0x0000
    //   const-string v1, str@14 ("HardcodedKey1234") -> 0x011a, 14
    //   invoke-virtual {v1}, method@1 (String.getBytes) -> 0x106e, 1, 0x0001
    //   move-result-object v1 -> 0x010c
    //   const-string v2, str@15 ("AES") -> 0x021a, 15
    //   invoke-direct {v0, v1, v2}, method@2 (SecretKeySpec.<init>) -> 0x3070, 2, 0x0210
    //   return-void -> 0x000e
    const badInsns = [
      0x001a, 12,
      0x1071, 0, 0x0000,
      0x011a, 14,
      0x106e, 1, 0x0001,
      0x010c,
      0x021a, 15,
      0x3070, 2, 0x0210,
      0x000e
    ];
    // goodCrypto: Cipher.getInstance("AES/GCM/NoPadding") -> ZERO findings
    const goodInsns = [0x001a, 13, 0x1071, 0, 0x0000, 0x000e];

    const dex = buildMinimalBytecodeDex({
      strings, types, protos, methods,
      classes: [{ clsTypeIdx: 0, methods: [{ methodIdx: 3, insns: badInsns }, { methodIdx: 4, insns: goodInsns }] }]
    });
    const bc = analyzeDexBytecode(dex, { appPackage: 'com.demo' });
    assert.equal(bc.ok, true);
    assert.equal(bc.findings.filter((f) => f.method === 'goodCrypto').length, 0);
    const badRules = bc.findings.filter((f) => f.method === 'badCrypto').map((f) => f.rule).sort();
    assert.deepEqual(badRules, ['ECB_CRYPTO', 'HARDCODED_CRYPTO_KEY']);
    assert.equal(isLibraryClass('Lj$/time/Duration;', 'com.demo'), true);
  });
});
describe('ADAM Verify v3.3 — AppSec Hardening (SafeAdb injection, Studio DNS-Rebinding, CFG & Inter-Procedural Taint)', () => {
  it('blocks ADB shell command injection via package names, device paths, and serials', () => {
    assert.equal(assertValidPackageName('com.example.shop_v2'), 'com.example.shop_v2');
    assert.throws(() => assertValidPackageName('com.example.shop; id'), /INVALID_PACKAGE_NAME/);
    assert.throws(() => assertValidPackageName('com.example.$(whoami)'), /INVALID_PACKAGE_NAME/);
    assert.throws(() => assertValidPackageName('com.example.shop && ls'), /INVALID_PACKAGE_NAME/);

    assert.equal(
      assertSafeDevicePath('/data/app/~~abc123==/com.example.shop-xyz==/split_config.arm64_v8a.apk'),
      '/data/app/~~abc123==/com.example.shop-xyz==/split_config.arm64_v8a.apk'
    );
    assert.throws(() => assertSafeDevicePath('/data/app/"$(id)"/base.apk'), /INVALID_DEVICE_PATH/);
    assert.throws(() => assertSafeDevicePath('/data/app/../etc/passwd'), /INVALID_DEVICE_PATH/);
    assert.throws(() => assertValidDeviceSerial('emu;reboot'), /INVALID_DEVICE_SERIAL/);
    assert.equal(shellSingleQuote("a'b"), "'a'\\''b'");
  });

  it('blocks DNS rebinding on StudioServer via strict Host header check', async () => {
    const httpMod = await import('node:http');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-dns-rebind-'));
    const server = createStudioServer({ reportsDir: tmpDir, token: 'secret' });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    try {
      const status = await new Promise((resolve, reject) => {
        const req = httpMod.request({
          host: '127.0.0.1',
          port,
          path: '/api/reports',
          headers: { host: 'evil.rebind.attacker:4100' }
        }, (res) => { res.resume(); resolve(res.statusCode); });
        req.on('error', reject);
        req.end();
      });
      assert.equal(status, 403);
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('preserves constants across CFG branch joins and tracks inter-procedural taint into WebView.loadUrl', () => {
    const strings = [
      'Lcom/demo/DeepWeb;',            // 0
      'Landroid/content/Intent;',      // 1
      'Landroid/webkit/WebView;',      // 2
      'Landroid/webkit/WebSettings;',  // 3
      'Ljava/lang/String;',            // 4
      'V', 'Z', 'L',                   // 5, 6, 7
      'getStringExtra', 'loadUrl', 'setAllowFileAccessFromFileURLs', // 8, 9, 10
      'readExtra', 'openWithBranch', 'url' // 11, 12, 13
    ];
    const types = [0, 1, 2, 3, 4, 5, 6]; // 0=DeepWeb, 1=Intent, 2=WebView, 3=WebSettings, 4=String, 5=V, 6=Z
    const protos = [
      { shorty: 5, ret: 5, params: [] },  // 0: ()V
      { shorty: 7, ret: 4, params: [4] }, // 1: (String)String
      { shorty: 5, ret: 5, params: [4] }, // 2: (String)V
      { shorty: 5, ret: 5, params: [6] }, // 3: (Z)V
      { shorty: 7, ret: 4, params: [] }   // 4: ()String
    ];
    const methods = [
      { cls: 1, proto: 1, name: 8 },  // 0: Intent->getStringExtra(String)String
      { cls: 2, proto: 2, name: 9 },  // 1: WebView->loadUrl(String)V
      { cls: 3, proto: 3, name: 10 }, // 2: WebSettings->setAllowFileAccessFromFileURLs(Z)V
      { cls: 0, proto: 4, name: 11 }, // 3: com.demo.DeepWeb->readExtra()String
      { cls: 0, proto: 0, name: 12 }  // 4: com.demo.DeepWeb->openWithBranch()V
    ];
    // readExtra(): const-string v1, "url"; invoke-virtual {v0, v1}, Intent.getStringExtra; move-result-object v1; return-object v1
    const readExtraInsns = [0x011a, 13, 0x206e, 0, 0x0010, 0x010c, 0x0111];
    // openWithBranch():
    //   0: const/4 v1, 1               (0x1112)
    //   1: if-eqz v0, +3 (-> pc 4)     (0x0038, 0x0003)
    //   3: nop                         (0x0000)
    //   4: [JOIN TARGET] invoke-virtual {v2, v1}, WebSettings.setAllowFileAccessFromFileURLs (0x206e, 2, 0x0012)
    //   7: invoke-virtual {v0}, readExtra (0x106e, 3, 0x0000)
    //  10: move-result-object v3       (0x030c)
    //  11: invoke-virtual {v2, v3}, WebView.loadUrl (0x206e, 1, 0x0032)
    //  14: return-void                 (0x000e)
    const branchAndTaintInsns = [
      0x1112,
      0x0038, 0x0003,
      0x0000,
      0x206e, 2, 0x0012,
      0x106e, 3, 0x0000,
      0x030c,
      0x206e, 1, 0x0032,
      0x000e
    ];
    const dex = buildMinimalBytecodeDex({
      strings, types, protos, methods,
      classes: [{ clsTypeIdx: 0, methods: [{ methodIdx: 3, insns: readExtraInsns }, { methodIdx: 4, insns: branchAndTaintInsns }] }]
    });
    const bc = analyzeDexBytecode(dex, { appPackage: 'com.demo' });
    assert.equal(bc.ok, true);
    const rules = bc.findings.filter((f) => f.method === 'openWithBranch').map((f) => f.rule).sort();
    assert.deepEqual(rules, ['WEBVIEW_FILE_ACCESS', 'WEBVIEW_TAINTED_URL']);
  });
});