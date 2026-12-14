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
import { analyzeApkBuffer, extractDexStrings } from '../src/verify/ApkStaticAnalyzer.js';
import { renderJUnitXml } from '../src/verify/JUnitReportGenerator.js';
import { compareAuditRuns, renderQualityDiffHtml } from '../src/verify/RunQualityDiff.js';
import { createStudioServer } from '../src/verify/StudioServer.js';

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
              ? [{ nodeId: '0.1', className: 'android.widget.TextView', text: 'Demo Shop App', contentDescription: '', resourceId: 'title', clickable: false, editable: false, visible: true }]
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
        appUnderTest: 'Demo Shop App',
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
        const runRes = await (await fetch(`http://127.0.0.1:${port2}/api/run`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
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
    assert.ok(ids.includes('MASVS-CODE-WEBVIEW-UNIVERSAL-FILE'));
    assert.ok(ids.includes('STATIC-GOOGLE-API-KEY'));
    assert.ok(ids.includes('STATIC-CLEARTEXT-HOSTS'));
    assert.ok(audit.dexAnalysis.detectedSdks.some((s) => s.name.includes('Jetpack Compose')));
    assert.equal(JSON.stringify(audit).includes('AIzaSyDummyTestKey1234567890abcdefghijk'), false);
  });
});
