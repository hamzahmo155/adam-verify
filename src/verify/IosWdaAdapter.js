/**
 * IosWdaAdapter — W3C WebDriver / WebDriverAgent (XCUITest) adapter for iOS devices & Simulators.
 *
 * Bridges ADAM Verify's deterministic UI-flow suite format (`launchApp`, `tap`, `typeText`,
 * `waitFor`, `assertVisible`, `assertNotVisible`, `scroll`, `navigateHome`, `sleep`)
 * to Apple XCUITest via WebDriverAgent (default http://127.0.0.1:8100 on macOS),
 * enforcing the exact same fail-closed EXECUTION_UNKNOWN & ${SECRET} redaction invariants.
 */

import { createHash } from 'node:crypto';
import { resolveSecretText } from './DeterministicUiFlowExecutor.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Normalizes a WDA JSON source tree into ADAM Verify's cross-platform node array.
 */
export function normalizeWdaTree(node, out = [], pathId = '0') {
  if (!node || out.length >= 400) return out;
  const type = String(node.type || '');
  const label = String(node.label || '');
  const name = String(node.name || '');
  const value = String(node.value || '');
  const rect = node.rect || {};

  out.push({
    nodeId: pathId,
    className: type,
    text: label || value,
    contentDescription: name,
    resourceId: name,
    clickable: Boolean(node.isEnabled !== false && /Button|Cell|Link|Tab|Switch|Image|TextField|SearchField/i.test(type)),
    editable: /TextField|TextView|SearchField/i.test(type),
    scrollable: /ScrollView|Table|CollectionView|WebView/i.test(type),
    visible: node.isVisible !== '0' && node.isVisible !== false,
    password: /SecureTextField/i.test(type),
    bounds: {
      left: Number(rect.x || 0),
      top: Number(rect.y || 0),
      right: Number(rect.x || 0) + Number(rect.width || 0),
      bottom: Number(rect.y || 0) + Number(rect.height || 0)
    }
  });

  if (Array.isArray(node.children)) {
    node.children.forEach((child, idx) => normalizeWdaTree(child, out, `${pathId}.${idx}`));
  }
  return out;
}

export function buildWdaLocator(selector = {}) {
  if (selector.accessibilityId) return { using: 'accessibility id', value: selector.accessibilityId };
  if (selector.resourceId) return { using: 'accessibility id', value: selector.resourceId };
  if (selector.text) return { using: 'predicate string', value: `label == "${selector.text.replace(/"/g, '\\"')}" OR name == "${selector.text.replace(/"/g, '\\"')}"` };
  if (selector.textContains) return { using: 'predicate string', value: `label CONTAINS "${selector.textContains.replace(/"/g, '\\"')}" OR name CONTAINS "${selector.textContains.replace(/"/g, '\\"')}"` };
  if (selector.anyTextContains) return { using: 'predicate string', value: `label CONTAINS "${selector.anyTextContains.replace(/"/g, '\\"')}" OR value CONTAINS "${selector.anyTextContains.replace(/"/g, '\\"')}" OR name CONTAINS "${selector.anyTextContains.replace(/"/g, '\\"')}"` };
  if (selector.className) return { using: 'class name', value: selector.className };
  if (selector.editable) return { using: 'predicate string', value: 'type == "XCUIElementTypeTextField" OR type == "XCUIElementTypeSecureTextField" OR type == "XCUIElementTypeSearchField"' };
  return { using: 'predicate string', value: 'visible == 1' };
}

export async function captureWdaScreenshot(options = {}) {
  const wdaUrl = String(options.wdaUrl || process.env.IOS_WDA_URL || 'http://127.0.0.1:8100').replace(/\/$/, '');
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  try {
    const res = await fetchImpl(`${wdaUrl}/screenshot`, { method: 'GET', signal: AbortSignal.timeout(8000) });
    if (!res.ok) return { ok: false, error: `WDA_HTTP_${res.status}` };
    const data = await res.json();
    const b64 = data?.value;
    if (!b64 || typeof b64 !== 'string') return { ok: false, error: 'WDA_SCREENSHOT_EMPTY' };
    const sha256 = createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex');
    return { ok: true, schema: 'adam.screenshot-evidence.v1', mimeType: 'image/png', sha256, base64: b64 };
  } catch (e) {
    return { ok: false, error: e?.message || 'WDA_UNREACHABLE' };
  }
}

export async function executeIosWdaFlow(steps, options = {}) {
  const wdaUrl = String(options.wdaUrl || process.env.IOS_WDA_URL || 'http://127.0.0.1:8100').replace(/\/$/, '');
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const pollIntervalMs = options.pollIntervalMs ?? 300;
  const env = options.env || process.env;

  async function wda(method, endpoint, body = null) {
    const res = await fetchImpl(`${wdaUrl}${endpoint}`, {
      method,
      headers: body ? { 'content-type': 'application/json' } : {},
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(12000)
    });
    const data = await res.json().catch(() => ({}));
    return { httpStatus: res.status, ok: res.ok && !data?.value?.error, data };
  }

  let sessionId = options.sessionId || null;
  let createdSession = false;

  async function ensureSession(bundleId = null) {
    if (sessionId && !bundleId) return sessionId;
    const caps = bundleId ? { capabilities: { alwaysMatch: { bundleId } } } : { capabilities: {} };
    const r = await wda('POST', '/session', caps);
    const sid = r.data?.sessionId || r.data?.value?.sessionId;
    if (!r.ok || !sid) throw new Error(`WDA_SESSION_FAILED: ${r.data?.value?.error || r.httpStatus}`);
    sessionId = sid;
    createdSession = true;
    return sid;
  }

  async function findElementPolling(selector, timeoutMs) {
    const sid = await ensureSession();
    const locator = buildWdaLocator(selector);
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const r = await wda('POST', `/session/${sid}/element`, locator);
      const elId = r.data?.value?.ELEMENT || r.data?.value?.['element-6066-11e4-a52e-4f735466cecf'];
      if (r.ok && elId) return { found: true, elementId: elId, locator };
      if (Date.now() >= deadline) return { found: false, elementId: null, locator };
      await sleep(pollIntervalMs);
    }
  }

  const receipts = [];
  const lines = [];

  try {
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      const label = step.label || `${step.op} (iOS WDA)`;
      const t0 = Date.now();

      try {
        if (step.op === 'sleep') {
          await sleep(Math.min(Math.max(0, Number(step.ms || 0)), 10000));
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'WAIT_COMPLETED', durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}`);
          continue;
        }

        if (step.op === 'launchApp') {
          const bundleId = step.bundleId || step.packageName;
          await ensureSession(bundleId);
          if (step.waitMs) await sleep(step.waitMs);
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'EXECUTED_VERIFIED', bundleId, durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label} (${bundleId})`);
          continue;
        }

        if (step.op === 'waitFor' || step.op === 'assertVisible') {
          const poll = await findElementPolling(step.selector, step.timeoutMs ?? 5000);
          if (!poll.found) {
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'ASSERTION_FAILED', error: 'IOS_ELEMENT_NOT_VISIBLE', durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'ASSERTION_FAILED', true, `العنصر غير ظاهر على iOS في الخطوة ${i + 1}`);
          }
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', elementId: poll.elementId, durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}`);
          continue;
        }

        if (step.op === 'assertNotVisible') {
          const poll = await findElementPolling(step.selector, 200);
          if (poll.found) {
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'ASSERTION_FAILED', error: 'IOS_UNEXPECTED_ELEMENT_VISIBLE', durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'ASSERTION_FAILED', true, `ظهر عنصر غير متوقع على iOS في الخطوة ${i + 1}`);
          }
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}`);
          continue;
        }

        if (step.op === 'tap' || step.op === 'typeText') {
          const poll = await findElementPolling(step.selector, step.timeoutMs ?? 5000);
          if (!poll.found) {
            if (step.optional) {
              receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, skipped: true, executionStatus: 'OPTIONAL_SKIPPED', durationMs: Date.now() - t0 });
              lines.push(`${i + 1}) ⏭️ ${label} (اختياري)`);
              continue;
            }
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'TARGET_NOT_FOUND', error: 'IOS_ELEMENT_NOT_FOUND', durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'TARGET_NOT_FOUND', true, `لم يُعثر على العنصر في iOS بالخطوة ${i + 1}`);
          }

          const sid = await ensureSession();
          let r;
          let redacted = false;
          if (step.op === 'tap') {
            r = await wda('POST', `/session/${sid}/element/${poll.elementId}/click`, {});
          } else {
            const sec = resolveSecretText(step.text, step.secret, env);
            if (sec.missingVar) {
              receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'MISSING_SECRET_ENV', error: `MISSING_ENV_${sec.missingVar}`, durationMs: Date.now() - t0 });
              return failFlow(receipts, lines, 'MISSING_SECRET_ENV', false, `المتغير السري ${sec.missingVar} غير مُعرّف`);
            }
            redacted = sec.redacted;
            r = await wda('POST', `/session/${sid}/element/${poll.elementId}/value`, { value: [...sec.resolved] });
          }

          if (!r.ok) {
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', error: r.data?.value?.error || `WDA_HTTP_${r.httpStatus}`, durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'EXECUTION_UNKNOWN', 'unknown', `فشل غير مؤكد في WDA بالخطوة ${i + 1}`);
          }
          if (step.waitMs) await sleep(step.waitMs);
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, redacted, executionStatus: 'EXECUTED_VERIFIED', elementId: poll.elementId, durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}${redacted ? ' (***REDACTED***)' : ''}`);
          continue;
        }

        if (step.op === 'scroll') {
          const sid = await ensureSession();
          const forward = (step.direction || 'forward') === 'forward';
          const r = await wda('POST', `/session/${sid}/wda/dragfromtoforduration`, {
            fromX: 200,
            fromY: forward ? 600 : 250,
            toX: 200,
            toY: forward ? 220 : 620,
            duration: 0.4
          });
          if (!r.ok) {
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'EXECUTION_UNKNOWN', 'unknown', `فشل التمرير في WDA بالخطوة ${i + 1}`);
          }
          if (step.waitMs) await sleep(step.waitMs);
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'EXECUTED_VERIFIED', durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}`);
          continue;
        }

        if (step.op === 'navigateHome') {
          const r = await wda('POST', '/wda/homescreen', {});
          if (!r.ok) {
            receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', durationMs: Date.now() - t0 });
            return failFlow(receipts, lines, 'EXECUTION_UNKNOWN', 'unknown', `فشل الرجوع للشاشة الرئيسية على iOS`);
          }
          receipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'EXECUTED_VERIFIED', durationMs: Date.now() - t0 });
          lines.push(`${i + 1}) ✅ ${label}`);
          continue;
        }

        receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'UNSUPPORTED_IOS_STEP', durationMs: Date.now() - t0 });
        return failFlow(receipts, lines, 'UNSUPPORTED_IOS_STEP', false, `عملية غير مدعومة على iOS: ${step.op}`);
      } catch (err) {
        receipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', error: err?.message || 'WDA_ERROR', durationMs: Date.now() - t0 });
        return failFlow(receipts, lines, 'EXECUTION_UNKNOWN', 'unknown', `خطأ WDA غير مؤكد بالخطوة ${i + 1}: ${err?.message}`);
      }
    }

    return {
      status: 'completed',
      verified: true,
      executed: true,
      executionStatus: 'EXECUTED_VERIFIED',
      operation: 'ios.wda.flow',
      steps: receipts,
      error: null,
      response: lines.join('\n')
    };
  } finally {
    if (createdSession && sessionId) {
      await wda('DELETE', `/session/${sessionId}`).catch(() => {});
    }
  }
}

function failFlow(steps, lines, executionStatus, executed, message) {
  lines.push(`❌ ${message}`);
  return {
    status: 'failed',
    verified: false,
    executed,
    executionStatus,
    operation: 'ios.wda.flow',
    steps,
    error: message,
    response: lines.join('\n')
  };
}
