/**
 * DeterministicUiFlowExecutor — Evidence-driven, deterministic Android UI QA engine.
 *
 * Executes structured UI test steps directly against ADAM Native Bridge (:8765)
 * using live Accessibility snapshots, node fingerprints, and NativeActionEvidenceLedger
 * receipts. Zero LLM pixel guessing; strict fail-closed on EXECUTION_UNKNOWN,
 * automatic secret redaction, and unexpected app crash/exit detection.
 */

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const ENV_PLACEHOLDER_RE = /\$\{([A-Z0-9_]+)\}/g;

export function resolveSecretText(rawText, isSecret = false, env = process.env) {
  const str = String(rawText ?? '');
  let hasEnvRef = false;
  let missingVar = null;
  const resolved = str.replace(ENV_PLACEHOLDER_RE, (_, name) => {
    hasEnvRef = true;
    if (env[name] === undefined || env[name] === '') {
      missingVar = name;
      return '';
    }
    return String(env[name]);
  });
  const redacted = Boolean(isSecret || hasEnvRef);
  return {
    resolved,
    redacted,
    missingVar,
    displayValue: redacted ? '***REDACTED***' : resolved
  };
}

export function matchesSelector(node, selector = {}) {
  if (!node || node.visible === false) return false;
  if (selector.resourceId !== undefined && node.resourceId !== selector.resourceId) return false;
  if (selector.resourceIdContains !== undefined && !String(node.resourceId || '').includes(selector.resourceIdContains)) return false;
  if (selector.text !== undefined && node.text !== selector.text) return false;
  if (selector.textContains !== undefined && !String(node.text || '').includes(selector.textContains)) return false;
  if (selector.textRegex !== undefined) {
    const re = new RegExp(selector.textRegex);
    if (!re.test(String(node.text || '')) && !re.test(String(node.contentDescription || ''))) return false;
  }
  if (selector.description !== undefined && node.contentDescription !== selector.description) return false;
  if (selector.descriptionContains !== undefined && !String(node.contentDescription || '').includes(selector.descriptionContains)) return false;
  if (selector.anyTextContains !== undefined) {
    const needle = String(selector.anyTextContains);
    const hay = `${node.text || ''} ${node.contentDescription || ''}`;
    if (!hay.includes(needle)) return false;
  }
  if (selector.className !== undefined && !String(node.className || '').endsWith(selector.className)) return false;
  if (selector.clickable !== undefined && Boolean(node.clickable) !== Boolean(selector.clickable)) return false;
  if (selector.editable !== undefined && Boolean(node.editable) !== Boolean(selector.editable)) return false;
  if (selector.scrollable !== undefined && Boolean(node.scrollable) !== Boolean(selector.scrollable)) return false;
  return true;
}

function buildTargetPayload(state, node) {
  return {
    windowId: state.windowId,
    packageName: state.packageName,
    nodeId: node.nodeId,
    text: node.text ?? '',
    resourceId: node.resourceId ?? '',
    description: node.contentDescription ?? '',
    className: node.className ?? '',
    clickable: Boolean(node.clickable),
    editable: Boolean(node.editable),
    scrollable: Boolean(node.scrollable)
  };
}

function describeStep(step) {
  const sel = step.selector
    ? Object.entries(step.selector).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ')
    : '';
  switch (step.op) {
    case 'launchApp': return `فتح التطبيق ${step.packageName}`;
    case 'tap': return `النقر على عنصر (${sel})`;
    case 'typeText': return `إدخال نص في (${sel})`;
    case 'waitFor': return `انتظار ظهور عنصر (${sel})`;
    case 'waitForGone': return `انتظار اختفاء عنصر (${sel})`;
    case 'assertVisible': return `التحقق من ظهور عنصر (${sel})`;
    case 'assertNotVisible': return `التحقق من عدم ظهور عنصر (${sel})`;
    case 'scroll': return `التمرير (${step.direction || 'forward'})`;
    case 'scrollUntilVisible': return `التمرير حتى ظهور عنصر (${sel})`;
    case 'navigateBack': return 'الرجوع للخلف (Back)';
    case 'navigateHome': return 'الانتقال للشاشة الرئيسية (Home)';
    case 'sleep': return `انتظار ${step.ms}ms`;
    default: return step.op;
  }
}

function detectUnexpectedPackageExit(expectedPackage, state) {
  if (!expectedPackage || !state?.ok || !state.packageName) return null;
  if (state.packageName === expectedPackage) return null;
  // Ignore transient system dialogs/keyboards owned by Android itself only if not launcher
  if (state.launcherPackage && state.packageName === state.launcherPackage) {
    return `APP_CRASH_OR_EXIT: التطبيق ${expectedPackage} خرج فجأة إلى الشاشة الرئيسية (${state.packageName})`;
  }
  return null;
}

export async function executeUiFlow(steps, options = {}) {
  const bridgeUrl = String(options.bridgeUrl || '').replace(/\/$/, '');
  const token = String(options.token || '');
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const pollIntervalMs = options.pollIntervalMs ?? 300;
  const env = options.env || process.env;
  let expectedPackage = options.expectedPackage || null;

  if (!bridgeUrl || !token) {
    return {
      status: 'failed',
      verified: false,
      executed: false,
      executionStatus: 'BRIDGE_NOT_CONFIGURED',
      operation: 'ui.flow',
      steps: [],
      error: 'BRIDGE_NOT_CONFIGURED',
      response: 'جسر أندرويد غير مُعد (bridgeUrl أو token مفقود).'
    };
  }

  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json'
  };

  async function bridgeGet(endpoint) {
    const res = await fetchImpl(`${bridgeUrl}${endpoint}`, {
      method: 'GET',
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) throw new Error(`BRIDGE_HTTP_${res.status}`);
    return res.json();
  }

  async function bridgePost(endpoint, payload = {}) {
    const res = await fetchImpl(`${bridgeUrl}${endpoint}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10000)
    });
    if (!res.ok) throw new Error(`BRIDGE_HTTP_${res.status}`);
    return res.json();
  }

  async function pollForNode(selector, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    let lastState = null;
    while (true) {
      lastState = await bridgeGet('/screen/state');
      if (lastState?.ok && Array.isArray(lastState.nodes)) {
        const match = lastState.nodes.find((n) => matchesSelector(n, selector));
        if (match) return { found: true, state: lastState, node: match };
      }
      if (Date.now() >= deadline) return { found: false, state: lastState, node: null };
      await sleep(pollIntervalMs);
    }
  }

  async function performScrollOnce(direction = 'forward', containerSelector = null) {
    const state = await bridgeGet('/screen/state');
    if (!state?.ok || !Array.isArray(state.nodes)) {
      return { ok: false, state, error: 'SCREEN_STATE_UNAVAILABLE', executionStatus: 'OBSERVATION_UNAVAILABLE' };
    }
    const sel = { scrollable: true, ...(containerSelector || {}) };
    const scrollable = state.nodes.find((n) => matchesSelector(n, sel));
    if (!scrollable) {
      return { ok: false, state, error: 'SCROLLABLE_CONTAINER_NOT_FOUND', executionStatus: 'TARGET_NOT_FOUND' };
    }
    const res = await bridgePost('/input/element', {
      action: 'swipe',
      direction,
      target: buildTargetPayload(state, scrollable)
    });
    const execStatus = res?.executionEvidence?.executionStatus || (res?.ok ? 'EXECUTION_ACKNOWLEDGED' : 'EXECUTION_REJECTED');
    return {
      ok: Boolean(res?.ok),
      state,
      res,
      executionStatus: execStatus,
      actionAttemptId: res?.executionEvidence?.actionAttemptId || null,
      error: res?.ok ? null : (res?.error || execStatus)
    };
  }

  const stepReceipts = [];
  const summaryLines = [];

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    const label = step.label || describeStep(step);
    const stepStart = Date.now();

    try {
      if (step.op === 'sleep') {
        const ms = Math.min(Math.max(0, Number(step.ms || 0)), 10000);
        await sleep(ms);
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'WAIT_COMPLETED', durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      if (step.op === 'launchApp') {
        const res = await bridgePost('/app/launch', { packageName: step.packageName });
        const execStatus = res?.executionEvidence?.executionStatus || (res?.ok ? 'EXECUTION_ACKNOWLEDGED' : 'EXECUTION_REJECTED');
        if (execStatus === 'EXECUTION_UNKNOWN') {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', actionAttemptId: res?.executionEvidence?.actionAttemptId || null, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `الخطوة ${i + 1} (${label}) انتهت بحالة غير مؤكدة EXECUTION_UNKNOWN`);
        }
        if (!res?.ok) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: execStatus, error: res?.error || 'APP_LAUNCH_FAILED', durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, execStatus, false, `فشل فتح التطبيق ${step.packageName}: ${res?.error || execStatus}`);
        }
        const timeoutMs = step.timeoutMs ?? 6000;
        const deadline = Date.now() + timeoutMs;
        let verifiedPkg = false;
        let activePkg = null;
        while (Date.now() <= deadline) {
          const st = await bridgeGet('/screen/state');
          activePkg = st?.packageName || null;
          if (st?.ok && activePkg === step.packageName) {
            verifiedPkg = true;
            break;
          }
          await sleep(pollIntervalMs);
        }
        if (!verifiedPkg) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'FOREGROUND_NOT_VERIFIED', error: `expected ${step.packageName}, got ${activePkg}`, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'FOREGROUND_NOT_VERIFIED', true, `لم يتأكد ظهور ${step.packageName} في الواجهة (الظاهر: ${activePkg})`);
        }
        expectedPackage = step.packageName;
        if (step.waitMs) await sleep(step.waitMs);
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'EXECUTED_VERIFIED', actionAttemptId: res?.executionEvidence?.actionAttemptId || null, packageName: activePkg, durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label} (تم التحقق في الواجهة)`);
        continue;
      }

      if (step.op === 'waitFor' || step.op === 'assertVisible') {
        const timeoutMs = step.timeoutMs ?? (step.op === 'waitFor' ? 6000 : 2500);
        const poll = await pollForNode(step.selector, timeoutMs);
        if (!poll.found) {
          const crashMsg = detectUnexpectedPackageExit(expectedPackage, poll.state);
          const execStatus = crashMsg ? 'APP_CRASH_OR_EXIT' : 'ASSERTION_FAILED';
          const errMsg = crashMsg || `فشل التحقق في الخطوة ${i + 1}: العنصر غير ظاهر (${JSON.stringify(step.selector)})`;
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: execStatus, error: crashMsg ? 'APP_CRASH_OR_EXIT' : 'ELEMENT_NOT_VISIBLE', activePackage: poll.state?.packageName || null, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, execStatus, true, errMsg);
        }
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', matchedText: poll.node.text || poll.node.contentDescription || poll.node.resourceId, durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      if (step.op === 'waitForGone') {
        const timeoutMs = step.timeoutMs ?? 6000;
        const deadline = Date.now() + timeoutMs;
        let stillVisible = true;
        while (Date.now() <= deadline) {
          const st = await bridgeGet('/screen/state');
          const found = st?.ok && Array.isArray(st.nodes) ? st.nodes.find((n) => matchesSelector(n, step.selector)) : null;
          if (!found) {
            stillVisible = false;
            break;
          }
          await sleep(pollIntervalMs);
        }
        if (stillVisible) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'ASSERTION_FAILED', error: 'ELEMENT_STILL_VISIBLE', durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'ASSERTION_FAILED', true, `فشل التحقق في الخطوة ${i + 1}: العنصر لم يختفِ خلال ${timeoutMs}ms (${JSON.stringify(step.selector)})`);
        }
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      if (step.op === 'assertNotVisible') {
        const st = await bridgeGet('/screen/state');
        const found = st?.ok && Array.isArray(st.nodes) ? st.nodes.find((n) => matchesSelector(n, step.selector)) : null;
        if (found) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'ASSERTION_FAILED', error: 'UNEXPECTED_ELEMENT_VISIBLE', durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'ASSERTION_FAILED', true, `فشل التحقق في الخطوة ${i + 1}: العنصر ظهر بشكل غير متوقع (${JSON.stringify(step.selector)})`);
        }
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      if (step.op === 'scroll') {
        const direction = step.direction || 'forward';
        const sc = await performScrollOnce(direction, step.selector);
        if (sc.executionStatus === 'EXECUTION_UNKNOWN') {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', actionAttemptId: sc.actionAttemptId, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `الخطوة ${i + 1} (${label}) انتهت بحالة غير مؤكدة EXECUTION_UNKNOWN`);
        }
        if (!sc.ok) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: sc.executionStatus, error: sc.error, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, sc.executionStatus, false, `فشل التمرير في الخطوة ${i + 1}: ${sc.error}`);
        }
        if (step.waitMs) await sleep(step.waitMs);
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: sc.executionStatus, actionAttemptId: sc.actionAttemptId, durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      if (step.op === 'scrollUntilVisible') {
        const maxScrolls = Math.min(Math.max(1, Number(step.maxScrolls ?? 5)), 15);
        const direction = step.direction || 'forward';
        let foundNode = null;
        let scrollsUsed = 0;
        for (let attempt = 0; attempt <= maxScrolls; attempt++) {
          const st = await bridgeGet('/screen/state');
          const crashMsg = detectUnexpectedPackageExit(expectedPackage, st);
          if (crashMsg) {
            stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'APP_CRASH_OR_EXIT', error: 'APP_CRASH_OR_EXIT', scrollsUsed, durationMs: Date.now() - stepStart });
            return buildFailure(stepReceipts, summaryLines, 'APP_CRASH_OR_EXIT', true, crashMsg);
          }
          if (st?.ok && Array.isArray(st.nodes)) {
            foundNode = st.nodes.find((n) => matchesSelector(n, step.selector));
            if (foundNode) break;
          }
          if (attempt < maxScrolls) {
            const sc = await performScrollOnce(direction, step.containerSelector || null);
            if (sc.executionStatus === 'EXECUTION_UNKNOWN') {
              stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', scrollsUsed, durationMs: Date.now() - stepStart });
              return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `الخطوة ${i + 1} (${label}) انتهت بحالة غير مؤكدة EXECUTION_UNKNOWN`);
            }
            if (!sc.ok) break;
            scrollsUsed++;
            await sleep(step.scrollWaitMs ?? 450);
          }
        }
        if (!foundNode) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'TARGET_NOT_FOUND', error: 'ELEMENT_NOT_FOUND_AFTER_SCROLL', scrollsUsed, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'TARGET_NOT_FOUND', true, `لم يظهر العنصر بعد ${scrollsUsed} محاولات تمرير (${JSON.stringify(step.selector)})`);
        }
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: 'ASSERTION_VERIFIED', scrollsUsed, matchedText: foundNode.text || foundNode.contentDescription || foundNode.resourceId, durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label} (بعد ${scrollsUsed} تمرير)`);
        continue;
      }

      if (step.op === 'tap' || step.op === 'typeText') {
        const selector = {
          ...(step.op === 'tap' ? { clickable: true } : { editable: true }),
          ...(step.selector || {})
        };
        const timeoutMs = step.timeoutMs ?? 5000;
        const poll = await pollForNode(selector, timeoutMs);
        if (!poll.found) {
          if (step.optional) {
            stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, skipped: true, executionStatus: 'OPTIONAL_SKIPPED', durationMs: Date.now() - stepStart });
            summaryLines.push(`${i + 1}) ⏭️ ${label} (اختياري — غير ظاهر)`);
            continue;
          }
          const crashMsg = detectUnexpectedPackageExit(expectedPackage, poll.state);
          const execStatus = crashMsg ? 'APP_CRASH_OR_EXIT' : 'TARGET_NOT_FOUND';
          const errMsg = crashMsg || `لم يتم العثور على العنصر في الخطوة ${i + 1}: ${JSON.stringify(selector)}`;
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: execStatus, error: crashMsg ? 'APP_CRASH_OR_EXIT' : 'ELEMENT_NOT_FOUND', activePackage: poll.state?.packageName || null, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, execStatus, true, errMsg);
        }

        let textPayload = undefined;
        let redacted = false;
        if (step.op === 'typeText') {
          const sec = resolveSecretText(step.text, step.secret, env);
          if (sec.missingVar) {
            stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'MISSING_SECRET_ENV', error: `MISSING_ENV_${sec.missingVar}`, durationMs: Date.now() - stepStart });
            return buildFailure(stepReceipts, summaryLines, 'MISSING_SECRET_ENV', false, `المتغير السري ${sec.missingVar} غير مُعرّف في البيئة`);
          }
          textPayload = sec.resolved;
          redacted = sec.redacted;
        }

        const maxStaleAttempts = 2;
        let res = null;
        let execStatus = 'EXECUTION_REJECTED';
        let matchedNode = poll.node;
        let retriedStale = false;

        for (let attempt = 1; attempt <= maxStaleAttempts; attempt++) {
          let activeState = poll.state;
          let activeNode = poll.node;
          if (attempt > 1) {
            await sleep(Math.min(250, pollIntervalMs));
            const repoll = await pollForNode(selector, Math.min(2000, timeoutMs));
            if (!repoll.found) break;
            activeState = repoll.state;
            activeNode = repoll.node;
            matchedNode = activeNode;
            retriedStale = true;
          }

          const payload = {
            action: step.op,
            target: buildTargetPayload(activeState, activeNode),
            ...(step.op === 'typeText' ? { text: textPayload } : {})
          };
          res = await bridgePost('/input/element', payload);
          execStatus = res?.executionEvidence?.executionStatus || (res?.ok ? 'EXECUTION_ACKNOWLEDGED' : 'EXECUTION_REJECTED');

          // Safe retry ONLY on pre-invocation rejection (STALE_TARGET / GROUNDING_EXPIRED),
          // NEVER on EXECUTION_UNKNOWN or post-invocation failures.
          const failCode = res?.executionEvidence?.failureCode || res?.error || '';
          const preInvocationStale = !res?.ok &&
            res?.executionEvidence?.operationInvoked !== true &&
            execStatus !== 'EXECUTION_UNKNOWN' &&
            (failCode === 'STALE_TARGET' || failCode === 'GROUNDING_EXPIRED');
          if (!preInvocationStale) break;
        }

        if (execStatus === 'EXECUTION_UNKNOWN') {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', actionAttemptId: res?.executionEvidence?.actionAttemptId || null, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `الخطوة ${i + 1} (${label}) انتهت بحالة غير مؤكدة EXECUTION_UNKNOWN`);
        }
        if (!res?.ok) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: execStatus, error: res?.error || 'ELEMENT_ACTION_FAILED', durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, execStatus, false, `فشل تنفيذ ${step.op} في الخطوة ${i + 1}: ${res?.error || execStatus}`);
        }
        if (step.waitMs) await sleep(step.waitMs);
        stepReceipts.push({
          index: i + 1,
          op: step.op,
          label,
          ok: true,
          verified: true,
          redacted,
          retriedStale,
          executionStatus: execStatus,
          actionAttemptId: res?.executionEvidence?.actionAttemptId || null,
          matchedText: redacted ? '***REDACTED***' : (matchedNode.text || matchedNode.resourceId),
          durationMs: Date.now() - stepStart
        });
        summaryLines.push(`${i + 1}) ✅ ${label}${redacted ? ' (قيمة محمية ***REDACTED***)' : ''}`);
        continue;
      }

      if (step.op === 'navigateBack' || step.op === 'navigateHome') {
        const endpoint = step.op === 'navigateHome' ? '/navigation/home' : '/navigation/back';
        if (step.op === 'navigateHome') expectedPackage = null;
        const res = await bridgePost(endpoint, {});
        const execStatus = res?.executionEvidence?.executionStatus || (res?.ok ? 'EXECUTION_ACKNOWLEDGED' : 'EXECUTION_REJECTED');
        if (execStatus === 'EXECUTION_UNKNOWN') {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', actionAttemptId: res?.executionEvidence?.actionAttemptId || null, durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `الخطوة ${i + 1} (${label}) انتهت بحالة غير مؤكدة EXECUTION_UNKNOWN`);
        }
        if (!res?.ok) {
          stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: execStatus, error: res?.error || 'NAVIGATION_FAILED', durationMs: Date.now() - stepStart });
          return buildFailure(stepReceipts, summaryLines, execStatus, false, `فشل التنقل في الخطوة ${i + 1}: ${res?.error || execStatus}`);
        }
        if (step.waitMs) await sleep(step.waitMs);
        stepReceipts.push({ index: i + 1, op: step.op, label, ok: true, verified: true, executionStatus: execStatus, actionAttemptId: res?.executionEvidence?.actionAttemptId || null, durationMs: Date.now() - stepStart });
        summaryLines.push(`${i + 1}) ✅ ${label}`);
        continue;
      }

      stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'UNSUPPORTED_STEP', error: `UNSUPPORTED_OP_${step.op}`, durationMs: Date.now() - stepStart });
      return buildFailure(stepReceipts, summaryLines, 'UNSUPPORTED_STEP', false, `عملية غير مدعومة في الخطوة ${i + 1}: ${step.op}`);
    } catch (err) {
      stepReceipts.push({ index: i + 1, op: step.op, label, ok: false, verified: false, executionStatus: 'EXECUTION_UNKNOWN', error: err?.message || 'TRANSPORT_ERROR', durationMs: Date.now() - stepStart });
      return buildFailure(stepReceipts, summaryLines, 'EXECUTION_UNKNOWN', 'unknown', `خطأ نقل غير مؤكد في الخطوة ${i + 1}: ${err?.message}`);
    }
  }

  return {
    status: 'completed',
    verified: true,
    executed: true,
    executionStatus: 'EXECUTED_VERIFIED',
    operation: 'ui.flow',
    steps: stepReceipts,
    error: null,
    response: summaryLines.join('\n')
  };
}

function buildFailure(stepReceipts, summaryLines, executionStatus, executed, message) {
  summaryLines.push(`❌ ${message}`);
  return {
    status: 'failed',
    verified: false,
    executed,
    executionStatus,
    operation: 'ui.flow',
    steps: stepReceipts,
    error: message,
    response: summaryLines.join('\n')
  };
}
