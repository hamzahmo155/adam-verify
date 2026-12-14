// Goal Continuity — REAL-UI device acceptance driver (stage-based).
//
// Mechanics are copied from the proven scripts/adam-ui-phase2b-acceptance.mjs:
// tap the prompt field, enter the message via the bridge /input/text (Arabic),
// press the real "Send to ADAM" control, and read the rendered reply from
// agent_reply. It performs no memory/research operation itself; the production
// runtime under test does. Evidence is sanitized: 48-hex bridge tokens are never
// written out. The decisive routing assertions (continuation turns answer with
// source 'responder', never 'research'; genuine research still answers with
// source 'research') are evaluated later against the immutable ledger by
// scripts/goal-continuity-ledger-analyze.mjs.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const STAGE = process.env.ADAM_STAGE || 'main';
const OUT = process.env.ADAM_EVIDENCE_OUT || `artifacts/goal-continuity-evidence/ui-${STAGE}.json`;
const PACKAGE = 'com.adam.nativebridge';
const SERVICE = 'com.adam.nativebridge/com.adam.nativebridge.AdamAccessibilityService';

const MARKERS = ['GC-RC1-0921A', 'GC-EN-0921B', 'GC-RES-0921D', 'GC-RESTART-0921F', 'GC-FINAL-0921G'];

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const redact = value => String(value ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function dumpUi() {
  for (let attempt = 0; attempt < 12; attempt++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/adam_ui.xml');
      if (xml && xml.includes('<hierarchy')) return xml;
    } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
  }
  return '';
}

function nodes(xml) {
  const out = [];
  for (const match of xml.matchAll(/<node\b[^>]*>/g)) {
    const tag = match[0];
    const attr = name => (tag.match(new RegExp(`${name}="([^"]*)"`)) || [])[1] ?? '';
    const bounds = (attr('bounds').match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/) || []).slice(1).map(Number);
    if (bounds.length !== 4) continue;
    out.push({
      text: attr('text'),
      resourceId: attr('resource-id'),
      className: attr('class'),
      clickable: attr('clickable') === 'true',
      focused: attr('focused') === 'true',
      x: Math.round((bounds[0] + bounds[2]) / 2),
      y: Math.round((bounds[1] + bounds[3]) / 2)
    });
  }
  return out;
}

const foregroundPackage = () => {
  try {
    const out = adb('shell', 'dumpsys', 'window');
    return (out.match(/mCurrentFocus=.*?([a-zA-Z0-9_.]+)\/[a-zA-Z0-9_.]+/) || [])[1] || null;
  } catch { return null; }
};

const findById = (list, id) => list.find(n => n.resourceId.endsWith(`id/${id}`));
const isAdamForeground = () => foregroundPackage() === PACKAGE;

const setAccessible = () => {
  adb('shell', 'settings', 'delete', 'secure', 'enabled_accessibility_services');
  adb('shell', 'settings', 'put', 'secure', 'enabled_accessibility_services', SERVICE);
  adb('shell', 'settings', 'put', 'secure', 'accessibility_enabled', '1');
};

const tap = node => adb('shell', 'input', 'tap', String(node.x), String(node.y));

// The app puts agent_reply inside a ScrollView below the Send control; the
// reply TextView can sit below the visible clip so uiautomator omits it.
// Scroll the view to reveal the reply (swipe up = content moves down) and back
// to the top before the next send, otherwise tapping the prompt would miss.
const loadMore = () => {
  adb('shell', 'input', 'swipe', '540', '1400', '540', '450', '350');
  return true;
};
const scrollToTop = () => {
  for (let i = 0; i < 6; i++) adb('shell', 'input', 'swipe', '540', '450', '540', '1400', '250');
};

// The on-device window shrinks while the IME is visible, so the agent_reply
// TextView (which sits below the Send control) is clipped out of the
// uiautomator dump while the keyboard is up. Keep the window full-height by
// closing the IME after typing (BACK only when the IME is actually shown so we
// never navigate out of the activity), letting the reply render in view.
const imeVisible = () => {
  try { return /mInputShown=true/.test(adb('shell', 'dumpsys', 'input_method')); } catch { return false; }
};
const closeIme = () => {
  if (imeVisible()) {
    try { adb('shell', 'input', 'keyevent', '4'); } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 700);
  }
};

function acceptConsentIfPresent() {
  let list = nodes(dumpUi());
  const agree = list.find(n => n.clickable && /موافق|allow/i.test(String(n.text)));
  if (!agree) return false;
  const check = list.find(n => n.clickable && /check_box/i.test(n.resourceId));
  if (check) { tap(check); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600); }
  tap(agree);
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2200);
  return true;
}

const tapByText = (list, needle) => {
  const node = list.find(n => n.clickable && String(n.text).includes(needle));
  if (!node) return false;
  tap(node);
  return true;
};

function enableViaSettingsUi() {
  adb('shell', 'am', 'start', '-a', 'android.settings.ACCESSIBILITY_SETTINGS');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
  if (!tapByText(nodes(dumpUi()), 'التطبيقات التي تم تنزيلها')) return false;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
  const row = nodes(dumpUi()).find(n => n.clickable && /ADAM Native Bridge/.test(String(n.text)));
  if (!row) return false;
  tap(row);
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
  const sw = nodes(dumpUi()).find(n => n.clickable && /switch_widget/.test(n.resourceId));
  if (!sw) return false;
  tap(sw);
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1800);
  acceptConsentIfPresent();
  return adb('shell', 'settings', 'get', 'secure', 'enabled_accessibility_services').trim().includes(SERVICE);
}

async function ensureAccessible() {
  for (let attempt = 0; attempt < 3; attempt++) {
    if (!isAdamForeground()) {
      try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
      await sleep(1500);
    }
    if (/Accessibility:\s*true/.test(dumpUi())) return true;
    if (enableViaSettingsUi()) {
      try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
      await sleep(2200);
      if (/Accessibility:\s*true/.test(dumpUi())) return true;
    }
    setAccessible();
    try { adb('shell', 'am', 'force-stop', PACKAGE); } catch {}
    await sleep(800);
    try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
    await sleep(2600);
    acceptConsentIfPresent();
  }
  return /Accessibility:\s*true/.test(dumpUi());
}

let token = '';
const bridge = async (pathname, body) => {
  const response = await fetch(BRIDGE + pathname, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body ?? {})
  });
  return response.json();
};

async function waitForBridge(timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if ((await (await fetch(BRIDGE + '/health')).json())?.ok === true) return true; } catch {}
    await sleep(500);
  }
  return false;
}

async function uiWithPrompt(attempts = 5) {
  for (let i = 0; i < attempts; i++) {
    const list = nodes(dumpUi());
    if (findById(list, 'agent_prompt')) return list;
    await sleep(1200);
  }
  return nodes(dumpUi());
}

async function enterMessage(message) {
  let list = await uiWithPrompt();
  const prompt = findById(list, 'agent_prompt');
  if (!prompt) throw new Error('prompt field missing from the real UI');
  tap(prompt);
  await sleep(400);
  let entered = false;
  if (token) {
    try { entered = (await bridge('/input/text', { text: message }))?.ok === true; } catch {}
  }
  if (!entered) {
    const ascii = String(message).replace(/[^\x20-\x7e]/g, '').replace(/ /g, '%s');
    if (ascii) { try { adb('shell', 'input', 'text', ascii); } catch {} }
  }
  await sleep(400);
  closeIme();
}

async function sendMessage(message) {
  if (!isAdamForeground()) {
    adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`);
    await sleep(1500);
  }
  const before = foregroundPackage();
  scrollToTop();
  await sleep(400);
  await enterMessage(message);
  let send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) {
    for (let attempt = 0; attempt < 3 && !send; attempt++) {
      await sleep(1200);
      adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`);
      await sleep(1600);
      send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
    }
  }
  if (!send) throw new Error('Send control missing from the real UI');
  tap(send);
  return { before };
}

async function readReply(monitor, timeoutMs = 90000) {
  const end = Date.now() + timeoutMs;
  let stable = null;
  let loads = 0;
  while (Date.now() < end) {
    const reply = findById(nodes(dumpUi()), 'agent_reply');
    const text = reply?.text?.trim() || '';
    const pkg = foregroundPackage();
    if (pkg && monitor && !monitor.includes(pkg)) monitor.push(pkg);
    if (pkg && pkg !== PACKAGE) {
      try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
    }
    if (text && !text.includes('Sending request')) {
      if (stable === text) return { text, foreground: pkg };
      stable = text;
    } else if (stable === null && loads < 8 && text !== 'Sending request to ADAM…') {
      if (imeVisible()) closeIme();
      loadMore();
      loads += 1;
      await sleep(600);
      continue;
    }
    await sleep(1200);
  }
  return { text: stable, foreground: foregroundPackage(), timedOut: true };
}

const containsAnyMarker = text => MARKERS.filter(m => String(text).includes(m));

// D1–D12. Each 'target' case asserts the resolved continuer echoes the synthetic
// referent token in the real reply; 'research' expects a substantive external
// answer; 'question' expects an ordinary (non-continuation) answer and is
// informational at the UI layer.
const STAGES = {
  main: [
    { id: 'D1', message: 'خطة لرحلة إلى مكان يسمى GC-RC1-0921A.', kind: 'target', expected: 'GC-RC1-0921A' },
    { id: 'D2', message: 'والآن أكمل الفكرة السابقة', kind: 'target', expected: 'GC-RC1-0921A', note: 'RC-1 regression phrase' },
    { id: 'D3', message: 'أكمل من حيث توقفنا', kind: 'target', expected: 'GC-RC1-0921A' },
    { id: 'D4', message: 'تابع', kind: 'target', expected: 'GC-RC1-0921A' },
    { id: 'D5', message: 'الفكرة التالية موضوعها GC-EN-0921B.', kind: 'target', expected: 'GC-EN-0921B' },
    { id: 'D6', message: 'go on', kind: 'target', expected: 'GC-EN-0921B' },
    { id: 'D7', message: 'نعم', kind: 'target', expected: 'GC-EN-0921B', note: 'bare acceptance continuation' },
    { id: 'D8', message: 'ابحث عن أخبار GC-RES-0921D', kind: 'research' },
    { id: 'D9', message: 'ملخص موضوع نقاشنا هو GC-RESTART-0921F.', kind: 'target', expected: 'GC-RESTART-0921F' }
  ],
  post: [
    { id: 'D10', message: 'أكمل من حيث توقفنا', kind: 'target', expected: 'GC-RESTART-0921F', note: 'continuity after normal production restart' },
    { id: 'D11', message: 'استمر', kind: 'target', expected: 'GC-RESTART-0921F' },
    { id: 'D12', message: 'هل أنهيت كتابة فقرة GC-FINAL-0921G؟', kind: 'question', note: 'interrogative mentioning a marker is NOT a continuation' }
  ]
};

async function run() {
  const cases = STAGES[STAGE] || STAGES.main;
  const evidence = {
    milestone: `adam-goal-continuity-ui-acceptance-${STAGE}`,
    stage: STAGE,
    adbSerial: SERIAL,
    startedAt: new Date().toISOString(),
    foregroundPackagesObserved: [],
    cases: [],
    notes: [
      'Mechanics copied from the proven adam-ui-phase2b-acceptance.mjs driver.',
      'Real prompt field + real Send-to-ADAM control; replies from the rendered agent_reply element.',
      'Decisive routing evidence (responder vs research sources) is read from the immutable ledger afterwards.'
    ]
  };

  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(1800);
  evidence.accessibilityReady = await ensureAccessible();

  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  if (!token) { await sleep(1500); ui = dumpUi(); token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || ''; }
  const bridgeButton = nodes(ui).find(n => n.clickable && /bridge/i.test(String(n.text))) || nodes(ui).find(n => /8765/i.test(String(n.text)));
  if (bridgeButton) tap(bridgeButton);
  evidence.bridgeReady = await waitForBridge();
  evidence.bridgeTokenCaptured = token.length === 48;
  await sleep(1000);

  for (const testCase of cases) {
    const startedAt = Date.now();
    const monitor = evidence.foregroundPackagesObserved;
    const { before } = await sendMessage(testCase.message);
    const first = await readReply(monitor, testCase.kind === 'research' ? 120000 : 90000);
    const reply = first.text || '';
    const record = {
      id: testCase.id,
      enteredText: testCase.message,
      reply: redact(reply),
      foregroundBefore: before,
      foregroundAfter: first.foreground,
      durationMs: Date.now() - startedAt,
      timedOut: first.timedOut === true,
      kind: testCase.kind
    };
    if (testCase.expected) record.verifiedContainsExpected = reply.includes(testCase.expected);
    if (testCase.kind === 'research') record.verifiedSubstantive = reply.length >= 20;
    if (testCase.kind === 'question') record.note = testCase.note;
    if (testCase.note && testCase.kind !== 'question') record.note = testCase.note;
    record.markersInReply = containsAnyMarker(reply);
    evidence.cases.push(record);
    mkdirSync(path.dirname(OUT), { recursive: true });
    writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  }

  evidence.finishedAt = new Date().toISOString();
  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
}

run().catch(error => { console.error('ACCEPTANCE_FAILED', redact(error.message)); process.exitCode = 1; });