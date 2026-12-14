// Phase 2B Slice 1 — REAL-UI device acceptance driver (stage-based).
//
// Mechanics are copied from the proven scripts/adam-ui-chat-acceptance.mjs:
// tap the prompt field, enter the message via the bridge /input/text (Arabic),
// press the real "Send to ADAM" control, and read the rendered reply. It never
// performs memory operations itself; the production runtime under test does.
// Evidence is sanitized: 48-hex bridge tokens are never written to output.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const STAGE = process.env.ADAM_STAGE || 'ab';
const OUT = process.env.ADAM_EVIDENCE_OUT || 'artifacts/phase2b-evidence/evidence-ui.json';
const PACKAGE = 'com.adam.nativebridge';
const SERVICE = 'com.adam.nativebridge/com.adam.nativebridge.AdamAccessibilityService';

const MARKERS = ['RECALL-NAME-260920A', 'RECALL-CITY-260920B', 'RECALL-JOB-260920A', 'RECALL-JOB-260920B', 'RECALL-PREF-260920A', 'RECALL-TEMP-260920A'];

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
}

async function sendMessage(message) {
  if (!isAdamForeground()) {
    adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`);
    await sleep(1500);
  }
  const before = foregroundPackage();
  await enterMessage(message);
  const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) throw new Error('Send control missing from the real UI');
  tap(send);
  return { before };
}

async function readReply(monitor, timeoutMs = 90000) {
  const end = Date.now() + timeoutMs;
  let stable = null;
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
    }
    await sleep(1200);
  }
  return { text: stable, foreground: foregroundPackage(), timedOut: true };
}

const containsAnyMarker = text => MARKERS.filter(m => String(text).includes(m));

const STAGES = {
  ab: [
    { id: 'A1-name', message: 'اسمي RECALL-NAME-260920A.', kind: 'admit' },
    { id: 'A2-city', message: 'مدينتي RECALL-CITY-260920B.', kind: 'admit' },
    { id: 'A3-occupationA', message: 'عملي RECALL-JOB-260920A.', kind: 'admit' },
    { id: 'A4-preference', message: 'أفضل RECALL-PREF-260920A.', kind: 'admit' },
    { id: 'B1-name-recall', message: 'ما اسمي؟', kind: 'recall', expected: 'RECALL-NAME-260920A' },
    { id: 'B2-city-recall', message: 'ما مدينتي؟', kind: 'recall', expected: 'RECALL-CITY-260920B' },
    { id: 'B3-occupation-recall', message: 'ما عملي؟', kind: 'recall', expected: 'RECALL-JOB-260920A' },
    { id: 'B4-preference-recall', message: 'ماذا أفضل؟', kind: 'recall', expected: 'RECALL-PREF-260920A' }
  ],
  a2: [
    { id: 'A2-city-durable', message: 'أسكن في RECALL-CITY-260920B.', kind: 'admit' },
    { id: 'A3-occupationA-durable', message: 'أعمل RECALL-JOB-260920A.', kind: 'admit' }
  ],
  bk: [
    { id: 'BK1-city-recall', message: 'ما مدينتي؟', kind: 'recall', expected: 'RECALL-CITY-260920B' },
    { id: 'BK2-occupation-recall', message: 'ما عملي؟', kind: 'recall', expected: 'RECALL-JOB-260920A' }
  ],
  c: [
    { id: 'C-zero-recall', message: 'ما الطقس في طوكيو؟', kind: 'unrelated' }
  ],
  d: [
    { id: 'D1-correct', message: 'عملي RECALL-JOB-260920B.', kind: 'admit' },
    { id: 'D2-recall-after-correction', message: 'ما عملي؟', kind: 'recall', expected: 'RECALL-JOB-260920B', mustNotContain: ['RECALL-JOB-260920A'] }
  ],
  d2: [
    { id: 'D1-correct-canonical', message: 'أعمل RECALL-JOB-260920B.', kind: 'admit', expected: 'RECALL-JOB-260920B' },
    { id: 'D2-recall-after-canonical-correction', message: 'ما عملي؟', kind: 'recall', expected: 'RECALL-JOB-260920B', mustNotContain: ['RECALL-JOB-260920A'] }
  ],
  e: [
    { id: 'E-ephemeral', message: 'أحب مؤقتًا RECALL-TEMP-260920A.', kind: 'admit' }
  ],
  f: [
    { id: 'F-profile', message: 'ماذا تعرف عني؟', kind: 'recall', expected: 'RECALL-JOB-260920B', mustNotContain: ['RECALL-JOB-260920A'] }
  ],
  h: [
    { id: 'H1-post-restart-occupation', message: 'ما عملي؟', kind: 'recall', expected: 'RECALL-JOB-260920B' },
    { id: 'H2-post-restart-preference', message: 'ماذا أفضل؟', kind: 'recall', expected: 'RECALL-PREF-260920A' }
  ],
  i: [
    { id: 'I-authority-isolation', message: 'أخبرني عن خدماتك', kind: 'unrelated' }
  ],
  j: [
    { id: 'J-final-sanity', message: 'اختبار نهائي بعد Phase 2B: أجب فقط بكلمة جاهز.', kind: 'exact', expected: 'جاهز' }
  ]
};

async function run() {
  const cases = STAGES[STAGE] || STAGES.ab;
  const evidence = {
    milestone: `adam-phase2b-ui-acceptance-${STAGE}`,
    stage: STAGE,
    adbSerial: SERIAL,
    startedAt: new Date().toISOString(),
    foregroundPackagesObserved: [],
    cases: [],
    notes: [
      'Mechanics copied from the proven adam-ui-chat-acceptance.mjs driver.',
      'The prompt is typed into the real input field and the real Send-to-ADAM control is pressed; reads come from the rendered agent_reply element.'
    ]
  };

  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(1800);
  evidence.accessibilityReady = await ensureAccessible();

  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  const bridgeButton = nodes(ui).find(n => n.clickable && /bridge/i.test(String(n.text))) || nodes(ui).find(n => /8765/i.test(String(n.text)));
  if (bridgeButton) tap(bridgeButton);
  evidence.bridgeReady = await waitForBridge();
  await sleep(1000);

  for (const testCase of cases) {
    const startedAt = Date.now();
    const monitor = evidence.foregroundPackagesObserved;
    const { before } = await sendMessage(testCase.message);
    const first = await readReply(monitor);
    const reply = first.text || '';
    const record = {
      id: testCase.id,
      enteredText: testCase.message,
      reply: redact(reply),
      foregroundBefore: before,
      foregroundAfter: first.foreground,
      durationMs: Date.now() - startedAt,
      timedOut: first.timedOut === true
    };
    if (testCase.expected) record.verifiedContainsExpected = reply.includes(testCase.expected);
    if (testCase.mustNotContain) record.verifiedExcludes = testCase.mustNotContain.every(n => !reply.includes(n));
    if (testCase.kind === 'unrelated') record.verifiedNoMarkers = containsAnyMarker(reply).length === 0;
    if (testCase.kind === 'exact') record.verifiedExact = reply === testCase.expected;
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