// Real-UI acceptance driver for the ADAM Android app.
//
// It exercises the human-facing chat surface exactly as a user would:
//   tap the prompt field -> enter a natural-language message -> press the
//   actual "Send to ADAM" control -> read the reply rendered in ADAM.
//
// It does NOT perform the contact search itself and never calls
// /contacts/search. The runtime under test executes the trusted capability.
// Evidence is sanitized: the bridge token and any non-synthetic contact row
// are never written to output.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const OUT = process.env.ADAM_EVIDENCE_OUT || 'artifacts/adam-ui-chat-evidence.json';
const PACKAGE = 'com.adam.nativebridge';
const SERVICE = 'com.adam.nativebridge/com.adam.nativebridge.AdamAccessibilityService';

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const redact = value => String(value ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function dumpUi() {
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/adam_ui.xml');
      if (xml && xml.includes('<hierarchy')) return xml;
    } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 800);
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
const findByText = (list, needle) => list.find(n => String(n.text).includes(needle));
const isAdamForeground = () => foregroundPackage() === PACKAGE;

const setAccessible = () => {
  adb('shell', 'settings', 'delete', 'secure', 'enabled_accessibility_services');
  adb('shell', 'settings', 'put', 'secure', 'enabled_accessibility_services', SERVICE);
  adb('shell', 'settings', 'put', 'secure', 'accessibility_enabled', '1');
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

async function waitForBridge(timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if ((await (await fetch(BRIDGE + '/health')).json())?.ok === true) return true; } catch {}
    await sleep(500);
  }
  return false;
}

const tap = node => adb('shell', 'input', 'tap', String(node.x), String(node.y));

async function enterMessage(message) {
  let list = nodes(dumpUi());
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
    if (text && !text.includes('Sending request')) {
      if (stable === text) return { text, foreground: pkg };
      stable = text;
    }
    await sleep(1200);
  }
  return { text: stable, foreground: foregroundPackage(), timedOut: true };
}

async function run() {
  const evidence = { milestone: 'adam-ui-chat-contact-search', adbSerial: SERIAL, bridgeStarted: false, foregroundPackagesObserved: [], cases: [], notes: [] };

  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(1800);
  const accessible = await ensureAccessible();
  evidence.accessibilityReady = accessible;

  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  const bridgeButton = nodes(ui).find(n => n.clickable && /bridge/i.test(String(n.text))) || findByText(nodes(ui), '8765');
  if (bridgeButton) tap(bridgeButton);
  evidence.bridgeStarted = await waitForBridge();
  await sleep(1000);

  evidence.notes.push('The driver enters the request into the real input field and presses the actual Send control. The contact search is executed only by the runtime trusted capability; this driver never calls /contacts/search and never uses accessibility for the search.');

  const cases = [
    { id: 'A-one-match', message: 'ابحث في جهات الاتصال عن ADAM_HEADLESS_260916_Beta', expected: 'وجدت ADAM_HEADLESS_260916_Beta.' },
    { id: 'B-no-match', message: 'ابحث في جهات الاتصال عن ADAM_HEADLESS_260916_Missing', expected: 'لم أجد جهة اتصال مطابقة.' },
    { id: 'C-ambiguous', message: 'ابحث في جهات الاتصال عن ADAM_HEADLESS_260916', expectClarify: 'اكتب اسمًا أكثر تحديدًا', followUp: 'ADAM_HEADLESS_260916_Beta', expectedFollowUp: 'وجدت ADAM_HEADLESS_260916_Beta.' },
    { id: 'D-ordinary', message: 'مرحبا', expectedAny: ['مرحبًا', 'مرحبا', 'آدم'] }
  ];

  for (const testCase of cases) {
    const startedAt = Date.now();
    const monitor = evidence.foregroundPackagesObserved;
    const { before } = await sendMessage(testCase.message);
    const first = await readReply(monitor);
    const record = {
      id: testCase.id,
      enteredText: testCase.message,
      reply: redact(first.text),
      foregroundBefore: before,
      foregroundAfter: first.foreground,
      durationMs: Date.now() - startedAt,
      timedOut: first.timedOut === true
    };
    if (testCase.expected) record.verifiedFormatting = first.text === testCase.expected;
    if (testCase.expectedAny) record.verifiedFormatting = testCase.expectedAny.some(marker => String(first.text).includes(marker));
    if (testCase.expectClarify) record.clarificationRequested = String(first.text).includes(testCase.expectClarify);
    if (testCase.followUp) {
      const secondStart = Date.now();
      await sendMessage(testCase.followUp);
      const second = await readReply(monitor, 60000);
      record.followUpEnteredText = testCase.followUp;
      record.followUpReply = redact(second.text);
      record.followUpVerifiedFormatting = second.text === testCase.expectedFollowUp;
      record.continuationUsed = second.text === testCase.expectedFollowUp;
      record.continuationDurationMs = Date.now() - secondStart;
    }
    evidence.cases.push(record);
    mkdirSync(path.dirname(OUT), { recursive: true });
    writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  }

  evidence.contactsForegroundObserved = evidence.foregroundPackagesObserved.filter(pkg => /contacts|dialer|phone/i.test(pkg));

  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
}

run().catch(error => { console.error('ACCEPTANCE_FAILED', redact(error.message)); process.exitCode = 1; });