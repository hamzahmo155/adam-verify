// Real-UI acceptance driver for the FIRST TRUSTED CAPABILITY COMPOSITION
// milestone. It exercises the human-facing chat surface exactly as a user
// would: tap the prompt field -> type an Arabic natural-language request ->
// press the actual "Send to ADAM" control -> read the reply rendered in ADAM.
//
// The composite plan (contacts.search -> clipboard.write) enters the real
// approval gate: the app shows the "موافقة مطلوبة" dialog and the driver taps
// the real "موافقة" button. Ambiguity resumes the same composite task locally.
//
// The driver never performs the search or the clipboard write itself and never
// calls /contacts/search or /clipboard/set for the tested request. Clipboard
// read-back is purely verification of what the trusted pipeline wrote.
//
// Evidence is sanitized: the bridge token is never written to output.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const OUT = process.env.ADAM_EVIDENCE_OUT || 'artifacts/adam-composite-evidence.json';
const PACKAGE = 'com.adam.nativebridge';
const SERVICE = 'com.adam.nativebridge/com.adam.nativebridge.AdamAccessibilityService';

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const redact = value => String(value ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function dumpUi() {
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/adam_ui.xml');
      // Only accept a dump of the ADAM app; a shade/keyguard/IME dump is stale.
      if (xml && xml.includes('<hierarchy') && xml.includes(`package="${PACKAGE}"`)) return xml;
    } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 800);
  }
  return '';
}

// Restores the app window when a notification shade or keyguard swallowed the
// UI; dumps of other windows make the acceptance read empty/stale screens.
function dismissOverlays() {
  try { adb('shell', 'input', 'keyevent', '82'); } catch {}
  const fg = (() => { try { return foregroundPackage(); } catch { return null; } })();
  if (!fg || fg.includes('systemui') || fg.includes('Launcher')) {
    try { adb('shell', 'input', 'keyevent', '4'); } catch {}
    try { adb('shell', 'input', 'swipe', '540', '120', '540', '1400', '250'); } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 700);
  }
  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1200);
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

const tap = node => adb('shell', 'input', 'tap', String(node.x), String(node.y));

const setAccessible = () => {
  adb('shell', 'settings', 'delete', 'secure', 'enabled_accessibility_services');
  adb('shell', 'settings', 'put', 'secure', 'enabled_accessibility_services', SERVICE);
  adb('shell', 'settings', 'put', 'secure', 'accessibility_enabled', '1');
};

const tapByText = (list, needle) => {
  const node = list.find(n => n.clickable && String(n.text).includes(needle));
  if (!node) return false;
  tap(node);
  return true;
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

async function ensureForeground() {
  if (!isAdamForeground()) {
    restoreAdamWindow();
    await sleep(1400);
  }
}

let token = '';
const bridge = async (pathname, body, method = 'POST') => {
  const response = await fetch(BRIDGE + pathname, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body)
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

async function enterMessage(message) {
  await ensureForeground();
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

async function findSend() {
  const end = Date.now() + 12000;
  while (Date.now() < end) {
    restoreAdamWindow();
    const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
    if (send) return send;
    await sleep(500);
  }
  return null;
}

async function sendMessage(message) {
  await ensureForeground();
  const before = foregroundPackage();
  await enterMessage(message);
  restoreAdamWindow();
  const send = await findSend();
  if (!send) throw new Error('Send control missing from the real UI');
  tap(send);
  await sleep(600);
  return { before };
}

// Reads whatever is on screen until it settles. A real approval AlertDialog
// surfaced by the app is reported as a reply too (its message is the only
// freshly rendered text), so the driver can recognize the approval gate and
// then tap the real "موافقة" button.
async function readReply(timeoutMs = 90000) {
  const end = Date.now() + timeoutMs;
  let stable = null;
  while (Date.now() < end) {
    restoreAdamWindow();
    const list = nodes(dumpUi());
    const reply = findById(list, 'agent_reply');
    let text = reply?.text?.trim() || '';
    if (!text || text.includes('Sending request') || text.includes('جارٍ إرسال')) {
      const dialog = list.find(n => n.text && /تتطلب موافقتك/.test(String(n.text)));
      text = dialog?.text?.trim() || '';
    }
    if (text) {
      if (stable === text) return { text };
      stable = text;
    }
    await sleep(1200);
  }
  return { text: stable, timedOut: true };
}

// Brings the ADAM window back without swallowing an in-progress AlertDialog:
// only intercepts a laundosphere/systemui/keyguard foreground, never sends a
// back key when the approval dialog itself is the focused window.
function restoreAdamWindow() {
  const fg = (() => { try { return foregroundPackage(); } catch { return null; } })();
  if (fg && fg.includes('systemui')) {
    try { adb('shell', 'input', 'keyevent', '82'); } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600);
  }
  if (!fg || fg.includes('Launcher')) {
    try { adb('shell', 'input', 'swipe', '540', '1400', '540', '400', '250'); } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600);
  }
  if (!isAdamForeground()) {
    try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1200);
  }
}

// Taps the real "موافقة" button of the app's AlertDialog approval gate. Never
// dismisses the dialog first; only restores the app window if the current
// focus is a system overlay, never the ADAM activity itself.
async function tapApprovalApprove() {
  const end = Date.now() + 20000;
  while (Date.now() < end) {
    restoreAdamWindow();
    const list = nodes(dumpUi());
    if (!list.some(n => n.text === 'موافقة مطلوبة')) { await sleep(300); continue; }
    const approve = list.find(n => n.clickable && String(n.text) === 'موافقة');
    if (approve) { tap(approve); await sleep(900); return true; }
    await sleep(600);
  }
  return false;
}

async function readClipboard() {
  try { return String((await bridge('/clipboard/get'))?.text || ''); } catch { return ''; }
}

async function run() {
  const evidence = {
    milestone: 'adam-first-trusted-capability-composition',
    adbSerial: SERIAL,
    bridgeStarted: false,
    cases: [],
    notes: []
  };

  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(1800);
  const accessible = await ensureAccessible();
  evidence.accessibilityReady = accessible;
  await sleep(800);

  restoreAdamWindow();
  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  const bridgeButton = nodes(ui).find(n => n.clickable && /bridge/i.test(String(n.text))) || findByText(nodes(ui), '8765');
  if (bridgeButton) tap(bridgeButton);
  evidence.bridgeStarted = await waitForBridge();
  await sleep(800);

  evidence.notes.push(
    'The driver only types the request into the real input field, presses the actual Send control, and taps the real "موافقة" approval button. Every search and every clipboard write is executed by the trusted runtime; this driver never calls /contacts/search or /clipboard/set for the tested request. Clipboard read-back only verifies what the pipeline wrote.',
    'The plan is contacts.search (read, ground truth) -> clipboard.write (write) with the step-0 displayName bound into step-1 via the {text:null} marker; a 2-step plan is gated behind explicit approval before any native call.'
  );

  const oneMatch = 'ADAM_HEADLESS_260916_Beta';
  const missing = 'ADAM_HEADLESS_260916_Missing';
  const ambiguous = 'ADAM_HEADLESS_260916';
  const copiedOne = (name) => `وجدت ${name} ونسخت الاسم.`;

  const cases = [
    {
      id: 'A-one-match-composite',
      message: 'ابحث في جهات الاتصال عن ADAM_HEADLESS_260916_Beta وانسخ الاسم إلى الحافظة',
      expectApproval: true,
      expected: copiedOne(oneMatch),
      clipboardExpected: oneMatch
    },
    {
      id: 'B-zero-match',
      message: 'ابحث في جهات الاتصال عن ADAM_HEADLESS_260916_Missing وانسخ الاسم إلى الحافظة',
      expectApproval: true,
      expected: 'لم أجد جهة اتصال مطابقة.',
      clipboardUnchanged: true // write path must not fire; clipboard is untouched
    },
    {
      id: 'C-ambiguous-continuation',
      message: 'ابحث عن ADAM_HEADLESS_260916 في جهات الاتصال وانسخ الاسم إلى الحافظة',
      expectApproval: true,
      expectClarify: 'اكتب اسمًا أكثر تحديدًا',
      followUp: oneMatch,
      followUpExpected: copiedOne(oneMatch),
      clipboardExpected: oneMatch
    },
    {
      id: 'E-ordinary-chat-untouched',
      message: 'مرحبا',
      expectedAny: ['مرحبًا', 'مرحبا', 'آدم']
    },
    {
      id: 'F-held-out-phrasing-one-match',
      message: 'ابحث عن ADAM_HEADLESS_260916_Beta من جهات الاتصال ثم انسخ اسمه',
      expectApproval: true,
      expected: copiedOne(oneMatch),
      clipboardExpected: oneMatch
    }
  ];

  for (const testCase of cases) {
    const startedAt = Date.now();
    const record = { id: testCase.id, enteredText: testCase.message };
    if (testCase.clipboardUnchanged) record.clipboardBefore = redact(await readClipboard());
    try {
      await sendMessage(testCase.message);
      let reply = await readReply();
      if (testCase.expectApproval) {
        record.approvalRequested = String(reply.text).includes('تتطلب موافقتك');
        const approved = await tapApprovalApprove();
        record.approvalTapped = approved;
        reply = await readReply();
      }
      record.reply = redact(reply.text);
      record.timedOut = reply.timedOut === true;
      if (testCase.expected) record.verifiedFormatting = reply.text === testCase.expected;
      if (testCase.expectedAny) record.verifiedFormatting = testCase.expectedAny.some(marker => String(reply.text).includes(marker));

      if (testCase.clipboardExpected !== undefined) {
        await sleep(500);
        const clip = await readClipboard();
        record.clipboardReadBack = testCase.clipboardExpected === '' ? clip : redact(clip);
        record.clipboardVerified = testCase.clipboardExpected === '' ? clip === '' : clip === testCase.clipboardExpected;
      }
      if (testCase.clipboardUnchanged) {
        await sleep(500);
        const clip = await readClipboard();
        record.clipboardAfter = redact(clip);
        record.clipboardUnchangedVerified = clip === testCase.clipboardBefore;
      }

      if (testCase.expectClarify) {
        record.clarificationRequested = String(reply.text).includes(testCase.expectClarify);
        if (testCase.followUp) {
          const secondStart = Date.now();
          await sendMessage(testCase.followUp);
          let second = await readReply(60000);
          if (testCase.followUpExpected !== undefined && second.text.includes('تتطلب موافقتك')) {
            record.secondApprovalTapped = await tapApprovalApprove();
            second = await readReply();
          }
          record.followUpEnteredText = testCase.followUp;
          record.followUpReply = redact(second.text);
          record.followUpVerifiedFormatting = second.text === testCase.followUpExpected;
          record.continuationUsed = second.text === testCase.followUpExpected;
          record.continuationDurationMs = Date.now() - secondStart;
          if (testCase.clipboardExpected) {
            await sleep(500);
            const clip = await readClipboard();
            record.followUpClipboardVerified = clip === testCase.clipboardExpected;
            record.clipboardReadBack = redact(clip);
          }
        }
      }
      record.durationMs = Date.now() - startedAt;
    } catch (error) {
      record.error = redact(error.message);
    }
    evidence.cases.push(record);
    mkdirSync(path.dirname(OUT), { recursive: true });
    writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  }

  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
}

const origin = (v) => v;
run().catch(error => { console.error('ACCEPTANCE_FAILED', redact(error.message)); process.exitCode = 1; });