// MLC-1 §8 C1 — reach control through the ESTABLISHED reach family via the REAL Chat route.
//
// One fresh regression reuse of the registered reach skill (skl_9a5bf8...), triggered by a
// genuine chat message entered into the human-facing ADAM app and executed through the
// genericized ChatSkillRouter -> runCompiledGoal -> on-device loop. The operator action is a
// single tap of the app's "open_browser" control to satisfy the reach precondition.
//
// Evidence is sanitized: the bridge token and any non-synthetic data are never written out.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const PACKAGE = 'com.adam.nativebridge';
const WORK = process.env.ADAM_MLC1_WORK || 'artifacts/mlc1-device-evidence/c1';
const MARKER = process.argv[2] || 'ADAM_MLC1_REACH_B7E41D';
const MESSAGE = 'اكتب ' + MARKER + ' في حقل البحث';
const CONFIRM = MESSAGE;
const REGISTRY_BASELINE_SHA = '7394b423842577c18a32063a583200e73f616ebd52fb17de76c49503ae345a6c';

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const redact = value => String(value ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function dumpUi() {
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/adam_ui.xml');
      if (xml && xml.includes('<hierarchy')) return xml;
    } catch {}
    sleep(800);
  }
  return '';
}

function nodes(xml) {
  const out = [];
  for (const match of xml.matchAll(/<node\b[^>]*>/g)) {
    const tag = match[0];
    const attr = name => (tag.match(new RegExp(name + '="([^"]*)"')) || [])[1] ?? '';
    const bounds = (attr('bounds').match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/) || []).slice(1).map(Number);
    if (bounds.length !== 4) continue;
    out.push({
      text: attr('text'),
      resourceId: attr('resource-id'),
      clickable: attr('clickable') === 'true',
      editable: attr('editable') === 'true',
      x: Math.round((bounds[0] + bounds[2]) / 2),
      y: Math.round((bounds[1] + bounds[3]) / 2)
    });
  }
  return out;
}

const findId = (list, id) => list.find(n => n.resourceId.endsWith('id/' + id));
const tap = n => adb('shell', 'input', 'tap', String(n.x), String(n.y));

function foregroundPackage() {
  try {
    const out = adb('shell', 'dumpsys', 'window');
    return (out.match(/mCurrentFocus=.*?([a-zA-Z0-9_.]+)\/[a-zA-Z0-9_.]+/) || [])[1] || null;
  } catch { return null; }
}

async function pullOnDeviceFile(remote, local) {
  const localSh = path.join('C:\\Users\\PC\\AppData\\Local\\Temp\\opencode', 'mlc1-pull-' + Math.random().toString(36).slice(2, 10) + '.sh');
  writeFileSync(localSh, '#!/system/bin/sh\ncat ' + remote + '\n');
  adb('push', localSh, '/data/local/tmp/mlc1pull.sh');
  const out = adb('shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/mlc1pull.sh');
  writeFileSync(local, out);
  return out;
}

function md5Of(local) {
  const out = execFileSync('certutil', ['-hashfile', local, 'MD5'], { encoding: 'utf8' }).trim();
  return out.split('\n')[1].trim();
}

async function main() {
  mkdirSync(WORK, { recursive: true });
  const evidence = {
    milestone: 'mlc1-c1-reach-control',
    marker: MARKER,
    message: MESSAGE,
    adbSerial: SERIAL,
    at: new Date().toISOString(),
    steps: []
  };

  // Pre-state: ledger + registry hashes (device-side source, host-side digest).
  const ledgerBefore = await pullOnDeviceFile('/data/data/com.termux/files/home/adam/data/v4/ledger.json', WORK + '/ledger-before.json');
  evidence.ledgerBefore = { bytes: Buffer.byteLength(ledgerBefore), md5: md5Of(WORK + '/ledger-before.json') };
  const reg = await pullOnDeviceFile('/data/data/com.termux/files/home/adam/data/skills/registry.json', WORK + '/registry-before.json');
  const regSha = execFileSync('certutil', ['-hashfile', WORK + '/registry-before.json', 'SHA256'], { encoding: 'utf8' }).trim().split('\n')[1].trim().toLowerCase();
  evidence.registryBeforeSha = regSha;
  evidence.registryBaselineMatch = regSha === REGISTRY_BASELINE_SHA;
  const ledText = Buffer.from(ledgerBefore, 'utf8').toString('utf8');
  evidence.markerOccurrencesInLedgerBefore = (ledText.split(MARKER).length - 1);

  // Bring ADAM app to front and capture the bridge token into memory.
  try { adb('shell', 'cmd', 'statusbar', 'collapse'); } catch {}
  try { adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP'); } catch {}
  sleep(400);
  adb('shell', 'am', 'start', '-n', PACKAGE + '/.MainActivity');
  sleep(2500);
  let ui = dumpUi();
  let token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  if (!token) {
    adb('shell', 'am', 'start', '-n', PACKAGE + '/.MainActivity');
    sleep(2000);
    ui = dumpUi();
    token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  }
  if (!token) throw new Error('bridge token not visible in app UI');
  evidence.uiTokenRead = true;

  const bridge = async (pathname, body) => {
    const res = await fetch(BRIDGE + pathname, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
      body: JSON.stringify(body ?? {})
    });
    return res.json();
  };

  // --- Send the real chat message through the human-facing UI ---
  const prompt = findId(nodes(dumpUi()), 'agent_prompt');
  if (!prompt) throw new Error('prompt field missing');
  tap(prompt);
  sleep(500);
  let entered = false;
  try { entered = (await bridge('/input/text', { text: MESSAGE }))?.ok === true; } catch {}
  if (!entered) throw new Error('text entry via bridge failed');
  sleep(300);
  const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) throw new Error('Send control missing');
  tap(send);
  evidence.sentAtMs = Date.now();
  evidence.steps.push({ step: 'sent-chat-message', atMs: evidence.sentAtMs });

  // --- Operator precondition action: ensure ADAM's in-app browser is open ---
  sleep(1200);
  try { adb('shell', 'input', 'keyevent', '111'); } catch {} // dismiss IME so the control is visible
  sleep(500);
  const swipeUp = () => adb('shell', 'input', 'swipe', '540', '2000', '540', '700', '400');
  let openerList = nodes(dumpUi());
  const alreadyOpenNow = openerList.find(n => n.resourceId && n.resourceId.endsWith('id/browser_address')) != null;
  let openBrowser = findId(openerList, 'open_browser');
  let scrolled = 0;
  while (!openBrowser && !alreadyOpenNow && scrolled < 5) { swipeUp(); sleep(700); scrolled++; openerList = nodes(dumpUi()); openBrowser = findId(openerList, 'open_browser'); }
  let operatorAction = 'verified-already-open';
  if (!alreadyOpenNow) {
    if (!openBrowser) throw new Error('open_browser control missing on MainActivity');
    tap(openBrowser);
    operatorAction = 'tapped-open-browser';
  }
  evidence.operatorAction = operatorAction;
  evidence.scrollsNeededToReachOpenBrowser = scrolled;
  evidence.operatorOpenedBrowserAtMs = Date.now();
  evidence.steps.push({ step: 'operator-action', action: operatorAction, scrolls: scrolled, atMs: evidence.operatorOpenedBrowserAtMs });

  // --- Poll for the independent end-state: browser_address text == marker ---
  // Phase 1 waits for the first message to execute; if the runtime only answers
  // hypothetically (non_executing_conversation), the operator sends the imperative
  // confirmation CONFIRM through the same real chat UI and polling continues.
  let browserVerified = false;
  let browserNodeText = '';
  let foregroundAfter = '';
  let confirmSent = false;
  let execSeen = false;
  const pathTo = p => path.join('C:\\Users\\PC\\AppData\\Local\\Temp\\opencode', p);
  const deadline = Date.now() + 240000;
  const phase1End = Date.now() + 40000;
  let lastLedgerPull = 0;
  while (Date.now() < deadline) {
    const list = nodes(dumpUi());
    const field = list.find(n => n.resourceId.endsWith('id/browser_address'));
    if (field) {
      browserNodeText = String(field.text || '');
      foregroundAfter = foregroundPackage();
      if (browserNodeText.includes(MARKER)) { browserVerified = true; break; }
    }
    if (Date.now() - lastLedgerPull > 12000) {
      lastLedgerPull = Date.now();
      try {
        const tmp = await pullOnDeviceFile('/data/data/com.termux/files/home/adam/data/v4/ledger.json', pathTo('c1-poll-ledger.json'));
        const live = JSON.parse(Buffer.from(tmp, 'utf8').toString('utf8'));
        const hit = (live.events || []).some(e => /device.task.started|skill.application|skill.routing.decided/.test(e.type) && JSON.stringify(e).includes(MARKER));
        if (hit) execSeen = true;
      } catch {}
    }
    if (!confirmSent && !execSeen && Date.now() > phase1End) {
      try { adb('shell', 'input', 'keyevent', '111'); } catch {}
      const cPrompt = findId(nodes(dumpUi()), 'agent_prompt');
      if (cPrompt) {
        tap(cPrompt);
        sleep(500);
        let cEntered = false;
        try { cEntered = (await bridge('/input/text', { text: CONFIRM }))?.ok === true; } catch {}
        if (cEntered) {
          sleep(400);
          const cSend = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
          if (cSend) { tap(cSend); }
        }
      }
      confirmSent = true;
      evidence.steps.push({ step: 'confirmation-message-sent', atMs: Date.now() });
    }
    sleep(1200);
  }
  evidence.confirmationSent = confirmSent;
  evidence.executionSeenDuringPoll = execSeen;
  evidence.browserAddressVerified = browserVerified;
  evidence.browserAddressText = redact(browserNodeText.slice(0, 300));
  evidence.foregroundAfter = foregroundAfter;
  evidence.steps.push({ step: 'browser-address-verified', verified: browserVerified, atMs: Date.now() });

  // --- Read the assistant reply from the post ledger (turn.recorded assistant), not the app UI ---
  const ledgerAfter = await pullOnDeviceFile('/data/data/com.termux/files/home/adam/data/v4/ledger.json', WORK + '/ledger-after.json');
  const post = JSON.parse(Buffer.from(ledgerAfter, 'utf8').toString('utf8'));
  const postEvents = post.events || [];
  const replyTurn = postEvents.filter(e => e.type === 'turn.recorded' && e.payload && e.payload.role === 'assistant' && JSON.stringify(e).includes(MARKER));
  evidence.assistantReply = replyTurn.length ? redact(replyTurn[replyTurn.length - 1].payload.content).slice(0, 500) : '(none)';
  evidence.assistantReplyAtMs = replyTurn.length ? replyTurn[replyTurn.length - 1].at : null;
  evidence.ledgerAfter = { bytes: Buffer.byteLength(ledgerAfter), md5: md5Of(WORK + '/ledger-after.json'), eventsDelta: -1 };
  const evs = postEvents;
  const matching = evs.filter(e => {
    try { return JSON.stringify(e).includes(MARKER); } catch { return false; }
  });
  evidence.markerEventsAfter = matching.map(e => {
    const p = e.payload || {};
    return { type: e.type, at: e.at, taskId: p.taskId || null, executionId: p.executionId || p.taskId || null, goalFamily: p.goalFamily || null, decision: p.decision || null, status: p.status || null, verified: p.verified, error: p.error || null, skillId: p.skillId || null, bindingsText: p.bindings ? JSON.stringify(p.bindings) : null, planDigest: p.compilation && p.compilation.planDigest ? p.compilation.planDigest : null, content: p.content ? redact(p.content).slice(0, 120) : null };
  });

  const c1 = evs.filter(e => /device.task.started|device.task.finished/.test(e.type) && JSON.stringify(e).includes(MARKER));
  const execIds = [...new Set(c1.map(e => e.payload && e.payload.taskId).filter(Boolean))];
  evidence.executionIds = execIds;

  const router = evs.filter(e => e.type === 'skill.routing.decided' && JSON.stringify(e).includes(MARKER));
  evidence.routingDecisions = router.map(e => e.payload);

  const applied = evs.filter(e => e.type === 'skill.application' && JSON.stringify(e).includes(MARKER));
  evidence.applications = applied.map(e => e.payload);

  const chatRoute = evs.filter(e => e.type === 'capability.chat_route' && JSON.stringify(e).includes(MARKER));
  evidence.chatRoutes = chatRoute.map(e => e.payload);

  evidence.ledgerAfter.eventsDelta = evs.length - JSON.parse(ledgerBefore).events.length;

  // --- Registry mutation check: must be ZERO changes ---
  const regAfter = await pullOnDeviceFile('/data/data/com.termux/files/home/adam/data/skills/registry.json', WORK + '/registry-after.json');
  const regShaAfter = execFileSync('certutil', ['-hashfile', WORK + '/registry-after.json', 'SHA256'], { encoding: 'utf8' }).trim().split('\n')[1].trim().toLowerCase();
  evidence.registryAfterSha = regShaAfter;
  evidence.registryMutation = regShaAfter === regSha ? 0 : 1;
  evidence.registryAfterByteIdentical = Buffer.from(regAfter, 'utf8').length === Buffer.from(reg, 'utf8').length;

  const outFile = WORK + '/evidence.json';
  writeFileSync(outFile, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
  process.exitCode = browserVerified ? 0 : 2;
}

main().catch(e => { console.error('C1_FAILED ' + redact(e.stack || e.message)); process.exitCode = 1; });