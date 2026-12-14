// Learning Foundation LF-1 — minimal real-UI sanity driver.
// Sends ONE ordinary message through the real prompt field and the real
// "Send to ADAM" control, then reads the rendered reply from agent_reply.
// Mechanics are the proven ones from adam-ui-chat-acceptance.mjs.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const OUT = process.env.ADAM_EVIDENCE_OUT || 'artifacts/adam-learning-foundation-evidence/ui-sanity-min.json';
const PACKAGE = 'com.adam.nativebridge';

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const redact = value => String(value ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function dumpUi() {
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/lf1_sanity_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/lf1_sanity_ui.xml');
      if (xml && xml.includes('<hierarchy')) return xml;
    } catch {}
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 900);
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
    out.push({ text: attr('text'), resourceId: attr('resource-id'), clickable: attr('clickable') === 'true', x: Math.round((bounds[0] + bounds[2]) / 2), y: Math.round((bounds[1] + bounds[3]) / 2) });
  }
  return out;
}

const findById = (list, id) => list.find(n => n.resourceId.endsWith(`id/${id}`));
const tap = node => adb('shell', 'input', 'tap', String(node.x), String(node.y));
const imeVisible = () => { try { return /mInputShown=true/.test(adb('shell', 'dumpsys', 'input_method')); } catch { return false; } };
const closeIme = () => { if (imeVisible()) { try { adb('shell', 'input', 'keyevent', '4'); } catch {} Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 700); } };

let token = '';
const bridge = async (pathname, body) => {
  const response = await fetch(BRIDGE + pathname, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body ?? {}) });
  return response.json();
};

async function readReply(timeoutMs = 120000) {
  const end = Date.now() + timeoutMs;
  let stable = null;
  while (Date.now() < end) {
    const reply = findById(nodes(dumpUi()), 'agent_reply');
    const text = reply?.text?.trim() || '';
    if (text && !text.includes('Sending request')) {
      if (stable === text) return { text, timedOut: false };
      stable = text;
    }
    await sleep(1200);
  }
  return { text: stable, timedOut: true };
}

async function run() {
  const evidence = { milestone: 'adam-learning-foundation-lf1-ui-sanity', adbSerial: SERIAL, startedAt: new Date().toISOString(), cases: [] };
  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(2000);
  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  const bridgeButton = nodes(ui).find(n => n.clickable && /bridge/i.test(String(n.text))) || nodes(ui).find(n => /8765/i.test(String(n.text)));
  if (bridgeButton) tap(bridgeButton);
  await sleep(1000);

  const message = process.env.ADAM_SANITY_MESSAGE || 'مرحبا';
  const prompt = findById(nodes(dumpUi()), 'agent_prompt');
  if (!prompt) throw new Error('prompt field missing from the real UI');
  tap(prompt);
  await sleep(400);
  let entered = false;
  if (token) { try { entered = (await bridge('/input/text', { text: message }))?.ok === true; } catch {} }
  if (!entered) {
    const ascii = String(message).replace(/[^\x20-\x7e]/g, '').replace(/ /g, '%s');
    if (ascii) { try { adb('shell', 'input', 'text', ascii); } catch {} }
  }
  await sleep(400);
  closeIme();
  const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) throw new Error('Send control missing from the real UI');
  tap(send);
  const first = await readReply();
  evidence.cases.push({ id: 'S1-ordinary', enteredText: message, reply: redact(first.text), timedOut: first.timedOut, verifiedSubstantive: String(first.text || '').length >= 2 });
  evidence.finishedAt = new Date().toISOString();
  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
}

run().catch(error => { console.error('SANITY_FAILED', redact(error.message)); process.exitCode = 1; });
