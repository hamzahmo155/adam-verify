// Phase 2A real-UI acceptance driver (single message per invocation).
// Opens the real ADAM app, enters one natural-language message through the
// actual prompt field and the actual "Send to ADAM" control, and records the
// reply rendered in the app. Arabic input uses the native bridge /input/text
// with the token shown in the app UI. The bridge token is never written out.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const PACKAGE = 'com.adam.nativebridge';
const SERVICE = 'com.adam.nativebridge/com.adam.nativebridge.AdamAccessibilityService';
const SERVICE_CLASS = 'com.adam.nativebridge.AdamAccessibilityService';

const [message, outFile] = process.argv.slice(2);
if (!message) { console.error('usage: node adam-phase2a-ui-acceptance.mjs "<message>" "<outfile.json>"'); process.exit(2); }

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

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
      text: attr('text'), resourceId: attr('resource-id'), className: attr('class'),
      clickable: attr('clickable') === 'true', focused: attr('focused') === 'true',
      x: Math.round((bounds[0] + bounds[2]) / 2), y: Math.round((bounds[1] + bounds[3]) / 2)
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
const isAdamForeground = () => foregroundPackage() === PACKAGE;
const tap = node => adb('shell', 'input', 'tap', String(node.x), String(node.y));

async function waitForBridge(timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if ((await (await fetch(BRIDGE + '/health')).json())?.ok === true) return true; } catch {}
    await sleep(500);
  }
  return false;
}

let token = '';
async function enterMessage(message) {
  let list = nodes(dumpUi());
  const prompt = list.find(n => n.resourceId.endsWith('id/agent_prompt'));
  if (!prompt) throw new Error('prompt field missing from the real UI');
  tap(prompt);
  await sleep(500);
  let entered = false;
  if (token) {
    try { entered = (await fetch(BRIDGE + '/input/text', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ text: message }) })).ok; } catch {}
  }
  await sleep(400);
  return entered;
}

async function sendAndRead() {
  if (!isAdamForeground()) {
    try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
    await sleep(1800);
  }
  const entered = await enterMessage(message);
  const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) throw new Error('Send control missing from the real UI');
  tap(send);
  const end = Date.now() + 120000;
  let stable = null;
  while (Date.now() < end) {
    const reply = nodes(dumpUi()).find(n => n.resourceId.endsWith('id/agent_reply'));
    const text = reply?.text?.trim() || '';
    if (text && !text.includes('Sending request')) {
      if (stable === text) return { text, stableFor: 1, timedOut: false, entered };
      stable = text;
    }
    await sleep(1200);
  }
  return { text: stable, timedOut: true, entered };
}

async function run() {
  try { adb('shell', 'am', 'start', '-n', `${PACKAGE}/.MainActivity`); } catch {}
  await sleep(2000);
  const ui0 = dumpUi();
  const m0 = ui0.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/);
  token = m0 ? m0[1] : '';
  const bridgeReady = await waitForBridge();
  const result = await sendAndRead();
  const evidence = { message, reply: result.text, enteredViaBridge: result.entered, timedOut: result.timedOut, bridgeReady, foreground: foregroundPackage() };
  mkdirSync(path.dirname(outFile), { recursive: true });
  writeFileSync(outFile, JSON.stringify(evidence, null, 2));
  console.log(JSON.stringify(evidence, null, 2));
}

run().catch(error => { console.error('UI_ACCEPTANCE_FAILED', String(error && error.message)); process.exitCode = 1; });