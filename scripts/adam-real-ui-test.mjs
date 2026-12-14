// Real-UI acceptance harness — minimal reusable runner
// Reuses proven mechanisms from adam-ui-chat-acceptance.mjs
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const PACKAGE = 'com.adam.nativebridge';

const adb = (...args) => execFileSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function dumpUi() {
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      execFileSync(ADB, ['-s', SERIAL, 'shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
      const xml = execFileSync(ADB, ['-s', SERIAL, 'exec-out', 'cat', '/sdcard/adam_ui.xml'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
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
    const out = execFileSync(ADB, ['-s', SERIAL, 'shell', 'dumpsys', 'window'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
    return (out.match(/mCurrentFocus=.*?([a-zA-Z0-9_.]+)\/[a-zA-Z0-9_.]+/) || [])[1] || null;
  } catch { return null; }
};

const findById = (list, id) => list.find(n => n.resourceId.endsWith(`id/${id}`));
const findByText = (list, needle) => list.find(n => String(n.text).includes(needle));
const isAdamForeground = () => foregroundPackage() === 'com.adam.nativebridge';

let token = '';

async function waitForBridge(timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const response = await fetch('http://127.0.0.1:8765/health');
      if ((await response.json())?.ok === true) return true;
    } catch {}
    await new Promise(r => setTimeout(r, 500));
  }
  return false;
}

const tap = node => execFileSync(ADB, ['-s', SERIAL, 'shell', 'input', 'tap', String(node.x), String(node.y)], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });

async function enterMessage(message) {
  let list = nodes(dumpUi());
  const prompt = list.find(n => n.resourceId && n.resourceId.endsWith('id/agent_prompt'));
  if (!prompt) throw new Error('prompt field missing from the real UI');
  execFileSync(ADB, ['-s', SERIAL, 'shell', 'input', 'tap', String(prompt.x), String(prompt.y)], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  await new Promise(r => setTimeout(r, 400));
  let entered = false;
  const token = execFileSync(ADB, ['-s', SERIAL, 'shell', 'dumpsys', 'window'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/)?.[1] || '';
  if (token) {
    try {
      const response = await fetch('http://127.0.0.1:8765/input/text', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ text: message })
      });
      const result = await response.json();
      entered = result?.ok === true;
    } catch {}
  }
  if (!entered) {
    const ascii = String(message).replace(/[^\x20-\x7e]/g, '').replace(/ /g, '%s');
    if (ascii) { try { execFileSync(ADB, ['-s', SERIAL, 'shell', 'input', 'text', ascii], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }); } catch {} }
  }
  await new Promise(r => setTimeout(r, 400));
}

async function sendMessage(message) {
  if (!foregroundPackage()?.includes('com.adam.nativebridge')) {
    execFileSync(ADB, ['-s', SERIAL, 'shell', 'am', 'start', '-n', 'com.adam.nativebridge/.MainActivity'], { encoding: 'utf8' });
    await new Promise(r => setTimeout(r, 1500));
  }
  const before = foregroundPackage();
  await enterMessage(message);
  const list = nodes(dumpUi());
  const send = list.find(n => n.clickable && /send to adam/i.test(String(n.text)));
  if (!send) throw new Error('Send control missing from the real UI');
  execFileSync(ADB, ['-s', SERIAL, 'shell', 'input', 'tap', String(send.x), String(send.y)], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  return { before };
}

async function readReply(timeoutMs = 90000) {
  const end = Date.now() + timeoutMs;
  let stable = null;
  while (Date.now() < end) {
    const reply = nodes(dumpUi()).find(n => n.resourceId && n.resourceId.endsWith('id/agent_reply'));
    const text = reply?.text?.trim() || '';
    if (text && !text.includes('Sending request')) {
      if (stable === text) return { text, foreground: foregroundPackage() };
      stable = text;
    }
    await new Promise(r => setTimeout(r, 1200));
  }
  return { text: stable, foreground: foregroundPackage(), timedOut: true };
}

async function runTest(prompt) {
  const evidence = { prompt, promptEntered: false, sendClicked: false, reply: '', foregroundBefore: '', foregroundAfter: '', timedOut: false, verified: false };

  // Ensure ADAM is foreground
  execFileSync(ADB, ['-s', SERIAL, 'shell', 'am', 'start', '-n', 'com.adam.nativebridge/.MainActivity'], { encoding: 'utf8' });
  await new Promise(r => setTimeout(r, 1500));

  const before = foregroundPackage();
  evidence.foregroundBefore = before;

  try {
    await enterMessage(prompt);
    evidence.promptEntered = true;
    const sendResult = await sendMessage(prompt);
    evidence.sendClicked = true;
    evidence.foregroundBefore = sendResult.before;
    const replyResult = await readReply(90000);
    evidence.reply = replyResult.text;
    evidence.foregroundAfter = replyResult.foreground;
    evidence.timedOut = replyResult.timedOut === true;
    evidence.verified = !!replyResult.text && replyResult.text.trim().length > 0;
  } catch (error) {
    evidence.error = error.message;
  }

  return evidence;
}

const prompt = process.argv[2] || 'مرحبا';
const result = await runTest(prompt);
console.log(JSON.stringify(result, null, 2));