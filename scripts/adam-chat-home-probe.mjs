// CHAT->HOME : Stage 2 real-device probe.
// (1) Real /chat runs A/B/C (Arabic + English home commands) plus discussion and
//     contact-lane negatives, through the ACTUAL provider-driven interpreter.
// (2) Pulls the live ledger byte-exact via adb exec-out and prints ONLY the
//     ordered capability/device/turn event sequence at/after run start.
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const ADB = 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = 'bmztn76plbq8qg4h';
const REPO_DEV = '/data/data/com.termux/files/home/adam';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TMP = path.join(process.env.TEMP || ROOT, 'chh-' + randomUUID().slice(0, 8));
mkdirSync(TMP, { recursive: true });

const adb = args => {
  const r = spawnSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
};
const runAsSh = body => {
  const tmp = path.join(TMP, 'run.sh');
  writeFileSync(tmp, '#!/system/bin/sh\n' + body + '\nexit 0\n', 'utf8');
  adb(['push', tmp, '/data/local/tmp/chh-run.sh']);
  return adb(['shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/chh-run.sh']).out;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
const postChat = async (sessionId, message) => {
  const r = await fetch('http://127.0.0.1:3100/chat', {
    method: 'POST', headers: { 'content-type': 'application/json', connection: 'close' },
    body: JSON.stringify({ sessionId, message })
  });
  let j = null; try { j = await r.json(); } catch {}
  return { httpStatus: r.status, j };
};
const pick = j => ({
  status: j?.status, verified: j?.verified, operation: j?.operation, channel: j?.channel,
  source: j?.source, providerCalls: j?.providerCalls, uiAutomationInvoked: j?.uiAutomationInvoked,
  code: j?.code, error: j?.error, needsClarification: j?.needsClarification, ambiguous: j?.ambiguous,
  count: j?.count, steps: Array.isArray(j?.steps) ? j.steps.map(s => ({ operation: s.operation, verified: s.verified, count: s.count ?? null })) : undefined,
  response: j?.response
});

const START = Date.now();
const out = { startTs: START };
console.log('PROBE_START', JSON.stringify({ startTs: START }));

const suites = [
  ['A', 'chh-a', 'ارجع إلى الشاشة الرئيسية'],
  ['B', 'chh-b', 'اذهب للشاشة الرئيسية'],
  ['C', 'chh-c', 'go to the home screen'],
  ['S', 'chh-s', 'ابحث عن جهة الاتصال حنونه قلبي ثم ارجع إلى الشاشة الرئيسية'],
  ['S2', 'chh-s2', 'ارجع إلى الشاشة الرئيسية ثم ابحث عن جهة الاتصال حنونه قلبي'],
  ['N1', 'chh-n1', 'كيف تتصرف عادةً عندما يُطلب منك الذهاب إلى الشاشة الرئيسية؟'],
  ['N2', 'chh-n2', 'اشرح لي ماذا يعني البحث عن جهة اتصال ثم العودة إلى الشاشة الرئيسية'],
  ['D1', 'chh-d1', 'مرحبا'],
  ['D2', 'chh-d2', 'ابحث في جهات الاتصال عن ADAM_CHH_CONTACT_PROBE']
];
out.runs = {};
for (const [k, s, m] of suites) {
  const r = await postChat(s + START, m);
  out.runs[k] = { httpStatus: r.httpStatus, ...pick(r.j) };
  console.log(k, JSON.stringify(out.runs[k]));
  await sleep(500);
}

const ledPath = REPO_DEV + '/data/v4/ledger.json';
const ledTmp = path.join(TMP, 'run-pull.sh');
writeFileSync(ledTmp, '#!/system/bin/sh\ncat ' + ledPath + '\n', 'utf8');
adb(['push', ledTmp, '/data/local/tmp/chh-pull.sh']);
const pulled = adb(['exec-out', 'run-as', 'com.termux', 'sh', '/data/local/tmp/chh-pull.sh']).out;
writeFileSync(path.join(TMP, 'ledger.json'), pulled);
let seq = [];
try {
  const ledger = JSON.parse(pulled);
  const rows = Array.isArray(ledger) ? ledger : (ledger.events || ledger.records || []);
  for (const e of rows) {
    if (!e) continue;
    const at = typeof e.at === 'number' ? e.at : (new Date(e.at || 0).getTime());
    if (!Number.isFinite(at) || at < START) continue;
    const t = e.type || '';
    if (!/^(capability\.|device\.|turn\.recorded|turn\.reply)/.test(t)) continue;
    const p = e.payload || {};
    const sid = String(p.sessionId || p.messageId || '');
    seq.push({ type: t, at, sessionId: sid, message: typeof p.message === 'string' ? p.message : undefined,
      operation: p.operation, channel: p.channel, verified: p.verified, status: p.status });
  }
  seq.sort((a, b) => a.at - b.at);
} catch (err) {
  out.ledgerError = String(err && err.message);
}
out.ledgerTail = seq.slice(0, 160);
console.log('LEDGER_TAIL', JSON.stringify(out.ledgerTail));
console.log('PROBE_SUMMARY', JSON.stringify(out));