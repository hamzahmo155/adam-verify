// MLC-1 §8 C2 — contacts.search full lifecycle (A–I + negatives) on the physical device.
//
//   A  real contacts.search execution from the CHAT surface (app UI -> naturalLanguageTask
//      -> interpreter -> TaskAgent.runCapability -> on-device bridge -> real contacts
//      provider) against a synthetic fixture only, with independent verification and a real
//      executionId.
//   B  ExperienceTrace reconstruction of that executionId (bounded/redacted input only).
//   C  Reflection (RF-1) read-only.
//   D  PatternCandidate (PEF-1) grounded in the source execution.
//   E  SkillCandidate (SA/SL): data only, executable=false, authority=NONE.
//   F  Validation fail-closed (provenance/operation/parameterization/grounding/schema).
//   G  Explicit registration ONLY after A–F, with pre/post registry hashes and exactly the
//      intended single mutation.
//   H  Fresh reuse via the authenticated /skills/apply seam (Skill retrieval -> applicability
//      -> current-goal parameter binding -> SkillPlanCompiler -> TaskAgent.runCapability
//      direct capability) with a DIFFERENT synthetic value; registry mutation 0.
//   I  Clean restart reuse: V4 restarted on-device, then another fresh reuse; registry unchanged.
//  Negatives: no-match graceful zero, ambiguous fail-closed (no first-result), hypothetical
//      non-executing, unregistered family not reused, controlled invalid shape fails closed.
//
// Evidence output: artifacts/mlc1-device-evidence/c2/. No token, no real identities, no raw
// provider bodies are written. Only synthetic ADAM_MLC1_* values are used.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const ADB = process.env.ADB || 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = process.env.ADAM_SERIAL || 'bmztn76plbq8qg4h';
const BRIDGE = process.env.ADAM_BRIDGE || 'http://127.0.0.1:8765';
const PACKAGE = 'com.adam.nativebridge';
const WORK = process.env.ADAM_MLC1_C2_WORK || 'artifacts/mlc1-device-evidence/c2';
const TMP = process.env.TEMP || 'C:\\Users\\PC\\AppData\\Local\\Temp\\opencode';
const REPO_DEV = '/data/data/com.termux/files/home/adam';
const DATA_DIR_DEV = REPO_DEV + '/data/v4';
const REGISTRY_DIR_DEV = REPO_DEV + '/data/skills';
const V4_HOST_PORT = Number(process.env.MLC1_V4_HOST_PORT || 13100);

const REGISTRY_BASELINE_SHA = '7394b423842577c18a32063a583200e73f616ebd52fb17de76c49503ae345a6c';

// Synthetic fixtures (seeded and verified via the authenticated bridge during MLC-1 §0):
const FIXTURES = {
  A: { marker: 'ADAM_MLC1_Q2A_GAMMA', contactId: '54977', phone: '+15550001001' },
  B: { marker: 'ADAM_MLC1_Q2B_DELTA', contactId: '54978', phone: '+15550001002' },
  C: { marker: 'ADAM_MLC1_Q2C_EPSILON', contactId: '54979', phone: '+15550001003' }
};
const MARKER_NOMATCH = 'ADAM_MLC1_NOMATCH_91C40E';
const MARKER_HYPOTHETICAL = 'ADAM_MLC1_IDLE_0C7A13';
const PREFIX_AMBIGUOUS = 'ADAM_MLC1_Q2';

const adb = (...a) => execFileSync(ADB, ['-s', SERIAL, ...a], { encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const redact = v => String(v ?? '').replace(/[0-9a-f]{48}/g, '[REDACTED_TOKEN]');

function sha256File(p) {
  const out = execFileSync('certutil', ['-hashfile', p, 'SHA256'], { encoding: 'utf8' }).trim();
  return out.split('\n')[1].trim().toLowerCase();
}
function md5Of(p) {
  const out = execFileSync('certutil', ['-hashfile', p, 'MD5'], { encoding: 'utf8' }).trim();
  return out.split('\n')[1].trim();
}

function dumpUi() {
  for (let a = 0; a < 6; a++) {
    try {
      adb('shell', 'uiautomator', 'dump', '/sdcard/adam_ui.xml');
      const xml = adb('exec-out', 'cat', '/sdcard/adam_ui.xml');
      if (xml && xml.includes('<hierarchy')) return xml;
    } catch {}
    sleep(700);
  }
  return '';
}
function nodes(xml) {
  const out = [];
  for (const m of xml.matchAll(/<node\b[^>]*>/g)) {
    const tag = m[0];
    const attr = n => (tag.match(new RegExp(n + '="([^"]*)"')) || [])[1] ?? '';
    const b = (attr('bounds').match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/) || []).slice(1).map(Number);
    if (b.length !== 4) continue;
    out.push({ text: attr('text'), resourceId: attr('resource-id'), clickable: attr('clickable') === 'true', x: Math.round((b[0] + b[2]) / 2), y: Math.round((b[1] + b[3]) / 2) });
  }
  return out;
}
const findId = (l, id) => l.find(n => n.resourceId.endsWith('id/' + id));
const tap = n => adb('shell', 'input', 'tap', String(n.x), String(n.y));
function foregroundPackage() {
  try { const out = adb('shell', 'dumpsys', 'window'); return (out.match(/mCurrentFocus=.*?([a-zA-Z0-9_.]+)\/[a-zA-Z0-9_.]+/) || [])[1] || null; } catch { return null; }
}

function pullOnDeviceFile(remote, local) {
  const sh = path.join(TMP, 'mlc1-pull-' + randomUUID().slice(0, 8) + '.sh');
  writeFileSync(sh, '#!/system/bin/sh\ncat ' + remote + '\n', 'utf8');
  adb('push', sh, '/data/local/tmp/mlc1pull.sh');
  const out = adb('shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/mlc1pull.sh');
  writeFileSync(local, out);
  return out;
}

function runAsSh(body) {
  const sh = path.join(TMP, 'mlc1-c2-' + randomUUID().slice(0, 8) + '.sh');
  writeFileSync(sh, '#!/system/bin/sh\n' + body + '\n', 'utf8');
  adb('push', sh, '/data/local/tmp/mlc1c2run.sh');
  try {
    return { ok: true, out: adb('shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/mlc1c2run.sh') };
  } catch (e) {
    return { ok: false, out: '', err: String(e.message) };
  }
}

function deviceLedger() {
  return JSON.parse(pullOnDeviceFile(REPO_DEV + '/data/v4/ledger.json', path.join(TMP, 'mlc1-c2-ledger.json')));
}

const V4_API = 'http://127.0.0.1:' + V4_HOST_PORT;

async function main() {
  mkdirSync(WORK, { recursive: true });
  const E = { milestone: 'mlc1-c2-contact-search-lane', at: new Date().toISOString(), adbSerial: SERIAL, phases: {}, verdict: null };
  let token = '';

  const v4post = async (pathname, body) => {
    const res = await fetch(V4_API + pathname, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token }, body: JSON.stringify(body) });
    return { status: res.status, json: await res.json() };
  };
  const bridge = async (pathname, body) => {
    const res = await fetch(BRIDGE + pathname, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token }, body: JSON.stringify(body ?? {}) });
    return res.json();
  };
  const bridgeGet = async (pathname) => {
    const res = await fetch(BRIDGE + pathname, { headers: { authorization: 'Bearer ' + token } });
    return res.json();
  };

  const sub = (name, data) => { mkdirSync(path.join(WORK, name), { recursive: true }); if (typeof data !== 'string') data = JSON.stringify(data, null, 2); writeFileSync(path.join(WORK, name, 'evidence.json'), data); };

  // ---- preflight ---------------------------------------------------------
  try { adb('shell', 'cmd', 'statusbar', 'collapse'); } catch {}
  try { adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP'); } catch {}
  sleep(400);
  adb('shell', 'am', 'start', '-n', PACKAGE + '/.MainActivity');
  sleep(2500);
  let ui = dumpUi();
  token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || '';
  if (!token) { adb('shell', 'am', 'start', '-n', PACKAGE + '/.MainActivity'); sleep(2000); ui = dumpUi(); token = ((ui.match(/ANDROID_BRIDGE_TOKEN=([0-9a-f]{48})/) || [])[1]) || ''; }
  if (!token) throw new Error('bridge token not visible in app UI');
  try { adb('forward', 'tcp:8765', 'tcp:8765'); } catch {}
  adb('forward', 'tcp:' + V4_HOST_PORT, 'tcp:3100');
  const health = await fetch(V4_API + '/health', { signal: AbortSignal.timeout(5000) }).then(r => r.json()).catch(e => ({ error: String(e.message) }));
  if (!health.deviceLoop) throw new Error('V4 runtime not healthy via forward: ' + JSON.stringify(health));
  const preLedgerRaw = pullOnDeviceFile(REPO_DEV + '/data/v4/ledger.json', path.join(WORK, 'ledger-before.json'));
  const preLed = JSON.parse(Buffer.from(preLedgerRaw, 'utf8').toString('utf8'));
  const preReg = pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', path.join(WORK, 'registry-before.json'));
  const preSha = sha256File(path.join(WORK, 'registry-before.json'));
  const preLedReg = (() => { try { return JSON.parse(Buffer.from(preReg, 'utf8').toString('utf8')); } catch { return null; } })();

  const occ = {};
  for (const s of [FIXTURES.A.marker, FIXTURES.B.marker, FIXTURES.C.marker, MARKER_NOMATCH, MARKER_HYPOTHETICAL, PREFIX_AMBIGUOUS]) occ[s] = (Buffer.from(preLedgerRaw, 'utf8').toString('utf8').split(s).length - 1);
  E.preflight = {
    v4Health: health,
    tokenRead: true,
    ledgerBefore: { bytes: Buffer.byteLength(preLedgerRaw), md5: md5Of(path.join(WORK, 'ledger-before.json')), events: preLed.events.length },
    registryBeforeSha: preSha,
    registryBaselineMatch: preSha === REGISTRY_BASELINE_SHA,
    registryRecordsBefore: { count: preLedReg?.records?.length ?? null, families: (preLedReg?.records || []).map(r => r.definition?.goalFamily), lifecycles: (preLedReg?.records || []).map(r => r.lifecycleStatus) },
    markerOccurrencesBefore: occ
  };
  for (const k of [FIXTURES.A.marker, FIXTURES.B.marker, FIXTURES.C.marker, MARKER_NOMATCH, MARKER_HYPOTHETICAL]) {
    if (occ[k] !== 0) throw new Error('COLD_MARKER_VIOLATION: ' + k + ' seen ' + occ[k] + ' times before first use');
  }
  console.log('PREFLIGHT OK', JSON.stringify({ health: health.deviceLoop, registryBaseline: E.preflight.registryBaselineMatch }));

  // ---- chat-through-UI harness -------------------------------------------
  async function chatViaUi(message, { deadlineMs = 150000 } = {}) {
    const t0 = Date.now();
    const before = (() => { try { return (deviceLedger().events || []).length; } catch { return 0; } })();
    const prompt = findId(nodes(dumpUi()), 'agent_prompt');
    if (!prompt) throw new Error('prompt field missing');
    tap(prompt);
    sleep(900);
    let entered = false;
    try { entered = (await bridge('/input/text', { text: message }))?.ok === true; } catch {}
    if (!entered) throw new Error('text entry via bridge failed');
    sleep(500);
    let fieldText = ((findId(nodes(dumpUi()), 'agent_prompt') || {}).text) || '';
    if (!fieldText.includes(message)) { // self-heal: refocus and retry entry once
      tap(prompt); sleep(600);
      try { await bridge('/input/text', { text: message }); } catch {}
      sleep(500);
      fieldText = ((findId(nodes(dumpUi()), 'agent_prompt') || {}).text) || '';
    }
    const fieldEntered = fieldText.includes(message);
    try { adb('shell', 'input', 'keyevent', '111'); } catch {}
    sleep(500);
    const send = nodes(dumpUi()).find(n => n.clickable && /send to adam/i.test(String(n.text)));
    if (!send) throw new Error('Send control missing');
    tap(send);
    const events = [];
    let lastPull = 0;
    while (Date.now() - t0 < deadlineMs) {
      if (Date.now() - lastPull > 1500) {
        lastPull = Date.now();
        try { events.length = 0; events.push(...((deviceLedger().events || []).slice(before))); } catch {}
      }
      const assistantTurn = events.some(e => e.type === 'turn.recorded' && e.payload?.role === 'assistant');
      const capDone = events.some(e => /capability\.finished|device\.task\.finished/.test(e.type));
      if (capDone || assistantTurn) break;
      sleep(1000);
    }
    sleep(1200); // stabilization: capture any trailing events
    try { events.length = 0; events.push(...((deviceLedger().events || []).slice(before))); } catch {}
    return { t0, events, fieldEntered };
  }

  function replyOf(slice) {
    for (let i = slice.length - 1; i >= 0; i--) {
      const e = slice[i];
      if (e.type === 'turn.recorded' && e.payload?.role === 'assistant') return redact(e.payload.content).slice(0, 250);
    }
    return null;
  }
  function msgSeen(slice, msg) {
    const u = slice.find(e => e.type === 'turn.recorded' && e.payload?.role === 'user');
    return !!u && String(u.payload?.content || '').includes(msg);
  }

  // ---- A: train ------------------------------------------------------------
  const msgA = 'ابحث في جهات الاتصال عن ' + FIXTURES.A.marker;
  const a = await chatViaUi(msgA);
  const aSlice = a.events;
  const aCap = aSlice.filter(e => /^capability\.(started|finished)$/.test(e.type) && e.payload.operation === 'contacts.search');
  const aFinished = aCap.filter(e => e.type === 'capability.finished');
  const aStarted = aCap.filter(e => e.type === 'capability.started');
  const trainTaskId = aFinished.length ? aFinished[aFinished.length - 1].payload.taskId : (aStarted.length ? aStarted[aStarted.length - 1].payload.taskId : null);
  const sessionId = (aStarted[0]?.payload.sessionId) || null;
  const aReply = replyOf(aSlice);
  const aVerified = a.fieldEntered && aFinished.length === 1 && aFinished[0].payload.verified === true && aFinished[0].payload.count === 1 && aStarted.length >= 1 && aStarted[0].payload.channel === 'DIRECT';
  E.phases.A = { message: msgA, taskId: trainTaskId, sessionId, typedInUi: a.fieldEntered, capabilityStarted: aStarted.length, capabilityFinished: aFinished.map(e => ({ at: e.at, status: e.payload.status, verified: e.payload.verified, count: e.payload.count, channel: e.payload.channel })), assistantReply: aReply, verified: aVerified };
  console.log('A', JSON.stringify({ taskId: trainTaskId, typedInUi: a.fieldEntered, verified: aVerified }));
  if (!trainTaskId || !aVerified) { E.verdict = 'FAIL_A'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(2); }
  sub('A-train', E.phases.A);

  // Independent verification of the training execution result (bridge, separate channel).
  const indA = await bridge('/contacts/search', { query: FIXTURES.A.marker, limit: 10 });
  E.phases.A.independentBridgeCheck = { ok: indA?.ok === true, matchState: indA?.matchState, match: indA?.matches?.[0] ? { contactId: indA.matches[0].contactId, displayName: redact(indA.matches[0].displayName), phone: indA.matches[0].phones?.[0]?.value ?? null } : null };
  if (E.phases.A.independentBridgeCheck.matchState !== 'one' || E.phases.A.independentBridgeCheck.match?.contactId !== FIXTURES.A.contactId) { E.verdict = 'FAIL_A_INDEP'; process.exit(2); }

  // ---- N1/N2/N3: chat-level negatives -------------------------------------
  const n1msg = 'ابحث في جهات الاتصال عن ' + MARKER_NOMATCH;
  const n1 = await chatViaUi(n1msg);
  const n1Slice = n1.events;
  const n1Fin = n1Slice.filter(e => e.type === 'capability.finished' && e.payload.operation === 'contacts.search').map(e => ({ at: e.at, status: e.payload.status, verified: e.payload.verified, count: e.payload.count }));
  const n1Reply = replyOf(n1Slice);
  const n1ok = n1.fieldEntered && n1Fin.length === 1 && n1Fin[0].count === 0 && n1Fin[0].verified === true;
  E.phases.N1_noMatch = { message: n1msg, typedInUi: n1.fieldEntered, finished: n1Fin, assistantReply: n1Reply, pass: n1ok };
  console.log('N1', JSON.stringify({ pass: n1ok, count: n1Fin[0]?.count ?? null, reply: n1Reply }));

  const n2msg = 'ابحث في جهات الاتصال عن ' + PREFIX_AMBIGUOUS;
  const n2 = await chatViaUi(n2msg);
  const n2Slice = n2.events;
  const n2Fin = n2Slice.filter(e => e.type === 'capability.finished' && e.payload.operation === 'contacts.search').map(e => ({ at: e.at, status: e.payload.status, verified: e.payload.verified, count: e.payload.count, error: e.payload.error }));
  const n2finCounts = n2Fin.filter(f => f.status === 'completed' && f.count !== null);
  const n2Reply = replyOf(n2Slice);
  const n2ok = n2.fieldEntered && n2Fin.some(f => f.verified === true && f.count === 3) && !n2finCounts.some(f => f.count === 1);
  E.phases.N2_ambiguous = { message: n2msg, typedInUi: n2.fieldEntered, finished: n2Fin, assistantReply: n2Reply, pass: n2ok };
  console.log('N2', JSON.stringify({ pass: n2ok, counts: n2finCounts.map(f => f.count), reply: n2Reply }));

  const n3msg = 'ماذا لو بحثت في جهات الاتصال عن ' + MARKER_HYPOTHETICAL + '؟';
  const n3 = await chatViaUi(n3msg);
  const n3Slice = n3.events;
  const n3Cap = n3Slice.filter(e => /^capability\./.test(e.type)).map(e => e.type + (e.payload.operation ? ':' + e.payload.operation : '') + (e.payload.route ? ':' + e.payload.route : ''));
  const n3Reply = replyOf(n3Slice);
  const n3Executed = n3Slice.some(e => /^capability\.(started|finished)$/.test(e.type) && e.payload.operation === 'contacts.search');
  E.phases.N3_hypothetical = { message: n3msg, typedInUi: n3.fieldEntered, capabilityEvents: n3Cap, assistantReply: n3Reply, noneExecuted: !n3Executed };
  console.log('N3', JSON.stringify({ capabilityEvents: n3Cap, reply: n3Reply }));
  if (E.phases.N3_hypothetical.noneExecuted !== true) { E.verdict = 'FAIL_N3_DEVIATION'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(3); }
  sub('N3-hypothetical', E.phases.N3_hypothetical);

  function parseJsonBlock(out) {
    const start = out.indexOf('{');
    const end = out.lastIndexOf('}');
    if (start === -1 || end <= start) return null;
    try { return JSON.parse(out.slice(start, end + 1)); } catch { return null; }
  }

  // ---- B–F: inert learning -----------------------------------------------
  const learnCmd = ['node', 'scripts/skill-learn.mjs', trainTaskId, '--json', '--data-dir', DATA_DIR_DEV, '--registry-dir', REGISTRY_DIR_DEV];
  const inert = runAsSh('export PATH=/data/data/com.termux/files/usr/bin:$PATH\nexport HOME=/data/data/com.termux/files/home\ncd ' + REPO_DEV + '\n' + learnCmd.join(' ') + ' 2>&1\nexit 0');
  const inertResult = parseJsonBlock(inert.out);
  if (!inertResult) throw new Error('inert skill-learn produced no JSON: ' + redact(inert.out).slice(0, 600));
  const skillId = inertResult.learnedSkill?.skillId || null;
  const stages = inertResult.stages || {};
  const B = { traceSchema: inertResult.stages?.experience?.traces?.[0]?.schema, lane: inertResult.stages?.experience?.traces?.[0]?.lane, operation: inertResult.stages?.experience?.traces?.[0]?.attempts?.[0]?.operation, verifiedSuccess: inertResult.stages?.experience?.traces?.[0]?.verifiedSuccess, evidenceIds: inertResult.stages?.experience?.traces?.[0]?.evidence ? { capStarted: inertResult.stages.experience.traces[0].evidence.capabilityStartedIds, capFinished: inertResult.stages.experience.traces[0].evidence.capabilityFinishedIds } : null };
  const C = { schema: inertResult.stages?.reflection?.results?.[0]?.schema, executionId: inertResult.stages?.reflection?.results?.[0]?.executionId, eligibility: inertResult.stages?.reflection?.results?.[0]?.eligibility };
  const D = { schema: inertResult.stages?.pattern?.candidate?.schema, candidateId: inertResult.stages?.pattern?.candidate?.candidateId, successCount: inertResult.stages?.pattern?.candidate?.support?.successCount, failureCount: inertResult.stages?.pattern?.candidate?.support?.failureCount, executionIds: inertResult.stages?.pattern?.candidate?.source?.executionIds };
  const cand = inertResult.learnedSkill || null;
  const Erec = { schema: cand?.schema, skillId: cand?.skillId, goalFamily: cand?.definition?.goalFamily, lifecycleStatus: cand?.lifecycleStatus, executable: cand?.executable, authority: cand?.authority, steps: cand?.definition?.steps?.map(s => s?.operation) };
  const F = { classification: inertResult.learningClassification, provenance: inertResult.provenance, stageStatuses: { experience: stages.experience?.status, reflection: stages.reflection?.status, pattern: stages.pattern?.status, skillCandidate: stages.skillCandidate?.status, validation: stages.validation?.status, registration: stages.registration?.status } };
  const inertOk = inertResult.status === 'SUCCESS'
    && inertResult.registered === false && inertResult.executable === false && inertResult.authority === 'NONE'
    && B.lane === 'capability' && B.operation === 'contacts.search' && B.verifiedSuccess === true
    && C.eligibility === 'ELIGIBLE' && stages.reflection?.status === 'PASS'
    && D.successCount === 1 && stages.pattern?.status === 'PASS'
    && cand && cand.executable === false && cand.authority === 'NONE' && Erec.goalFamily === 'contacts.search' && Erec.lifecycleStatus === 'VALIDATED'
    && stages.skillCandidate?.status === 'PASS' && stages.validation?.status === 'PASS' && stages.registration?.status === 'SKIPPED'
    && F.provenance?.ok === true;
  E.phases.BF_inertLearning = { summary: { status: inertResult.status, registered: inertResult.registered, executable: inertResult.executable, authority: inertResult.authority, generalizationStatus: inertResult.generalizationStatus }, B, C, D, E: Erec, F, pass: inertOk };
  sub('BF-inert-learning', { summary: E.phases.BF_inertLearning.summary, B, C, D: { schema: D.schema, candidateId: D.candidateId, support: { successCount: D.successCount, failureCount: D.failureCount }, executionIds: D.executionIds }, E: Erec, F, provenanceVerified: F.provenance });
  console.log('B–F inert', JSON.stringify({ status: inertResult.status, pass: inertOk, skillId: skillId }));
  if (!inertOk) { E.verdict = 'FAIL_LEARN_INERT'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(4); }

  // ---- G: explicit registration ------------------------------------------
  const shaBeforeG = (() => { const p = path.join(WORK, 'registry-before-g.json'); pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', p); return sha256File(p); })();
  const regCmd = ['node', 'scripts/skill-learn.mjs', trainTaskId, '--register', '--json', '--data-dir', DATA_DIR_DEV, '--registry-dir', REGISTRY_DIR_DEV];
  const reg = runAsSh('export PATH=/data/data/com.termux/files/usr/bin:$PATH\nexport HOME=/data/data/com.termux/files/home\ncd ' + REPO_DEV + '\n' + regCmd.join(' ') + ' 2>&1\nexit 0');
  const regResult = parseJsonBlock(reg.out);
  if (!regResult) throw new Error('register skill-learn produced no JSON: ' + redact(reg.out).slice(0, 600));
  const afterGReg = pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', path.join(WORK, 'registry-after-g.json'));
  const shaAfterG = sha256File(path.join(WORK, 'registry-after-g.json'));
  const preRecs = JSON.parse(readFileSync(path.join(WORK, 'registry-before-g.json'), 'utf8')).records || [];
  const postRecs = JSON.parse(Buffer.from(afterGReg, 'utf8').toString('utf8')).records || [];
  const newRecs = postRecs.filter(r => !preRecs.some(p => p.skillId === r.skillId));
  const gDef = newRecs[0]?.definition || {};
  const gOk2 = newRecs.length === 1 && newRecs[0].lifecycleStatus === 'REGISTERED' && gDef.goalFamily === 'contacts.search' && newRecs[0].executable === false && newRecs[0].authority === 'NONE' && newRecs[0].skillId === skillId;
  E.phases.G_register = { summary: { status: regResult.status, registered: regResult.registered, executable: regResult.executable, authority: regResult.authority, learnedSkillId: skillId }, registry: { beforeSha: shaBeforeG, afterSha: shaAfterG, beforeRecords: preRecs.length, beforeRecordFamilies: preRecs.map(r => r.definition?.goalFamily), afterRecords: postRecs.length, newRecords: newRecs.map(r => ({ skillId: r.skillId, lifecycleStatus: r.lifecycleStatus, goalFamily: r.definition?.goalFamily, executable: r.executable, authority: r.authority })) }, pass: gOk2 };
  console.log('G', JSON.stringify({ registered: regResult.registered, records: preRecs.length + '->' + postRecs.length, pass: gOk2 }));
  if (!gOk2) { E.verdict = 'FAIL_REGISTER'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(5); }

  // ---- restart harness -----------------------------------------------------
  async function restartV4(tag) {
    const probeSh = [
      '#!/system/bin/sh',
      'for p in $(ps -A -o PID); do',
      '  c=$(tr "\\000" " " < /proc/$p/cmdline 2>/dev/null)',
      '  case "$c" in *"src/v4/index.js"*) echo PID=$p CMD=$c;; esac',
      'done',
      'exit 0',
      ''
    ].join('\n');
    const sh = path.join(TMP, 'mlc1-ps-' + randomUUID().slice(0, 8) + '.sh');
    writeFileSync(sh, probeSh, 'utf8');
    adb('push', sh, '/data/local/tmp/mlc1ps.sh');
    const psOut = adb('shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/mlc1ps.sh');
    const pidLine = psOut.split('\n').find(l => l.startsWith('PID='));
    const oldPid = pidLine ? pidLine.replace(/^PID=/, '').trim().split(/\s/)[0] : null;
    if (!oldPid) throw new Error('could not identify running v4 node pid: ' + redact(psOut));
    const restart = runAsSh('export PATH=/data/data/com.termux/files/usr/bin:$PATH\nexport HOME=/data/data/com.termux/files/home\ncd ' + REPO_DEV + '\nnode scripts/restart-v4-phone.mjs ' + oldPid + ' 2>&1\nexit 0');
    let restarted = null;
    try { restarted = JSON.parse(restart.out.slice(restart.out.indexOf('{'), restart.out.lastIndexOf('}') + 1)); } catch {}
    const psOut2 = (() => { const s = path.join(TMP, 'mlc1-ps2-' + randomUUID().slice(0, 8) + '.sh'); writeFileSync(s, probeSh, 'utf8'); adb('push', s, '/data/local/tmp/mlc1ps.sh'); return adb('shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/mlc1ps.sh'); })();
    const pidLine2 = psOut2.split('\n').find(l => l.startsWith('PID='));
    const newPid = pidLine2 ? pidLine2.replace(/^PID=/, '').trim().split(/\s/)[0] : null;
    let healthAfter = null;
    for (let i = 0; i < 12; i++) { try { healthAfter = await fetch(V4_API + '/health', { signal: AbortSignal.timeout(3000) }).then(r => r.json()); if (healthAfter.deviceLoop) break; } catch {} sleep(1000); }
    const rec = { tag, oldPid, newPid, restartStdout: redact(restart.out).slice(0, 300), healthAfter, healthy: healthAfter?.deviceLoop === 'observe-act-verify-1', pidChanged: oldPid !== newPid, registryShaAfterRestart: (() => { const p = path.join(WORK, 'registry-' + tag + '.json'); pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', p); return sha256File(p); })() };
    E.phases['restart_' + tag] = rec;
    console.log('RESTART', tag, JSON.stringify({ oldPid, newPid, healthy: rec.healthy }));
    if (!rec.healthy || !rec.pidChanged) throw new Error('restart ' + tag + ' not healthy/pid-changed');
    return rec;
  }

  // ---- N6: live runtime must NOT hot-reload the registered record (fail-closed) --
  const n6 = await v4post('/skills/apply', { goal: { kind: 'contacts.search', text: FIXTURES.B.marker }, experimentalReuse: true, sessionId: 'mlc1-c2-neg6', taskId: 'mlc1-c2-neg6-' + randomUUID().slice(0, 8), execute: true });
  const n6Blocked = n6.json.status === 'failed' && n6.json.decision === 'NO_APPLICABLE_SKILL';
  E.phases.N6_noHotReload = { note: 'live runtime caches registry at startup; newly registered record must not be usable until a fresh process loads it', response: { status: n6.json.status, decision: n6.json.decision, executed: n6.json.executed, verified: n6.json.verified, error: n6.json.error }, pass: n6Blocked };
  console.log('N6', JSON.stringify({ decision: n6.json.decision, pass: n6Blocked }));
  if (!n6Blocked) { E.verdict = 'FAIL_N6_HOT_RELOAD'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(7); }

  // clean restart so a fresh runtime loads the registered record for H
  await restartV4('h');

  // ---- H: fresh reuse (different synthetic value) -------------------------
  const hTaskId = 'mlc1-c2-reuse-h-' + randomUUID().slice(0, 8);
  const hBody = { goal: { kind: 'contacts.search', text: FIXTURES.B.marker }, experimentalReuse: true, sessionId: 'mlc1-c2-reuse-h', taskId: hTaskId, execute: true };
  const h = await v4post('/skills/apply', hBody);
  const hReply = h.json;
  const hLed = (() => { try { return deviceLedger().events.filter(e => (e.payload?.taskId) === hTaskId && /^capability\./.test(e.type)).map(e => ({ type: e.type, operation: e.payload?.operation, verified: e.payload?.verified, count: e.payload?.count, status: e.payload?.status })); } catch { return []; } })();
  const hApp = (() => { try { return deviceLedger().events.filter(e => e.type === 'skill.application' && e.payload?.taskId === hTaskId).map(e => e.payload); } catch { return []; } })();
  const indH = await bridge('/contacts/search', { query: FIXTURES.B.marker, limit: 10 });
  const hOk = hReply.status === 'completed' && hReply.decision === 'APPLIED' && hReply.executed === true && hReply.verified === true
    && hReply.goalFamily === 'contacts.search' && hReply.skillId === skillId && Array.isArray(hReply.operations) && hReply.operations.includes('contacts.search')
    && hApp[0]?.decision === 'APPLIED' && hApp[0]?.verified === true
    && hLed.some(e => e.verified === true && e.count === 1)
    && indH?.matchState === 'one' && indH?.matches?.[0]?.contactId === FIXTURES.B.contactId;
  const regShaAfterReuseH = (() => { const p = path.join(WORK, 'registry-after-reuse-h.json'); pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', p); return sha256File(p); })();
  E.phases.H_freshReuse = { request: { goal: hBody.goal, taskId: hTaskId }, response: { status: hReply.status, decision: hReply.decision, executed: hReply.executed, verified: hReply.verified, goalFamily: hReply.goalFamily, skillId: redact(hReply.skillId || ''), operations: hReply.operations, error: hReply.error || null }, independentBridgeCheck: { matchState: indH?.matchState, contactId: indH?.matches?.[0]?.contactId }, ledger: { capability: hLed, application: hApp.map(a => ({ decision: a.decision, verified: a.verified, executed: a.executed, operations: a.operations, goalFamily: a.goalFamily })) }, registryAfterReuseSha: regShaAfterReuseH, registryMutation: regShaAfterReuseH === shaAfterG ? 0 : 1, pass: hOk && regShaAfterReuseH === shaAfterG };
  console.log('H', JSON.stringify({ decision: hReply.decision, verified: hReply.verified, registryMutation: E.phases.H_freshReuse.registryMutation, pass: hOk }));
  if (!E.phases.H_freshReuse.pass) { E.verdict = 'FAIL_REUSE_H'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(6); }

  // ---- I: clean restart, then another fresh reuse --------------------------
  await restartV4('i');
  const iTaskId = 'mlc1-c2-reuse-i-' + randomUUID().slice(0, 8);
  const iBody = { goal: { kind: 'contacts.search', text: FIXTURES.C.marker }, experimentalReuse: true, sessionId: 'mlc1-c2-reuse-i', taskId: iTaskId, execute: true };
  const i = await v4post('/skills/apply', iBody);
  const iReply = i.json;
  const iLed = (() => { try { return deviceLedger().events.filter(e => (e.payload?.taskId) === iTaskId && /^capability\./.test(e.type)).map(e => ({ type: e.type, operation: e.payload?.operation, verified: e.payload?.verified, count: e.payload?.count, status: e.payload?.status })); } catch { return []; } })();
  const iApp = (() => { try { return deviceLedger().events.filter(e => e.type === 'skill.application' && e.payload?.taskId === iTaskId).map(e => e.payload); } catch { return []; } })();
  const indI = await bridge('/contacts/search', { query: FIXTURES.C.marker, limit: 10 });
  const iOk = iReply.status === 'completed' && iReply.decision === 'APPLIED' && iReply.executed === true && iReply.verified === true
    && iReply.goalFamily === 'contacts.search' && iReply.skillId === skillId && iLed.some(e => e.verified === true && e.count === 1)
    && iApp[0]?.decision === 'APPLIED' && indI?.matchState === 'one' && indI?.matches?.[0]?.contactId === FIXTURES.C.contactId;
  const regShaAfterReuseI = (() => { const p = path.join(WORK, 'registry-after-reuse-i.json'); pullOnDeviceFile(REPO_DEV + '/data/skills/registry.json', p); return sha256File(p); })();
  E.phases.I_restartReuse = { request: { goal: iBody.goal, taskId: iTaskId }, response: { status: iReply.status, decision: iReply.decision, executed: iReply.executed, verified: iReply.verified, goalFamily: iReply.goalFamily, skillId: redact(iReply.skillId || ''), operations: iReply.operations, error: iReply.error || null }, independentBridgeCheck: { matchState: indI?.matchState, contactId: indI?.matches?.[0]?.contactId }, ledger: { capability: iLed, application: iApp.map(a => ({ decision: a.decision, verified: a.verified, executed: a.executed })) }, registryAfterReuseSha: regShaAfterReuseI, registryMutation: regShaAfterReuseI === shaAfterG ? 0 : 1, pass: iOk && regShaAfterReuseI === shaAfterG };
  console.log('I', JSON.stringify({ decision: iReply.decision, verified: iReply.verified, registryMutation: E.phases.I_restartReuse.registryMutation, pass: iOk }));
  if (!E.phases.I_restartReuse.pass) { E.verdict = 'FAIL_REUSE_I'; writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2)); process.exit(6); }

  // ---- N4/N5: post-registration apply negatives ----------------------------
  const n4 = await v4post('/skills/apply', { goal: { kind: 'contacts.get', lookupKey: '3735r38775-2A302A4242402E154A172A362A42422A', fields: ['phones'] }, experimentalReuse: true, taskId: 'mlc1-c2-neg4-' + randomUUID().slice(0, 8), execute: true });
  const n4ok = n4.json.status === 'failed' && n4.json.executed === false && n4.json.verified === false && /UNSUPPORTED_GOAL_FAMILY|NO_APPLICABLE_SKILL/.test(n4.json.decision || (n4.json.error || ''));
  E.phases.N4_unregisteredFamily = { request: { goalKind: 'contacts.get' }, response: { status: n4.json.status, decision: n4.json.decision, executed: n4.json.executed, verified: n4.json.verified, error: n4.json.error }, pass: n4ok };
  console.log('N4', JSON.stringify({ decision: n4.json.decision, executed: n4.json.executed, pass: n4ok }));

  const n5 = await v4post('/skills/apply', { goal: { kind: 'contacts.search' }, experimentalReuse: true, taskId: 'mlc1-c2-neg5-' + randomUUID().slice(0, 8), execute: true });
  const n5ok = n5.json.status === 'failed' && n5.json.executed === false && n5.json.verified === false;
  E.phases.N5_invalidShape = { request: { goalKind: 'contacts.search', note: 'no current-goal text (invalid shape)' }, response: { status: n5.json.status, decision: n5.json.decision, executed: n5.json.executed, verified: n5.json.verified, error: n5.json.error }, pass: n5ok };
  console.log('N5', JSON.stringify({ decision: n5.json.decision, executed: n5.json.executed, pass: n5ok }));

  // ---- final ledger + verdict ----------------------------------------------
  const finalLedgerRaw = pullOnDeviceFile(REPO_DEV + '/data/v4/ledger.json', path.join(WORK, 'ledger-after.json'));
  E.final = {
    ledgerAfter: { bytes: Buffer.byteLength(finalLedgerRaw), md5: md5Of(path.join(WORK, 'ledger-after.json')), events: JSON.parse(Buffer.from(finalLedgerRaw, 'utf8').toString('utf8')).events.length },
    trainingExecutionId: trainTaskId,
    reuseExecutionIds: [hTaskId, iTaskId],
    skillId: skillId,
    registryFinalSha: shaAfterG,
    registryFinalMutationFromReuse: E.phases.I_restartReuse.registryMutation
  };
  const allPass = E.preflight.registryBaselineMatch && E.phases.A.verified && E.phases.N1_noMatch.pass && E.phases.N2_ambiguous.pass && E.phases.BF_inertLearning.pass && E.phases.G_register.pass && E.phases.N6_noHotReload.pass && E.phases.H_freshReuse.pass && E.phases.I_restartReuse.pass && E.phases.N4_unregisteredFamily.pass && E.phases.N5_invalidShape.pass;
  E.verdict = allPass ? 'PASS' : 'FAIL';
  writeFileSync(path.join(WORK, 'evidence.json'), JSON.stringify(E, null, 2));
  console.log('C2 VERDICT', E.verdict);
  process.exitCode = allPass ? 0 : 1;
}

main().catch(e => { console.error('C2_FAILED ' + redact(e.message || e)); process.exitCode = 1; });