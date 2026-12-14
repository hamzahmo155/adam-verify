// Learning Foundation LF-1 — device acceptance analyzer (read-only).
// Consumes the pulled ledger and the on-device reconstructed traces, then
// asserts execution isolation and the D-case outcomes. It performs no device
// action, writes no ledger event, and never prints a bridge token.
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from 'node:fs';
import path from 'node:path';

const ledgerPath = process.argv[2] || 'artifacts/adam-learning-foundation-evidence/ledger-after.json';
const tracesDir = process.argv[3] || 'artifacts/adam-learning-foundation-evidence/traces';
const outPath = process.argv[4] || 'artifacts/adam-learning-foundation-evidence/device-acceptance.json';

const ledger = JSON.parse(readFileSync(ledgerPath, 'utf8'));
const events = ledger.events;

const byTask = new Map();
for (const e of events) {
  const taskId = e?.payload?.taskId;
  if (!taskId) continue;
  if (!byTask.has(taskId)) byTask.set(taskId, []);
  byTask.get(taskId).push(e);
}

const eventById = new Map(events.map(e => [e.id, e]));

function isolate(trace) {
  const taskId = trace.traceId;
  const taskEvents = byTask.get(taskId) || [];
  const ids = new Set(taskEvents.map(e => e.id));
  const stepCount = taskEvents.filter(e => e.type === 'device.step').length;
  const startedCount = taskEvents.filter(e => e.type === 'device.step.started').length;
  const evidenceIds = [];
  for (const [key, value] of Object.entries(trace.evidence || {})) {
    for (const id of Array.isArray(value) ? value : [value]) if (id) evidenceIds.push({ key, id });
  }
  const foreign = evidenceIds.filter(r => {
    const event = eventById.get(r.id);
    return !event || event.payload?.taskId !== taskId;
  });
  const missing = [];
  if ((trace.attempts || []).length !== stepCount) missing.push(`attempts ${(trace.attempts || []).length} != device.step ${stepCount}`);
  if (startedCount !== stepCount) missing.push(`device.step.started ${startedCount} != device.step ${stepCount}`);
  return {
    taskId,
    sessionId: trace.origin?.sessionId ?? null,
    isolated: foreign.length === 0,
    foreignReferences: foreign,
    referencedIds: evidenceIds.length,
    ledgerEventIds: ids.size,
    attempts: (trace.attempts || []).length,
    deviceSteps: stepCount,
    deviceStepsStarted: startedCount,
    consistent: missing.length === 0,
    inconsistencies: missing
  };
}

const results = [];
for (const file of readdirSync(tracesDir).filter(f => f.endsWith('.json'))) {
  const raw = JSON.parse(readFileSync(path.join(tracesDir, file), 'utf8'));
  if (!raw.ok) {
    results.push({ file, ok: false, code: raw.code, detail: raw.detail });
    continue;
  }
  const trace = raw.trace;
  const isolation = isolate(trace);
  results.push({
    file,
    ok: true,
    taskId: trace.traceId,
    lane: trace.lane,
    sessionId: trace.origin?.sessionId ?? null,
    outcomeStatus: trace.outcome?.status,
    runtimeStatus: trace.outcome?.runtimeStatus,
    verified: trace.outcome?.verified === true,
    verifiedSuccess: trace.verifiedSuccess === true,
    error: trace.outcome?.error ?? null,
    retries: trace.outcome?.retries ?? null,
    steps: trace.outcome?.steps ?? null,
    attempts: (trace.attempts || []).length,
    recoveryAttempts: (trace.attempts || []).filter(a => a.recovery === 'observe_and_replan' || a.isRetry === true).length,
    incomplete: trace.incomplete === true,
    modelProposalUnavailable: trace.authority?.modelProposalUnavailable ?? [],
    isolation,
    rebuiltMs: raw.rebuiltMs ?? null
  });
}

const by = id => results.find(r => r.taskId === id);
const d1 = results.filter(r => r.verifiedSuccess && r.ok);
const d3 = results.filter(r => r.ok && r.outcomeStatus === 'FAILURE' && r.error === 'EXPECTED_EFFECT_NOT_OBSERVED');
const d4 = results.filter(r => r.ok && r.error === 'RETRY_EXHAUSTED' && r.recoveryAttempts >= 1 && r.retries >= 1);
const refusal = results.filter(r => !r.ok);

const summary = {
  traces: results.length,
  ok: results.filter(r => r.ok).length,
  refused: refusal.length,
  d1VerifiedSuccess: d1.map(r => r.taskId),
  d2AllIsolated: results.filter(r => r.ok).every(r => r.isolation.isolated && r.isolation.consistent),
  d3NegativeOutcome: d3.map(r => r.taskId),
  d4RecoveryChain: d4.map(r => r.taskId),
  d5RestartReconstruction: results.filter(r => r.ok && r.taskId.includes('17895744')).map(r => r.taskId),
  modelProposalUnavailableAll: results.filter(r => r.ok).every(r => (r.modelProposalUnavailable || []).includes('executionIntent') && r.modelProposalUnavailable.includes('requestedEffects')),
  refusals: refusal.map(r => ({ file: r.file, code: r.code }))
};

const artifact = {
  scenario: 'adam-learning-foundation-lf1-device-acceptance',
  generatedAt: new Date().toISOString(),
  ledgerEvents: events.length,
  ledgerDeviceTasks: byTask.size,
  summary,
  results
};
mkdirSync(path.dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(artifact, null, 2));
console.log(JSON.stringify(summary, null, 2));
