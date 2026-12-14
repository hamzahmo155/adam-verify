// CHAT->HOME : Stage 2 deploy driver (host side).
// Deploys the 5 chat->home source files to Termux via the proven route:
//   adb push  -> /data/local/tmp/<n>  -> run-as com.termux dd  -> on-device sha256sum
// then restarts V4 through the canonical PID-form helper (never the .sh wrapper),
// and reports pre/post health + bridge availability. Sanitized output only.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const ADB = 'C:\\Users\\PC\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
const SERIAL = 'bmztn76plbq8qg4h';
const REPO_DEV = '/data/data/com.termux/files/home/adam';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sh = p => '"' + ADB + '" -s ' + SERIAL + ' shell /system/bin/sh ' + p;
const adb = args => {
  const r = spawnSync(ADB, ['-s', SERIAL, ...args], { encoding: 'utf8' });
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
};

const FILES = [
  ['src/v4/agent/NavigationCapability.js', 'NavigationCapability.js'],
  ['src/v4/agent/CapabilityInterpreter.js', 'CapabilityInterpreter.js'],
  ['src/v4/agent/CapabilityResolver.js', 'CapabilityResolver.js'],
  ['src/v4/agent/TaskAgent.js', 'TaskAgent.js'],
  ['src/v4/agent/NaturalLanguageTask.js', 'NaturalLanguageTask.js'],
  ['src/v4/providers/OpenAICompatibleResponder.js', 'OpenAICompatibleResponder.js'],
  ['src/v4/gateway/AgentGateway.js', 'AgentGateway.js'],
  ['src/v4/context/ContextManager.js', 'ContextManager.js'],
  ['src/v4/http/GatewayHttpServer.js', 'GatewayHttpServer.js'],
  ['src/v4/sessions/LatestExchange.js', 'LatestExchange.js'],
  ['src/v4/agent/AppOpenCapability.js', 'AppOpenCapability.js'],
  ['src/v4/agent/AppInstanceChooser.js', 'AppInstanceChooser.js'],
  ['src/v4/agent/AndroidBridgeTools.js', 'AndroidBridgeTools.js'],
  ['src/v4/agent/CapabilityInterpreter.js', 'CapabilityInterpreter.js'],
  ['src/v4/agent/CapabilityResolver.js', 'CapabilityResolver.js'],
  ['src/v4/agent/NaturalLanguageTask.js', 'NaturalLanguageTask.js'],
  ['src/v4/agent/TaskAgent.js', 'TaskAgent.js'],
  ['src/v4/providers/OpenAICompatibleResponder.js', 'OpenAICompatibleResponder.js'],
  ['src/v4/V4Runtime.js', 'V4Runtime.js']
].map(([rel, base]) => ({ rel, base, host: path.join(ROOT, rel), sub: rel.split('/').slice(0, -1).join('/') }));

const env = readFileSync(path.join(ROOT, '.env'), 'utf8');
const token = (env.match(/^ANDROID_BRIDGE_TOKEN=(.+)$/m) || [])[1]?.trim() || '';
const sha = p => createHash('sha256').update(readFileSync(p)).digest('hex');
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function httpJson(url, opts = {}) {
  const r = await fetch(url, opts); let j = null;
  try { j = await r.json(); } catch {}
  return { status: r.status, body: j };
}

const runAsSh = body => {
  const tmp = path.join(process.env.TEMP || ROOT, 'chh-run-' + randomUUID().slice(0, 8) + (process.platform === 'win32' ? '.sh' : ''));
  writeFileSync(tmp, '#!/system/bin/sh\n' + body + '\nexit 0\n', 'utf8');
  adb(['push', tmp, '/data/local/tmp/chh-run.sh']);
  const out = adb(['shell', 'run-as', 'com.termux', 'sh', '/data/local/tmp/chh-run.sh']);
  return out.out;
};

const stamp = () => new Date().toISOString();
const out = { stage: [], startedAt: stamp() };
const note = (k, v) => { out.stage.push({ k, ...v }); console.log(k, JSON.stringify(v)); };

// ---- baseline ----
const health0 = await httpJson('http://127.0.0.1:3100/health');
const caps0 = token ? await httpJson('http://127.0.0.1:8765/capabilities', { headers: { authorization: 'Bearer ' + token } }) : null;
const uiGoal0 = caps0?.body?.operations && caps0.body.operations['ui.goal'];
const uiState0 = caps0?.body?.verifications && caps0.body.verifications.includes('ui.state.v1');
note('baseline', { healthDeviceLoop: health0.body?.deviceLoop, bridge: caps0 ? { httpStatus: caps0.status, uiGoalAvailable: uiGoal0?.available, uiStateV1Advertised: uiState0 } : null });

// ---- pre-deploy on-device shas + live pid ----
const pre = runAsSh(`
export PATH=/data/data/com.termux/files/usr/bin:$PATH
export HOME=/data/data/com.termux/files/home
cd ${REPO_DEV}
echo PSHAS
${FILES.map(f => 'sha256sum ' + f.sub + '/' + f.base).join('\n')}
echo PPS
for p in /proc/[0-9]*; do
  if tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -Fq 'src/v4/index.js'; then echo "PID \${p##*/}"; fi
done
`);
const preShas = {};
const prePid = (pre.match(/PID (\d+)/) || [])[1] || null;
const shaRe = /([0-9a-f]{64})\s+src\/v4\/(?:[a-z]+\/)?(\S+)/g;
for (let m; (m = shaRe.exec(pre));) preShas[m[2]] = m[1];
note('predeploy', { pid: prePid, shasMatchHost: FILES.every(f => preShas[f.base] === sha(f.host)) });

// ---- push + dd each file ----
let i = 0;
for (const f of FILES) {
  const n = 'chh_' + (i++) + '.new';
  adb(['push', f.host, '/data/local/tmp/' + n]);
  runAsSh(`
export HOME=/data/data/com.termux/files/home
cd ${REPO_DEV}
dd if=/data/local/tmp/${n} of=${f.sub}/${f.base} bs=65536 2>/dev/null
`);
}
const post = runAsSh(`
export PATH=/data/data/com.termux/files/usr/bin:$PATH
export HOME=/data/data/com.termux/files/home
cd ${REPO_DEV}
${FILES.map(f => 'sha256sum ' + f.sub + '/' + f.base).join('\n')}
`);
const postShas = {};
const shaRe2 = /([0-9a-f]{64})\s+src\/v4\/(?:[a-z]+\/)?(\S+)/g;
for (let m; (m = shaRe2.exec(post));) postShas[m[2]] = m[1];
const parity = FILES.every(f => postShas[f.base] === sha(f.host));
note('deploy', { pushed: FILES.length, hostDeviceParity: parity, perFile: FILES.map(f => ({ base: f.base, onDevice: (postShas[f.base] || 'MISSING').slice(0, 12) })) });

// ---- restart via canonical PID-form helper ----
if (!prePid) throw new Error('no live v4 pid to restart');
const restartOut = runAsSh(`
export PATH=/data/data/com.termux/files/usr/bin:$PATH
export HOME=/data/data/com.termux/files/home
cd ${REPO_DEV}
node scripts/restart-v4-phone.mjs ${prePid} 2>&1
`);
const pidAfter = (restartOut.match(/"pid":(\d+)/) || [])[1] || null;

// ---- post restart health + bridge ----
let health1 = null;
for (let k = 0; k < 12 && !health1?.body?.deviceLoop; k++) { await sleep(600); health1 = await httpJson('http://127.0.0.1:3100/health'); }
const caps1 = token ? await httpJson('http://127.0.0.1:8765/capabilities', { headers: { authorization: 'Bearer ' + token } }) : null;
const uiGoal1 = caps1?.body?.operations && caps1.body.operations['ui.goal'];
note('postdeploy', { pid: pidAfter, healthDeviceLoop: health1?.body?.deviceLoop, uiGoalAvailable: uiGoal1?.available, uiStateV1Advertised: caps1?.body?.verifications?.includes('ui.state.v1') });

out.finishedAt = stamp();
console.log('DEPLOY_SUMMARY', JSON.stringify(out));