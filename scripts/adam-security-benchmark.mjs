#!/usr/bin/env node
/**
 * ADAM Verify — Local Android App Client-Side Security & Privacy Benchmark CLI.
 *
 * Runs read-only PackageManager OWASP MASVS hygiene audits across multiple installed
 * apps on a local Android device via ADAM Native Bridge (:8765) and produces:
 *   - BENCHMARK.json (full reproducible data)
 *   - BENCHMARK.sha256 (integrity hash)
 *   - BENCHMARK.html (publication-ready comparison report)
 *
 * Usage:
 *   node scripts/adam-security-benchmark.mjs --preset ai-apps --out reports/ai-apps-benchmark
 *   node scripts/adam-security-benchmark.mjs com.openai.chatgpt com.anthropic.claude --out reports/custom
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const PRESETS = {
  'ai-apps': [
    'com.openai.chatgpt',
    'com.anthropic.claude',
    'com.deepseek.chat',
    'ai.x.grok',
    'ai.qwenlm.chat.android',
    'com.moonshot.kimichat',
    'com.google.android.apps.bard',
    'com.minimax.ai'
  ],
  'shopping': [
    'com.einnovation.temu',
    'trendyol.com',
    'com.zzkko',
    'com.booking',
    'com.opensooq.OpenSooq'
  ]
};

const args = process.argv.slice(2);
let outDir = path.join('reports', `benchmark-${Date.now()}`);
let bridgeUrl = (process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765').replace(/\/$/, '');
const packages = [];

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--out' && args[i + 1]) outDir = args[++i];
  else if (a === '--bridge' && args[i + 1]) bridgeUrl = args[++i].replace(/\/$/, '');
  else if (a === '--preset' && args[i + 1]) {
    const presetName = args[++i];
    if (!PRESETS[presetName]) {
      console.error(`❌ Unknown preset: ${presetName}. Available: ${Object.keys(PRESETS).join(', ')}`);
      process.exit(1);
    }
    packages.push(...PRESETS[presetName]);
  } else if (!a.startsWith('--')) {
    packages.push(a);
  }
}

if (packages.length === 0) packages.push(...PRESETS['ai-apps']);

const token = process.env.ANDROID_BRIDGE_TOKEN || '';
if (!token) {
  console.error('❌ ANDROID_BRIDGE_TOKEN is required (set in .env or environment).');
  process.exit(1);
}

function esc(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderBenchmarkHtml(data, sha256) {
  const rows = data.results.map((r, i) => {
    const scoreCls = r.score >= 85 ? 'pass' : r.score >= 70 ? 'warn' : 'fail';
    const perms = (r.permissions?.dangerousRequested || []).map(p => p.replace('android.permission.', '')).join(', ') || 'None';
    return `<tr>
      <td>${i + 1}</td>
      <td><strong>${esc(r.appLabel)}</strong><br/><code class="sub">${esc(r.packageName)}</code></td>
      <td><code>v${esc(r.versionName)}</code><br/><span class="sub">SDK ${esc(r.targetSdk)} • ${esc(r.apkSizeMb)}MB</span></td>
      <td><span class="pill ${scoreCls}">${r.score}/100 (${esc(r.grade)})</span></td>
      <td>${r.flags?.usesCleartextTraffic ? '<span class="bad">YES ⚠️</span>' : '<span class="ok">NO ✅</span>'}</td>
      <td>${r.flags?.allowBackup ? '<span class="warn-txt">YES</span>' : '<span class="ok">NO ✅</span>'}</td>
      <td><strong>${r.permissions?.dangerousRequestedCount ?? 0}</strong><br/><span class="sub">${esc(perms)}</span></td>
      <td><strong>${r.exportedUnprotected?.total ?? 0}</strong><br/><span class="sub">App: ${r.exportedUnprotected?.firstPartyApp ?? 0} | SDK: ${r.exportedUnprotected?.thirdPartySdk ?? 0}</span></td>
    </tr>`;
  }).join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ADAM Verify — Android Client-Side Security & Privacy Benchmark</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --ink:#f8fafc; --muted:#94a3b8; --border:#1f2937; --pass:#10b981; --warn:#f59e0b; --fail:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",sans-serif; background:var(--bg); color:var(--ink); padding:28px; line-height:1.5; }
  .wrap { max-width:1180px; margin:0 auto; }
  .hero { background:linear-gradient(135deg,#0f172a,#1e293b); border:1px solid #334155; border-radius:16px; padding:24px 28px; margin-bottom:20px; }
  .hero h1 { margin:0 0 6px; font-size:24px; }
  .hero p { margin:0; color:var(--muted); font-size:14px; }
  .note { background:#0f172a; border-left:4px solid #38bdf8; border-radius:8px; padding:12px 16px; font-size:13px; color:#cbd5e1; margin-bottom:20px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:14px; overflow:hidden; font-size:13px; }
  th { background:#1e293b; color:#e2e8f0; text-align:left; padding:12px 14px; font-weight:700; border-bottom:1px solid #334155; }
  td { padding:12px 14px; border-bottom:1px solid var(--border); vertical-align:top; }
  tr:last-child td { border-bottom:none; }
  .sub { font-size:11px; color:var(--muted); }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; font-weight:800; font-size:12px; color:#fff; }
  .pill.pass { background:var(--pass); }
  .pill.warn { background:var(--warn); color:#111827; }
  .pill.fail { background:var(--fail); }
  .ok { color:#34d399; font-weight:600; }
  .bad { color:#f87171; font-weight:700; }
  .warn-txt { color:#fbbf24; font-weight:600; }
  .foot { margin-top:16px; font-size:12px; color:var(--muted); word-break:break-all; }
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <h1>🛡️ ADAM Verify — On-Device Android Client-Side Privacy & Security Benchmark</h1>
    <p>Read-only local PackageManager audit (OWASP MASVS basics) • ${data.results.length} apps audited on a physical Android device • ${esc(data.generatedAt)}</p>
  </section>
  <div class="note">
    <strong>Methodology & Fairness Disclaimer:</strong> This benchmark inspects ONLY public local Android PackageManager metadata (declared permissions, manifest flags, signing scheme, and unprotected exported components) on a physical device. No remote servers were touched, and exported components (such as Deep Links) are reported objectively as public manifest attack surface, not verified exploits.
  </div>
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>App</th>
        <th>Version / Size</th>
        <th>Hygiene Score</th>
        <th>Cleartext HTTP</th>
        <th>allowBackup</th>
        <th>Dangerous Permissions</th>
        <th>Exported (No Perm)</th>
      </tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>
  <div class="foot">
    🔐 Evidence SHA-256: <code>${esc(sha256)}</code> • Generated locally by <strong>ADAM Verify</strong> (Zero-ADB, On-Device)
  </div>
</div>
</body>
</html>`;
}

console.log(`\n🛡️  ADAM Verify — Auditing ${packages.length} installed apps locally via ${bridgeUrl}...\n`);

const results = [];
const skipped = [];

for (const pkg of packages) {
  try {
    const res = await fetch(`${bridgeUrl}/app/security-audit?packageName=${encodeURIComponent(pkg)}`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(8000)
    });
    const data = await res.json();
    if (data?.ok) {
      results.push(data);
      console.log(`   ✅ ${data.appLabel} (${pkg}) v${data.versionName} — Score ${data.score}/100 (${data.grade}) | Perms: ${data.permissions.dangerousRequestedCount} | Exported: ${data.exportedUnprotected.total} (app:${data.exportedUnprotected.firstPartyApp}, sdk:${data.exportedUnprotected.thirdPartySdk}) | Cleartext: ${data.flags.usesCleartextTraffic} | Backup: ${data.flags.allowBackup}`);
    } else {
      skipped.push({ packageName: pkg, error: data?.error || 'UNAVAILABLE' });
      console.log(`   ⏭️  ${pkg} — skipped (${data?.error || 'not installed'})`);
    }
  } catch (e) {
    skipped.push({ packageName: pkg, error: e?.message || 'FETCH_ERROR' });
    console.log(`   ❌ ${pkg} — error (${e?.message})`);
  }
}

results.sort((a, b) => b.score - a.score || a.permissions.dangerousRequestedCount - b.permissions.dangerousRequestedCount);

const payload = {
  schema: 'adam.security-benchmark.v1',
  generatedAt: new Date().toISOString(),
  auditedCount: results.length,
  skipped,
  results
};

const jsonText = JSON.stringify(payload, null, 2) + '\n';
const sha256 = createHash('sha256').update(jsonText).digest('hex');

const absOut = path.resolve(outDir);
fs.mkdirSync(absOut, { recursive: true });
fs.writeFileSync(path.join(absOut, 'BENCHMARK.json'), jsonText, 'utf8');
fs.writeFileSync(path.join(absOut, 'BENCHMARK.sha256'), `${sha256}\n`, 'utf8');
fs.writeFileSync(path.join(absOut, 'BENCHMARK.html'), renderBenchmarkHtml(payload, sha256), 'utf8');

console.log(`\n═══════════════════════════════════════════════`);
console.log(`Audited : ${results.length} apps`);
console.log(`SHA-256 : ${sha256}`);
console.log(`HTML    : ${path.join(absOut, 'BENCHMARK.html')}`);
console.log(`JSON    : ${path.join(absOut, 'BENCHMARK.json')}`);
console.log(`═══════════════════════════════════════════════\n`);
