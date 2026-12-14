#!/usr/bin/env node
/**
 * ADAM Release Diff Radar CLI — Monitors a watchlist of installed Android apps
 * on a local device, detects new Play Store updates (versionCode/versionName),
 * computes exact OWASP/permission/component/size diffs, and generates ready-to-send
 * polite CTO summary drafts when a real update occurs.
 *
 * Usage:
 *   node scripts/adam-release-diff.mjs --watchlist watchlists/my-apps.json --out reports/release-radar
 *   node scripts/adam-release-diff.mjs com.example.app1 com.example.app2 --out reports/release-radar
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { computeReleaseDiff, renderOutreachDraft, renderDiffReportHtml } from '../src/verify/ReleaseDiffEngine.js';

const args = process.argv.slice(2);
let outDir = path.join('reports', 'release-radar');
let bridgeUrl = (process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765').replace(/\/$/, '');
let watchlistPath = null;
const packages = [];

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--out' && args[i + 1]) outDir = args[++i];
  else if (a === '--bridge' && args[i + 1]) bridgeUrl = args[++i].replace(/\/$/, '');
  else if (a === '--watchlist' && args[i + 1]) watchlistPath = args[++i];
  else if (!a.startsWith('--')) packages.push(a);
}

if (watchlistPath) {
  if (!fs.existsSync(watchlistPath)) {
    console.error(`❌ Watchlist not found: ${watchlistPath}`);
    process.exit(1);
  }
  const wl = JSON.parse(fs.readFileSync(watchlistPath, 'utf8'));
  if (Array.isArray(wl.packages)) packages.push(...wl.packages);
}

if (packages.length === 0) {
  console.error('❌ Provide --watchlist <file.json> or one or more package names.');
  process.exit(1);
}

const token = process.env.ANDROID_BRIDGE_TOKEN || '';
if (!token) {
  console.error('❌ ANDROID_BRIDGE_TOKEN is required (set in .env or environment).');
  process.exit(1);
}

const absOut = path.resolve(outDir);
fs.mkdirSync(absOut, { recursive: true });
const statePath = path.join(absOut, 'STATE.json');
const prevState = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, 'utf8')) : { apps: {} };
const nextState = { schema: 'adam.release-radar-state.v1', updatedAt: new Date().toISOString(), apps: { ...(prevState.apps || {}) } };

console.log(`\n📡 ADAM Release Diff Radar — Scanning ${packages.length} app(s) via ${bridgeUrl}...\n`);

const appResults = [];
let changedCount = 0;
let regressionCount = 0;
let baselineCount = 0;

for (const pkg of packages) {
  try {
    const res = await fetch(`${bridgeUrl}/app/security-audit?packageName=${encodeURIComponent(pkg)}`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(8000)
    });
    const curr = await res.json();
    if (!curr?.ok) {
      console.log(`   ⏭️  ${pkg} — skipped (${curr?.error || 'not installed'})`);
      continue;
    }

    const prev = prevState.apps?.[pkg] || null;
    if (!prev) {
      baselineCount++;
      nextState.apps[pkg] = curr;
      appResults.push({ status: 'BASELINE', current: curr, diff: null });
      console.log(`   🆕 [BASELINE] ${curr.appLabel} (${pkg}) v${curr.versionName} (code ${curr.versionCode}) — ${curr.score}/100 (${curr.grade})`);
      continue;
    }

    const diff = computeReleaseDiff(prev, curr);
    if (diff.hasNotableChanges) {
      changedCount++;
      if (diff.hasSecurityRegressions) regressionCount++;

      // Archive previous version snapshot before updating state
      const histDir = path.join(absOut, 'history');
      fs.mkdirSync(histDir, { recursive: true });
      fs.writeFileSync(
        path.join(histDir, `${pkg}-v${prev.versionCode || 'prev'}.json`),
        JSON.stringify(prev, null, 2) + '\n',
        'utf8'
      );

      // Generate polite CTO outreach draft
      const draft = renderOutreachDraft(diff);
      const draftsDir = path.join(absOut, 'drafts');
      fs.mkdirSync(draftsDir, { recursive: true });
      const draftFile = path.join(draftsDir, `${pkg}-v${curr.versionCode || 'new'}.txt`);
      fs.writeFileSync(draftFile, `Subject: ${draft.subject}\n\n${draft.body}\n`, 'utf8');

      nextState.apps[pkg] = curr;
      appResults.push({ status: 'CHANGED', current: curr, diff, draftFile });
      console.log(`   🔔 [${diff.severity} DIFF] ${curr.appLabel} v${prev.versionName} → v${curr.versionName} | Score ${prev.score}→${curr.score} | Draft: ${draftFile}`);
    } else {
      nextState.apps[pkg] = curr;
      appResults.push({ status: 'UNCHANGED', current: curr, diff });
      console.log(`   ✅ [NO CHANGE] ${curr.appLabel} v${curr.versionName} (${curr.score}/100)`);
    }
  } catch (e) {
    console.log(`   ❌ ${pkg} — error (${e?.message})`);
  }
}

const summary = {
  schema: 'adam.release-radar-report.v1',
  scannedAt: new Date().toISOString(),
  totalAudited: appResults.length,
  baselineCount,
  changedCount,
  regressionCount,
  apps: appResults
};

const jsonText = JSON.stringify(summary, null, 2) + '\n';
const sha256 = createHash('sha256').update(jsonText).digest('hex');

fs.writeFileSync(statePath, JSON.stringify(nextState, null, 2) + '\n', 'utf8');
fs.writeFileSync(path.join(absOut, 'DIFF_SUMMARY.json'), jsonText, 'utf8');
fs.writeFileSync(path.join(absOut, 'DIFF_SUMMARY.sha256'), `${sha256}\n`, 'utf8');
fs.writeFileSync(path.join(absOut, 'DIFF_REPORT.html'), renderDiffReportHtml(summary, sha256), 'utf8');

console.log(`\n═══════════════════════════════════════════════`);
console.log(`Scanned   : ${appResults.length} apps (Baseline: ${baselineCount} | Changed: ${changedCount} | Regressions: ${regressionCount})`);
console.log(`SHA-256   : ${sha256}`);
console.log(`HTML      : ${path.join(absOut, 'DIFF_REPORT.html')}`);
console.log(`State     : ${statePath}`);
console.log(`═══════════════════════════════════════════════\n`);
