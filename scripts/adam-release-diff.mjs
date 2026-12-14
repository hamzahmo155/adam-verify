#!/usr/bin/env node
/**
 * ADAM Release Diff Radar CLI — Self-contained timer daemon & single-shot scanner.
 *
 * Monitors a watchlist of installed Android apps on a local device (either from
 * Termux directly on the phone with ZERO PC, or from a PC over adb forward),
 * detects new updates (versionCode/versionName), computes exact OWASP/permission/
 * component/size diffs, writes ready-to-send CTO drafts, and dispatches instant
 * Telegram / Webhook alerts—with NO external scheduler required.
 *
 * Usage:
 *   # Built-in timer every 6 hours (runs continuously, zero external cron needed):
 *   node scripts/adam-release-diff.mjs --watchlist watchlists/example-apps.json --interval-hours 6
 *
 *   # Built-in timer every 30 minutes:
 *   node scripts/adam-release-diff.mjs --watchlist watchlists/example-apps.json --interval-min 30
 *
 *   # Single scan:
 *   node scripts/adam-release-diff.mjs --watchlist watchlists/example-apps.json --once
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  computeReleaseDiff,
  renderOutreachDraft,
  renderDiffReportHtml,
  dispatchReleaseDiffAlerts
} from '../src/verify/ReleaseDiffEngine.js';

const args = process.argv.slice(2);
let outDir = path.join('reports', 'release-radar');
let bridgeUrl = (process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765').replace(/\/$/, '');
let watchlistPath = null;
let intervalMs = 0; // 0 = single run unless --interval-hours or --interval-min is set
let maxCycles = 1;
const packages = [];

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--out' && args[i + 1]) outDir = args[++i];
  else if (a === '--bridge' && args[i + 1]) bridgeUrl = args[++i].replace(/\/$/, '');
  else if (a === '--watchlist' && args[i + 1]) watchlistPath = args[++i];
  else if (a === '--interval-hours' && args[i + 1]) {
    intervalMs = Math.max(1000, Math.round(Number(args[++i]) * 60 * 60 * 1000));
    if (maxCycles === 1) maxCycles = Infinity;
  } else if (a === '--interval-min' && args[i + 1]) {
    intervalMs = Math.max(1000, Math.round(Number(args[++i]) * 60 * 1000));
    if (maxCycles === 1) maxCycles = Infinity;
  } else if (a === '--interval-sec' && args[i + 1]) {
    intervalMs = Math.max(1000, Math.round(Number(args[++i]) * 1000));
    if (maxCycles === 1) maxCycles = Infinity;
  } else if (a === '--cycles' && args[i + 1]) {
    maxCycles = Math.max(1, Number(args[++i]));
  } else if (a === '--once') {
    maxCycles = 1;
    intervalMs = 0;
  } else if (!a.startsWith('--')) {
    packages.push(a);
  }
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

const alertConfig = {
  telegramBotToken: process.env.ADAM_ALERT_TELEGRAM_BOT_TOKEN || '',
  telegramChatId: process.env.ADAM_ALERT_TELEGRAM_CHAT_ID || '',
  webhookUrl: process.env.ADAM_ALERT_WEBHOOK_URL || ''
};

let stopRequested = false;
let activeTimer = null;
process.on('SIGINT', () => {
  stopRequested = true;
  if (activeTimer) clearTimeout(activeTimer);
  console.log('\n🛑 Stopping ADAM Release Diff Radar cleanly...');
});
process.on('SIGTERM', () => {
  stopRequested = true;
  if (activeTimer) clearTimeout(activeTimer);
});

async function runSingleScan(cycleNum) {
  const prevState = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, 'utf8')) : { apps: {} };
  const nextState = {
    schema: 'adam.release-radar-state.v1',
    updatedAt: new Date().toISOString(),
    apps: { ...(prevState.apps || {}) }
  };

  console.log(`\n── Cycle #${cycleNum} (${new Date().toISOString()}) | Scanning ${packages.length} app(s) ──`);

  const appResults = [];
  const changedEntries = [];
  let changedCount = 0;
  let regressionCount = 0;
  let baselineCount = 0;
  let errorCount = 0;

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

        const histDir = path.join(absOut, 'history');
        fs.mkdirSync(histDir, { recursive: true });
        fs.writeFileSync(
          path.join(histDir, `${pkg}-v${prev.versionCode || 'prev'}.json`),
          JSON.stringify(prev, null, 2) + '\n',
          'utf8'
        );

        const draft = renderOutreachDraft(diff);
        const draftsDir = path.join(absOut, 'drafts');
        fs.mkdirSync(draftsDir, { recursive: true });
        const draftFile = path.join(draftsDir, `${pkg}-v${curr.versionCode || 'new'}.txt`);
        fs.writeFileSync(draftFile, `Subject: ${draft.subject}\n\n${draft.body}\n`, 'utf8');

        nextState.apps[pkg] = curr;
        const entry = { status: 'CHANGED', current: curr, diff, draftFile };
        appResults.push(entry);
        changedEntries.push(entry);
        console.log(`   🔔 [${diff.severity} DIFF] ${curr.appLabel} v${prev.versionName} → v${curr.versionName} | Score ${prev.score}→${curr.score} | Draft: ${draftFile}`);
      } else {
        nextState.apps[pkg] = curr;
        appResults.push({ status: 'UNCHANGED', current: curr, diff });
        console.log(`   ✅ [NO CHANGE] ${curr.appLabel} v${curr.versionName} (${curr.score}/100)`);
      }
    } catch (e) {
      errorCount++;
      console.log(`   ⚠️  ${pkg} — transient error (${e?.message})`);
    }
  }

  const summary = {
    schema: 'adam.release-radar-report.v1',
    cycle: cycleNum,
    scannedAt: new Date().toISOString(),
    totalAudited: appResults.length,
    baselineCount,
    changedCount,
    regressionCount,
    errorCount,
    apps: appResults
  };

  const jsonText = JSON.stringify(summary, null, 2) + '\n';
  const sha256 = createHash('sha256').update(jsonText).digest('hex');

  if (appResults.length > 0) {
    fs.writeFileSync(statePath, JSON.stringify(nextState, null, 2) + '\n', 'utf8');
    fs.writeFileSync(path.join(absOut, 'DIFF_SUMMARY.json'), jsonText, 'utf8');
    fs.writeFileSync(path.join(absOut, 'DIFF_SUMMARY.sha256'), `${sha256}\n`, 'utf8');
    fs.writeFileSync(path.join(absOut, 'DIFF_REPORT.html'), renderDiffReportHtml(summary, sha256), 'utf8');
  }

  let alertRes = null;
  if (changedEntries.length > 0) {
    alertRes = await dispatchReleaseDiffAlerts(changedEntries, sha256, alertConfig);
  }

  console.log(`   Summary : Audited=${appResults.length} | Baseline=${baselineCount} | Changed=${changedCount} | Regressions=${regressionCount}`);
  console.log(`   SHA-256 : ${sha256}`);
  console.log(`   HTML    : ${path.join(absOut, 'DIFF_REPORT.html')}`);
  if (alertRes && alertRes.deliveries.length > 0) {
    console.log(`   Alerts  : ${alertRes.deliveries.map((d) => `${d.channel}:${d.ok ? 'OK' : 'FAIL'}`).join(', ')}`);
  }
}

const modeLabel = intervalMs > 0
  ? `Built-in timer every ${(intervalMs / 60000).toFixed(1)} min (${maxCycles === Infinity ? 'continuous' : `${maxCycles} cycles`})`
  : 'Single scan (--once)';

console.log(`\n📡 ADAM Release Diff Radar (Self-Contained Timer)`);
console.log(`   Bridge  : ${bridgeUrl}`);
console.log(`   Apps    : ${packages.length}`);
console.log(`   Mode    : ${modeLabel}`);
console.log(`   Output  : ${absOut}`);

let cycle = 0;
while (!stopRequested && cycle < maxCycles) {
  cycle++;
  await runSingleScan(cycle);
  if (cycle < maxCycles && intervalMs > 0 && !stopRequested) {
    const nextAt = new Date(Date.now() + intervalMs).toLocaleTimeString();
    console.log(`   ⏳ Next automatic scan scheduled at ${nextAt} (waiting ${(intervalMs / 1000).toFixed(0)}s)...`);
    await new Promise((resolve) => {
      activeTimer = setTimeout(() => {
        activeTimer = null;
        resolve();
      }, intervalMs);
    });
  }
}
