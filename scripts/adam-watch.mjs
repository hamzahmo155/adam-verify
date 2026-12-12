#!/usr/bin/env node
/**
 * ADAM Watch CLI — 24/7 Real-Device Synthetic App Monitor & Alerting Daemon.
 *
 * Usage:
 *   node scripts/adam-watch.mjs suites/example-android-settings.json --cycles 1
 *   node scripts/adam-watch.mjs suites/example-android-settings.json --interval-min 30 --out reports/watch-live
 *
 * Optional Alert Environment Variables:
 *   ADAM_ALERT_TELEGRAM_BOT_TOKEN  Telegram bot token
 *   ADAM_ALERT_TELEGRAM_CHAT_ID    Telegram chat/group ID
 *   ADAM_ALERT_WEBHOOK_URL         Webhook URL (Slack / Discord / n8n / WhatsApp gateway)
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import AdamWatchService from '../src/verify/AdamWatchService.js';

const args = process.argv.slice(2);
let suitePath = 'suites/example-android-settings.json';
let outDir = path.join('reports', 'watch');
let intervalMin = 30;
let maxCycles = Infinity;
let gatewayUrl = process.env.ADAM_V4_URL || 'http://127.0.0.1:3100';
let bridgeUrl = process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765';

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--out' && args[i + 1]) outDir = args[++i];
  else if (a === '--interval-min' && args[i + 1]) intervalMin = Math.max(0.1, Number(args[++i]));
  else if (a === '--cycles' && args[i + 1]) maxCycles = Math.max(1, Number(args[++i]));
  else if (a === '--once') maxCycles = 1;
  else if (a === '--gateway' && args[i + 1]) gatewayUrl = args[++i];
  else if (a === '--bridge' && args[i + 1]) bridgeUrl = args[++i];
  else if (!a.startsWith('--')) suitePath = a;
}

if (!fs.existsSync(suitePath)) {
  console.error(`❌ Suite file not found: ${suitePath}`);
  process.exit(1);
}

const suite = JSON.parse(fs.readFileSync(suitePath, 'utf8'));
const watch = new AdamWatchService({
  gatewayUrl,
  bridgeUrl,
  token: process.env.ANDROID_BRIDGE_TOKEN || '',
  outputDir: outDir
});

let stopRequested = false;
process.on('SIGINT', () => { stopRequested = true; });
process.on('SIGTERM', () => { stopRequested = true; });

console.log(`\n🛡️  ADAM Watch — Real-Device Synthetic Monitor`);
console.log(`   App     : ${suite.appUnderTest || suite.name}`);
console.log(`   Suite   : ${suitePath} (${suite.cases.length} cases)`);
console.log(`   Interval: ${maxCycles === 1 ? 'single cycle (--once)' : `${intervalMin} min`}`);
console.log(`   Output  : ${path.resolve(outDir)}\n`);

let cycle = 0;
while (!stopRequested && cycle < maxCycles) {
  cycle++;
  console.log(`── Cycle #${cycle} (${new Date().toISOString()}) ──`);
  const { report, evidenceSha256, history, alertResult } = await watch.runCycle(suite, {
    onCaseComplete: (c) => {
      const icon = c.passed ? '✅' : '❌';
      console.log(`   ${icon} [${c.id}] (${c.durationMs}ms) — ${c.result.status}`);
    }
  });

  console.log(`   Verdict : ${report.summary.verdict} (${report.summary.passed}/${report.summary.total}) | Uptime: ${history.uptimePercent}% (${history.passedRuns}/${history.totalRuns})`);
  console.log(`   SHA-256 : ${evidenceSha256}`);
  console.log(`   Report  : ${path.join(path.resolve(outDir), 'latest', 'REPORT.html')}`);
  if (alertResult) {
    console.log(`   Alert   : ${alertResult.eventType} (${alertResult.deliveries.length} channel(s))`);
  }
  console.log('');

  if (report.summary.failed > 0 && maxCycles === 1) {
    process.exitCode = 1;
  }
  if (cycle < maxCycles && !stopRequested) {
    await new Promise((r) => setTimeout(r, Math.round(intervalMin * 60 * 1000)));
  }
}
