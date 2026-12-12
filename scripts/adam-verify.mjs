#!/usr/bin/env node
/**
 * ADAM Verify CLI — Run a natural-language Android QA suite on a real device
 * and generate tamper-evident EVIDENCE.json + EXECUTIVE REPORT.html.
 *
 * Usage:
 *   node scripts/adam-verify.mjs suites/demo-qa-suite.json
 *   node scripts/adam-verify.mjs suites/demo-qa-suite.json --out reports/my-run
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import AdamVerifyRunner from '../src/verify/AdamVerifyRunner.js';

const args = process.argv.slice(2);
let suitePath = 'suites/example-android-settings.json';
let outDir = path.join('reports', `verify-${Date.now()}`);
let gatewayUrl = process.env.ADAM_V4_URL || 'http://127.0.0.1:3100';
let bridgeUrl = process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765';

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--out' && args[i + 1]) {
    outDir = args[++i];
  } else if (arg === '--gateway' && args[i + 1]) {
    gatewayUrl = args[++i];
  } else if (arg === '--bridge' && args[i + 1]) {
    bridgeUrl = args[++i];
  } else if (!arg.startsWith('--')) {
    suitePath = arg;
  }
}

if (!fs.existsSync(suitePath)) {
  console.error(`❌ Suite file not found: ${suitePath}`);
  process.exit(1);
}

const suite = JSON.parse(fs.readFileSync(suitePath, 'utf8'));
const runner = new AdamVerifyRunner({
  gatewayUrl,
  bridgeUrl,
  token: process.env.ANDROID_BRIDGE_TOKEN || ''
});

console.log(`\n🔍 ADAM Verify — Starting QA Suite: ${suite.name || suitePath}`);
console.log(`   Cases: ${suite.cases.length} | Gateway: ${runner.gatewayUrl}\n`);

const { report, evidenceSha256, outputDir } = await runner.runSuite(suite, {
  outputDir: outDir,
  onCaseComplete: (c) => {
    const icon = c.passed ? '✅' : '❌';
    console.log(`   ${icon} [${c.id}] ${c.title} (${c.durationMs}ms) — status=${c.result.status} verified=${c.result.verified}`);
    if (!c.passed) console.log(`      ↳ ${c.failures.join('; ')}`);
  }
});

console.log(`\n═══════════════════════════════════════════════`);
console.log(`Verdict : ${report.summary.verdict} (${report.summary.passed}/${report.summary.total} — ${report.summary.passRate}%)`);
console.log(`SHA-256 : ${evidenceSha256}`);
console.log(`HTML    : ${path.join(outputDir, 'REPORT.html')}`);
console.log(`Evidence: ${path.join(outputDir, 'EVIDENCE.json')}`);
console.log(`═══════════════════════════════════════════════\n`);

process.exitCode = report.summary.failed === 0 ? 0 : 1;
