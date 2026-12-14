#!/usr/bin/env node
/**
 * ADAM Quality Diff CLI — Compares two EVIDENCE.json runs for performance,
 * smoothness (FPS/Jank), memory (PSS), pass-rate, and security regressions.
 *
 * Usage:
 *   node scripts/adam-quality-diff.mjs reports/run-old/EVIDENCE.json reports/run-new/EVIDENCE.json --out reports/quality-diff
 */

import fs from 'node:fs';
import path from 'node:path';
import { compareAuditRuns, renderQualityDiffHtml } from '../src/verify/RunQualityDiff.js';

const args = process.argv.slice(2);
const files = [];
let outDir = path.join('reports', `quality-diff-${Date.now()}`);

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--out' && args[i + 1]) outDir = args[++i];
  else if (!args[i].startsWith('--')) files.push(args[i]);
}

if (files.length < 2) {
  console.error('❌ Usage: node scripts/adam-quality-diff.mjs <baseline-EVIDENCE.json> <candidate-EVIDENCE.json> [--out dir]');
  process.exit(1);
}

const baseline = JSON.parse(fs.readFileSync(files[0], 'utf8'));
const candidate = JSON.parse(fs.readFileSync(files[1], 'utf8'));
const diff = compareAuditRuns(baseline, candidate);

const absOut = path.resolve(outDir);
fs.mkdirSync(absOut, { recursive: true });
fs.writeFileSync(path.join(absOut, 'QUALITY_DIFF.json'), JSON.stringify(diff, null, 2) + '\n', 'utf8');
fs.writeFileSync(path.join(absOut, 'QUALITY_DIFF.html'), renderQualityDiffHtml(diff), 'utf8');

console.log(`\n📊 ADAM Quality Diff — ${diff.verdict}`);
console.log(`   Regressions : ${diff.regressions.length}`);
if (diff.regressions.length) {
  for (const r of diff.regressions) console.log(`   ⚠️  ${r}`);
}
console.log(`   HTML        : ${path.join(absOut, 'QUALITY_DIFF.html')}\n`);

process.exitCode = diff.verdict === 'NO_REGRESSION' ? 0 : 1;
