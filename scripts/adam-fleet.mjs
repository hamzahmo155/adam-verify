#!/usr/bin/env node
/**
 * ADAM Fleet CLI — Run a QA suite in parallel across multiple Android devices.
 *
 * Usage:
 *   node scripts/adam-fleet.mjs suites/example-android-settings.json --out reports/fleet-run
 *   node scripts/adam-fleet.mjs suites/example-android-settings.json --devices devices.json --out reports/fleet-run
 */

import '../src/utils/inlineEnv.js';
import fs from 'node:fs';
import path from 'node:path';
import { discoverConnectedAdbDevices, runFleetSuite } from '../src/verify/MultiDeviceOrchestrator.js';

const args = process.argv.slice(2);
let suitePath = 'suites/example-android-settings.json';
let devicesPath = null;
let outDir = path.join('reports', `fleet-${Date.now()}`);

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--devices' && args[i + 1]) devicesPath = args[++i];
  else if (args[i] === '--out' && args[i + 1]) outDir = args[++i];
  else if (!args[i].startsWith('--')) suitePath = args[i];
}

if (!fs.existsSync(suitePath)) {
  console.error(`❌ Suite not found: ${suitePath}`);
  process.exit(1);
}
const suite = JSON.parse(fs.readFileSync(suitePath, 'utf8'));
const devices = devicesPath
  ? JSON.parse(fs.readFileSync(devicesPath, 'utf8'))
  : discoverConnectedAdbDevices();

if (!devices.length) {
  console.error('❌ No connected ADB devices found (or provide --devices devices.json).');
  process.exit(1);
}

console.log(`\n📱 ADAM Fleet — Launching parallel QA across ${devices.length} device(s)...\n`);
const { fleetSummary, fleetSha256, outputDir } = await runFleetSuite(suite, devices, { outputDir: outDir });

for (const d of fleetSummary.devices) {
  console.log(`   ${d.passed ? '✅' : '❌'} [${d.label}] ${d.verdict} (${d.casesPassed}/${d.casesTotal}) — ${d.durationMs}ms`);
}
console.log(`\n═══════════════════════════════════════════════`);
console.log(`Fleet Verdict : ${fleetSummary.verdict} (${fleetSummary.devicesPassed}/${fleetSummary.totalDevices} devices)`);
console.log(`SHA-256       : ${fleetSha256}`);
console.log(`HTML          : ${path.join(outputDir, 'FLEET_REPORT.html')}`);
console.log(`═══════════════════════════════════════════════\n`);

process.exitCode = fleetSummary.devicesFailed === 0 ? 0 : 1;
