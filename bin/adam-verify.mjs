#!/usr/bin/env node
/**
 * Unified CLI entrypoint for `npx adam-verify <subcommand> [...args]`.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const scriptsDir = path.resolve(__dirname, '..', 'scripts');

const COMMANDS = {
  verify: 'adam-verify.mjs',
  watch: 'adam-watch.mjs',
  inspect: 'adam-verify-inspect.mjs',
  benchmark: 'adam-security-benchmark.mjs',
  'apk-audit': 'adam-apk-audit.mjs',
  'release-diff': 'adam-release-diff.mjs',
  'quality-diff': 'adam-quality-diff.mjs',
  studio: 'adam-studio.mjs',
  fleet: 'adam-fleet.mjs'
};

const [sub, ...rest] = process.argv.slice(2);
if (!sub || sub === '-h' || sub === '--help' || !COMMANDS[sub]) {
  console.log('ADAM Verify & Watch CLI\n');
  console.log('Usage: adam-verify <command> [options]\n');
  console.log('Commands:');
  for (const name of Object.keys(COMMANDS)) console.log(`  ${name}`);
  process.exit(sub && !COMMANDS[sub] && sub !== '-h' && sub !== '--help' ? 1 : 0);
}

const scriptPath = path.join(scriptsDir, COMMANDS[sub]);
const res = spawnSync(process.execPath, [scriptPath, ...rest], { stdio: 'inherit' });
process.exit(res.status ?? 1);
