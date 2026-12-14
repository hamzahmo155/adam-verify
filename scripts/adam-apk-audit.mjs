#!/usr/bin/env node
/**
 * ADAM APK Static Auditor CLI — Zero-dependency local APK defensive analyzer.
 *
 * Usage:
 *   node scripts/adam-apk-audit.mjs --apk path/to/app.apk
 *   node scripts/adam-apk-audit.mjs --package com.example.app
 */

import fs from 'node:fs';
import path from 'node:path';
import { analyzeApkFile, analyzeInstalledPackageApk } from '../src/verify/ApkStaticAnalyzer.js';
import { analyzeIpaFile } from '../src/verify/IpaStaticAnalyzer.js';

const args = process.argv.slice(2);
let apkPath = null;
let ipaPath = null;
let pkg = null;
let outFile = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--apk' && args[i + 1]) apkPath = args[++i];
  else if (args[i] === '--ipa' && args[i + 1]) ipaPath = args[++i];
  else if (args[i] === '--package' && args[i + 1]) pkg = args[++i];
  else if (args[i] === '--out' && args[i + 1]) outFile = args[++i];
}

if (!apkPath && !ipaPath && !pkg) {
  console.error('❌ Provide --apk <file.apk>, --ipa <file.ipa>, or --package <packageName>');
  process.exit(1);
}

const result = ipaPath
  ? analyzeIpaFile(ipaPath)
  : apkPath
    ? analyzeApkFile(apkPath, { packageName: pkg })
    : analyzeInstalledPackageApk(pkg);

if (outFile) {
  fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2) + '\n', 'utf8');
}

console.log(JSON.stringify(result, null, 2));
