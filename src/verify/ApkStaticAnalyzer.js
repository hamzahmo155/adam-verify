/**
 * ApkStaticAnalyzer — Zero-dependency local Android APK defensive static analyzer.
 *
 * Parses APK ZIP central directory directly using Node.js built-ins (node:fs, node:zlib)
 * without external binaries or npm dependencies:
 * - APK size & bloat breakdown (DEX count/MB, native ABIs, resources, assets, largest entries)
 * - Signing artifact check (META-INF v1/v2 markers) & network_security_config presence
 * - Defensive hygiene scan for accidentally bundled secret patterns & cleartext http:// URLs
 *   (ALL matched secret values are strictly redacted before returning—never leaked).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function maskSecret(val) {
  const s = String(val || '');
  if (s.length <= 8) return '***REDACTED***';
  return `${s.slice(0, 6)}...***REDACTED***`;
}

/**
 * Reads ZIP Central Directory entries from a Buffer (no external zip library required).
 */
export function listZipEntries(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error('INVALID_APK_BUFFER');
  }
  const maxSearch = Math.min(buf.length - 22, 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= buf.length - 22 - maxSearch; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) throw new Error('ZIP_EOCD_NOT_FOUND');

  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  const entries = [];
  let pos = cdOffset;

  for (let i = 0; i < entryCount && pos + 46 <= buf.length; i++) {
    if (buf.readUInt32LE(pos) !== CD_SIG) break;
    const method = buf.readUInt16LE(pos + 10);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const uncompressedSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');

    entries.push({
      name,
      method,
      compressedSize,
      uncompressedSize,
      localHeaderOffset
    });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

export function extractZipEntryBuffer(buf, entry, maxBytes = 2 * 1024 * 1024) {
  if (!entry || entry.uncompressedSize > maxBytes) return null;
  const off = entry.localHeaderOffset;
  if (off + 30 > buf.length || buf.readUInt32LE(off) !== LFH_SIG) return null;
  const nameLen = buf.readUInt16LE(off + 26);
  const extraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buf.length) return null;

  const slice = buf.subarray(dataStart, dataEnd);
  if (entry.method === 0) return slice;
  if (entry.method === 8) {
    try {
      return zlib.inflateRawSync(slice);
    } catch {
      return null;
    }
  }
  return null;
}

const SECRET_RULES = [
  { id: 'STATIC-PRIVATE-KEY', severity: 'CRITICAL', title: 'مفتاح خاص مضمّن داخل الحزمة (Private Key)', regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g },
  { id: 'STATIC-AWS-KEY', severity: 'CRITICAL', title: 'مفتاح AWS Access Key محتمل داخل موارد التطبيق', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: 'STATIC-STRIPE-SECRET', severity: 'CRITICAL', title: 'مفتاح Stripe سري إنتاجي (sk_live_)', regex: /\bsk_live_[0-9A-Za-z]{16,}\b/g },
  { id: 'STATIC-GOOGLE-API-KEY', severity: 'MEDIUM', title: 'مفتاح Google API (AIza...) مضمّن في موارد التطبيق', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'STATIC-FIREBASE-DB', severity: 'LOW', title: 'رابط قاعدة بيانات Firebase Realtime مضمّن', regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com\b/gi }
];

const CLEARTEXT_URL_RE = /\bhttp:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:\/[^\s"'<>\\)]*)?/gi;
const IGNORED_HTTP_HOSTS = new Set([
  'schemas.android.com',
  'schemas.openxmlformats.org',
  'schemas.microsoft.com',
  'www.w3.org',
  'xml.org',
  'ns.adobe.com',
  'purl.org',
  'example.com',
  'localhost',
  '127.0.0.1',
  'apache.org',
  'www.apache.org',
  'opensource.org',
  'creativecommons.org'
]);

const TEXT_SCAN_EXT_RE = /\.(json|properties|xml|txt|js|html|css|cfg|conf|env|yml|yaml|pem|key)$/i;

export function analyzeApkBuffer(buf, metadata = {}) {
  const entries = listZipEntries(buf);

  let dexCount = 0;
  let dexBytes = 0;
  let assetsBytes = 0;
  let resBytes = 0;
  let libBytes = 0;
  const abiBytes = {};
  let hasV1Signature = false;
  let hasNetworkSecurityConfig = false;
  let hasApkSigningBlock = buf.includes(Buffer.from('APK Sig Block 42', 'ascii'));

  const largestEntries = [...entries]
    .sort((a, b) => b.compressedSize - a.compressedSize)
    .slice(0, 8)
    .map((e) => ({ name: e.name, compressedMb: round2(e.compressedSize / 1048576), uncompressedMb: round2(e.uncompressedSize / 1048576) }));

  const secretHitsMap = new Map();
  const httpHosts = new Set();
  let filesScannedForHygiene = 0;

  for (const e of entries) {
    if (/^classes\d*\.dex$/i.test(e.name)) {
      dexCount++;
      dexBytes += e.uncompressedSize;
    } else if (e.name.startsWith('assets/')) {
      assetsBytes += e.compressedSize;
    } else if (e.name.startsWith('res/')) {
      resBytes += e.compressedSize;
      if (/network_security/i.test(e.name)) hasNetworkSecurityConfig = true;
    } else if (e.name.startsWith('lib/')) {
      libBytes += e.compressedSize;
      const parts = e.name.split('/');
      if (parts.length >= 2) {
        abiBytes[parts[1]] = (abiBytes[parts[1]] || 0) + e.compressedSize;
      }
    } else if (/^META-INF\/.+\.(RSA|DSA|EC)$/i.test(e.name)) {
      hasV1Signature = true;
    }

    // Defensive hygiene scan of small text/config resources (never decompiles proprietary DEX code)
    const shouldScanText =
      filesScannedForHygiene < 120 &&
      e.uncompressedSize > 0 &&
      e.uncompressedSize <= 512 * 1024 &&
      (TEXT_SCAN_EXT_RE.test(e.name) || e.name === 'assets/google-services.json');

    if (shouldScanText) {
      const contentBuf = extractZipEntryBuffer(buf, e, 512 * 1024);
      if (contentBuf) {
        filesScannedForHygiene++;
        const text = contentBuf.toString('utf8');
        for (const rule of SECRET_RULES) {
          rule.regex.lastIndex = 0;
          const m = rule.regex.exec(text);
          if (m && !secretHitsMap.has(`${rule.id}:${e.name}`)) {
            secretHitsMap.set(`${rule.id}:${e.name}`, {
              id: rule.id,
              severity: rule.severity,
              title: rule.title,
              file: e.name,
              preview: maskSecret(m[0])
            });
          }
        }
        CLEARTEXT_URL_RE.lastIndex = 0;
        let urlMatch;
        while ((urlMatch = CLEARTEXT_URL_RE.exec(text)) !== null) {
          const host = String(urlMatch[1] || '').toLowerCase();
          if (host && !IGNORED_HTTP_HOSTS.has(host) && !host.endsWith('.android.com') && !host.endsWith('.w3.org')) {
            httpHosts.add(host);
          }
        }
      }
    }
  }

  const abis = Object.entries(abiBytes).map(([abi, bytes]) => ({ abi, compressedMb: round2(bytes / 1048576) }));
  const secretFindings = [...secretHitsMap.values()];
  const findings = [];

  for (const sf of secretFindings) {
    findings.push({
      id: sf.id,
      severity: sf.severity,
      title: `${sf.title} (${sf.file})`,
      impact: `تم رصد نمط حساس (${sf.preview}) داخل ملفات الحزمة المحلية؛ يجب التحقق من تقييده أو إزالته.`,
      recommendation: 'قيّد مفاتيح API بشهادة توقيع التطبيق واسم الحزمة، ولا تضمّن أي مفاتيح سرية داخل الـ APK.'
    });
  }

  if (!hasApkSigningBlock) {
    findings.push({
      id: 'STATIC-NO-V2-SIGNING',
      severity: 'HIGH',
      title: 'لم يُرصد توقيع APK Signing Block (v2/v3)',
      impact: 'توقيع v1 وحده أضعف ضد تعديلات الحزمة مقارنة بتوقيع v2/v3.',
      recommendation: 'فعّل APK Signature Scheme v2/v3 في إعدادات البناء.'
    });
  }

  if (abis.length >= 3) {
    findings.push({
      id: 'BLOAT-MULTI-ABI',
      severity: 'LOW',
      title: `الحزمة تحتوي على ${abis.length} معماريات أصلية معاً (${abis.map((a) => a.abi).join(', ')})`,
      impact: 'تضخّم حجم التحميل للمستخدم دون داعٍ مقارنة بتوزيع App Bundle (AAB).',
      recommendation: 'انشر عبر Android App Bundle (AAB) لتسليم المعمارية المناسبة لكل جهاز فقط.'
    });
  }

  if (httpHosts.size > 0) {
    const sampleHosts = [...httpHosts].slice(0, 6);
    findings.push({
      id: 'STATIC-CLEARTEXT-HOSTS',
      severity: 'MEDIUM',
      title: `روابط http:// غير مشفرة مرصودة في موارد الحزمة (${httpHosts.size} نطاقات): ${sampleHosts.join('، ')}`,
      impact: 'وجود روابط HTTP صريحة في الأصول/الإعدادات قد يعرض الطلبات للتنصت على الشبكات العامة.',
      recommendation: 'حدّث جميع الروابط الداخلية إلى HTTPS وتحقق من ملف network_security_config.'
    });
  }

  return {
    schema: 'adam.apk-static-audit.v1',
    packageName: metadata.packageName || null,
    apkPath: metadata.apkPath || null,
    totalApkMb: round2(buf.length / 1048576),
    entryCount: entries.length,
    filesScannedForHygiene,
    structure: {
      dexCount,
      dexUncompressedMb: round2(dexBytes / 1048576),
      resCompressedMb: round2(resBytes / 1048576),
      assetsCompressedMb: round2(assetsBytes / 1048576),
      nativeLibCompressedMb: round2(libBytes / 1048576),
      abis,
      largestEntries
    },
    signingScheme: {
      v1JarSignature: hasV1Signature,
      v2OrV3SigningBlock: hasApkSigningBlock
    },
    hasNetworkSecurityConfig,
    cleartextResourceHosts: [...httpHosts].slice(0, 20),
    secretHygieneHits: secretFindings,
    findings
  };
}

export function analyzeApkFile(filePath, metadata = {}) {
  const buf = fs.readFileSync(filePath);
  return analyzeApkBuffer(buf, { ...metadata, apkPath: path.basename(filePath) });
}

function resolveAdb() {
  if (process.env.ADB_PATH && fs.existsSync(process.env.ADB_PATH)) return process.env.ADB_PATH;
  if (process.env.LOCALAPPDATA) {
    const winAdb = path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk', 'platform-tools', 'adb.exe');
    if (fs.existsSync(winAdb)) return winAdb;
  }
  return 'adb';
}

export function analyzeInstalledPackageApk(packageName, options = {}) {
  const adb = options.adbExe || resolveAdb();
  const pmOut = execFileSync(adb, ['shell', `pm path ${packageName}`], {
    encoding: 'utf8',
    timeout: 8000,
    stdio: ['ignore', 'pipe', 'ignore']
  });
  const baseLine = pmOut.split(/\r?\n/).find((l) => l.includes('base.apk')) || pmOut.split(/\r?\n/).find((l) => l.startsWith('package:'));
  if (!baseLine) throw new Error(`APK_PATH_NOT_FOUND_FOR_${packageName}`);
  const remoteApk = baseLine.replace(/^package:/, '').trim();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-apk-'));
  const localApk = path.join(tmpDir, `${packageName}-base.apk`);
  try {
    execFileSync(adb, ['pull', remoteApk, localApk], {
      timeout: 30000,
      stdio: ['ignore', 'ignore', 'ignore']
    });
    return analyzeApkFile(localApk, { packageName });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
