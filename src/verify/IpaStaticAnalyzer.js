/**
 * IpaStaticAnalyzer — Zero-dependency local iOS `.ipa` static security & privacy auditor.
 *
 * Works cross-platform (Windows / Linux / macOS — NO Mac required!) by parsing the
 * `.ipa` ZIP archive directly:
 * - Locates `Payload/*.app/Info.plist` (XML or binary plist key scan), `embedded.mobileprovision`, and `Frameworks/`
 * - Audits iOS App Transport Security (`NSAllowsArbitraryLoads`), Privacy Usage Descriptions,
 *   URL Schemes (`CFBundleURLSchemes`), and `get-task-allow` debug entitlement in provisioning profile.
 */

import fs from 'node:fs';
import path from 'node:path';
import { listZipEntries, extractZipEntryBuffer } from './ApkStaticAnalyzer.js';

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

const IOS_PRIVACY_KEYS = [
  'NSCameraUsageDescription',
  'NSMicrophoneUsageDescription',
  'NSLocationWhenInUseUsageDescription',
  'NSLocationAlwaysAndWhenInUseUsageDescription',
  'NSContactsUsageDescription',
  'NSPhotoLibraryUsageDescription',
  'NSFaceIDUsageDescription',
  'NSUserTrackingUsageDescription'
];

export function analyzeIpaBuffer(buf, metadata = {}) {
  const entries = listZipEntries(buf);
  const frameworks = new Set();
  let appBundleDir = null;
  let infoPlistEntry = null;
  let provisionEntry = null;

  for (const e of entries) {
    const appMatch = e.name.match(/^(Payload\/[^/]+\.app)\//);
    if (appMatch && !appBundleDir) appBundleDir = appMatch[1];
    if (appBundleDir && e.name === `${appBundleDir}/Info.plist`) infoPlistEntry = e;
    if (appBundleDir && e.name === `${appBundleDir}/embedded.mobileprovision`) provisionEntry = e;
    const fwMatch = e.name.match(/Frameworks\/([^/]+\.framework)\//);
    if (fwMatch) frameworks.add(fwMatch[1]);
  }

  let atsAllowsArbitraryLoads = false;
  let atsAllowsLocalNetworking = false;
  let bundleId = null;
  let bundleVersion = null;
  const privacyPermissions = [];
  let debugGetTaskAllow = false;

  if (infoPlistEntry) {
    const pBuf = extractZipEntryBuffer(buf, infoPlistEntry, 2 * 1024 * 1024);
    if (pBuf) {
      const txt = pBuf.toString('utf8');
      const isXml = txt.trimStart().startsWith('<?xml') || txt.includes('<plist');
      if (isXml) {
        atsAllowsArbitraryLoads = /<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/i.test(txt);
        atsAllowsLocalNetworking = /<key>NSAllowsLocalNetworking<\/key>\s*<true\s*\/>/i.test(txt);
        const bid = txt.match(/<key>CFBundleIdentifier<\/key>\s*<string>([^<]+)<\/string>/i);
        const ver = txt.match(/<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/i);
        if (bid) bundleId = bid[1];
        if (ver) bundleVersion = ver[1];
      } else {
        // Binary plist (bplist00): detect key strings cleanly
        atsAllowsArbitraryLoads = pBuf.includes(Buffer.from('NSAllowsArbitraryLoads', 'ascii'));
        atsAllowsLocalNetworking = pBuf.includes(Buffer.from('NSAllowsLocalNetworking', 'ascii'));
      }
      for (const pk of IOS_PRIVACY_KEYS) {
        if (pBuf.includes(Buffer.from(pk, 'ascii'))) privacyPermissions.push(pk);
      }
    }
  }

  if (provisionEntry) {
    const provBuf = extractZipEntryBuffer(buf, provisionEntry, 2 * 1024 * 1024);
    if (provBuf) {
      const provTxt = provBuf.toString('latin1');
      debugGetTaskAllow = /<key>get-task-allow<\/key>\s*<true\s*\/>/i.test(provTxt);
    }
  }

  let score = 100;
  const findings = [];
  if (debugGetTaskAllow) {
    score -= 35;
    findings.push({
      id: 'IOS-MASVS-DEBUG-ENTITLEMENT',
      severity: 'CRITICAL',
      title: 'ملف التوقيع يحتوي على get-task-allow=true (وضع تصحيح Debug)',
      impact: 'يسمح بربط المصحّح (Debugger) وقراءة ذاكرة تطبيق iOS.',
      recommendation: 'وقّع نسخة الإنتاج بـ App Store / Distribution Provisioning Profile.'
    });
  }
  if (atsAllowsArbitraryLoads) {
    score -= 25;
    findings.push({
      id: 'IOS-MASVS-ATS-ARBITRARY-LOADS',
      severity: 'HIGH',
      title: 'تعطيل حماية النقل الآمن ATS (NSAllowsArbitraryLoads=true)',
      impact: 'يسمح لاتصالات التطبيق بالمرور عبر HTTP غير المشفر.',
      recommendation: 'أزل NSAllowsArbitraryLoads وفرض HTTPS (TLS 1.2+) وفق متطلبات Apple ATS.'
    });
  }
  if (privacyPermissions.includes('NSUserTrackingUsageDescription')) {
    score -= 5;
    findings.push({
      id: 'IOS-PDPL-ATT-TRACKING',
      severity: 'INFO',
      title: 'التطبيق يطلب إذن تتبع المستخدمين عبر التطبيقات (App Tracking Transparency)',
      impact: 'يتطلب الإفصاح الواضح وموافقة المستخدم وفق Apple ATT ونظام PDPL.',
      recommendation: 'تأكد من تطابق وصف التتبع مع سياسة الخصوصية.'
    });
  }
  if (score < 0) score = 0;

  return {
    schema: 'adam.ipa-static-audit.v1',
    ipaPath: metadata.ipaPath || null,
    appBundleDir,
    bundleId,
    bundleVersion,
    totalIpaMb: round2(buf.length / 1048576),
    entryCount: entries.length,
    frameworks: [...frameworks].sort(),
    flags: {
      debugGetTaskAllow,
      atsAllowsArbitraryLoads,
      atsAllowsLocalNetworking
    },
    privacyPermissions,
    score,
    grade: score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'D',
    findings
  };
}

export function analyzeIpaFile(filePath) {
  return analyzeIpaBuffer(fs.readFileSync(filePath), { ipaPath: path.basename(filePath) });
}
