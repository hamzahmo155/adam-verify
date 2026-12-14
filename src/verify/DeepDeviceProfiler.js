/**
 * DeepDeviceProfiler — On-device deep performance, smoothness (FPS/Jank),
 * exact process memory (PSS/RSS/Graphics), Deep-Link/non-prod domain audit,
 * third-party SDK/tracker inventory, and filtered runtime logcat error profiler.
 *
 * Strictly local & read-only. Never touches remote servers.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { assertValidPackageName, shellSingleQuote } from './SafeAdb.js';

const ARABIC_DIGITS = '٠١٢٣٤٥٦٧٨٩';

export function normalizeArabicDigits(text) {
  return String(text ?? '').replace(/[٠-٩]/g, (ch) => String(ARABIC_DIGITS.indexOf(ch)));
}

function round1(n) {
  return Math.round((Number(n) || 0) * 10) / 10;
}

export function parseMeminfo(raw) {
  const txt = normalizeArabicDigits(raw);
  const grabKb = (re) => {
    const m = txt.match(re);
    return m ? Number(m[1].replace(/,/g, '')) : null;
  };
  const totalPssKb = grabKb(/TOTAL\s+PSS:\s*([\d,]+)/i);
  const totalRssKb = grabKb(/TOTAL\s+RSS:\s*([\d,]+)/i);
  const swapPssKb = grabKb(/TOTAL\s+SWAP\s+PSS:\s*([\d,]+)/i);
  const javaHeapKb = grabKb(/Java\s+Heap:\s*([\d,]+)/i);
  const nativeHeapKb = grabKb(/Native\s+Heap:\s*([\d,]+)/i);
  const graphicsKb = grabKb(/Graphics:\s*([\d,]+)/i);

  if (totalPssKb === null && totalRssKb === null) return null;
  return {
    totalPssMb: totalPssKb !== null ? round1(totalPssKb / 1024) : null,
    totalRssMb: totalRssKb !== null ? round1(totalRssKb / 1024) : null,
    swapPssMb: swapPssKb !== null ? round1(swapPssKb / 1024) : null,
    javaHeapMb: javaHeapKb !== null ? round1(javaHeapKb / 1024) : null,
    nativeHeapMb: nativeHeapKb !== null ? round1(nativeHeapKb / 1024) : null,
    graphicsMb: graphicsKb !== null ? round1(graphicsKb / 1024) : null
  };
}

export function parseGfxinfo(raw) {
  const txt = normalizeArabicDigits(raw);
  const num = (re) => {
    const m = txt.match(re);
    return m ? Number(m[1]) : null;
  };
  const totalFrames = num(/Total frames rendered:\s*(\d+)/i);
  const jankMatch = txt.match(/Janky frames:\s*(\d+)\s*\(([\d.]+)%\)/i);
  const p50Ms = num(/50th percentile:\s*(\d+)ms/i);
  const p90Ms = num(/90th percentile:\s*(\d+)ms/i);
  const p95Ms = num(/95th percentile:\s*(\d+)ms/i);
  const p99Ms = num(/99th percentile:\s*(\d+)ms/i);
  const missedVsync = num(/Number Missed Vsync:\s*(\d+)/i);

  if (totalFrames === null) return null;
  const jankyFrames = jankMatch ? Number(jankMatch[1]) : 0;
  const jankyPercent = jankMatch ? Number(jankMatch[2]) : 0;

  let smoothnessRating = 'EXCELLENT';
  if (jankyPercent >= 10 || (p99Ms !== null && p99Ms >= 120)) smoothnessRating = 'NEEDS_OPTIMIZATION';
  else if (jankyPercent >= 4 || (p95Ms !== null && p95Ms >= 32)) smoothnessRating = 'GOOD_WITH_SPIKES';

  return {
    totalFrames,
    jankyFrames,
    jankyPercent,
    p50Ms,
    p90Ms,
    p95Ms,
    p99Ms,
    missedVsync: missedVsync ?? 0,
    smoothnessRating
  };
}

const KNOWN_SDK_SIGNATURES = [
  { name: 'Firebase (Messaging / Analytics)', pattern: /com\.google\.firebase\./i, category: 'Analytics & Push' },
  { name: 'Google Advertising ID (AD_ID)', pattern: /com\.google\.android\.gms\.permission\.AD_ID/i, category: 'Advertising / Tracking' },
  { name: 'Google Install Referrer', pattern: /BIND_GET_INSTALL_REFERRER_SERVICE/i, category: 'Attribution / Tracking' },
  { name: 'Google Ads / AdMob', pattern: /com\.google\.android\.gms\.ads/i, category: 'Advertising' },
  { name: 'Facebook / Meta SDK', pattern: /com\.facebook\./i, category: 'Social & Tracking' },
  { name: 'AppsFlyer Attribution', pattern: /com\.appsflyer\./i, category: 'Attribution / Tracking' },
  { name: 'Adjust Attribution', pattern: /com\.adjust\.sdk/i, category: 'Attribution / Tracking' },
  { name: 'Amazon IVS Live Streaming', pattern: /com\.amazonaws\.ivs\./i, category: 'Video Streaming' },
  { name: 'Sentry Error Tracking', pattern: /io\.sentry\./i, category: 'Crash Reporting' },
  { name: 'OneSignal Push', pattern: /com\.onesignal\./i, category: 'Push / Engagement' },
  { name: 'Branch Deep Links', pattern: /io\.branch\./i, category: 'Attribution & Deep Links' },
  { name: 'Braze / CleverTap', pattern: /(com\.braze\.|com\.clevertap\.)/i, category: 'CRM / Engagement' },
  { name: 'Huawei HMS Core', pattern: /com\.huawei\.hms\./i, category: 'Device Services' },
  { name: 'Mixpanel / Amplitude', pattern: /(com\.mixpanel\.|com\.amplitude\.)/i, category: 'Product Analytics' }
];

const NON_PROD_DOMAIN_RE = /^(beta|staging|stage|dev|test|qa|uat|sandbox|next|preprod|internal)\./i;

export function parsePackageDeepIntel(raw, packageName = '') {
  const txt = String(raw ?? '');
  const schemes = new Set();
  const authorities = new Set();
  const nonProdDomains = new Set();
  const deepLinkEntries = [];

  const lines = txt.split(/\r?\n/);
  let currentComponent = null;
  let currentSchemes = [];

  for (const line of lines) {
    const compMatch = line.match(new RegExp(`\\s+[0-9a-f]+\\s+(${packageName ? packageName.replace(/\./g, '\\.') : '[\\w.]+'}\\/[\\w.$]+)\\s+filter`, 'i'));
    if (compMatch) {
      currentComponent = compMatch[1];
      currentSchemes = [];
      continue;
    }
    const schemeMatch = line.match(/Scheme:\s*"([^"]+)"/);
    if (schemeMatch) {
      const s = schemeMatch[1];
      schemes.add(s);
      currentSchemes.push(s);
      continue;
    }
    const authMatch = line.match(/Authority:\s*"([^"]+)"/);
    if (authMatch) {
      const host = authMatch[1];
      authorities.add(host);
      if (NON_PROD_DOMAIN_RE.test(host)) nonProdDomains.add(host);
      if (currentComponent) {
        deepLinkEntries.push({
          component: currentComponent,
          schemes: [...new Set(currentSchemes)],
          authority: host,
          isNonProd: NON_PROD_DOMAIN_RE.test(host),
          allowsHttp: currentSchemes.includes('http')
        });
      }
    }
  }

  // Extract queriesPackages=[...]
  const queriesPackages = [];
  const qpMatch = txt.match(/queriesPackages=\[([^\]]+)\]/s);
  if (qpMatch) {
    for (const item of qpMatch[1].split(',')) {
      const cleaned = item.trim();
      if (cleaned) queriesPackages.push(cleaned);
    }
  }

  // Detect embedded SDKs & trackers
  const embeddedSdks = KNOWN_SDK_SIGNATURES
    .filter((sig) => sig.pattern.test(txt))
    .map((sig) => ({ name: sig.name, category: sig.category }));

  const customSchemes = [...schemes].filter((s) => s !== 'http' && s !== 'https');
  const allowsHttpDeepLinks = schemes.has('http');

  // High-signal executive findings (zero generic noise!)
  const deepFindings = [];
  if (nonProdDomains.size > 0) {
    deepFindings.push({
      id: 'DEEP-NONPROD-DOMAIN-EXPOSED',
      severity: 'HIGH',
      title: `نطاقات تجريبية/داخلية (Beta/Staging) مكشوفة داخل نسخة الإنتاج: ${[...nonProdDomains].join('، ')}`,
      impact: 'تعرّض بنية بيئات الاختبار الداخلية للاستكشاف وتسمح بروابط غير إنتاجية داخل التطبيق المنشور للعملاء.',
      recommendation: 'أزل نطاقات beta/next/staging من ملف AndroidManifest في نسخة Release عبر buildTypes أو manifestPlaceholders.'
    });
  }
  if (allowsHttpDeepLinks) {
    deepFindings.push({
      id: 'DEEP-HTTP-CLEARTEXT-DEEPLINK',
      severity: 'HIGH',
      title: 'روابط عميقة (Deep Links) مسجّلة ببروتوكول http:// غير المشفر',
      impact: 'تُضعف حماية التحقق التلقائي للروابط (App Links) وتزيد قابلية اعتراض الروابط أو انتحالها.',
      recommendation: 'استبدل http بـ https فقط مع تفعيل android:autoVerify="true" وملف assetlinks.json.'
    });
  }
  if (customSchemes.length > 0) {
    deepFindings.push({
      id: 'DEEP-CUSTOM-URI-SCHEME',
      severity: 'MEDIUM',
      title: `وجود مخطط روابط مخصّص (${customSchemes.map((s) => `${s}://`).join('، ')}) قابل للاستدعاء من أي تطبيق`,
      impact: 'المخططات المخصصة لا تخضع لتحقق ملكية النطاق ويمكن لأي تطبيق آخر تمرير معاملات Intent غير موثوقة عبرها.',
      recommendation: 'تحقق بصرامة من جميع معاملات Intent الواردة عبر المخطط المخصص، وانتقل تدريجياً إلى Verified HTTPS App Links.'
    });
  }
  if (embeddedSdks.some((s) => s.name.includes('AD_ID'))) {
    deepFindings.push({
      id: 'PDPL-AD-ID-TRACKING',
      severity: 'INFO',
      title: 'التطبيق يستخدم معرّف الإعلانات (Google AD_ID) وواجهات تتبع التثبيت',
      impact: 'يتطلب الإفصاح الواضح في سياسة الخصوصية وموافقة المستخدم وفق نظام حماية البيانات الشخصية السعودي (PDPL).',
      recommendation: 'تأكد من مطابقة سياسة الخصوصية وإفصاح Data Safety في Google Play مع جميع حزم التتبع المضمنة.'
    });
  }

  return {
    schemes: [...schemes],
    customSchemes,
    authorities: [...authorities],
    nonProdDomains: [...nonProdDomains],
    allowsHttpDeepLinks,
    deepLinkCount: deepLinkEntries.length,
    queriesPackages,
    embeddedSdks,
    findings: deepFindings
  };
}

export function parseAppLogcat(raw, packageName = '') {
  const lines = String(raw ?? '').split(/\r?\n/);
  let fatalExceptions = 0;
  let anrSignals = 0;
  const errorSamples = new Set();

  for (const line of lines) {
    if (packageName && !line.includes(packageName) && !line.includes('FATAL EXCEPTION') && !line.includes('ANR in')) {
      continue;
    }
    if (line.includes('FATAL EXCEPTION')) fatalExceptions++;
    if (line.includes('ANR in')) anrSignals++;
    if (/\sE\s/.test(line) || line.includes('Exception') || line.includes('StrictMode')) {
      const cleaned = line.trim().slice(0, 160);
      if (cleaned && errorSamples.size < 8) errorSamples.add(cleaned);
    }
  }

  return {
    fatalExceptions,
    anrSignals,
    errorSampleCount: errorSamples.size,
    errorSamples: [...errorSamples]
  };
}

function resolveAdbExecutable() {
  if (process.env.ADB_PATH && fs.existsSync(process.env.ADB_PATH)) return process.env.ADB_PATH;
  if (process.env.LOCALAPPDATA) {
    const winAdb = path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk', 'platform-tools', 'adb.exe');
    if (fs.existsSync(winAdb)) return winAdb;
  }
  return 'adb';
}

function runAdbShell(adbExe, shellCmd, timeoutMs = 8000) {
  try {
    return execFileSync(adbExe, ['shell', shellCmd], {
      encoding: 'utf8',
      timeout: timeoutMs,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch {
    return null;
  }
}

export function resetGfxProfiler(packageName) {
  if (!packageName) return false;
  const safePkg = assertValidPackageName(packageName);
  const adb = resolveAdbExecutable();
  return runAdbShell(adb, `dumpsys gfxinfo ${shellSingleQuote(safePkg)} reset`, 5000) !== null;
}

export function collectDeepDeviceProfile(packageName, options = {}) {
  if (!packageName) return null;
  const safePkg = assertValidPackageName(packageName);
  const adb = options.adbExe || resolveAdbExecutable();
  const runCmd = options.runShell || ((cmd) => runAdbShell(adb, cmd));

  const qPkg = shellSingleQuote(safePkg);
  const memRaw = runCmd(`dumpsys meminfo ${qPkg}`);
  const gfxRaw = runCmd(`dumpsys gfxinfo ${qPkg}`);
  const pkgRaw = runCmd(`dumpsys package ${qPkg}`);
  const logRaw = runCmd(`logcat -d -t 250`);

  const memory = memRaw ? parseMeminfo(memRaw) : null;
  const graphics = gfxRaw ? parseGfxinfo(gfxRaw) : null;
  const packageIntel = pkgRaw ? parsePackageDeepIntel(pkgRaw, safePkg) : null;
  const runtimeLogs = logRaw ? parseAppLogcat(logRaw, safePkg) : null;

  if (!memory && !graphics && !packageIntel) return null;

  return {
    schema: 'adam.deep-profile.v1',
    packageName: safePkg,
    collectedAt: new Date().toISOString(),
    memory,
    graphics,
    packageIntel,
    runtimeLogs
  };
}
