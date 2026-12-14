/**
 * ApkStaticAnalyzer — Zero-dependency local Android APK defensive static analyzer (v2).
 *
 * Parses BOTH the APK ZIP Central Directory AND real Android DEX string pools
 * (`classes*.dex` via header + ULEB128 string_ids) using pure Node.js built-ins:
 * - APK size & bloat breakdown (DEX count/MB, native ABIs, resources, assets, largest entries)
 * - Signing scheme check (v1 JAR + v2/v3 APK Sig Block 42) & network_security_config presence
 * - Real DEX String-Pool Scan for:
 *   • Bundled secret patterns (strictly masked as ***REDACTED***)
 *   • Hardcoded cleartext http:// URLs compiled into Java/Kotlin code
 *   • OWASP MASVS security anti-patterns (AES/ECB, AllowAllHostnameVerifier,
 *     WebView universal file access, addJavascriptInterface, dynamic DexClassLoader)
 *   • Offline third-party SDK/tracker inventory from DEX class descriptors (zero ADB needed)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { decodeBinaryAxml, auditNetworkSecurityConfig, readArscGlobalStrings, isBinaryAxml } from './BinaryAxmlDecoder.js';
import { auditManifest } from './ManifestAuditor.js';
import { analyzeDexBytecode, isIgnoredCleartextHost } from './DexBytecodeAnalyzer.js';
import { assertValidPackageName, assertSafeDevicePath, shellSingleQuote } from './SafeAdb.js';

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

    entries.push({ name, method, compressedSize, uncompressedSize, localHeaderOffset });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

export function extractZipEntryBuffer(buf, entry, maxBytes = 16 * 1024 * 1024) {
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

/**
 * Decodes Android DEX `string_ids` pool (magic `dex\n03x\0`) cleanly in pure JS.
 * Returns up to `maxStrings` real UTF-8/MUTF-8 strings from the DEX file.
 */
export function extractDexStrings(dexBuf, maxStrings = 65000) {
  if (!Buffer.isBuffer(dexBuf) || dexBuf.length < 112) return [];
  if (dexBuf.subarray(0, 4).toString('ascii') !== 'dex\n') return [];

  const stringIdsSize = dexBuf.readUInt32LE(56);
  const stringIdsOff = dexBuf.readUInt32LE(60);
  if (stringIdsSize === 0 || stringIdsOff + stringIdsSize * 4 > dexBuf.length) return [];

  const limit = Math.min(stringIdsSize, maxStrings);
  const out = [];
  for (let i = 0; i < limit; i++) {
    const strDataOff = dexBuf.readUInt32LE(stringIdsOff + i * 4);
    if (strDataOff >= dexBuf.length) continue;

    // Skip ULEB128 utf16_size (1..5 bytes)
    let p = strDataOff;
    for (let k = 0; k < 5 && p < dexBuf.length; k++) {
      const b = dexBuf[p++];
      if ((b & 0x80) === 0) break;
    }
    // Find null terminator (capped at 512 bytes per string for speed & safety)
    let end = p;
    const cap = Math.min(dexBuf.length, p + 512);
    while (end < cap && dexBuf[end] !== 0) end++;
    if (end > p) {
      out.push(dexBuf.subarray(p, end).toString('utf8'));
    }
  }
  return out;
}

const SECRET_RULES = [
  { id: 'STATIC-PRIVATE-KEY', severity: 'CRITICAL', title: 'مفتاح خاص مضمّن داخل الحزمة (Private Key)', regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----[^-]{32,4096}-----END (?:RSA |EC |DSA )?PRIVATE KEY-----/ },
  { id: 'STATIC-AWS-KEY', severity: 'CRITICAL', title: 'مفتاح AWS Access Key محتمل داخل الحزمة', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'STATIC-STRIPE-SECRET', severity: 'CRITICAL', title: 'مفتاح Stripe سري إنتاجي (sk_live_)', regex: /\bsk_live_[0-9A-Za-z]{16,}\b/ },
  { id: 'STATIC-GOOGLE-API-KEY', severity: 'MEDIUM', title: 'مفتاح Google API (AIza...) مضمّن في الحزمة', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'STATIC-FIREBASE-DB', severity: 'LOW', title: 'رابط قاعدة بيانات Firebase Realtime مضمّن', regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com\b/i },
  { id: 'STATIC-CREDENTIALED-URL', severity: 'HIGH', title: 'رابط يحوي بيانات دخول مضمّنة (scheme://user:password@host)', regex: /\b[a-z][a-z0-9+.-]{1,12}:\/\/[^\s:\/@]{1,64}:[^\s@\/]{1,64}@[a-z0-9.-]+/i }
];

const DEX_ANTIPATTERN_RULES = [
  {
    id: 'MASVS-CRYPTO-ECB',
    severity: 'HIGH',
    title: 'استخدام نمط التشفير الضعيف AES/ECB أو DES/ECB داخل الكود',
    impact: 'نمط ECB يكشف الأنماط المتكررة في البيانات المشفرة ولا يحقق سرية دلالية.',
    recommendation: 'استبدل AES/ECB بـ AES/GCM/NoPadding مع مفتاح في Android Keystore.',
    match: (s) => /^(AES|DES|DESede)\/ECB(\/|$)/i.test(s)
  },
  {
    id: 'MASVS-NETWORK-TLS-BYPASS',
    severity: 'HIGH',
    title: 'رصد مؤشر تجاوز التحقق من شهادات SSL/TLS داخل الحزمة (AllowAllHostnameVerifier / TrustAll)',
    impact: 'تعطيل التحقق من شهادة الخادم يفتح التطبيق لهجمات انتحال الخادم (MITM).',
    recommendation: 'أزل أي HostnameVerifier أو TrustManager مخصّص يقبل جميع الشهادات واستخدم التحقق الافتراضي لـ TLS.',
    match: (s) => s === 'ALLOW_ALL_HOSTNAME_VERIFIER' || s.includes('AllowAllHostnameVerifier') || /TrustAll(Certs|X509)/i.test(s)
  },
  {
    id: 'MASVS-CODE-WEBVIEW-JS-BRIDGE',
    severity: 'INFO',
    title: 'التطبيق يضمّن واجهة WebView JavaScript Bridge (addJavascriptInterface)',
    impact: 'معلومة مرجعية: تتطلب مراجعة يدوية للتأكد أن صفحات HTTPS الموثوقة فقط تُحمّل داخل WebView.',
    recommendation: 'تحقق من تقييد الدوال المعلّمة بـ @JavascriptInterface وحصر التحميل على نطاقات موثوقة.',
    match: (s) => s === 'addJavascriptInterface'
  },
  {
    id: 'MASVS-CODE-DYNAMIC-DEX',
    severity: 'LOW',
    title: 'رصد تحميل كود ديناميكي (DexClassLoader)',
    impact: 'تحميل ملفات DEX خارجية يزيد سطح المخاطر إن لم يتم التحقق من سلامة مصدرها وتوقيعها.',
    recommendation: 'تحقق من أن أي تحميل ديناميكي محصور في مكتبات رسمية موقّعة أو أزله إن لم يكن ضرورياً.',
    match: (s) => s === 'Ldalvik/system/DexClassLoader;'
  }
];

const DEX_SDK_SIGNATURES = [
  { name: 'Firebase (Messaging / Analytics)', category: 'Analytics & Push', prefix: 'Lcom/google/firebase/' },
  { name: 'Facebook / Meta SDK', category: 'Social & Tracking', prefix: 'Lcom/facebook/' },
  { name: 'AppsFlyer Attribution', category: 'Attribution / Tracking', prefix: 'Lcom/appsflyer/' },
  { name: 'Adjust Attribution', category: 'Attribution / Tracking', prefix: 'Lcom/adjust/sdk/' },
  { name: 'Sentry Crash Tracking', category: 'Crash Reporting', prefix: 'Lio/sentry/' },
  { name: 'Huawei HMS Core', category: 'Device Services', prefix: 'Lcom/huawei/hms/' },
  { name: 'Amazon IVS Streaming', category: 'Video Streaming', prefix: 'Lcom/amazonaws/ivs/' },
  { name: 'Google Ads / AdMob', category: 'Advertising', prefix: 'Lcom/google/android/gms/ads/' },
  { name: 'Flutter Engine', category: 'UI Framework', prefix: 'Lio/flutter/' },
  { name: 'React Native', category: 'UI Framework', prefix: 'Lcom/facebook/react/' },
  { name: 'Jetpack Compose', category: 'UI Framework', prefix: 'Landroidx/compose/' },
  { name: 'OkHttp / Retrofit', category: 'Networking', prefix: 'Lokhttp3/' }
];

const CLEARTEXT_URL_RE = /^http:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:\/|$|:)/i;
const TEXT_CLEARTEXT_URL_RE = /\bhttp:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:\/[^\s"'<>\\)]*)?/gi;
const IGNORED_HTTP_HOSTS = new Set([
  'schemas.android.com',
  'schemas.openxmlformats.org',
  'schemas.microsoft.com',
  'www.w3.org',
  'xml.org',
  'ns.adobe.com',
  'purl.org',
  'example.com',
  'example.org',
  'localhost',
  '127.0.0.1',
  'apache.org',
  'www.apache.org',
  'opensource.org',
  'creativecommons.org',
  'xmlpull.org',
  'java.sun.com',
  'jcp.org'
]);

const TEXT_SCAN_EXT_RE = /\.(json|properties|xml|txt|js|html|css|cfg|conf|env|yml|yaml|pem|key)$/i;

const BYTECODE_FINDING_META = {
  WEBVIEW_FILE_ACCESS: {
    id: 'MASVS-CODE-WEBVIEW-FILE-ACCESS',
    severity: 'HIGH',
    title: 'تفعيل وصول WebView إلى ملفات الجهاز (setAllowFileAccess* = true)',
    impact: 'يسمح لكود JavaScript داخل WebView بقراءة ملفات تطبيق خاصة عند فتح روابط غير موثوقة.',
    recommendation: 'اضبط setAllowFileAccessFromFileURLs(false) وsetAllowUniversalAccessFromFileURLs(false) وقيّد الوصول بالملفات المحلية.'
  },
  WEBVIEW_TAINTED_URL: {
    id: 'MASVS-CODE-WEBVIEW-TAINTED-URL',
    severity: 'HIGH',
    title: 'تمرير رابط غير موثوق من Intent/Uri مباشرة إلى WebView.loadUrl',
    impact: 'يتيح لتطبيقات أو روابط خارجية تحميل صفحات عشوائية داخل سياق WebView الخاص بالتطبيق.',
    recommendation: 'تحقق من مخطط الرابط (https فقط) واسم النطاق ضمن قائمة سماح صارمة قبل استدعاء loadUrl().'
  },
  PATH_TRAVERSAL: {
    id: 'MASVS-STORAGE-PATH-TRAVERSAL',
    severity: 'HIGH',
    title: 'احتمال اجتياز مسار ملفات (Path Traversal: تدفق Intent/Uri غير موثوق إلى File)',
    impact: 'قد يمكّن مدخلاً خارجياً مثل `../` من قراءة أو الكتابة فوق ملفات خاصة بالتطبيق.',
    recommendation: 'استخدم getCanonicalPath() وتحقق من بقاء المسار داخل المجلد المصرّح به قبل فتح الملف.'
  },
  WEBVIEW_JS_BRIDGE: {
    id: 'MASVS-CODE-WEBVIEW-JS-BRIDGE',
    severity: 'LOW',
    title: 'تضمين واجهة WebView JavaScript Bridge في كود التطبيق (addJavascriptInterface)',
    impact: 'تعريض دوال Java/Kotlin لصفحات WebView يوسّع سطح الهجوم عند تحميل محتوى خارجي.',
    recommendation: 'حصر addJavascriptInterface على صفحات HTTPS موثوقة وتقييد الدوال المعلّمة بـ @JavascriptInterface.'
  },
  TLS_BYPASS_TRUSTMANAGER: {
    id: 'MASVS-NETWORK-TLS-BYPASS',
    severity: 'HIGH',
    title: 'تجاوز التحقق من شهادات TLS في X509TrustManager (checkServerTrusted فارغة)',
    impact: 'قبول جميع الشهادات يفتح الاتصال لاعتراض حركة الشبكة (MITM).',
    recommendation: 'أزل TrustManager المخصّص واستخدم التحقق الافتراضي للشهادات في أندرويد.'
  },
  TLS_BYPASS_HOSTNAME: {
    id: 'MASVS-NETWORK-TLS-BYPASS',
    severity: 'HIGH',
    title: 'تجاوز التحقق من اسم المضيف في HostnameVerifier (ترجع true دائماً)',
    impact: 'تعطيل مطابقة اسم المضيف يسمح بقبول شهادة لأي نطاق آخر.',
    recommendation: 'أزل HostnameVerifier المخصّص واعتمد التحقق القياسي.'
  },
  TLS_BYPASS_SSL_ERROR: {
    id: 'MASVS-NETWORK-TLS-BYPASS',
    severity: 'HIGH',
    title: 'تجاوز أخطاء SSL داخل WebView (onReceivedSslError يستدعي handler.proceed)',
    impact: 'متابعة تحميل الصفحة رغم فشل شهادة TLS يعرّض المستخدم لهجمات MITM.',
    recommendation: 'استدعِ handler.cancel() عند أخطاء SSL ولا تستدعِ handler.proceed() في الإنتاج.'
  },
  ECB_CRYPTO: {
    id: 'MASVS-CRYPTO-ECB',
    severity: 'HIGH',
    title: 'استخدام نمط تشفير ضعيف (AES/ECB أو DES) في كود التطبيق',
    impact: 'نمط ECB يكشف الأنماط المتكررة في البيانات المشفرة ولا يحقق سرية دلالية.',
    recommendation: 'استبدله بـ AES/GCM/NoPadding مع مفتاح مخزّن في Android Keystore.'
  },
  HARDCODED_CRYPTO_KEY: {
    id: 'MASVS-CRYPTO-HARDCODED-KEY',
    severity: 'HIGH',
    title: 'مفتاح تشفير ثابت مضمّن في كود التطبيق (SecretKeySpec من قيمة ثابتة)',
    impact: 'يمكن استخراج المفتاح من الـ APK وفك تشفير كل البيانات المحمية به.',
    recommendation: 'ولّد مفاتيح عشوائية لكل جهاز واحفظها داخل Android Keystore.'
  },
  DYNAMIC_CODE_LOADING: {
    id: 'MASVS-CODE-DYNAMIC-DEX',
    severity: 'LOW',
    title: 'تحميل كود ديناميكي في كود التطبيق (DexClassLoader / PathClassLoader)',
    impact: 'تحميل ملفات DEX خارجية يرفع مخاطر تنفيذ كود غير موثوق إن لم يُتحقق من توقيعها.',
    recommendation: 'أزل التحميل الديناميكي أو تحقق من توقيع ومسار الملف داخل التخزين الخاص المحمي.'
  },
  COMMAND_EXEC: {
    id: 'MASVS-CODE-COMMAND-EXEC',
    severity: 'MEDIUM',
    title: 'تنفيذ أمر نظام ديناميكي (Runtime.exec بوسيط غير ثابت)',
    impact: 'تمرير مدخلات غير ثابتة إلى Runtime.exec قد يؤدي إلى حقن أوامر نظام.',
    recommendation: 'تجنّب Runtime.exec أو استخدم مصفوفة وسائط ثابتة مع تحقق صارم من المدخلات.'
  },
  SQL_INJECTION: {
    id: 'MASVS-CODE-SQL-INJECTION',
    severity: 'MEDIUM',
    title: 'استعلام SQL مبني بدمج سلاسل ديناميكية (rawQuery / execSQL)',
    impact: 'دمج المدخلات مباشرة في نصوص SQL قد يتيح حقن SQL.',
    recommendation: 'استخدم المعاملات المرتبطة (selectionArgs / ?) بدلاً من دمج السلاسل.'
  },
  DESERIALIZATION_HOOK: {
    id: 'MASVS-CODE-DESERIALIZATION',
    severity: 'MEDIUM',
    title: 'إلغاء تسلسل مخصّص (ObjectInputStream / readObject) في كود التطبيق',
    impact: 'إلغاء تسلسل كائنات Java من مصادر غير موثوقة قد يؤدي لتنفيذ عمليات خطرة.',
    recommendation: 'استبدل Java Serialization بصيغ بيانات آمنة مثل JSON أو Protobuf.'
  },
  DESERIALIZATION_CALL: {
    id: 'MASVS-CODE-DESERIALIZATION',
    severity: 'MEDIUM',
    title: 'استدعاء ObjectInputStream.readObject في كود التطبيق',
    impact: 'إلغاء تسلسل كائنات Java من مصادر غير موثوقة قد يؤدي لتنفيذ عمليات خطرة.',
    recommendation: 'تجنّب ObjectInputStream على بيانات خارجية واستخدم محلّلاً مقيداً.'
  },
  SENSITIVE_LOG: {
    id: 'MASVS-STORAGE-SENSITIVE-LOG',
    severity: 'LOW',
    title: 'تسجيل بيانات يُشتبه بحساسيتها عبر android.util.Log في كود التطبيق',
    impact: 'كتابة كلمات المرور أو المفاتيح في logcat يعرضها للتسرب في بيئات التطوير والتشخيص.',
    recommendation: 'أزل استدعاءات Log الحساسة في نسخ الإنتاج عبر ProGuard/R8.'
  }
};

function shortClassName(desc) {
  return String(desc || '').replace(/^L/, '').replace(/;$/, '').replace(/\//g, '.');
}

export function analyzeApkBuffer(buf, metadata = {}) {
  const entries = listZipEntries(buf);

  let dexCount = 0;
  let dexBytes = 0;
  let dexFilesScanned = 0;
  let totalDexStringsScanned = 0;
  let totalBcClasses = 0;
  let totalBcAppClasses = 0;
  let totalBcLibClasses = 0;
  let totalBcMethods = 0;
  let totalBcInsns = 0;
  let libraryFindingsSuppressed = 0;
  const appBytecodeFindings = [];
  let assetsBytes = 0;
  let resBytes = 0;
  let libBytes = 0;
  const abiBytes = {};
  let hasV1Signature = false;
  let hasNetworkSecurityConfig = false;
  let networkSecurityConfigAudit = null;
  let manifestAudit = null;
  const hasApkSigningBlock = buf.includes(Buffer.from('APK Sig Block 42', 'ascii'));

  // Decode AndroidManifest.xml first so appPackage is known before scanning DEX bytecode
  const manifestEntry = entries.find((e) => e.name === 'AndroidManifest.xml');
  if (manifestEntry) {
    const manBuf = extractZipEntryBuffer(buf, manifestEntry, 2 * 1024 * 1024);
    if (manBuf) {
      const decodedManifest = decodeBinaryAxml(manBuf);
      if (decodedManifest.ok) manifestAudit = auditManifest(decodedManifest);
    }
  }
  const effectivePackage = metadata.packageName || manifestAudit?.packageName || '';

  const largestEntries = [...entries]
    .sort((a, b) => b.compressedSize - a.compressedSize)
    .slice(0, 8)
    .map((e) => ({ name: e.name, compressedMb: round2(e.compressedSize / 1048576), uncompressedMb: round2(e.uncompressedSize / 1048576) }));

  const secretHitsMap = new Map();
  const antiPatternHitsMap = new Map();
  const bytecodeFindingsMap = new Map();
  const detectedSdksMap = new Map();
  const httpHosts = new Set();
  let filesScannedForHygiene = 0;

  for (const e of entries) {
    if (/^classes\d*\.dex$/i.test(e.name)) {
      dexCount++;
      dexBytes += e.uncompressedSize;
      // Extract and inspect real DEX string pool + Dalvik bytecode (up to first 12 DEX files / 16MB each)
      if (dexFilesScanned < 12 && e.uncompressedSize <= 16 * 1024 * 1024) {
        const dexBuf = extractZipEntryBuffer(buf, e, 16 * 1024 * 1024);
        if (dexBuf) {
          const bc = analyzeDexBytecode(dexBuf, { appPackage: effectivePackage });
          const hasBytecodeClasses = bc.ok && bc.stats.classes > 0;
          if (hasBytecodeClasses) {
            totalBcClasses += bc.stats.classes;
            totalBcAppClasses += bc.stats.appClasses;
            totalBcLibClasses += bc.stats.libraryClasses;
            totalBcMethods += bc.stats.methodsAnalyzed;
            totalBcInsns += bc.stats.instructions;
            for (const h of bc.appCleartextHosts) httpHosts.add(h);
            for (const f of bc.findings) {
              if (f.origin === 'library') {
                libraryFindingsSuppressed++;
                continue;
              }
              const meta = BYTECODE_FINDING_META[f.rule];
              if (!meta) continue;
              const loc = `${shortClassName(f.cls)}->${f.method}`;
              appBytecodeFindings.push({ id: meta.id, rule: f.rule, severity: f.severity || meta.severity, location: loc, detail: f.detail, source: e.name });
              const existing = bytecodeFindingsMap.get(meta.id);
              if (!existing) {
                bytecodeFindingsMap.set(meta.id, {
                  id: meta.id,
                  severity: f.severity || meta.severity,
                  title: `${meta.title} (${loc})`,
                  impact: `${meta.impact} [${f.detail}]`,
                  recommendation: meta.recommendation,
                  source: e.name,
                  locations: [loc]
                });
              } else {
                const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
                if ((rank[f.severity || meta.severity] || 0) > (rank[existing.severity] || 0)) {
                  existing.severity = f.severity || meta.severity;
                }
                if (existing.locations.length < 5 && !existing.locations.includes(loc)) existing.locations.push(loc);
              }
            }
          }

          const strings = extractDexStrings(dexBuf, 60000);
          if (strings.length > 0) {
            dexFilesScanned++;
            totalDexStringsScanned += strings.length;
            for (const s of strings) {
              // 1) SDK / Framework detection from class descriptors
              if (s.startsWith('L')) {
                for (const sdk of DEX_SDK_SIGNATURES) {
                  if (!detectedSdksMap.has(sdk.name) && s.startsWith(sdk.prefix)) {
                    detectedSdksMap.set(sdk.name, { name: sdk.name, category: sdk.category });
                  }
                }
              }
              // 2) String-pool fallback ONLY for minimal synthetic DEX buffers with no class_defs
              if (!hasBytecodeClasses) {
                for (const ap of DEX_ANTIPATTERN_RULES) {
                  if (!antiPatternHitsMap.has(ap.id) && ap.match(s)) {
                    antiPatternHitsMap.set(ap.id, { ...ap, source: e.name });
                  }
                }
                if (s.startsWith('http://') && s.length <= 200) {
                  const um = CLEARTEXT_URL_RE.exec(s);
                  if (um) {
                    const host = um[1].toLowerCase();
                    if (!IGNORED_HTTP_HOSTS.has(host) && !host.endsWith('.android.com') && !host.endsWith('.w3.org') && !host.endsWith('.apache.org')) {
                      httpHosts.add(host);
                    }
                  }
                }
              }
              // 3) Hardcoded secret literals
              if (s.length >= 16 && s.length <= 256) {
                for (const rule of SECRET_RULES) {
                  const m = rule.regex.exec(s);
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
              }
            }
          }
        }
      }
    } else if (e.name === 'AndroidManifest.xml') {
      // Already decoded before the DEX loop
    } else if (e.name === 'resources.arsc') {
      const arscBuf = extractZipEntryBuffer(buf, e, 16 * 1024 * 1024);
      if (arscBuf) {
        for (const s of readArscGlobalStrings(arscBuf)) {
          if (s.length < 16 || s.length > 256) continue;
          for (const rule of SECRET_RULES) {
            const m = rule.regex.exec(s);
            if (m && !secretHitsMap.has(`${rule.id}:${e.name}`)) {
              secretHitsMap.set(`${rule.id}:${e.name}`, { id: rule.id, severity: rule.severity, title: rule.title, file: e.name, preview: maskSecret(m[0]) });
            }
          }
        }
      }
    } else if (e.name.startsWith('assets/')) {
      assetsBytes += e.compressedSize;
    } else if (e.name.startsWith('res/')) {
      resBytes += e.compressedSize;
      if (/network_security/i.test(e.name)) {
        hasNetworkSecurityConfig = true;
        const nscBuf = extractZipEntryBuffer(buf, e, 256 * 1024);
        if (nscBuf) {
          const decoded = decodeBinaryAxml(nscBuf);
          if (decoded.ok) {
            networkSecurityConfigAudit = {
              file: e.name,
              format: decoded.format,
              ...auditNetworkSecurityConfig(decoded)
            };
          }
        }
      }
    } else if (e.name.startsWith('lib/')) {
      libBytes += e.compressedSize;
      const parts = e.name.split('/');
      if (parts.length >= 2) abiBytes[parts[1]] = (abiBytes[parts[1]] || 0) + e.compressedSize;
    } else if (/^META-INF\/.+\.(RSA|DSA|EC)$/i.test(e.name)) {
      hasV1Signature = true;
    }

    const shouldScanText =
      filesScannedForHygiene < 120 &&
      e.uncompressedSize > 0 &&
      e.uncompressedSize <= 512 * 1024 &&
      !e.name.startsWith('META-INF/') &&
      (TEXT_SCAN_EXT_RE.test(e.name) || e.name === 'assets/google-services.json');

    if (shouldScanText) {
      const contentBuf = extractZipEntryBuffer(buf, e, 512 * 1024);
      if (contentBuf && !isBinaryAxml(contentBuf)) {
        filesScannedForHygiene++;
        const text = contentBuf.toString('utf8');
        for (const rule of SECRET_RULES) {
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
        TEXT_CLEARTEXT_URL_RE.lastIndex = 0;
        let urlMatch;
        while ((urlMatch = TEXT_CLEARTEXT_URL_RE.exec(text)) !== null) {
          const host = String(urlMatch[1] || '').toLowerCase();
          if (host && !isIgnoredCleartextHost(host, urlMatch[0])) {
            httpHosts.add(host);
          }
        }
      }
    }
  }

  const abis = Object.entries(abiBytes).map(([abi, bytes]) => ({ abi, compressedMb: round2(bytes / 1048576) }));
  const secretFindings = [...secretHitsMap.values()];
  const bytecodeFindings = [...bytecodeFindingsMap.values()];
  const antiPatternFindings = [...antiPatternHitsMap.values()].map(({ match: _m, ...rest }) => rest);
  const detectedSdks = [...detectedSdksMap.values()];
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

  for (const bf of bytecodeFindings) {
    findings.push({
      id: bf.id,
      severity: bf.severity,
      title: bf.title,
      impact: bf.impact,
      recommendation: bf.recommendation,
      locations: bf.locations
    });
  }

  for (const ap of antiPatternFindings) {
    if (bytecodeFindingsMap.has(ap.id)) continue;
    findings.push({
      id: ap.id,
      severity: ap.severity,
      title: `${ap.title} (${ap.source})`,
      impact: ap.impact,
      recommendation: ap.recommendation
    });
  }

  if (networkSecurityConfigAudit?.findings?.length) {
    findings.push(...networkSecurityConfigAudit.findings);
  }
  if (manifestAudit?.findings?.length) {
    findings.push(...manifestAudit.findings);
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
      title: `روابط http:// غير مشفرة مرصودة داخل الحزمة (${httpHosts.size} نطاقات): ${sampleHosts.join('، ')}`,
      impact: 'وجود روابط HTTP صريحة في الكود أو الموارد قد يعرض الطلبات للتنصت على الشبكات العامة.',
      recommendation: 'حدّث جميع الروابط الداخلية إلى HTTPS وتحقق من ملف network_security_config.'
    });
  }

  return {
    schema: 'adam.apk-static-audit.v2',
    packageName: metadata.packageName || null,
    apkPath: metadata.apkPath || null,
    totalApkMb: round2(buf.length / 1048576),
    entryCount: entries.length,
    filesScannedForHygiene,
    dexAnalysis: {
      dexCount,
      dexFilesScanned,
      totalDexStringsScanned,
      dexUncompressedMb: round2(dexBytes / 1048576),
      detectedSdks,
      antiPatterns: antiPatternFindings,
      bytecodeAnalysis: {
        classesScanned: totalBcClasses,
        appClasses: totalBcAppClasses,
        libraryClasses: totalBcLibClasses,
        methodsAnalyzed: totalBcMethods,
        instructionsAnalyzed: totalBcInsns,
        appFindingsCount: appBytecodeFindings.length,
        libraryFindingsSuppressed,
        sampleAppFindings: appBytecodeFindings.slice(0, 25)
      }
    },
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
    networkSecurityConfigAudit,
    manifestAudit: manifestAudit ? { packageName: manifestAudit.packageName, targetSdk: manifestAudit.targetSdk, flags: manifestAudit.flags, exportedComponents: manifestAudit.exportedComponents, grantUriProviders: manifestAudit.grantUriProviders } : null,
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

function canonicalSplitAbi(rawAbi) {
  if (!rawAbi) return null;
  const lower = String(rawAbi).toLowerCase();
  if (lower === 'arm64_v8a') return 'arm64-v8a';
  if (lower === 'armeabi_v7a') return 'armeabi-v7a';
  return lower; // x86_64, x86 stay exact Android ABI identifiers
}

export function mergeSplitApksMetadata(baseResult, splitEntries = []) {
  const splitSummary = [];
  let splitsTotalBytes = 0;
  const abiSet = new Map((baseResult?.structure?.abis || []).map((a) => [a.abi, a.compressedMb]));

  for (const entry of splitEntries) {
    const spName = path.basename(String(entry.name || entry.path || ''));
    const spSizeBytes = Number(entry.sizeBytes) || 0;
    const abiMatch = spName.match(/split_config\.(arm64_v8a|armeabi_v7a|x86_64|x86)\.apk$/i);
    const abiName = abiMatch ? canonicalSplitAbi(abiMatch[1]) : null;
    splitsTotalBytes += spSizeBytes;
    const spMb = round2(spSizeBytes / 1048576);
    splitSummary.push({ name: spName, sizeMb: spMb, abi: abiName });
    if (abiName) {
      abiSet.set(abiName, round2((abiSet.get(abiName) || 0) + spMb));
    }
  }

  if (splitSummary.length > 0) {
    baseResult.splitApks = splitSummary;
    baseResult.totalInstalledMb = round2((baseResult.totalApkMb || 0) + splitsTotalBytes / 1048576);
    baseResult.structure.abis = [...abiSet.entries()].map(([abi, compressedMb]) => ({ abi, compressedMb }));
  } else {
    baseResult.splitApks = [];
    baseResult.totalInstalledMb = baseResult.totalApkMb;
  }
  return baseResult;
}

export function analyzeInstalledPackageApk(packageName, options = {}) {
  const safePkg = assertValidPackageName(packageName);
  const adb = options.adbExe || resolveAdb();
  let pmOut;
  try {
    pmOut = execFileSync(adb, ['shell', `pm path ${shellSingleQuote(safePkg)}`], {
      encoding: 'utf8',
      timeout: 8000,
      stdio: ['ignore', 'pipe', 'pipe']
    });
  } catch (err) {
    throw new Error(`ADB_UNAVAILABLE_OR_PACKAGE_NOT_FOUND(${safePkg}): ${String(err?.stderr || err?.message || '').trim().slice(0, 120)}`);
  }
  const apkLines = pmOut.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('package:')).map((l) => l.replace(/^package:/, '').trim());
  const remoteBaseRaw = apkLines.find((p) => p.endsWith('/base.apk')) || apkLines[0];
  if (!remoteBaseRaw) throw new Error(`APK_PATH_NOT_FOUND_FOR_${safePkg}`);
  const remoteBase = assertSafeDevicePath(remoteBaseRaw);
  const splitPaths = apkLines.filter((p) => p !== remoteBaseRaw).map((p) => assertSafeDevicePath(p));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adam-apk-'));
  const localApk = path.join(tmpDir, `${safePkg}-base.apk`);
  try {
    execFileSync(adb, ['pull', remoteBase, localApk], {
      timeout: 30000,
      stdio: ['ignore', 'ignore', 'ignore']
    });
    const baseResult = analyzeApkFile(localApk, { packageName: safePkg });

    // Inspect Split APKs (e.g., split_config.arm64_v8a.apk) for true installed size & native ABIs
    const splitEntries = [];
    for (const sp of splitPaths) {
      let spSizeBytes = 0;
      try {
        const statOut = execFileSync(adb, ['shell', `stat -c %s ${shellSingleQuote(sp)}`], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        spSizeBytes = Number(statOut) || 0;
      } catch {}
      splitEntries.push({ path: sp, sizeBytes: spSizeBytes });
    }

    return mergeSplitApksMetadata(baseResult, splitEntries);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
