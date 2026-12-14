/**
 * ManifestAuditor — static OWASP MASVS-PLATFORM / MASVS-RESILIENCE audit of a decoded
 * AndroidManifest.xml (output of decodeBinaryAxml). Pure functions, zero dependencies.
 *
 * Rules are generic platform semantics (not app-specific):
 *  - android:debuggable="true"
 *  - android:allowBackup (explicit true => MEDIUM; absent => LOW because the platform default is true)
 *  - android:usesCleartextTraffic="true" (or absent while targetSdk < 28, where cleartext is allowed by default)
 *  - Exported components without a guarding android:permission. A component is exported when
 *    android:exported="true", or when exported is absent, an <intent-filter> exists and targetSdk <= 30.
 *    The MAIN/LAUNCHER activity is exempt.
 *  - Providers with android:grantUriPermissions="true" that are not a stock FileProvider.
 */

const COMPONENT_TAGS = new Set(['activity', 'activity-alias', 'service', 'receiver', 'provider']);

function childrenOf(elements, index) {
  const parent = elements[index];
  const out = [];
  for (let i = index + 1; i < elements.length; i++) {
    if (elements[i].depth <= parent.depth) break;
    out.push(elements[i]);
  }
  return out;
}

function isLauncher(children) {
  let hasMain = false;
  let hasLauncher = false;
  for (const c of children) {
    if (c.tag === 'action' && c.attrs?.name === 'android.intent.action.MAIN') hasMain = true;
    if (c.tag === 'category' && c.attrs?.name === 'android.intent.category.LAUNCHER') hasLauncher = true;
  }
  return hasMain && hasLauncher;
}

export function auditManifest(decoded) {
  const elements = Array.isArray(decoded?.elements) ? decoded.elements : [];
  if (!elements.length) return null;

  const manifest = elements.find((e) => e.tag === 'manifest');
  const application = elements.find((e) => e.tag === 'application');
  const usesSdk = elements.find((e) => e.tag === 'uses-sdk');
  const targetSdk = Number(usesSdk?.attrs?.targetSdkVersion) || null;
  const appAttrs = application?.attrs || {};

  const flags = {
    debuggable: appAttrs.debuggable === 'true',
    allowBackup: appAttrs.allowBackup === undefined ? null : appAttrs.allowBackup === 'true',
    usesCleartextTraffic: appAttrs.usesCleartextTraffic === undefined ? null : appAttrs.usesCleartextTraffic === 'true'
  };

  const exportedComponents = [];
  const grantUriProviders = [];
  for (let i = 0; i < elements.length; i++) {
    const el = elements[i];
    if (!COMPONENT_TAGS.has(el.tag)) continue;
    const children = childrenOf(elements, i);
    const hasIntentFilter = children.some((c) => c.tag === 'intent-filter');
    const explicit = el.attrs?.exported;
    const exported = explicit === 'true' || (explicit === undefined && hasIntentFilter && (targetSdk === null || targetSdk <= 30));
    const name = el.attrs?.name || '(unnamed)';
    const guarded = Boolean(el.attrs?.permission) || (el.tag === 'provider' && (el.attrs?.readPermission && el.attrs?.writePermission));
    if (exported && !guarded && !((el.tag === 'activity' || el.tag === 'activity-alias') && isLauncher(children))) {
      exportedComponents.push({ type: el.tag, name, implicit: explicit === undefined });
    }
    if (el.tag === 'provider' && el.attrs?.grantUriPermissions === 'true' && !/FileProvider$/.test(name)) {
      grantUriProviders.push({ name, exported: explicit === 'true' });
    }
  }

  const findings = [];
  if (flags.debuggable) {
    findings.push({
      id: 'MANIFEST-DEBUGGABLE', severity: 'HIGH',
      title: 'التطبيق مبني بالعلم android:debuggable="true"',
      impact: 'يسمح بربط مصحّح أخطاء واستخراج بيانات التطبيق الخاصة عبر run-as على أي جهاز.',
      recommendation: 'أزل android:debuggable من نسخة الإنتاج (يُضبط false تلقائياً في release).'
    });
  }
  if (flags.allowBackup === true) {
    findings.push({
      id: 'MANIFEST-ALLOW-BACKUP', severity: 'MEDIUM',
      title: 'النسخ الاحتياطي مفعّل صراحةً (android:allowBackup="true")',
      impact: 'يمكن استخراج بيانات التطبيق الخاصة عبر adb backup أو النسخ السحابي.',
      recommendation: 'اضبط allowBackup=false أو عرّف قواعد dataExtractionRules/fullBackupContent.'
    });
  } else if (flags.allowBackup === null) {
    findings.push({
      id: 'MANIFEST-ALLOW-BACKUP', severity: 'LOW',
      title: 'لم يُصرَّح بقيمة allowBackup (القيمة الافتراضية true)',
      impact: 'السلوك الافتراضي يسمح بالنسخ الاحتياطي لبيانات التطبيق الخاصة.',
      recommendation: 'صرّح بـ allowBackup=false أو قيّد البيانات بقواعد نسخ احتياطي.'
    });
  }
  if (flags.usesCleartextTraffic === true || (flags.usesCleartextTraffic === null && targetSdk !== null && targetSdk < 28)) {
    findings.push({
      id: 'MANIFEST-CLEARTEXT-FLAG', severity: flags.usesCleartextTraffic === true ? 'MEDIUM' : 'LOW',
      title: flags.usesCleartextTraffic === true
        ? 'التطبيق يسمح بحركة HTTP غير مشفرة (usesCleartextTraffic="true")'
        : `targetSdk=${targetSdk} (<28): حركة HTTP غير المشفرة مسموحة افتراضياً`,
      impact: 'تُرسل الطلبات دون تشفير وقد يتم التنصت عليها أو تعديلها.',
      recommendation: 'اضبط usesCleartextTraffic=false وارفع targetSdk إلى 28 أو أعلى.'
    });
  }
  const exportedProviders = exportedComponents.filter((c) => c.type === 'provider');
  if (exportedProviders.length) {
    findings.push({
      id: 'MANIFEST-EXPORTED-PROVIDER', severity: 'HIGH',
      title: `ContentProvider مكشوف دون صلاحية (${exportedProviders.map((p) => p.name.split('.').pop()).join('، ')})`,
      impact: 'يمكن لأي تطبيق على الجهاز الاستعلام عن البيانات أو تعديلها.',
      recommendation: 'اضبط exported=false أو أضف android:permission/readPermission/writePermission.'
    });
  }
  const otherExported = exportedComponents.filter((c) => c.type !== 'provider');
  if (otherExported.length) {
    findings.push({
      id: 'MANIFEST-EXPORTED-COMPONENTS', severity: 'MEDIUM',
      title: `${otherExported.length} مكوّنات مكشوفة دون صلاحية (${otherExported.slice(0, 6).map((c) => `${c.type}:${c.name.split('.').pop()}`).join('، ')})`,
      impact: 'يمكن لتطبيقات أخرى استدعاء هذه المكوّنات وتمرير Intents مصطنعة.',
      recommendation: 'اضبط exported=false أو أضف android:permission، وتحقق من مدخلات الـ Intent.'
    });
  }
  if (grantUriProviders.length) {
    findings.push({
      id: 'MANIFEST-GRANT-URI-PERMISSIONS', severity: 'MEDIUM',
      title: `Provider بصلاحية grantUriPermissions="true" (${grantUriProviders.map((p) => p.name.split('.').pop()).join('، ')})`,
      impact: 'قد تُمنح تطبيقات خارجية وصولاً مؤقتاً إلى بيانات غير مكشوفة عبر Intent معاد توجيهه.',
      recommendation: 'قيّد grantUriPermissions بـ <grant-uri-permission> محدد وتحقق من Intents المعاد توجيهها.'
    });
  }

  return {
    packageName: manifest?.attrs?.package || null,
    targetSdk,
    flags,
    exportedComponents,
    grantUriProviders,
    findings
  };
}
