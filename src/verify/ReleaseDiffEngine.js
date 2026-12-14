/**
 * ReleaseDiffEngine — Compares two local ADAM Verify v2 security snapshots
 * of an Android app to detect exact release-over-release regressions:
 * - Version & APK size delta
 * - Newly added / removed dangerous permissions (e.g. injected by a new SDK)
 * - Newly exported unprotected components (first-party app vs third-party SDK)
 * - Manifest flag flips (debuggable, cleartext, allowBackup, targetSdk, signing cert)
 * - Generates a polite, value-first Arabic/English CTO summary draft.
 */

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function diffStrings(prevArr = [], currArr = []) {
  const prevSet = new Set(prevArr);
  const currSet = new Set(currArr);
  return {
    added: currArr.filter((x) => !prevSet.has(x)),
    removed: prevArr.filter((x) => !currSet.has(x))
  };
}

function diffComponents(prevComps = [], currComps = []) {
  const keyOf = (c) => `${c.type}:${c.name}`;
  const prevMap = new Map(prevComps.map((c) => [keyOf(c), c]));
  const currMap = new Map(currComps.map((c) => [keyOf(c), c]));
  const added = [];
  const removed = [];
  for (const [k, c] of currMap.entries()) {
    if (!prevMap.has(k)) added.push(c);
  }
  for (const [k, c] of prevMap.entries()) {
    if (!currMap.has(k)) removed.push(c);
  }
  return { added, removed };
}

export function computeReleaseDiff(prev, curr) {
  if (!prev || !curr) {
    throw new Error('Both previous and current snapshots are required');
  }

  const versionChanged =
    String(prev.versionCode ?? '') !== String(curr.versionCode ?? '') ||
    String(prev.versionName ?? '') !== String(curr.versionName ?? '');

  const apkSizeDeltaMb = round2((curr.apkSizeMb ?? 0) - (prev.apkSizeMb ?? 0));
  const scoreDelta = (curr.score ?? 0) - (prev.score ?? 0);

  const perms = diffStrings(
    prev.permissions?.dangerousRequested || [],
    curr.permissions?.dangerousRequested || []
  );

  const comps = diffComponents(
    prev.exportedUnprotected?.components || [],
    curr.exportedUnprotected?.components || []
  );

  const flagChanges = [];
  for (const flag of ['debuggable', 'usesCleartextTraffic', 'allowBackup']) {
    const before = Boolean(prev.flags?.[flag]);
    const after = Boolean(curr.flags?.[flag]);
    if (before !== after) {
      flagChanges.push({ flag, before, after, regression: !before && after });
    }
  }
  if ((prev.targetSdk ?? 0) !== (curr.targetSdk ?? 0)) {
    flagChanges.push({
      flag: 'targetSdk',
      before: prev.targetSdk ?? 0,
      after: curr.targetSdk ?? 0,
      regression: (curr.targetSdk ?? 0) < (prev.targetSdk ?? 0)
    });
  }
  const prevCert = prev.signing?.sha256 || '';
  const currCert = curr.signing?.sha256 || '';
  const signingCertChanged = Boolean(prevCert && currCert && prevCert !== currCert);
  if (signingCertChanged) {
    flagChanges.push({
      flag: 'signingCertificateSha256',
      before: prevCert.slice(0, 16),
      after: currCert.slice(0, 16),
      regression: true
    });
  }

  const hasSecurityRegressions =
    signingCertChanged ||
    flagChanges.some((f) => f.regression) ||
    perms.added.length > 0 ||
    comps.added.length > 0 ||
    scoreDelta < 0;

  let severity = 'INFO';
  if (signingCertChanged || flagChanges.some((f) => f.flag === 'debuggable' && f.after)) {
    severity = 'CRITICAL';
  } else if (
    flagChanges.some((f) => f.flag === 'usesCleartextTraffic' && f.after) ||
    comps.added.some((c) => c.type === 'provider') ||
    scoreDelta <= -15
  ) {
    severity = 'HIGH';
  } else if (perms.added.length > 0 || comps.added.some((c) => c.origin === 'app') || flagChanges.some((f) => f.regression)) {
    severity = 'MEDIUM';
  } else if (versionChanged || Math.abs(apkSizeDeltaMb) >= 1) {
    severity = 'LOW';
  }

  const hasNotableChanges =
    versionChanged ||
    hasSecurityRegressions ||
    perms.removed.length > 0 ||
    comps.removed.length > 0 ||
    flagChanges.length > 0;

  return {
    schema: 'adam.release-diff.v1',
    packageName: curr.packageName,
    appLabel: curr.appLabel || curr.packageName,
    fromVersion: { versionName: prev.versionName || '', versionCode: prev.versionCode ?? null },
    toVersion: { versionName: curr.versionName || '', versionCode: curr.versionCode ?? null },
    versionChanged,
    apkSizeMb: { before: prev.apkSizeMb ?? 0, after: curr.apkSizeMb ?? 0, delta: apkSizeDeltaMb },
    score: { before: prev.score ?? 0, after: curr.score ?? 0, delta: scoreDelta, gradeAfter: curr.grade || '' },
    permissions: perms,
    exportedComponents: comps,
    flagChanges,
    signingCertChanged,
    hasSecurityRegressions,
    hasNotableChanges,
    severity
  };
}

export function renderOutreachDraft(diff) {
  const shortPerm = (p) => p.replace('android.permission.', '');
  const bulletsAr = [];

  if (diff.versionChanged) {
    bulletsAr.push(`• الإصدار: v${diff.fromVersion.versionName} (${diff.fromVersion.versionCode}) → v${diff.toVersion.versionName} (${diff.toVersion.versionCode})`);
  }
  if (diff.apkSizeMb.delta !== 0) {
    const sign = diff.apkSizeMb.delta > 0 ? '+' : '';
    bulletsAr.push(`• تغيّر حجم الحزمة: ${diff.apkSizeMb.before}MB → ${diff.apkSizeMb.after}MB (${sign}${diff.apkSizeMb.delta}MB)`);
  }
  if (diff.permissions.added.length) {
    bulletsAr.push(`• أذونات حساسة جديدة أُضيفت في التحديث (+${diff.permissions.added.length}): ${diff.permissions.added.map(shortPerm).join('، ')}`);
  }
  if (diff.permissions.removed.length) {
    bulletsAr.push(`• أذونات حساسة أُزيلت (تحسين خصوصية -${diff.permissions.removed.length}): ${diff.permissions.removed.map(shortPerm).join('، ')}`);
  }
  if (diff.exportedComponents.added.length) {
    const names = diff.exportedComponents.added.slice(0, 4).map((c) => `${c.type}: ${c.name.split('.').pop()} (${c.origin})`).join('، ');
    bulletsAr.push(`• مكونات مكشوفة جديدة بدون صلاحية (+${diff.exportedComponents.added.length}): ${names}`);
  }
  for (const fc of diff.flagChanges) {
    bulletsAr.push(`• تغيّر إعداد الأمان (${fc.flag}): ${fc.before} → ${fc.after}`);
  }
  bulletsAr.push(`• تقييم النظافة الأمنية المحلية (OWASP Client-Side): ${diff.score.before}/100 → ${diff.score.after}/100 (${diff.score.gradeAfter})`);

  const subject = `[ملخص تحديث v${diff.toVersion.versionName}] فروقات الأذونات والأمان لتطبيق ${diff.appLabel}`;
  const body = [
    `السلام عليكم فريق ${diff.appLabel}،`,
    ``,
    `لاحظنا صدور التحديث الجديد v${diff.toVersion.versionName} لتطبيقكم على أندرويد، وأجرينا مقارنة سريعة محلية (قراءة فقط لبيانات الحزمة العامة بدون لمس أي خادم) باستخدام أداتنا المفتوحة المصدر ADAM Verify — إليكم أبرز الفروقات مقارنةً بالإصدار السابق كهدية سريعة لفريق الجودة والأمان:`,
    ``,
    ...bulletsAr,
    ``,
    `ملاحظة: التقرير سري وخاص بفريقكم فقط. إذا كان مفيداً لكم، يسعدنا تفعيل مراقبة تلقائية لكل تحديث + فحص واجهات التطبيق على جهاز أندرويد حقيقي 24/7 مع تنبيه فوري على تليجرام/واتساب (تجربة مجانية 7 أيام).`,
    ``,
    `بالتوفيق في إطلاقكم،`,
    `فريق ADAM Verify`
  ].join('\n');

  return { subject, body };
}

export async function dispatchReleaseDiffAlerts(changedEntries, sha256, alertConfig = {}) {
  if (!Array.isArray(changedEntries) || changedEntries.length === 0) return null;
  const fetchImpl = alertConfig.fetchImpl || globalThis.fetch;
  const lines = [
    `📡 [ADAM Release Diff Radar] تم رصد ${changedEntries.length} تحديث(ات) جديدة:`
  ];
  for (const entry of changedEntries) {
    const d = entry.diff;
    lines.push(
      `• ${d.appLabel} (${d.packageName}): v${d.fromVersion.versionName} → v${d.toVersion.versionName} | [${d.severity}] | الدرجة: ${d.score.before}→${d.score.after}`
    );
    if (d.permissions.added.length) {
      lines.push(`  +أذونات: ${d.permissions.added.map((p) => p.replace('android.permission.', '')).join(', ')}`);
    }
    if (d.exportedComponents.added.length) {
      lines.push(`  +مكونات مكشوفة: ${d.exportedComponents.added.length}`);
    }
  }
  lines.push(`SHA-256: ${String(sha256 || '').slice(0, 16)}...`);
  const text = lines.join('\n');
  const deliveries = [];

  if (alertConfig.telegramBotToken && alertConfig.telegramChatId) {
    try {
      const res = await fetchImpl(
        `https://api.telegram.org/bot${alertConfig.telegramBotToken}/sendMessage`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            chat_id: alertConfig.telegramChatId,
            text,
            disable_web_page_preview: true
          }),
          signal: AbortSignal.timeout(10000)
        }
      );
      deliveries.push({ channel: 'telegram', ok: Boolean(res.ok), status: res.status });
    } catch (e) {
      deliveries.push({ channel: 'telegram', ok: false, error: e?.message || 'TELEGRAM_ERROR' });
    }
  }

  if (alertConfig.webhookUrl) {
    try {
      const res = await fetchImpl(alertConfig.webhookUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          schema: 'adam.release-diff-alert.v1',
          changedCount: changedEntries.length,
          evidenceSha256: sha256,
          message: text,
          updates: changedEntries.map((e) => ({
            packageName: e.diff.packageName,
            appLabel: e.diff.appLabel,
            fromVersion: e.diff.fromVersion,
            toVersion: e.diff.toVersion,
            severity: e.diff.severity,
            score: e.diff.score,
            permissionsAdded: e.diff.permissions.added,
            exportedAddedCount: e.diff.exportedComponents.added.length
          }))
        }),
        signal: AbortSignal.timeout(10000)
      });
      deliveries.push({ channel: 'webhook', ok: Boolean(res.ok), status: res.status });
    } catch (e) {
      deliveries.push({ channel: 'webhook', ok: false, error: e?.message || 'WEBHOOK_ERROR' });
    }
  }

  return { text, deliveries };
}

function esc(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function renderDiffReportHtml(summary, sha256) {
  const rows = summary.apps.map((entry, idx) => {
    const badge = entry.status === 'BASELINE'
      ? '<span class="pill base">BASELINE</span>'
      : entry.diff?.hasNotableChanges
        ? `<span class="pill ${entry.diff.hasSecurityRegressions ? 'fail' : 'warn'}">${esc(entry.diff.severity)} DIFF</span>`
        : '<span class="pill pass">NO CHANGE</span>';

    const detail = entry.status === 'BASELINE'
      ? `تم تسجيل خط الأساس: v${esc(entry.current.versionName)} (${entry.current.score}/100)`
      : entry.diff?.hasNotableChanges
        ? [
            entry.diff.versionChanged ? `الإصدار: v${entry.diff.fromVersion.versionName} → v${entry.diff.toVersion.versionName}` : null,
            entry.diff.apkSizeMb.delta ? `الحجم: ${entry.diff.apkSizeMb.delta > 0 ? '+' : ''}${entry.diff.apkSizeMb.delta}MB` : null,
            entry.diff.permissions.added.length ? `+أذونات: ${entry.diff.permissions.added.map((p) => p.replace('android.permission.', '')).join(', ')}` : null,
            entry.diff.exportedComponents.added.length ? `+مكونات مكشوفة: ${entry.diff.exportedComponents.added.length}` : null,
            entry.diff.flagChanges.length ? `أعلام متغيرة: ${entry.diff.flagChanges.map((f) => `${f.flag}:${f.before}→${f.after}`).join(', ')}` : null
          ].filter(Boolean).join(' • ')
        : `لا يوجد تحديث جديد (v${esc(entry.current.versionName)} • ${entry.current.score}/100)`;

    return `<tr>
      <td>${idx + 1}</td>
      <td><strong>${esc(entry.current.appLabel)}</strong><br/><code class="sub">${esc(entry.current.packageName)}</code></td>
      <td><code>v${esc(entry.current.versionName)}</code><br/><span class="sub">code ${esc(entry.current.versionCode)} • ${esc(entry.current.apkSizeMb)}MB</span></td>
      <td><strong>${entry.current.score}/100 (${esc(entry.current.grade)})</strong></td>
      <td>${badge}</td>
      <td>${esc(detail)}</td>
    </tr>`;
  }).join('\n');

  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ADAM Verify — رادار تحديثات التطبيقات (Release Diff)</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --ink:#f8fafc; --muted:#94a3b8; --border:#1f2937; --pass:#10b981; --warn:#f59e0b; --fail:#ef4444; --base:#0284c7; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif; background:var(--bg); color:var(--ink); padding:24px; line-height:1.6; }
  .wrap { max-width:1180px; margin:0 auto; }
  .hero { background:linear-gradient(135deg,#0f172a,#1e293b); border:1px solid #334155; border-radius:16px; padding:22px 26px; margin-bottom:18px; }
  .hero h1 { margin:0 0 6px; font-size:22px; }
  .hero p { margin:0; color:var(--muted); font-size:13px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:18px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:12px 16px; }
  .kpi span { display:block; font-size:12px; color:var(--muted); }
  .kpi strong { font-size:20px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; font-size:13px; }
  th { background:#1e293b; color:#e2e8f0; text-align:right; padding:11px 13px; border-bottom:1px solid #334155; }
  td { padding:11px 13px; border-bottom:1px solid var(--border); vertical-align:top; }
  .sub { font-size:11px; color:var(--muted); }
  .pill { display:inline-block; padding:3px 10px; border-radius:999px; font-weight:700; font-size:11px; color:#fff; }
  .pill.pass { background:var(--pass); }
  .pill.warn { background:var(--warn); color:#111827; }
  .pill.fail { background:var(--fail); }
  .pill.base { background:var(--base); }
  .foot { margin-top:14px; font-size:12px; color:var(--muted); word-break:break-all; }
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <h1>📡 ADAM Verify — رادار تحديثات التطبيقات والفروقات الأمنية (Release Diff Radar)</h1>
    <p>فحص محلي تلقائي لتغييرات الإصدارات والأذونات والمكونات المكشوفة • ${esc(summary.scannedAt)}</p>
  </section>
  <section class="kpis">
    <div class="kpi"><span>إجمالي التطبيقات المراقبة</span><strong>${summary.totalAudited}</strong></div>
    <div class="kpi"><span>تحديثات / تغييرات مرصودة</span><strong>${summary.changedCount}</strong></div>
    <div class="kpi"><span>تراجعات أمنية مرصودة</span><strong>${summary.regressionCount}</strong></div>
    <div class="kpi"><span>خطوط أساس جديدة</span><strong>${summary.baselineCount}</strong></div>
  </section>
  <table>
    <thead>
      <tr><th>#</th><th>التطبيق</th><th>الإصدار والحجم</th><th>الدرجة</th><th>الحالة</th><th>ملخص الفروقات</th></tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>
  <div class="foot">🔐 SHA-256: <code>${esc(sha256)}</code></div>
</div>
</body>
</html>`;
}
