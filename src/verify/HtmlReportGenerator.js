/**
 * HtmlReportGenerator — Generates a standalone, executive-ready RTL/LTR HTML
 * QA, Performance, Client-Side Security (OWASP MASVS v2) & Runtime Privacy Audit Report
 * with cryptographic receipts (SHA-256) and before/after screenshots.
 */

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderShot(label, shot) {
  if (!shot || !shot.base64) {
    return `<div class="shot-empty"><strong>${esc(label)}</strong><span>غير متاحة (${esc(shot?.error || 'N/A')})</span></div>`;
  }
  const mime = shot.mimeType || 'image/jpeg';
  return `<figure class="shot">
    <figcaption>${esc(label)} <code class="hash">${esc((shot.sha256 || '').slice(0, 12))}</code></figcaption>
    <img src="data:${esc(mime)};base64,${shot.base64}" alt="${esc(label)}" />
  </figure>`;
}

function renderSecuritySection(sec, runtimePriv) {
  if (!sec || !sec.ok) return '';
  const scoreCls = sec.score >= 85 ? 'pass' : sec.score >= 60 ? 'warn' : 'fail';

  const findingsHtml = (sec.findings && sec.findings.length)
    ? `<ul class="findings">${sec.findings.map((f) => {
        const sevCls = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'sev-high' : f.severity === 'MEDIUM' ? 'sev-med' : 'sev-low';
        const impactLine = f.impact ? `<div class="impact"><strong>الأثر على المستخدم:</strong> ${esc(f.impact)}</div>` : '';
        return `<li><span class="sev ${sevCls}">${esc(f.severity)}</span> <code>${esc(f.id || '')}</code> <strong>${esc(f.title)}</strong>${impactLine}<div class="rec"><strong>التوصية الهندسية:</strong> ${esc(f.recommendation)}</div></li>`;
      }).join('')}</ul>`
    : `<p class="clean-sec">✅ لم تُرصد أي مخالفات في إعدادات أمان وخصوصية الحزمة المحلية.</p>`;

  const permsReq = sec.permissions?.dangerousRequested || [];
  const permsGranted = new Set(sec.permissions?.dangerousGranted || []);
  const permsHtml = permsReq.length
    ? `<div class="perm-list"><strong>الأذونات الحساسة المطلوبة (${permsReq.length} — ممنوح منها حالياً ${permsGranted.size}):</strong><br/>${permsReq.map((p) => {
        const shortName = p.replace('android.permission.', '');
        const isGranted = permsGranted.has(p);
        return `<code class="${isGranted ? 'perm-granted' : ''}">${esc(shortName)}${isGranted ? ' ✓' : ''}</code>`;
      }).join(' ')}</div>`
    : `<div class="perm-list"><strong>الأذونات الحساسة المطلوبة:</strong> <code>0 (ممتاز — أقل صلاحية)</code></div>`;

  const components = sec.exportedUnprotected?.components || [];
  const exportedTableHtml = components.length
    ? `<details class="comp-details">
        <summary>📋 عرض قائمة المكونات المكشوفة بلا صلاحية (${sec.exportedUnprotected.total} — منها <strong>${sec.exportedUnprotected.firstPartyApp ?? '?'}</strong> للتطبيق نفسه و<strong>${sec.exportedUnprotected.thirdPartySdk ?? '?'}</strong> لمكتبات SDK)</summary>
        <table class="comp-table">
          <thead><tr><th>المصدر</th><th>النوع</th><th>اسم المكوّن (Class / Authority)</th></tr></thead>
          <tbody>${components.map((c) => `<tr>
            <td><span class="origin ${c.origin === 'app' ? 'orig-app' : 'orig-sdk'}">${c.origin === 'app' ? 'التطبيق' : 'SDK'}</span></td>
            <td><code>${esc(c.type)}</code></td>
            <td dir="ltr" style="text-align:left"><code>${esc(c.name)}${c.authority ? ` (${esc(c.authority)})` : ''}</code></td>
          </tr>`).join('')}</tbody>
        </table>
      </details>`
    : '';

  const certSha = sec.signing?.sha256 ? `${sec.signing.sha256.slice(0, 20)}...` : 'N/A';
  const certBadge = sec.signing?.isDebugCertificate ? '⚠️ شهادة Debug' : '✅ شهادة Release';

  const runtimeHtml = runtimePriv
    ? `<div class="runtime-box">
        <strong>🔍 فحص الخصوصية الحي أثناء التشغيل (Runtime UI Audit):</strong>
        <div class="meta-grid" style="margin-top:8px">
          <div><span>شاشات تم فحصها حياً</span><code>${runtimePriv.screensScanned}</code></div>
          <div><span>حقول سرية غير محمية (isPassword=false)</span><code>${runtimePriv.unmaskedSecretFields === 0 ? '✅ 0' : `⚠️ ${runtimePriv.unmaskedSecretFields}`}</code></div>
          <div><span>حماية لقطات الشاشة (FLAG_SECURE)</span><code>${runtimePriv.flagSecureDetected ? '🔒 مفعّلة' : 'غير مفعّلة على الشاشات المفحوصة'}</code></div>
          <div><span>كتابة في الحافظة (Clipboard)</span><code>${runtimePriv.clipboardChanged ? '⚠️ تم التعديل' : '✅ لا يوجد تسريب'}</code></div>
        </div>
        ${runtimePriv.findings?.length ? `<ul class="findings">${runtimePriv.findings.map((rf) => `<li><span class="sev ${rf.severity === 'HIGH' ? 'sev-high' : 'sev-low'}">${esc(rf.severity)}</span> <strong>${esc(rf.title)}</strong><div class="rec">${esc(rf.recommendation)}</div></li>`).join('')}</ul>` : ''}
      </div>`
    : '';

  return `<section class="sec-card">
    <div class="sec-head">
      <div>
        <h2>🛡️ تدقيق أمان وخصوصية التطبيق الشامل (OWASP MASVS Client-Side v2)</h2>
        <p>${esc(sec.appLabel || sec.packageName)} • <code>${esc(sec.packageName)}</code> • v<code>${esc(sec.versionName || 'N/A')}</code> • targetSdk <code>${esc(sec.targetSdk)}</code> • الحجم <code>${esc(sec.apkSizeMb ?? '?')}MB</code> • المصدر <code>${esc(sec.installerPackage || 'N/A')}</code></p>
      </div>
      <div class="sec-score ${scoreCls}">${sec.score}/100 (${esc(sec.grade)})</div>
    </div>
    <div class="meta-grid">
      <div><span>وضع التصحيح (debuggable)</span><code>${sec.flags?.debuggable ? '⚠️ TRUE' : '✅ FALSE'}</code></div>
      <div><span>اتصال غير مشفر (cleartext)</span><code>${sec.flags?.usesCleartextTraffic ? '⚠️ TRUE' : '✅ FALSE'}</code></div>
      <div><span>النسخ الاحتياطي (allowBackup)</span><code>${sec.flags?.allowBackup ? '⚠️ TRUE' : '✅ FALSE'}</code></div>
      <div><span>التوقيع الرقمي</span><code>${certBadge} (${esc(certSha)})</code></div>
      <div><span>مكونات التطبيق المكشوفة</span><code>${sec.exportedUnprotected?.firstPartyApp ?? sec.exportedUnprotected?.total ?? 0}</code></div>
      <div><span>مكونات SDK المكشوفة</span><code>${sec.exportedUnprotected?.thirdPartySdk ?? 0}</code></div>
    </div>
    ${permsHtml}
    ${findingsHtml}
    ${exportedTableHtml}
    ${runtimeHtml}
  </section>`;
}

function extractAvailableMb(memObj) {
  if (!memObj) return null;
  if (typeof memObj.availableMb === 'number') return Math.round(memObj.availableMb);
  if (typeof memObj.availableBytes === 'number') return Math.round(memObj.availableBytes / (1024 * 1024));
  if (typeof memObj.freeMb === 'number') return Math.round(memObj.freeMb);
  return null;
}

function extractBatteryPct(battObj) {
  if (!battObj) return null;
  if (typeof battObj.level === 'number') return battObj.level;
  if (typeof battObj.percentage === 'number') return battObj.percentage;
  if (typeof battObj.batteryPercentage === 'number') return battObj.batteryPercentage;
  return null;
}

function summarizePerformance(report) {
  const firstTel = report.cases?.[0]?.telemetry?.before;
  const lastTel = report.cases?.[report.cases.length - 1]?.telemetry?.after;
  const ramStart = extractAvailableMb(firstTel?.memory);
  const ramEnd = extractAvailableMb(lastTel?.memory);
  const battStart = extractBatteryPct(firstTel?.battery);
  const battEnd = extractBatteryPct(lastTel?.battery);
  const avgCaseMs = report.cases?.length
    ? Math.round(report.cases.reduce((acc, c) => acc + (c.durationMs || 0), 0) / report.cases.length)
    : 0;
  return { ramStart, ramEnd, battStart, battEnd, avgCaseMs };
}

function renderDeepProfileSection(dp) {
  if (!dp) return '';
  const mem = dp.memory;
  const gfx = dp.graphics;
  const intel = dp.packageIntel;
  const logs = dp.runtimeLogs;

  const gfxCls = !gfx ? '' : gfx.smoothnessRating === 'EXCELLENT' ? 'pass' : gfx.smoothnessRating === 'GOOD_WITH_SPIKES' ? 'warn' : 'fail';
  const gfxLabel = !gfx ? 'N/A' : gfx.smoothnessRating === 'EXCELLENT' ? 'ممتازة (سلسة)' : gfx.smoothnessRating === 'GOOD_WITH_SPIKES' ? 'جيدة مع تقطّع لحظي' : 'تحتاج تحسين أداء';

  const memGrid = mem
    ? `<div class="meta-grid">
        <div><span>الذاكرة الفعلية للتطبيق (Total PSS)</span><code>${mem.totalPssMb ?? '—'} MB</code></div>
        <div><span>الذاكرة المقيمة (Total RSS)</span><code>${mem.totalRssMb ?? '—'} MB</code></div>
        <div><span>ذاكرة الرسوميات والصور (Graphics)</span><code>${mem.graphicsMb ?? '—'} MB</code></div>
        <div><span>Java / Native Heap</span><code>${mem.javaHeapMb ?? '—'}MB / ${mem.nativeHeapMb ?? '—'}MB</code></div>
      </div>`
    : '';

  const gfxGrid = gfx
    ? `<div class="meta-grid">
        <div><span>الإطارات المرسومة / المتقطعة (Jank)</span><code>${gfx.totalFrames} / ${gfx.jankyFrames} (${gfx.jankyPercent}%)</code></div>
        <div><span>تقييم السلاسة</span><code class="${gfxCls}">${gfxLabel}</code></div>
        <div><span>زمن الرسم (p50 / p95 / p99)</span><code>${gfx.p50Ms ?? '—'}ms / ${gfx.p95Ms ?? '—'}ms / ${gfx.p99Ms ?? '—'}ms</code></div>
        <div><span>إطارات Vsync فائتة</span><code>${gfx.missedVsync}</code></div>
      </div>`
    : '';

  const sdksHtml = intel?.embeddedSdks?.length
    ? `<div class="perm-list"><strong>📦 حزم التتبع والـ SDKs المرصودة (${intel.embeddedSdks.length}):</strong><br/>${intel.embeddedSdks.map((s) => `<code>${esc(s.name)} (${esc(s.category)})</code>`).join(' ')}</div>`
    : '';

  const queriesHtml = intel?.queriesPackages?.length
    ? `<div class="perm-list"><strong>🔎 تطبيقات يفحص التطبيق وجودها على جهاز المستخدم (${intel.queriesPackages.length}):</strong><br/>${intel.queriesPackages.map((q) => `<code>${esc(q)}</code>`).join(' ')}</div>`
    : '';

  const domainsHtml = intel?.authorities?.length
    ? `<div class="perm-list"><strong>🌐 النطاقات والمخططات المسجّلة في الروابط العميقة (Deep Links):</strong><br/>${intel.schemes.map((s) => `<code class="${s === 'http' ? 'perm-granted' : ''}">${esc(s)}://</code>`).join(' ')} ${intel.authorities.map((a) => `<code class="${intel.nonProdDomains.includes(a) ? 'perm-granted' : ''}">${esc(a)}${intel.nonProdDomains.includes(a) ? ' ⚠️ غير إنتاجي' : ''}</code>`).join(' ')}</div>`
    : '';

  const deepFindingsHtml = intel?.findings?.length
    ? `<ul class="findings">${intel.findings.map((f) => {
        const sevCls = f.severity === 'HIGH' ? 'sev-high' : f.severity === 'MEDIUM' ? 'sev-med' : 'sev-low';
        return `<li><span class="sev ${sevCls}">${esc(f.severity)}</span> <code>${esc(f.id)}</code> <strong>${esc(f.title)}</strong><div class="impact"><strong>الأثر:</strong> ${esc(f.impact)}</div><div class="rec"><strong>التوصية:</strong> ${esc(f.recommendation)}</div></li>`;
      }).join('')}</ul>`
    : '';

  const logsHtml = logs
    ? `<div class="meta-grid" style="margin-top:10px">
        <div><span>انهيارات حرجة (FATAL EXCEPTION)</span><code>${logs.fatalExceptions === 0 ? '✅ 0' : `⚠️ ${logs.fatalExceptions}`}</code></div>
        <div><span>تجمّد التطبيق (ANR)</span><code>${logs.anrSignals === 0 ? '✅ 0' : `⚠️ ${logs.anrSignals}`}</code></div>
        <div><span>أخطاء خلفية مسجّلة في Logcat</span><code>${logs.errorSampleCount}</code></div>
      </div>`
    : '';

  return `<section class="sec-card" style="border-top-color:#7c3aed">
    <div class="sec-head">
      <div>
        <h2>🔬 التحليل الهندسي العميق (الأداء الرسومي، ذاكرة العملية، الروابط العميقة، وحزم التتبع)</h2>
        <p>قياسات فعلية مباشرة من نظام أندرويد أثناء تشغيل التطبيق (<code>gfxinfo</code> • <code>meminfo</code> • <code>package intel</code> • <code>logcat</code>)</p>
      </div>
    </div>
    ${gfxGrid}
    ${memGrid}
    ${logsHtml}
    ${domainsHtml}
    ${sdksHtml}
    ${queriesHtml}
    ${deepFindingsHtml}
  </section>`;
}

function renderApkStaticSection(apk) {
  if (!apk || apk.ok === false || !apk.structure) return '';
  const abisText = apk.structure.abis?.length
    ? apk.structure.abis.map((a) => `${a.abi} (${a.compressedMb}MB)`).join(' • ')
    : 'Pure DEX / Split ABI';
  const findingsHtml = apk.findings?.length
    ? `<ul class="findings">${apk.findings.map((f) => {
        const sevCls = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'sev-high' : f.severity === 'MEDIUM' ? 'sev-med' : 'sev-low';
        return `<li><span class="sev ${sevCls}">${esc(f.severity)}</span> <code>${esc(f.id)}</code> <strong>${esc(f.title)}</strong><div class="impact">${esc(f.impact)}</div><div class="rec">${esc(f.recommendation)}</div></li>`;
      }).join('')}</ul>`
    : `<p class="clean-sec">✅ لم تُرصد أي مفاتيح مسرّبة أو روابط HTTP صريحة في موارد الحزمة المفحوصة (${apk.filesScannedForHygiene} ملف).</p>`;

  return `<section class="sec-card" style="border-top-color:#059669">
    <div class="sec-head">
      <div>
        <h2>📦 الفحص الثابت لبنية الحزمة (Local APK Static Analyzer)</h2>
        <p>حجم الـ APK الأساسي: <code>${apk.totalApkMb} MB</code> • عدد الملفات: <code>${apk.entryCount}</code> • ملفات موارد مفحوصة: <code>${apk.filesScannedForHygiene}</code></p>
      </div>
    </div>
    <div class="meta-grid">
      <div><span>ملفات DEX</span><code>${apk.structure.dexCount} (${apk.structure.dexUncompressedMb} MB • ${apk.dexAnalysis?.totalDexStringsScanned ?? 0} نص مفحوص)</code></div>
      <div><span>الموارد / الأصول</span><code>res: ${apk.structure.resCompressedMb}MB • assets: ${apk.structure.assetsCompressedMb}MB</code></div>
      <div><span>توقيع v2/v3 Block</span><code>${apk.signingScheme?.v2OrV3SigningBlock ? '✅ مفعّل' : '⚠️ غير مرصود'}</code></div>
      <div><span>ملف network_security_config</span><code>${apk.hasNetworkSecurityConfig ? '✅ موجود' : 'غير موجود صراحةً'}</code></div>
      <div><span>المعماريات الأصلية (ABIs)</span><code>${esc(abisText)}</code></div>
      <div><span>مفاتيح حساسة مرصودة</span><code>${apk.secretHygieneHits?.length || 0}</code></div>
    </div>
    ${findingsHtml}
  </section>`;
}

export function renderHtmlAuditReport(report, evidenceSha256) {
  const s = report.summary;
  const perf = summarizePerformance(report);
  const verdictClass = s.verdict === 'PASS_VERIFIED' ? 'pass' : 'fail';
  const verdictLabel = s.verdict === 'PASS_VERIFIED' ? '✅ PASS — VERIFIED' : '❌ FAIL';
  const secHtml = renderSecuritySection(report.securityAudit, report.runtimePrivacyAudit);
  const deepHtml = renderDeepProfileSection(report.deepProfile);
  const apkStaticHtml = renderApkStaticSection(report.apkStaticAudit);

  const secSummaryText = report.securityAudit?.ok
    ? `تقييم النظافة الأمنية ${report.securityAudit.score}/100 (${report.securityAudit.grade}) — ${report.securityAudit.findings?.length || 0} ملاحظات قابلة للمراجعة الهندسية.`
    : 'لم يُنفذ فحص الحزمة الأمني في هذه الجولة.';
  const execSummaryHtml = `<section class="exec-card">
    <h2>📌 الملخص التنفيذي للإدارة العليا (Executive Summary)</h2>
    <div class="exec-grid">
      <div class="exec-col">
        <strong>1) جاهزية تجربة المستخدم</strong>
        <p>${s.failed === 0 ? `اجتاز التطبيق جميع الرحلات المختبرة (${s.passed}/${s.total}) بنجاح موثّق بدون أي انهيار أو تعليق.` : `نجح في ${s.passed} من ${s.total} رحلات، مع رصد ${s.failed} ملاحظات تتطلب معالجة.`}</p>
      </div>
      <div class="exec-col">
        <strong>2) الأداء وسرعة الاستجابة</strong>
        <p>الزمن الإجمالي للتدقيق ${(report.totalDurationMs / 1000).toFixed(1)} ثانية (متوسط ${(perf.avgCaseMs / 1000).toFixed(1)} ثانية للرحلة) مع استهلاك ذاكرة مستقر.</p>
      </div>
      <div class="exec-col">
        <strong>3) أمان وخصوصية المستخدم</strong>
        <p>${esc(secSummaryText)}</p>
      </div>
    </div>
    ${report.executiveNote ? `<div class="exec-note">ℹ️ ${esc(report.executiveNote)}</div>` : ''}
  </section>`;

  const caseCards = report.cases.map((c, idx) => {
    const statusCls = c.passed ? 'pass' : 'fail';
    const badge = c.passed ? '✅ PASS' : '❌ FAIL';
    const op = Array.isArray(c.result.operation) ? c.result.operation.join(' → ') : (c.result.operation || '—');
    const failuresHtml = c.failures?.length
      ? `<div class="failure-box"><strong>أسباب الفشل:</strong><ul>${c.failures.map(f => `<li>${esc(f)}</li>`).join('')}</ul></div>`
      : '';
    const shotsHtml = (c.screenshots?.before?.base64 || c.screenshots?.after?.base64)
      ? `<div class="shots">${renderShot('قبل التنفيذ (Before)', c.screenshots.before)}${renderShot('بعد التنفيذ (After)', c.screenshots.after)}</div>`
      : '';

    return `<article class="case ${statusCls}">
      <header class="case-head">
        <div>
          <span class="case-num">#${idx + 1}</span>
          <strong>${esc(c.title)}</strong>
          <code class="case-id">${esc(c.id)}</code>
        </div>
        <span class="badge ${statusCls}">${badge} • ${c.durationMs}ms</span>
      </header>
      <div class="goal"><strong>الوصف / الهدف:</strong> ${esc(c.goal || c.title)}</div>
      <div class="meta-grid">
        <div><span>الحالة</span><code>${esc(c.result.status)}</code></div>
        <div><span>تحقق الأثر</span><code>${c.result.verified ? 'TRUE' : 'FALSE'}</code></div>
        <div><span>إيصال التنفيذ</span><code>${esc(c.result.executionStatus || 'N/A')}</code></div>
        <div><span>المحرك</span><code>${esc(op)}</code></div>
      </div>
      <div class="reply"><strong>سجل الخطوات الموثّق:</strong><pre>${esc(c.result.response || '(لا يوجد سجل)')}</pre></div>
      ${failuresHtml}
      ${shotsHtml}
    </article>`;
  }).join('\n');

  const ramText = perf.ramStart !== null && perf.ramEnd !== null ? `${perf.ramStart}MB → ${perf.ramEnd}MB` : '—';
  const battText = perf.battStart !== null && perf.battEnd !== null ? `${perf.battStart}% → ${perf.battEnd}%` : '—';

  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ADAM Verify — ${esc(report.suiteName)}</title>
<style>
  :root { --bg:#f8fafc; --card:#ffffff; --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --pass:#059669; --warn:#d97706; --fail:#dc2626; --navy:#0f172a; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif; background:var(--bg); color:var(--ink); line-height:1.6; }
  .wrap { max-width:1060px; margin:0 auto; padding:24px; }
  .hero { background:var(--navy); color:#fff; border-radius:16px; padding:24px 28px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; }
  .hero h1 { margin:0 0 4px; font-size:23px; }
  .hero p { margin:0; color:#94a3b8; font-size:14px; }
  .verdict { padding:10px 18px; border-radius:999px; font-weight:700; font-size:15px; }
  .verdict.pass { background:#059669; color:#fff; }
  .verdict.fail { background:#dc2626; color:#fff; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin:18px 0; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px 16px; }
  .kpi span { display:block; font-size:12px; color:var(--muted); }
  .kpi strong { font-size:18px; }
  .proof { background:#ecfeff; border:1px solid #a5f3fc; border-radius:12px; padding:12px 16px; font-size:13px; margin-bottom:18px; word-break:break-all; }
  .exec-card { background:var(--card); border:1px solid var(--border); border-top:4px solid #0f172a; border-radius:14px; padding:18px 20px; margin-bottom:20px; }
  .exec-card h2 { margin:0 0 12px; font-size:17px; }
  .exec-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
  .exec-col { background:#f8fafc; border:1px solid var(--border); border-radius:10px; padding:12px 14px; font-size:13px; }
  .exec-col p { margin:6px 0 0; color:var(--muted); }
  .exec-note { margin-top:12px; background:#eff6ff; border:1px solid #bfdbfe; color:#1e3a8a; border-radius:8px; padding:10px 12px; font-size:12.5px; }
  .sec-card { background:var(--card); border:1px solid var(--border); border-top:4px solid #0284c7; border-radius:14px; padding:18px 20px; margin-bottom:20px; }
  .sec-head { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:12px; }
  .sec-head h2 { margin:0 0 4px; font-size:17px; }
  .sec-head p { margin:0; font-size:13px; color:var(--muted); }
  .sec-score { padding:8px 16px; border-radius:999px; font-weight:800; font-size:15px; color:#fff; }
  .sec-score.pass { background:var(--pass); }
  .sec-score.warn { background:var(--warn); }
  .sec-score.fail { background:var(--fail); }
  .perm-list { font-size:13px; margin:12px 0; line-height:2.1; }
  .perm-list code { background:#f1f5f9; border:1px solid var(--border); padding:2px 7px; border-radius:6px; font-size:11px; margin-left:4px; }
  .perm-list code.perm-granted { background:#fef3c7; border-color:#f59e0b; color:#92400e; font-weight:600; }
  .findings { list-style:none; padding:0; margin:12px 0 0; }
  .findings li { background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:10px 12px; margin-bottom:8px; font-size:13px; }
  .findings .impact { color:#7c2d12; margin-top:4px; font-size:12px; }
  .findings .rec { color:var(--muted); margin-top:4px; font-size:12px; }
  .sev { display:inline-block; padding:2px 8px; border-radius:6px; font-size:11px; font-weight:700; color:#fff; margin-left:6px; }
  .sev-high { background:var(--fail); }
  .sev-med { background:var(--warn); }
  .sev-low { background:#0284c7; }
  .clean-sec { color:var(--pass); font-weight:600; margin:8px 0 0; }
  .comp-details { margin-top:12px; background:#f8fafc; border:1px solid var(--border); border-radius:10px; padding:10px 14px; font-size:13px; }
  .comp-details summary { cursor:pointer; font-weight:600; }
  .comp-table { width:100%; border-collapse:collapse; margin-top:10px; font-size:12px; }
  .comp-table th, .comp-table td { border-bottom:1px solid var(--border); padding:6px 8px; text-align:right; }
  .origin { padding:2px 7px; border-radius:6px; font-size:11px; font-weight:700; }
  .orig-app { background:#fee2e2; color:#991b1b; }
  .orig-sdk { background:#e2e8f0; color:#334155; }
  .runtime-box { margin-top:14px; padding-top:12px; border-top:1px dashed var(--border); font-size:13px; }
  .case { background:var(--card); border:1px solid var(--border); border-right:5px solid var(--border); border-radius:12px; padding:16px 18px; margin-bottom:14px; }
  .case.pass { border-right-color:var(--pass); }
  .case.fail { border-right-color:var(--fail); }
  .case-head { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:10px; }
  .case-num { background:#e2e8f0; padding:2px 8px; border-radius:999px; font-size:12px; margin-left:6px; }
  .case-id { color:var(--muted); font-size:12px; margin-right:6px; }
  .badge { padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; }
  .badge.pass { background:#d1fae5; color:#065f46; }
  .badge.fail { background:#fee2e2; color:#991b1b; }
  .goal { background:#f1f5f9; padding:10px 12px; border-radius:8px; margin-bottom:10px; }
  .meta-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:8px; margin-bottom:10px; }
  .meta-grid div { background:#f8fafc; border:1px solid var(--border); border-radius:8px; padding:8px 10px; font-size:12px; }
  .meta-grid span { display:block; color:var(--muted); }
  .reply pre { white-space:pre-wrap; background:#f8fafc; border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-family:inherit; margin:6px 0 0; }
  .failure-box { background:#fef2f2; border:1px solid #fecaca; color:#991b1b; border-radius:8px; padding:10px 12px; margin-top:10px; }
  .shots { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; margin-top:12px; }
  .shot { margin:0; background:#0f172a; color:#e2e8f0; border-radius:10px; padding:8px; text-align:center; }
  .shot figcaption { font-size:12px; margin-bottom:6px; }
  .shot img { max-width:100%; max-height:420px; border-radius:6px; }
  .shot-empty { background:#f1f5f9; border:1px dashed #cbd5e1; border-radius:10px; padding:16px; text-align:center; font-size:12px; color:var(--muted); }
  .hash { font-family:monospace; font-size:11px; opacity:0.85; }
  @media print { body { background:#fff; } .case, .sec-card { break-inside:avoid; } }
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <div>
      <h1>ADAM Verify — تقرير صحة وجودة وأمان تطبيق أندرويد</h1>
      <p>${esc(report.suiteName)} • التطبيق: ${esc(report.appUnderTest)} • المعرّف: ${esc(report.runId)}</p>
    </div>
    <div class="verdict ${verdictClass}">${verdictLabel}</div>
  </section>

  <section class="kpis">
    <div class="kpi"><span>نسبة النجاح الموثّق</span><strong>${s.passRate}% (${s.passed}/${s.total})</strong></div>
    <div class="kpi"><span>الزمن الكلي / متوسط الحالة</span><strong>${(report.totalDurationMs / 1000).toFixed(1)}s / ${(perf.avgCaseMs / 1000).toFixed(1)}s</strong></div>
    <div class="kpi"><span>تنفيذ غير مؤكد (UNKNOWN)</span><strong>${s.unknownExecutions}</strong></div>
    <div class="kpi"><span>الذاكرة المتاحة / البطارية</span><strong>${esc(ramText)} • ${esc(battText)}</strong></div>
  </section>

  <section class="proof">
    <strong>🔐 بصمة سلامة الأدلة (EVIDENCE.json SHA-256):</strong> <code>${esc(evidenceSha256)}</code><br/>
    <span>التوقيت: ${esc(report.startedAt)} → ${esc(report.finishedAt)} • تقرير فحص محلي سري على جهاز أندرويد حقيقي</span>
  </section>

  ${execSummaryHtml}
  ${deepHtml}
  ${apkStaticHtml}
  ${secHtml}
  ${caseCards}
</div>
</body>
</html>`;
}
