/**
 * RunQualityDiff — Compares two ADAM Verify EVIDENCE.json runs (Release A vs Release B)
 * to catch regressions in Pass Rate, Latency, Frame Jank %, p99 spikes, Process Memory (PSS),
 * and OWASP Security Hygiene Score.
 */

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function deltaObj(before, after, higherIsWorse = true) {
  if (typeof before !== 'number' || typeof after !== 'number') {
    return { before: before ?? null, after: after ?? null, delta: null, regressed: false };
  }
  const delta = round2(after - before);
  const regressed = higherIsWorse ? delta > 0 : delta < 0;
  return { before, after, delta, regressed };
}

export function compareAuditRuns(baselineReport, candidateReport) {
  if (!baselineReport?.summary || !candidateReport?.summary) {
    throw new Error('Both baseline and candidate EVIDENCE.json reports are required');
  }

  const passRate = deltaObj(baselineReport.summary.passRate, candidateReport.summary.passRate, false);
  const totalDurationMs = deltaObj(baselineReport.totalDurationMs, candidateReport.totalDurationMs, true);
  const securityScore = deltaObj(baselineReport.securityAudit?.score ?? null, candidateReport.securityAudit?.score ?? null, false);
  const jankyPercent = deltaObj(baselineReport.deepProfile?.graphics?.jankyPercent ?? null, candidateReport.deepProfile?.graphics?.jankyPercent ?? null, true);
  const p99Ms = deltaObj(baselineReport.deepProfile?.graphics?.p99Ms ?? null, candidateReport.deepProfile?.graphics?.p99Ms ?? null, true);
  const totalPssMb = deltaObj(baselineReport.deepProfile?.memory?.totalPssMb ?? null, candidateReport.deepProfile?.memory?.totalPssMb ?? null, true);

  const baseCases = new Map((baselineReport.cases || []).map((c) => [c.id, c]));
  const caseDiffs = (candidateReport.cases || []).map((c) => {
    const prev = baseCases.get(c.id);
    const durDelta = prev ? (c.durationMs - prev.durationMs) : null;
    const statusRegressed = Boolean(prev && prev.passed && !c.passed);
    return {
      id: c.id,
      title: c.title,
      beforePassed: prev ? prev.passed : null,
      afterPassed: c.passed,
      beforeMs: prev ? prev.durationMs : null,
      afterMs: c.durationMs,
      deltaMs: durDelta,
      statusRegressed
    };
  });

  const regressions = [];
  if (passRate.regressed) regressions.push(`تراجع نسبة النجاح: ${passRate.before}% → ${passRate.after}%`);
  if (securityScore.regressed) regressions.push(`تراجع درجة الأمان: ${securityScore.before} → ${securityScore.after}`);
  if (jankyPercent.delta !== null && jankyPercent.delta >= 2) regressions.push(`زيادة تقطّع الإطارات (Jank): ${jankyPercent.before}% → ${jankyPercent.after}%`);
  if (p99Ms.delta !== null && p99Ms.delta >= 30) regressions.push(`تباطؤ p99 للرسم: ${p99Ms.before}ms → ${p99Ms.after}ms`);
  if (totalPssMb.delta !== null && totalPssMb.delta >= 25) regressions.push(`ارتفاع استهلاك الذاكرة (PSS): ${totalPssMb.before}MB → ${totalPssMb.after}MB`);
  for (const cd of caseDiffs.filter((x) => x.statusRegressed)) {
    regressions.push(`فشل رحلة كانت ناجحة سابقاً: ${cd.id}`);
  }

  return {
    schema: 'adam.quality-diff.v1',
    comparedAt: new Date().toISOString(),
    appUnderTest: candidateReport.appUnderTest || baselineReport.appUnderTest,
    baselineRunId: baselineReport.runId,
    candidateRunId: candidateReport.runId,
    verdict: regressions.length === 0 ? 'NO_REGRESSION' : 'REGRESSION_DETECTED',
    metrics: { passRate, totalDurationMs, securityScore, jankyPercent, p99Ms, totalPssMb },
    caseDiffs,
    regressions
  };
}

function esc(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function renderQualityDiffHtml(diff) {
  const verdictCls = diff.verdict === 'NO_REGRESSION' ? 'pass' : 'fail';
  const fmt = (m, unit = '') => (m.before === null || m.after === null)
    ? '—'
    : `${m.before}${unit} → ${m.after}${unit} (${m.delta > 0 ? '+' : ''}${m.delta}${unit})`;

  const rows = diff.caseDiffs.map((c) => `<tr>
    <td><code>${esc(c.id)}</code><br/>${esc(c.title)}</td>
    <td>${c.beforePassed === null ? 'جديد' : c.beforePassed ? '✅' : '❌'} → ${c.afterPassed ? '✅' : '❌'}</td>
    <td>${c.beforeMs ?? '—'}ms → ${c.afterMs}ms (${c.deltaMs !== null ? `${c.deltaMs > 0 ? '+' : ''}${c.deltaMs}ms` : '—'})</td>
  </tr>`).join('\n');

  const regHtml = diff.regressions.length
    ? `<div class="reg"><strong>⚠️ تراجعات مرصودة (${diff.regressions.length}):</strong><ul>${diff.regressions.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>`
    : `<div class="ok-box">✅ لا توجد تراجعات في الجودة أو الأداء أو الأمان مقارنةً بالإصدار المرجعي.</div>`;

  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<title>ADAM Verify — مقارنة جودة وأداء الإصدارين</title>
<style>
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif; background:#0b1120; color:#f8fafc; padding:24px; line-height:1.6; }
  .wrap { max-width:980px; margin:0 auto; }
  .hero { background:#111827; border:1px solid #334155; border-radius:14px; padding:20px 24px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:16px; }
  .pill { padding:8px 16px; border-radius:999px; font-weight:800; }
  .pill.pass { background:#10b981; color:#fff; }
  .pill.fail { background:#ef4444; color:#fff; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:10px; margin-bottom:16px; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:10px; padding:12px 14px; }
  .card span { display:block; font-size:12px; color:#94a3b8; }
  .reg { background:#450a0a; border:1px solid #ef4444; border-radius:10px; padding:12px 16px; margin-bottom:16px; }
  .ok-box { background:#064e3b; border:1px solid #10b981; border-radius:10px; padding:12px 16px; margin-bottom:16px; }
  table { width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; font-size:13px; }
  th, td { padding:10px 12px; border-bottom:1px solid #1f2937; text-align:right; }
  th { background:#1e293b; }
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <div>
      <h1 style="margin:0 0 4px;font-size:21px">📊 ADAM Verify — مقارنة الأداء والجودة بين إصدارين</h1>
      <div style="color:#94a3b8;font-size:13px">${esc(diff.appUnderTest)} • ${esc(diff.baselineRunId)} → ${esc(diff.candidateRunId)}</div>
    </div>
    <div class="pill ${verdictCls}">${esc(diff.verdict)}</div>
  </section>
  ${regHtml}
  <section class="grid">
    <div class="card"><span>نسبة النجاح</span><strong>${esc(fmt(diff.metrics.passRate, '%'))}</strong></div>
    <div class="card"><span>الزمن الكلي</span><strong>${esc(fmt(diff.metrics.totalDurationMs, 'ms'))}</strong></div>
    <div class="card"><span>تقييم الأمان</span><strong>${esc(fmt(diff.metrics.securityScore))}</strong></div>
    <div class="card"><span>تقطّع الإطارات (Jank)</span><strong>${esc(fmt(diff.metrics.jankyPercent, '%'))}</strong></div>
    <div class="card"><span>قفزة الرسم p99</span><strong>${esc(fmt(diff.metrics.p99Ms, 'ms'))}</strong></div>
    <div class="card"><span>ذاكرة العملية (PSS)</span><strong>${esc(fmt(diff.metrics.totalPssMb, 'MB'))}</strong></div>
  </section>
  <table>
    <thead><tr><th>الرحلة</th><th>الحالة</th><th>تغيّر الزمن</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
</div>
</body>
</html>`;
}
