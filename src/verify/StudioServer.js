/**
 * StudioServer — Zero-dependency loopback-only Executive Web Dashboard &
 * No-Code Visual Suite Builder for ADAM Verify & Watch (127.0.0.1:4100).
 *
 * Security boundaries:
 * - Binds strictly to 127.0.0.1 (never 0.0.0.0).
 * - Strict path containment for serving files under reportsDir.
 * - Bridge Bearer token stays server-side only (never sent to browser JS).
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import AdamVerifyRunner from './AdamVerifyRunner.js';

const LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i;
const LOOPBACK_ORIGIN_RE = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i;

function constantTimeEquals(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function isAllowedLoopbackHost(hostHeader) {
  if (!hostHeader) return true; // HTTP/1.0 or synthetic requests without Host
  return LOOPBACK_HOST_RE.test(String(hostHeader).trim());
}

function isAllowedOrigin(req) {
  const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  const origin = req.headers.origin;
  if (origin && !LOOPBACK_ORIGIN_RE.test(String(origin).trim())) return false;
  return true;
}

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store'
};

export function discoverReports(reportsDir) {
  const root = path.resolve(reportsDir);
  const audits = [];
  const watches = [];
  const radars = [];
  const benchmarks = [];

  if (!fs.existsSync(root)) return { audits, watches, radars, benchmarks };

  function walk(dir, depth = 0) {
    if (depth > 3) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (ent.isDirectory()) {
        if (ent.name === 'node_modules' || ent.name === 'suites-local' || ent.name === 'watchlists' || ent.name === 'history' || ent.name === 'drafts') continue;
        walk(path.join(dir, ent.name), depth + 1);
      } else if (ent.isFile()) {
        const full = path.join(dir, ent.name);
        const relDir = path.relative(root, dir).replace(/\\/g, '/');
        if (ent.name === 'EVIDENCE.json') {
          try {
            const j = JSON.parse(fs.readFileSync(full, 'utf8'));
            audits.push({
              runId: j.runId,
              suiteName: j.suiteName,
              appUnderTest: j.appUnderTest,
              finishedAt: j.finishedAt,
              durationMs: j.totalDurationMs,
              verdict: j.summary?.verdict,
              passed: j.summary?.passed,
              total: j.summary?.total,
              passRate: j.summary?.passRate,
              securityScore: j.securityAudit?.ok ? j.securityAudit.score : null,
              securityGrade: j.securityAudit?.ok ? j.securityAudit.grade : null,
              jankyPercent: j.deepProfile?.graphics?.jankyPercent ?? null,
              totalPssMb: j.deepProfile?.memory?.totalPssMb ?? null,
              htmlUrl: `/reports/${relDir ? `${relDir}/` : ''}REPORT.html`,
              junitExists: fs.existsSync(path.join(dir, 'JUNIT.xml')),
              junitUrl: `/reports/${relDir ? `${relDir}/` : ''}JUNIT.xml`
            });
          } catch {}
        } else if (ent.name === 'HISTORY.json') {
          try {
            const j = JSON.parse(fs.readFileSync(full, 'utf8'));
            watches.push({
              folder: relDir || 'root',
              uptimePercent: j.uptimePercent,
              totalRuns: j.totalRuns,
              passedRuns: j.passedRuns,
              failedRuns: j.failedRuns,
              lastStatus: j.lastStatus,
              latestHtmlUrl: fs.existsSync(path.join(dir, 'latest', 'REPORT.html'))
                ? `/reports/${relDir ? `${relDir}/` : ''}latest/REPORT.html` : null
            });
          } catch {}
        } else if (ent.name === 'DIFF_SUMMARY.json') {
          try {
            const j = JSON.parse(fs.readFileSync(full, 'utf8'));
            radars.push({
              folder: relDir || 'root',
              scannedAt: j.scannedAt,
              totalAudited: j.totalAudited,
              changedCount: j.changedCount,
              regressionCount: j.regressionCount,
              htmlUrl: `/reports/${relDir ? `${relDir}/` : ''}DIFF_REPORT.html`
            });
          } catch {}
        } else if (ent.name === 'BENCHMARK.json') {
          try {
            const j = JSON.parse(fs.readFileSync(full, 'utf8'));
            benchmarks.push({
              folder: relDir || 'root',
              generatedAt: j.generatedAt,
              auditedCount: j.auditedCount,
              htmlUrl: `/reports/${relDir ? `${relDir}/` : ''}BENCHMARK.html`
            });
          } catch {}
        }
      }
    }
  }

  walk(root, 0);
  audits.sort((a, b) => String(b.finishedAt || '').localeCompare(String(a.finishedAt || '')));
  return { audits, watches, radars, benchmarks };
}

function renderStudioHtml(studioToken) {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ADAM Verify Studio — لوحة القيادة التنفيذية وباني الاختبارات</title>
<style>
  :root { --bg:#0b1120; --panel:#111827; --card:#1e293b; --ink:#f8fafc; --muted:#94a3b8; --border:#334155; --accent:#38bdf8; --pass:#10b981; --warn:#f59e0b; --fail:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif; background:var(--bg); color:var(--ink); line-height:1.6; }
  header { background:var(--panel); border-bottom:1px solid var(--border); padding:16px 24px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  header h1 { margin:0; font-size:20px; }
  .tabs { display:flex; gap:8px; }
  .tab { background:var(--card); color:var(--ink); border:1px solid var(--border); padding:8px 16px; border-radius:999px; cursor:pointer; font-weight:600; font-size:13px; }
  .tab.active { background:var(--accent); color:#0b1120; border-color:var(--accent); }
  main { max-width:1240px; margin:0 auto; padding:22px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:20px; }
  .kpi { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px 16px; }
  .kpi span { display:block; font-size:12px; color:var(--muted); }
  .kpi strong { font-size:22px; }
  .section-title { font-size:16px; margin:20px 0 10px; color:#e2e8f0; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:12px; overflow:hidden; font-size:13px; }
  th, td { padding:11px 13px; border-bottom:1px solid #1f2937; text-align:right; }
  th { background:var(--card); color:#e2e8f0; }
  a.btn, button.btn { display:inline-block; background:var(--accent); color:#0b1120; text-decoration:none; border:none; padding:6px 12px; border-radius:8px; font-weight:700; font-size:12px; cursor:pointer; margin-left:4px; }
  button.btn-sec { background:var(--card); color:var(--ink); border:1px solid var(--border); }
  .pill { padding:3px 9px; border-radius:999px; font-size:11px; font-weight:800; }
  .pill.pass { background:var(--pass); color:#fff; }
  .pill.fail { background:var(--fail); color:#fff; }
  .pill.warn { background:var(--warn); color:#111827; }
  .builder-grid { display:grid; grid-template-columns:300px 1fr 1fr; gap:14px; }
  @media (max-width:980px) { .builder-grid { grid-template-columns:1fr; } }
  .box { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px; }
  .screen-img { width:100%; border-radius:8px; border:1px solid var(--border); background:#000; }
  .node-list { max-height:540px; overflow:auto; }
  .node-item { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:8px 10px; margin-bottom:8px; font-size:12px; }
  .node-item code { color:#7dd3fc; font-size:11px; }
  textarea { width:100%; height:460px; background:#020617; color:#a7f3d0; border:1px solid var(--border); border-radius:8px; padding:10px; font-family:monospace; font-size:12px; direction:ltr; text-align:left; }
  .hidden { display:none; }
</style>
</head>
<body>
<header>
  <h1>🛡️ ADAM Verify Studio — لوحة الجودة والأمان وباني الاختبارات</h1>
  <div class="tabs">
    <button class="tab active" onclick="switchTab('hub', this)">📊 لوحة التقارير والمراقبة</button>
    <button class="tab" onclick="switchTab('builder', this)">🧩 باني الاختبارات البصري (No-Code)</button>
  </div>
</header>
<main>
  <section id="tab-hub">
    <div class="kpis" id="kpi-row"></div>
    <h2 class="section-title">📋 أحدث تقارير التدقيق (QA + الأداء + الأمان)</h2>
    <table>
      <thead><tr><th>التطبيق / الحزمة</th><th>النتيجة</th><th>الأمان</th><th>الأداء (Jank / PSS)</th><th>الزمن</th><th>الملفات</th></tr></thead>
      <tbody id="audits-body"><tr><td colspan="6">جاري التحميل...</td></tr></tbody>
    </table>
    <h2 class="section-title">📡 رادار التحديثات والمراقبة 24/7 والمقارنات</h2>
    <div id="extra-lists" class="kpis"></div>
  </section>

  <section id="tab-builder" class="hidden">
    <div style="margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <button class="btn" onclick="refreshScreen()">📸 تحديث شاشة الهاتف الحية</button>
      <button class="btn btn-sec" onclick="addLaunchStep()">+ إضافة فتح التطبيق الحالي</button>
      <button class="btn btn-sec" onclick="addScrollStep()">+ إضافة تمرير (Scroll)</button>
      <button class="btn btn-sec" onclick="addBackStep()">+ رجوع (Back)</button>
      <button class="btn" style="background:#10b981;color:#fff" onclick="downloadSuite()">⬇️ تنزيل suite.json</button>
      <button class="btn" style="background:#f59e0b;color:#111827" onclick="runSuiteLive()">▶ تشغيل الاختبار حياً الآن</button>
      <span id="builder-pkg" style="color:var(--muted);font-size:13px"></span>
    </div>
    <div id="run-status" style="margin-bottom:10px;font-size:13px"></div>
    <div class="builder-grid">
      <div class="box">
        <strong>شاشة الهاتف الحية (انقر مباشرة على أي عنصر!)</strong>
        <div id="shot-wrap" style="margin-top:8px;color:var(--muted);font-size:12px">اضغط «تحديث شاشة الهاتف» لالتقاط الواجهة الحالية.</div>
        <div id="picked-node" style="margin-top:8px;font-size:12px"></div>
      </div>
      <div class="box">
        <strong>العناصر المرئية (انقر للإضافة للسيناريو)</strong>
        <div id="nodes-wrap" class="node-list" style="margin-top:8px"></div>
      </div>
      <div class="box">
        <strong>ملف الاختبار الجاهز (JSON)</strong>
        <textarea id="suite-json" spellcheck="false"></textarea>
      </div>
    </div>
  </section>
</main>
<script>
const STUDIO_TOKEN = ${JSON.stringify(studioToken)};
function escHtml(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
const suiteModel = {
  name: "Custom Visual QA Suite",
  appUnderTest: "Android App",
  appPackage: "",
  captureScreenshots: true,
  captureDeviceTelemetry: true,
  runSecurityAudit: true,
  deepProfile: true,
  cases: [{ id: "flow-01", title: "الرحلة الأساسية", mode: "ui-flow", steps: [], expect: { status: "completed", verified: true } }]
};

function renderJson() {
  document.getElementById('suite-json').value = JSON.stringify(suiteModel, null, 2);
}

function switchTab(id, btn) {
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('tab-hub').classList.toggle('hidden', id !== 'hub');
  document.getElementById('tab-builder').classList.toggle('hidden', id !== 'builder');
  if (id === 'builder') renderJson();
}

async function loadReports() {
  const res = await fetch('/api/reports');
  const data = await res.json();
  const passAudits = data.audits.filter(a => a.verdict === 'PASS_VERIFIED').length;
  document.getElementById('kpi-row').innerHTML =
    '<div class="kpi"><span>إجمالي تقارير التدقيق</span><strong>' + data.audits.length + '</strong></div>' +
    '<div class="kpi"><span>تقارير ناجحة 100%</span><strong>' + passAudits + ' / ' + data.audits.length + '</strong></div>' +
    '<div class="kpi"><span>مراقبات Watch النشطة</span><strong>' + data.watches.length + '</strong></div>' +
    '<div class="kpi"><span>رادارات التحديث / المقارنات</span><strong>' + (data.radars.length + data.benchmarks.length) + '</strong></div>';

  const tbody = document.getElementById('audits-body');
  if (!data.audits.length) {
    tbody.innerHTML = '<tr><td colspan="6">لا توجد تقارير بعد داخل مجلد reports/</td></tr>';
  } else {
    tbody.innerHTML = data.audits.map(a => {
      const cls = a.verdict === 'PASS_VERIFIED' ? 'pass' : 'fail';
      const sec = a.securityScore !== null ? a.securityScore + '/100 (' + a.securityGrade + ')' : '—';
      const perf = (a.jankyPercent !== null ? a.jankyPercent + '% Jank' : '—') + (a.totalPssMb !== null ? ' • ' + a.totalPssMb + 'MB' : '');
      const junitBtn = a.junitExists ? '<a class="btn btn-sec" href="' + a.junitUrl + '" target="_blank">JUNIT.xml</a>' : '';
      return '<tr><td><strong>' + (a.appUnderTest || a.suiteName) + '</strong><br/><span style="color:#94a3b8;font-size:11px">' + (a.runId || '') + '</span></td>' +
        '<td><span class="pill ' + cls + '">' + a.verdict + ' (' + a.passed + '/' + a.total + ')</span></td>' +
        '<td>' + sec + '</td><td>' + perf + '</td><td>' + ((a.durationMs || 0) / 1000).toFixed(1) + 's</td>' +
        '<td><a class="btn" href="' + a.htmlUrl + '" target="_blank">فتح التقرير</a>' + junitBtn + '</td></tr>';
    }).join('');
  }

  const extras = [];
  for (const w of data.watches) extras.push('<div class="kpi"><span>🛡️ Watch: ' + w.folder + '</span><strong>' + w.uptimePercent + '% Uptime</strong><div style="margin-top:6px">' + (w.latestHtmlUrl ? '<a class="btn" href="' + w.latestHtmlUrl + '" target="_blank">آخر تقرير</a>' : '') + '</div></div>');
  for (const r of data.radars) extras.push('<div class="kpi"><span>📡 Radar: ' + r.folder + '</span><strong>' + r.totalAudited + ' تطبيقات (' + r.changedCount + ' تغيّر)</strong><div style="margin-top:6px"><a class="btn" href="' + r.htmlUrl + '" target="_blank">فتح الرادار</a></div></div>');
  for (const b of data.benchmarks) extras.push('<div class="kpi"><span>🏆 Benchmark: ' + b.folder + '</span><strong>' + b.auditedCount + ' تطبيقات</strong><div style="margin-top:6px"><a class="btn" href="' + b.htmlUrl + '" target="_blank">فتح المقارنة</a></div></div>');
  document.getElementById('extra-lists').innerHTML = extras.join('') || '<div class="kpi"><span>لا توجد مراقبات إضافية بعد</span></div>';
}

let currentPkg = '';
function makeSelector(n) {
  if (n.resourceId) return { resourceId: n.resourceId };
  if (n.text) return { textContains: n.text.slice(0, 35) };
  if (n.contentDescription) return { descriptionContains: n.contentDescription.slice(0, 35) };
  return { className: (n.className || '').split('.').pop() };
}
function pushStep(step) { suiteModel.cases[0].steps.push(step); renderJson(); }
function addLaunchStep() { if (currentPkg) pushStep({ op: 'launchApp', packageName: currentPkg, waitMs: 1800 }); }
function addScrollStep() { pushStep({ op: 'scroll', direction: 'forward', waitMs: 800 }); }
function addBackStep() { pushStep({ op: 'navigateBack', waitMs: 700 }); }

async function refreshScreen() {
  document.getElementById('nodes-wrap').innerHTML = 'جاري قراءة شاشة الهاتف...';
  const res = await fetch('/api/live-screen', { headers: { 'x-studio-token': STUDIO_TOKEN } });
  const data = await res.json();
  if (!data.ok) {
    document.getElementById('nodes-wrap').innerHTML = '<div style="color:#f87171">تعذر الاتصال بالجسر: ' + escHtml(data.error || 'OFFLINE') + '</div>';
    return;
  }
  currentPkg = data.state.packageName || '';
  suiteModel.appPackage = currentPkg;
  suiteModel.appUnderTest = currentPkg;
  document.getElementById('builder-pkg').textContent = 'الحزمة الحالية: ' + currentPkg;
  renderJson();
  if (data.screenshot && data.screenshot.base64) {
    document.getElementById('shot-wrap').innerHTML = '<img id="live-img" class="screen-img" style="cursor:crosshair" onclick="pickByClick(event)" src="data:' + escHtml(data.screenshot.mimeType || 'image/jpeg') + ';base64,' + escHtml(data.screenshot.base64) + '" />';
  }
  const allVisible = (data.state.nodes || []).filter(n => n.visible && n.bounds);
  window._allVisibleNodes = allVisible;
  const nodes = (data.state.nodes || []).filter(n => n.visible && (n.text || n.contentDescription || n.resourceId || n.clickable || n.editable)).slice(0, 40);
  window._liveNodes = nodes;
  document.getElementById('nodes-wrap').innerHTML = nodes.map((n, i) => {
    const label = n.text || n.contentDescription || '(بدون نص)';
    return '<div class="node-item"><div><strong>' + escHtml((n.className || '').split('.').pop()) + '</strong> <code>' + escHtml(n.resourceId || '') + '</code></div>' +
      '<div style="color:#cbd5e1;margin:3px 0">' + escHtml(label.slice(0, 60)) + '</div>' +
      '<button class="btn" onclick="addNodeStep(' + i + ',\\'tap\\')">+ tap</button>' +
      (n.editable ? '<button class="btn" onclick="addNodeStep(' + i + ',\\'typeText\\')">+ typeText</button>' : '') +
      '<button class="btn btn-sec" onclick="addNodeStep(' + i + ',\\'assertVisible\\')">+ assert</button></div>';
  }).join('');
}

window.addNodeStep = function(idx, op) {
  const n = window._liveNodes[idx];
  const sel = makeSelector(n);
  if (op === 'typeText') pushStep({ op: 'typeText', selector: sel, text: 'قيمة_الاختبار', waitMs: 500 });
  else if (op === 'tap') pushStep({ op: 'tap', selector: sel, waitMs: 900 });
  else pushStep({ op: 'assertVisible', selector: sel });
};

function downloadSuite() {
  const blob = new Blob([document.getElementById('suite-json').value], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = (currentPkg || 'adam-suite') + '.json';
  a.click();
}

window.pickByClick = function(ev) {
  const img = ev.target;
  const rect = img.getBoundingClientRect();
  const nodes = window._allVisibleNodes || [];
  if (!nodes.length) return;
  let maxR = 1080, maxB = 2400;
  for (const n of nodes) {
    if (n.bounds.right > maxR) maxR = n.bounds.right;
    if (n.bounds.bottom > maxB) maxB = n.bounds.bottom;
  }
  const x = ((ev.clientX - rect.left) / rect.width) * maxR;
  const y = ((ev.clientY - rect.top) / rect.height) * maxB;
  const hits = nodes.filter(n => x >= n.bounds.left && x <= n.bounds.right && y >= n.bounds.top && y <= n.bounds.bottom);
  hits.sort((a, b) => ((a.bounds.right - a.bounds.left) * (a.bounds.bottom - a.bounds.top)) - ((b.bounds.right - b.bounds.left) * (b.bounds.bottom - b.bounds.top)));
  const best = hits.find(n => n.clickable || n.editable || n.text || n.resourceId) || hits[0];
  if (!best) return;
  window._pickedNode = best;
  const lbl = best.text || best.contentDescription || best.resourceId || (best.className || '').split('.').pop();
  document.getElementById('picked-node').innerHTML =
    '<div class="node-item"><strong>🎯 العنصر المحدد:</strong> ' + escHtml(lbl) + '<br/><code>' + escHtml(best.resourceId || '') + '</code><div style="margin-top:6px">' +
    '<button class="btn" onclick="pushStep({op:\\'tap\\',selector:makeSelector(window._pickedNode),waitMs:900})">+ tap</button>' +
    (best.editable ? '<button class="btn" onclick="pushStep({op:\\'typeText\\',selector:makeSelector(window._pickedNode),text:\\'قيمة_الاختبار\\',waitMs:500})">+ typeText</button>' : '') +
    '<button class="btn btn-sec" onclick="pushStep({op:\\'assertVisible\\',selector:makeSelector(window._pickedNode)})">+ assert</button></div></div>';
};

async function runSuiteLive() {
  const box = document.getElementById('run-status');
  box.innerHTML = '⏳ جاري تنفيذ الحزمة حياً على الهاتف...';
  try {
    const suite = JSON.parse(document.getElementById('suite-json').value);
    const res = await fetch('/api/run', { method: 'POST', headers: { 'content-type': 'application/json', 'x-studio-token': STUDIO_TOKEN }, body: JSON.stringify(suite) });
    const data = await res.json();
    if (!data.ok) { box.innerHTML = '<span style="color:#f87171">❌ خطأ: ' + (data.error || 'RUN_FAILED') + '</span>'; return; }
    box.innerHTML = '✅ انتهى التنفيذ: <strong>' + data.verdict + ' (' + data.passed + '/' + data.total + ')</strong> • <a class="btn" href="' + data.htmlUrl + '" target="_blank">فتح REPORT.html</a> <a class="btn btn-sec" href="' + data.junitUrl + '" target="_blank">JUNIT.xml</a>';
    loadReports();
  } catch (e) {
    box.innerHTML = '<span style="color:#f87171">❌ JSON غير صالح أو خطأ اتصال: ' + e.message + '</span>';
  }
}

loadReports();
</script>
</body>
</html>`;
}

export function createStudioServer(options = {}) {
  const reportsDir = path.resolve(options.reportsDir || 'reports');
  const bridgeUrl = String(options.bridgeUrl || process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765').replace(/\/$/, '');
  const token = String(options.token || process.env.ANDROID_BRIDGE_TOKEN || '');
  const studioToken = String(options.studioToken || randomBytes(32).toString('hex'));
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  const server = http.createServer(async (req, res) => {
    try {
      // Defense against DNS Rebinding attacks targeting loopback servers
      if (!isAllowedLoopbackHost(req.headers.host)) {
        res.writeHead(403, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ ok: false, error: 'DNS_REBINDING_BLOCKED' }));
      }

      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = decodeURIComponent(urlObj.pathname);

      // Defense against Cross-Site Request Forgery (CSRF) on all API endpoints
      if (pathname.startsWith('/api/') && !isAllowedOrigin(req)) {
        res.writeHead(403, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ ok: false, error: 'CROSS_ORIGIN_BLOCKED' }));
      }

      if (pathname === '/api/health') {
        res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ ok: true, service: 'ADAM Verify Studio', reportsDir }));
      }

      if (pathname === '/api/reports') {
        res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify(discoverReports(reportsDir)));
      }

      if (pathname === '/api/run' && req.method === 'POST') {
        if (!constantTimeEquals(req.headers['x-studio-token'], studioToken)) {
          res.writeHead(403, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: false, error: 'INVALID_STUDIO_TOKEN' }));
        }
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 512 * 1024) {
            res.writeHead(413, { ...SECURITY_HEADERS, 'content-type': 'application/json' });
            return res.end(JSON.stringify({ ok: false, error: 'PAYLOAD_TOO_LARGE' }));
          }
          chunks.push(chunk);
        }
        const suite = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const runFolder = `studio-run-${Date.now()}`;
        const runner = options.runner || new AdamVerifyRunner({
          bridgeUrl,
          token,
          fetchImpl
        });
        const { report, evidenceSha256 } = await runner.runSuite(suite, {
          runId: runFolder,
          outputDir: path.join(reportsDir, runFolder),
          disableDeepProfile: options.disableDeepProfile
        });
        res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({
          ok: true,
          runId: report.runId,
          verdict: report.summary.verdict,
          passed: report.summary.passed,
          total: report.summary.total,
          sha256: evidenceSha256,
          htmlUrl: `/reports/${runFolder}/REPORT.html`,
          junitUrl: `/reports/${runFolder}/JUNIT.xml`
        }));
      }

      if (pathname === '/api/live-screen') {
        if (!constantTimeEquals(req.headers['x-studio-token'], studioToken)) {
          res.writeHead(403, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: false, error: 'INVALID_STUDIO_TOKEN' }));
        }
        if (!token) {
          res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: false, error: 'ANDROID_BRIDGE_TOKEN_NOT_SET' }));
        }
        try {
          const [stRes, shRes] = await Promise.all([
            fetchImpl(`${bridgeUrl}/screen/state`, { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(6000) }),
            fetchImpl(`${bridgeUrl}/screen/screenshot`, { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(6000) })
          ]);
          const state = stRes.ok ? await stRes.json() : { ok: false };
          const screenshot = shRes.ok ? await shRes.json() : { ok: false };
          res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: Boolean(state?.ok), state, screenshot }));
        } catch (e) {
          res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: false, error: e?.message || 'BRIDGE_UNREACHABLE' }));
        }
      }

      if (pathname.startsWith('/reports/')) {
        const rel = pathname.slice('/reports/'.length);
        const resolved = path.resolve(reportsDir, rel);
        if (!resolved.startsWith(reportsDir + path.sep) && resolved !== reportsDir) {
          res.writeHead(403, { ...SECURITY_HEADERS, 'content-type': 'text/plain' });
          return res.end('Forbidden');
        }
        if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
          res.writeHead(404, { ...SECURITY_HEADERS, 'content-type': 'text/plain' });
          return res.end('Not found');
        }
        const ext = path.extname(resolved).toLowerCase();
        const ct = ext === '.html' ? 'text/html; charset=utf-8'
          : ext === '.xml' ? 'application/xml; charset=utf-8'
          : ext === '.json' ? 'application/json; charset=utf-8'
          : 'text/plain; charset=utf-8';
        res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': ct });
        return res.end(fs.readFileSync(resolved));
      }

      if (pathname === '/' || pathname === '/index.html') {
        res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'text/html; charset=utf-8' });
        return res.end(renderStudioHtml(studioToken));
      }

      res.writeHead(404, { ...SECURITY_HEADERS, 'content-type': 'text/plain' });
      res.end('Not Found');
    } catch (err) {
      res.writeHead(500, { ...SECURITY_HEADERS, 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err?.message || 'INTERNAL_ERROR' }));
    }
  });
  server.studioToken = studioToken;
  return server;
}
