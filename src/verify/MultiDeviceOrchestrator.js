/**
 * MultiDeviceOrchestrator — Parallel real-device Android QA fleet runner.
 *
 * Executes a single declarative ADAM Verify suite concurrently across N devices
 * (either explicit device configs or auto-discovered ADB devices with dynamic
 * per-device loopback port forwarding), collecting per-device REPORT.html + JUNIT.xml
 * and generating a unified FLEET_REPORT.html + FLEET_SUMMARY.json + FLEET_SUMMARY.sha256.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import AdamVerifyRunner from './AdamVerifyRunner.js';
import { assertValidDeviceSerial } from './SafeAdb.js';

function resolveAdb() {
  if (process.env.ADB_PATH && fs.existsSync(process.env.ADB_PATH)) return process.env.ADB_PATH;
  if (process.env.LOCALAPPDATA) {
    const winAdb = path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk', 'platform-tools', 'adb.exe');
    if (fs.existsSync(winAdb)) return winAdb;
  }
  return 'adb';
}

export function discoverConnectedAdbDevices(options = {}) {
  const adb = options.adbExe || resolveAdb();
  const basePort = Number(options.basePort || 8765);
  const out = execFileSync(adb, ['devices', '-l'], { encoding: 'utf8', timeout: 10000 });
  const lines = out.split(/\r?\n/).slice(1).map((l) => l.trim()).filter(Boolean);
  const devices = [];

  for (const line of lines) {
    const parts = line.split(/\s+/);
    if (parts.length < 2 || parts[1] !== 'device') continue;
    const serial = assertValidDeviceSerial(parts[0]);
    const modelMatch = line.match(/model:([^\s]+)/);
    const model = modelMatch ? modelMatch[1] : serial;
    const port = basePort + devices.length;
    try {
      execFileSync(adb, ['-s', serial, 'forward', `tcp:${port}`, 'tcp:8765'], { timeout: 5000, stdio: 'ignore' });
    } catch {}
    devices.push({
      id: `dev-${devices.length + 1}-${serial.slice(0, 8)}`,
      serial,
      label: `${model} (${serial})`,
      bridgeUrl: `http://127.0.0.1:${port}`,
      token: options.defaultToken || process.env.ANDROID_BRIDGE_TOKEN || ''
    });
  }
  return devices;
}

function esc(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function renderFleetReportHtml(fleetSummary, sha256) {
  const verdictCls = fleetSummary.verdict === 'ALL_DEVICES_PASS' ? 'pass' : 'fail';
  const rows = fleetSummary.devices.map((d, idx) => {
    const cls = d.passed ? 'pass' : 'fail';
    const perf = d.jankyPercent !== null ? `${d.jankyPercent}% Jank / ${d.totalPssMb ?? '—'}MB` : '—';
    return `<tr>
      <td>${idx + 1}</td>
      <td><strong>${esc(d.label)}</strong><br/><code class="sub">${esc(d.id)}</code></td>
      <td><span class="pill ${cls}">${esc(d.verdict)} (${d.casesPassed}/${d.casesTotal})</span></td>
      <td>${((d.durationMs || 0) / 1000).toFixed(1)}s</td>
      <td>${esc(perf)}</td>
      <td>${d.securityScore !== null ? `${d.securityScore}/100` : '—'}</td>
      <td>${d.relativeHtml ? `<a class="btn" href="${esc(d.relativeHtml)}">تقرير الجهاز</a>` : esc(d.error || '—')}</td>
    </tr>`;
  }).join('\n');

  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<title>ADAM Verify Fleet — تقرير التشغيل المتوازي على عدة أجهزة</title>
<style>
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif; background:#0b1120; color:#f8fafc; padding:24px; line-height:1.6; }
  .wrap { max-width:1120px; margin:0 auto; }
  .hero { background:#111827; border:1px solid #334155; border-radius:14px; padding:22px 26px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:18px; }
  .pill { padding:4px 12px; border-radius:999px; font-weight:800; font-size:12px; color:#fff; }
  .pill.pass { background:#10b981; }
  .pill.fail { background:#ef4444; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:18px; }
  .kpi { background:#111827; border:1px solid #1f2937; border-radius:12px; padding:12px 16px; }
  .kpi span { display:block; font-size:12px; color:#94a3b8; }
  .kpi strong { font-size:20px; }
  table { width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:12px; overflow:hidden; font-size:13px; }
  th, td { padding:11px 13px; border-bottom:1px solid #1f2937; text-align:right; }
  th { background:#1e293b; }
  .sub { font-size:11px; color:#94a3b8; }
  a.btn { background:#38bdf8; color:#0b1120; text-decoration:none; padding:5px 11px; border-radius:8px; font-weight:700; font-size:12px; }
  .foot { margin-top:14px; font-size:12px; color:#94a3b8; word-break:break-all; }
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <div>
      <h1 style="margin:0 0 4px;font-size:22px">📱 ADAM Verify Fleet — مصفوفة الاختبار المتوازي على عدة أجهزة</h1>
      <div style="color:#94a3b8;font-size:13px">${esc(fleetSummary.suiteName)} • ${esc(fleetSummary.startedAt)}</div>
    </div>
    <div class="pill ${verdictCls}">${esc(fleetSummary.verdict)} (${fleetSummary.devicesPassed}/${fleetSummary.totalDevices})</div>
  </section>
  <section class="kpis">
    <div class="kpi"><span>إجمالي الأجهزة المتوازية</span><strong>${fleetSummary.totalDevices}</strong></div>
    <div class="kpi"><span>الأجهزة الناجحة</span><strong>${fleetSummary.devicesPassed}</strong></div>
    <div class="kpi"><span>الأجهزة الفاشلة</span><strong>${fleetSummary.devicesFailed}</strong></div>
    <div class="kpi"><span>الزمن الكلي المتوازي</span><strong>${(fleetSummary.totalDurationMs / 1000).toFixed(1)}s</strong></div>
  </section>
  <table>
    <thead><tr><th>#</th><th>الجهاز</th><th>الحكم</th><th>الزمن</th><th>الأداء</th><th>الأمان</th><th>التقرير</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <div class="foot">🔐 Fleet SHA-256: <code>${esc(sha256)}</code></div>
</div>
</body>
</html>`;
}

export async function runFleetSuite(suite, devices, options = {}) {
  if (!Array.isArray(devices) || devices.length === 0) {
    throw new Error('At least one target device is required for MultiDeviceOrchestrator');
  }
  const fleetRunId = options.runId || `fleet-${Date.now()}`;
  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const outputDir = options.outputDir ? path.resolve(options.outputDir) : null;
  if (outputDir) fs.mkdirSync(outputDir, { recursive: true });

  const settled = await Promise.all(
    devices.map(async (dev, idx) => {
      const devSlug = String(dev.id || `device-${idx + 1}`).replace(/[^a-zA-Z0-9._-]/g, '_');
      const devOutDir = outputDir ? path.join(outputDir, devSlug) : null;
      const runner = options.createRunner
        ? options.createRunner(dev)
        : new AdamVerifyRunner({
            gatewayUrl: dev.gatewayUrl || options.gatewayUrl,
            bridgeUrl: dev.bridgeUrl,
            token: dev.token || options.token,
            fetchImpl: dev.fetchImpl || options.fetchImpl,
            screenshotMinIntervalMs: options.screenshotMinIntervalMs
          });

      try {
        const { report, evidenceSha256 } = await runner.runSuite(suite, {
          runId: `${fleetRunId}-${devSlug}`,
          outputDir: devOutDir,
          pollIntervalMs: options.pollIntervalMs,
          disableDeepProfile: options.disableDeepProfile
        });
        return {
          id: devSlug,
          label: dev.label || devSlug,
          bridgeUrl: dev.bridgeUrl,
          passed: report.summary.verdict === 'PASS_VERIFIED',
          verdict: report.summary.verdict,
          casesPassed: report.summary.passed,
          casesTotal: report.summary.total,
          unknownExecutions: report.summary.unknownExecutions,
          durationMs: report.totalDurationMs,
          securityScore: report.securityAudit?.ok ? report.securityAudit.score : null,
          jankyPercent: report.deepProfile?.graphics?.jankyPercent ?? null,
          totalPssMb: report.deepProfile?.memory?.totalPssMb ?? null,
          evidenceSha256,
          relativeHtml: devOutDir ? `${devSlug}/REPORT.html` : null,
          error: null
        };
      } catch (err) {
        return {
          id: devSlug,
          label: dev.label || devSlug,
          bridgeUrl: dev.bridgeUrl,
          passed: false,
          verdict: 'ERROR',
          casesPassed: 0,
          casesTotal: suite.cases?.length || 0,
          unknownExecutions: 0,
          durationMs: 0,
          securityScore: null,
          jankyPercent: null,
          totalPssMb: null,
          evidenceSha256: null,
          relativeHtml: null,
          error: err?.message || 'DEVICE_RUN_ERROR'
        };
      }
    })
  );

  const devicesPassed = settled.filter((d) => d.passed).length;
  const devicesFailed = settled.length - devicesPassed;

  const fleetSummary = {
    schema: 'adam.fleet-report.v1',
    runId: fleetRunId,
    suiteName: suite.name || 'ADAM Fleet Suite',
    startedAt,
    finishedAt: new Date().toISOString(),
    totalDurationMs: Date.now() - startMs,
    totalDevices: settled.length,
    devicesPassed,
    devicesFailed,
    verdict: devicesFailed === 0 ? 'ALL_DEVICES_PASS' : 'FLEET_FAIL',
    devices: settled
  };

  const jsonText = JSON.stringify(fleetSummary, null, 2) + '\n';
  const fleetSha256 = createHash('sha256').update(jsonText).digest('hex');

  if (outputDir) {
    fs.writeFileSync(path.join(outputDir, 'FLEET_SUMMARY.json'), jsonText, 'utf8');
    fs.writeFileSync(path.join(outputDir, 'FLEET_SUMMARY.sha256'), `${fleetSha256}\n`, 'utf8');
    fs.writeFileSync(path.join(outputDir, 'FLEET_REPORT.html'), renderFleetReportHtml(fleetSummary, fleetSha256), 'utf8');
  }

  return { fleetSummary, fleetSha256, outputDir };
}
