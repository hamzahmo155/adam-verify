/**
 * AdamWatchService — 24/7 Real-Device Android App Synthetic Monitoring & Alerting.
 *
 * Combines ADAM Verify (pre-release QA audits) with ADAM Watch (continuous live
 * monitoring on a real device):
 * - Runs a declarative suite on an interval (e.g., every 30 min) or single cycle.
 * - Persists rolling uptime & latency history (HISTORY.json) + latest REPORT.html.
 * - Fires deduplicated instant alerts via Telegram Bot API and/or Generic Webhook
 *   (Slack, Discord, n8n, WhatsApp gateway) on incident start & recovery.
 */

import fs from 'node:fs';
import path from 'node:path';
import AdamVerifyRunner from './AdamVerifyRunner.js';

export function formatAlertMessage(eventType, report, evidenceSha256, stats) {
  const isFailure = eventType === 'INCIDENT_OPEN' || eventType === 'INCIDENT_REMINDER';
  const header = isFailure
    ? `🚨 [ADAM Watch] تعطل / فشل في تطبيق: ${report.appUnderTest}`
    : `✅ [ADAM Watch] تعافى التطبيق: ${report.appUnderTest}`;

  const failedLines = (report.cases || [])
    .filter((c) => !c.passed)
    .map((c) => `• [${c.id}] ${c.title}: ${c.result?.error || c.failures?.join('; ') || 'FAILED'}`);

  const lines = [
    header,
    `الحزمة: ${report.suiteName}`,
    `الحكم: ${report.summary.verdict} (${report.summary.passed}/${report.summary.total} — ${report.summary.passRate}%)`,
    `الزمن: ${(report.totalDurationMs / 1000).toFixed(1)}s | التوفر (Uptime): ${stats.uptimePercent}%`,
    `SHA-256: ${evidenceSha256.slice(0, 16)}...`
  ];
  if (failedLines.length) {
    lines.push('التفاصيل:', ...failedLines);
  }
  return lines.join('\n');
}

export async function dispatchAlerts(eventType, report, evidenceSha256, stats, alertConfig = {}) {
  const fetchImpl = alertConfig.fetchImpl || globalThis.fetch;
  const text = formatAlertMessage(eventType, report, evidenceSha256, stats);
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
          schema: 'adam.watch.alert.v1',
          eventType,
          appUnderTest: report.appUnderTest,
          suiteName: report.suiteName,
          runId: report.runId,
          verdict: report.summary.verdict,
          summary: report.summary,
          uptimePercent: stats.uptimePercent,
          evidenceSha256,
          message: text,
          failedCases: (report.cases || [])
            .filter((c) => !c.passed)
            .map((c) => ({ id: c.id, title: c.title, error: c.result?.error || null, failures: c.failures }))
        }),
        signal: AbortSignal.timeout(10000)
      });
      deliveries.push({ channel: 'webhook', ok: Boolean(res.ok), status: res.status });
    } catch (e) {
      deliveries.push({ channel: 'webhook', ok: false, error: e?.message || 'WEBHOOK_ERROR' });
    }
  }

  return { eventType, text, deliveries };
}

export default class AdamWatchService {
  constructor(options = {}) {
    this.runner = options.runner || new AdamVerifyRunner({
      gatewayUrl: options.gatewayUrl,
      bridgeUrl: options.bridgeUrl,
      token: options.token,
      fetchImpl: options.fetchImpl,
      screenshotMinIntervalMs: options.screenshotMinIntervalMs
    });
    this.outputDir = path.resolve(options.outputDir || path.join('reports', 'watch-default'));
    this.alertConfig = {
      telegramBotToken: options.telegramBotToken ?? process.env.ADAM_ALERT_TELEGRAM_BOT_TOKEN ?? '',
      telegramChatId: options.telegramChatId ?? process.env.ADAM_ALERT_TELEGRAM_CHAT_ID ?? '',
      webhookUrl: options.webhookUrl ?? process.env.ADAM_ALERT_WEBHOOK_URL ?? '',
      fetchImpl: options.alertFetchImpl || options.fetchImpl || globalThis.fetch
    };
    this.historyLimit = Number(options.historyLimit || 200);
    this.reminderEveryFailures = Number(options.reminderEveryFailures || 6);
  }

  loadHistory() {
    const histPath = path.join(this.outputDir, 'HISTORY.json');
    if (!fs.existsSync(histPath)) {
      return {
        schema: 'adam.watch.history.v1',
        totalRuns: 0,
        passedRuns: 0,
        failedRuns: 0,
        consecutiveFailures: 0,
        lastStatus: null,
        uptimePercent: 100,
        runs: []
      };
    }
    return JSON.parse(fs.readFileSync(histPath, 'utf8'));
  }

  saveHistory(history) {
    fs.mkdirSync(this.outputDir, { recursive: true });
    fs.writeFileSync(
      path.join(this.outputDir, 'HISTORY.json'),
      JSON.stringify(history, null, 2) + '\n',
      'utf8'
    );
  }

  async runCycle(suite, options = {}) {
    const cycleId = options.runId || `watch-${Date.now()}`;
    const cycleDir = path.join(this.outputDir, 'latest');
    const { report, evidenceSha256, outputDir } = await this.runner.runSuite(suite, {
      runId: cycleId,
      outputDir: cycleDir,
      pollIntervalMs: options.pollIntervalMs,
      env: options.env,
      onCaseComplete: options.onCaseComplete
    });

    const history = this.loadHistory();
    const prevStatus = history.lastStatus;
    const isPass = report.summary.verdict === 'PASS_VERIFIED';

    history.totalRuns += 1;
    if (isPass) {
      history.passedRuns += 1;
      history.consecutiveFailures = 0;
    } else {
      history.failedRuns += 1;
      history.consecutiveFailures += 1;
    }
    history.lastStatus = report.summary.verdict;
    history.uptimePercent = Number(((history.passedRuns / history.totalRuns) * 100).toFixed(2));
    history.runs.push({
      runId: cycleId,
      at: report.finishedAt,
      verdict: report.summary.verdict,
      passed: report.summary.passed,
      total: report.summary.total,
      unknownExecutions: report.summary.unknownExecutions,
      durationMs: report.totalDurationMs,
      evidenceSha256
    });
    if (history.runs.length > this.historyLimit) {
      history.runs = history.runs.slice(-this.historyLimit);
    }

    // Also archive failed runs in a timestamped folder so evidence is never overwritten
    if (!isPass) {
      const incidentDir = path.join(this.outputDir, 'incidents', cycleId);
      fs.mkdirSync(incidentDir, { recursive: true });
      for (const file of ['EVIDENCE.json', 'EVIDENCE.sha256', 'REPORT.html']) {
        const src = path.join(cycleDir, file);
        if (fs.existsSync(src)) fs.copyFileSync(src, path.join(incidentDir, file));
      }
    }

    this.saveHistory(history);

    // Smart deduplicated alerting:
    // - First failure -> INCIDENT_OPEN
    // - Repeated failure -> only remind every N consecutive failures (no alert spam!)
    // - Recovery after failure -> INCIDENT_RECOVERED
    let alertResult = null;
    if (!isPass && history.consecutiveFailures === 1) {
      alertResult = await dispatchAlerts('INCIDENT_OPEN', report, evidenceSha256, history, this.alertConfig);
    } else if (!isPass && this.reminderEveryFailures > 0 && history.consecutiveFailures % this.reminderEveryFailures === 0) {
      alertResult = await dispatchAlerts('INCIDENT_REMINDER', report, evidenceSha256, history, this.alertConfig);
    } else if (isPass && prevStatus && prevStatus !== 'PASS_VERIFIED') {
      alertResult = await dispatchAlerts('INCIDENT_RECOVERED', report, evidenceSha256, history, this.alertConfig);
    }

    return { report, evidenceSha256, outputDir, history, alertResult };
  }
}
