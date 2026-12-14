/**
 * JUnitReportGenerator — Exports ADAM Verify results as standard JUnit XML
 * for seamless integration with GitHub Actions, GitLab CI, Jenkins, & Azure DevOps.
 */

function xmlEsc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function renderJUnitXml(report, evidenceSha256 = '') {
  const s = report.summary;
  const totalTimeSec = ((report.totalDurationMs || 0) / 1000).toFixed(3);
  const suiteName = report.suiteName || 'ADAM Verify';

  const testCasesXml = (report.cases || []).map((c) => {
    const timeSec = ((c.durationMs || 0) / 1000).toFixed(3);
    const className = report.appPackage || report.appUnderTest || 'adam.verify';
    const name = `[${c.id}] ${c.title || c.id}`;
    if (c.passed) {
      return `    <testcase classname="${xmlEsc(className)}" name="${xmlEsc(name)}" time="${timeSec}" />`;
    }
    const msg = (c.failures && c.failures.length ? c.failures.join('; ') : (c.result?.error || 'FAILED'));
    const body = c.result?.response || msg;
    return `    <testcase classname="${xmlEsc(className)}" name="${xmlEsc(name)}" time="${timeSec}">
      <failure message="${xmlEsc(msg)}" type="${xmlEsc(c.result?.executionStatus || 'ASSERTION_FAILURE')}">${xmlEsc(body)}</failure>
    </testcase>`;
  }).join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="${xmlEsc(suiteName)}" tests="${s.total}" failures="${s.failed}" errors="${s.unknownExecutions || 0}" time="${totalTimeSec}">
  <testsuite name="${xmlEsc(suiteName)}" tests="${s.total}" failures="${s.failed}" errors="${s.unknownExecutions || 0}" time="${totalTimeSec}" timestamp="${xmlEsc(report.startedAt || '')}">
    <properties>
      <property name="adam.verdict" value="${xmlEsc(s.verdict)}" />
      <property name="adam.evidence.sha256" value="${xmlEsc(evidenceSha256)}" />
      <property name="adam.app" value="${xmlEsc(report.appUnderTest || '')}" />
      ${report.securityAudit?.ok ? `<property name="adam.security.score" value="${report.securityAudit.score}" />` : ''}
    </properties>
${testCasesXml}
  </testsuite>
</testsuites>
`;
}
