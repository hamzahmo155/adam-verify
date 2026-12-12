/**
 * RuntimePrivacyAuditor — Live on-device UI privacy & exposure scanner.
 *
 * Inspects real Accessibility snapshots captured during QA execution (something
 * static APK scanners cannot observe):
 * - Detects password / PIN / OTP / CVV inputs missing Android isPassword=true.
 * - Detects unexpected clipboard writes (via SHA-256 hash comparison only; never logs secret text).
 * - Reports FLAG_SECURE / screenshot capture protection status across visited screens.
 */

import { createHash } from 'node:crypto';

const SENSITIVE_FIELD_RE = /(password|passwd|passcode|pin_?code|cvv|otp|secret|كلمة\s*المرور|كلمة\s*السر|الرمز\s*السري|رمز\s*التحقق)/i;

function hashShort(text) {
  if (!text) return null;
  return createHash('sha256').update(String(text)).digest('hex').slice(0, 16);
}

export function scanScreenNodesForPrivacy(screenState) {
  const issues = [];
  if (!screenState?.ok || !Array.isArray(screenState.nodes)) return issues;

  for (const node of screenState.nodes) {
    if (!node || !node.visible) continue;
    const hint = `${node.resourceId || ''} ${node.contentDescription || ''} ${node.text || ''}`;
    if (node.editable && SENSITIVE_FIELD_RE.test(hint) && !node.password) {
      issues.push({
        id: 'RUNTIME-UNMASKED-SECRET-FIELD',
        severity: 'HIGH',
        packageName: screenState.packageName || '',
        resourceId: node.resourceId || '(no id)',
        className: String(node.className || '').split('.').pop(),
        title: 'حقل إدخال حساس (كلمة مرور/PIN/OTP) غير محمي بخاصية isPassword=true',
        impact: 'قد تتمكن خدمات Accessibility أو برمجيات التجسس من قراءة ما يكتبه المستخدم كنص صريح.',
        recommendation: 'اضبط inputType="textPassword" أو "numberPassword" لحماية الحقل على مستوى نظام أندرويد.'
      });
    }
  }
  return issues;
}

export function summarizeRuntimePrivacy({
  screensScanned = 0,
  uiIssues = [],
  beforeClipboardText = null,
  afterClipboardText = null,
  screenshotsCaptured = 0,
  screenshotsBlocked = 0
}) {
  const beforeHash = hashShort(beforeClipboardText);
  const afterHash = hashShort(afterClipboardText);
  const clipboardChanged = Boolean(afterHash && afterHash !== beforeHash);

  const findings = [...uiIssues];
  if (clipboardChanged) {
    findings.push({
      id: 'RUNTIME-CLIPBOARD-WRITE',
      severity: 'LOW',
      title: 'تم رصد كتابة نص في الحافظة المشتركة (Clipboard) أثناء التشغيل',
      impact: 'أي بيانات حساسة تُنسخ للحافظة قد تكون مقروءة من تطبيقات أخرى إن لم تُمسح تلقائياً.',
      recommendation: 'تجنب نسخ الرموز السرية أو أضف علامة ClipDescription.EXTRA_IS_SENSITIVE على أندرويد 13+.'
    });
  }

  return {
    schema: 'adam.runtime-privacy-audit.v1',
    screensScanned,
    screenshotsCaptured,
    screenshotsBlocked,
    flagSecureDetected: screenshotsBlocked > 0,
    clipboardChanged,
    unmaskedSecretFields: uiIssues.length,
    findings
  };
}
