# 🚀 Ready-to-Publish Launch Posts — ADAM Verify & Watch

Replace `https://github.com/hamzahmo155/adam-verify` with your GitHub repository link before publishing, and attach a screenshot of `BENCHMARK.html` (the dark 8-AI-Apps comparison table) + a 45-second video of `ADAM Verify` running on a real Android phone.

---

## 1) X (Twitter) Thread — English (High Virality)

**Tweet 1 (Hook + Benchmark Table Screenshot):**
> I built an open-source, zero-ADB on-device Android QA & privacy auditor (`ADAM Verify`) and ran a read-only local manifest audit on the 8 biggest AI Android apps on my phone:
>
> • DeepSeek & Gemini: 91/100 (A) — 3 & 0 dangerous permissions
> • Claude: 75/100 (B) — only 3 perms, YET the *only* app with `android:allowBackup="true"`
> • ChatGPT: 75/100 (B) — declares **10** dangerous perms including `READ_SMS`, `SEND_SMS`, `CALL_PHONE`, `READ_CALL_LOG`, and `READ_CONTACTS`
>
> Full reproducible benchmark + open-source code 👇
> https://github.com/hamzahmo155/adam-verify

**Tweet 2 (Fairness & How It Works):**
> Note on fairness: this inspects ONLY public local Android `PackageManager` metadata (no servers touched; Deep Links aren't exploits).
>
> You can reproduce this exact benchmark on your own Android 11+ phone in 3 minutes—zero root, zero npm runtime deps, SHA-256 signed HTML reports with before/after screenshots.
>
> `npm run benchmark -- --preset ai-apps`

**Tweet 3 (Beyond Security — Deterministic QA + 24/7 Watchdog):**
> `ADAM Verify` also runs deterministic UI QA flows (`tap`, `typeText`, `scrollUntilVisible`, secret redaction, crash detection) + 24/7 real-device synthetic monitoring (`ADAM Watch`) with Telegram/Webhook alerts.
>
> Apache-2.0 open source. Feedback & PRs welcome!
> https://github.com/hamzahmo155/adam-verify

---

## 2) منشور LinkedIn / X — بالعربية (احترافي + جاذب جداً)

> أطلقتُ اليوم مشروعي المفتوح المصدر **`ADAM Verify & Watch`** — أداة تعمل محلياً 100% على أجهزة أندرويد حقيقية (بدون سحابة، بدون روت، وبدون مكتبات خارجية) لفحص جودة التطبيقات، مراقبتها 24/7، وتدقيق خصوصيتها وأمانها محلياً وفق أساسيات OWASP MASVS.
>
> قبل الإطلاق، أجريتُ بها فحصاً محلياً (قراءة فقط لبيانات `PackageManager` العامة على الهاتف) لأشهر **8 تطبيقات ذكاء اصطناعي عالمية**، وكانت الأرقام مفاجئة جداً:
>
> 1️⃣ **DeepSeek** و**Gemini**: حصلا على أعلى تقييم نظافة محلية **`91/100 (A)`** (3 أذونات حساسة فقط في DeepSeek و0 في Gemini).
> 2️⃣ **Claude**: يطلب 3 أذونات حساسة فقط، لكنه **التطبيق الوحيد بين الـ 8** الذي يترك `android:allowBackup="true"` مفعّلاً!
> 3️⃣ **ChatGPT**: يصرّح بـ **10 أذونات حساسة** (الأعلى بين الجميع) تشمل `READ_SMS` و`SEND_SMS` و`CALL_PHONE` و`READ_CALL_LOG` و`READ_CONTACTS`!
>
> *(ملاحظة مهنية: الفحص يقرأ الإعدادات العامة المعلنة في حزمة التطبيق محلياً فقط دون لمس أي سيرفر، ويمكن لأي مطور التحقق منها بنفسه على هاتفه خلال 3 دقائق).*
>
> ما الذي يميز `ADAM Verify & Watch`؟
> ✅ أتمتة اختبارات واجهة حتمية تدعم العربية (RTL) وNative وCompose وWebView وFlutter
> ✅ قاعدة صارمة تمنع النجاح الوهمي (`EXECUTION_UNKNOWN` يفشل دائماً) + إخفاء تلقائي للأسرار
> ✅ مراقبة حية 24/7 مع تنبيهات فورية على تليجرام أو Webhook عند أي عطل أو انهيار
> ✅ تقرير `REPORT.html` مستقل بصور قبل/بعد وبصمة `SHA-256`
>
> الكود مفتوح المصدر برخصة Apache-2.0 — يسعدني تقييمكم ونجومكم على GitHub 👇
> https://github.com/hamzahmo155/adam-verify
>
> #Android #QA #OpenSource #CyberSecurity #OWASP #Privacy #MobileDev

---

## 3) Reddit (`r/androiddev`, `r/privacy`, `r/LocalLLaMA`) / Hacker News (`Show HN`)

**Title:**
> Show HN: ADAM Verify – Open-source, zero-ADB Android QA, 24/7 monitor & local OWASP privacy auditor (benchmark of 8 AI apps included)

**Body:**
> Hi everyone,
>
> I built **ADAM Verify & Watch** (Apache-2.0, Node.js 20+ with zero external runtime deps + a small native Java Android Accessibility bridge) to solve two problems on real Android 11+ devices without cloud device farms or root:
>
> 1. **Evidence-driven deterministic UI QA & 24/7 synthetic monitoring:** Executes structured UI flows (`launchApp`, `tap`, `typeText`, `scrollUntilVisible`, `waitForGone`, secret `${ENV}` redaction, unexpected crash detection) via a loopback-only authenticated bridge (`127.0.0.1:8765`). Ambiguous native actions (`EXECUTION_UNKNOWN`) always fail closed, and every run outputs standalone `REPORT.html` + `EVIDENCE.json` + `EVIDENCE.sha256` with before/after screenshots.
> 2. **Local client-side privacy & OWASP MASVS hygiene auditing:** Inspects public local `PackageManager` metadata (permissions requested vs. granted, `debuggable`, `usesCleartextTraffic`, `allowBackup`, signing cert, first-party vs. SDK unprotected exported components) plus live runtime checks (unmasked `isPassword=false` inputs, `FLAG_SECURE`, clipboard writes).
>
> To stress-test it before release, I ran the local read-only benchmark across 8 major AI Android apps installed from Google Play (`ChatGPT`, `Claude`, `DeepSeek`, `Grok`, `Qwen`, `Kimi`, `Gemini`, `MiniMax`). A couple of objective surprises from their public manifests:
> - **DeepSeek** & **Gemini** scored highest (`91/100`) with only 3 and 0 dangerous permissions.
> - **Claude** requests only 3 dangerous permissions, yet is the only one among the 8 with `android:allowBackup="true"`.
> - **ChatGPT** (`v1.2026.335`) declares 10 dangerous permissions including `READ_SMS`, `SEND_SMS`, `CALL_PHONE`, `READ_CALL_LOG`, and `READ_CONTACTS`.
>
> *(Disclaimer: manifest flags and deep-link exported activities are reported objectively as attack surface, not verified exploits; zero remote servers are touched.)*
>
> Repo (reproducible in ~3 minutes): https://github.com/hamzahmo155/adam-verify
> Would love brutally honest feedback from Android & QA engineers!
