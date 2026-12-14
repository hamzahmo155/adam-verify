package com.adam.nativebridge;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Defensive, read-only local Android client-side security & privacy auditor (v2).
 *
 * Inspects ONLY public local PackageManager & APK metadata (OWASP MASVS basics):
 * - Exact unprotected exported components (separating first-party app vs third-party SDKs)
 * - Signing certificate SHA-256, subject, and debug-certificate detection
 * - Manifest flags (debuggable, allowBackup, usesCleartextTraffic, targetSdk, minSdk)
 * - Dangerous permissions requested vs actually granted
 * - APK size and installer source
 * Never touches remote servers or alters application state.
 */
public final class AppSecurityAuditor {
    private static final Set<String> DANGEROUS_PERMISSIONS = new HashSet<>(Arrays.asList(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.CALL_PHONE",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES"
    ));

    private static final String[] KNOWN_SDK_PREFIXES = new String[] {
        "com.google.", "androidx.", "android.", "com.facebook.", "com.huawei.",
        "com.appsflyer.", "com.adjust.", "com.onesignal.", "com.braze.",
        "com.clevertap.", "com.instabug.", "io.flutter.", "com.mixpanel."
    };

    private AppSecurityAuditor() {}

    private static boolean isKnownSdkComponent(String componentName, String appPackage) {
        if (componentName == null) return false;
        if (componentName.startsWith(appPackage + ".")) return false;
        for (String prefix : KNOWN_SDK_PREFIXES) {
            if (componentName.startsWith(prefix)) return true;
        }
        return false;
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static JSONObject inspectSigning(PackageManager pm, String pkg) {
        JSONObject info = new JSONObject();
        try {
            int sigFlag = Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
            PackageInfo pi = pm.getPackageInfo(pkg, sigFlag);
            Signature[] sigs = null;
            boolean hasMultipleSigners = false;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                SigningInfo si = pi.signingInfo;
                hasMultipleSigners = si.hasMultipleSigners();
                sigs = si.hasMultipleSigners() ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
            } else {
                sigs = pi.signatures;
            }
            if (sigs != null && sigs.length > 0) {
                byte[] certBytes = sigs[0].toByteArray();
                String certSha256 = sha256Hex(certBytes);
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
                String subject = cert.getSubjectDN() == null ? "" : cert.getSubjectDN().getName();
                String issuer = cert.getIssuerDN() == null ? "" : cert.getIssuerDN().getName();
                boolean isDebugCert = subject.contains("CN=Android Debug") || issuer.contains("CN=Android Debug");
                info.put("sha256", certSha256)
                    .put("subject", subject)
                    .put("validUntil", cert.getNotAfter() == null ? "" : cert.getNotAfter().toString())
                    .put("isDebugCertificate", isDebugCert)
                    .put("signerCount", sigs.length)
                    .put("hasMultipleSigners", hasMultipleSigners);
            }
        } catch (Exception e) {
            try { info.put("error", e.getClass().getSimpleName()); } catch (Exception ignored) {}
        }
        return info;
    }

    private static String getInstallerPackage(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                return pm.getInstallSourceInfo(pkg).getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Exception e) {
            return null;
        }
    }

    private static JSONObject inspectLocalApkZip(String sourceDir) {
        JSONObject info = new JSONObject();
        if (sourceDir == null || sourceDir.isEmpty()) return info;
        File f = new File(sourceDir);
        if (!f.exists() || !f.canRead()) return info;
        int dexCount = 0;
        int entryCount = 0;
        boolean hasNetworkSecConfig = false;
        boolean hasV1Sig = false;
        Set<String> abis = new HashSet<>();
        try (ZipFile zf = new ZipFile(f)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                entryCount++;
                String name = ze.getName();
                if (name.startsWith("classes") && name.endsWith(".dex")) dexCount++;
                else if (name.startsWith("res/") && name.toLowerCase().contains("network_security")) hasNetworkSecConfig = true;
                else if (name.startsWith("META-INF/") && (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))) hasV1Sig = true;
                else if (name.startsWith("lib/")) {
                    String[] parts = name.split("/");
                    if (parts.length >= 2) abis.add(parts[1]);
                }
            }
            JSONArray abiArr = new JSONArray();
            for (String abi : abis) abiArr.put(abi);
            info.put("ok", true)
                .put("entryCount", entryCount)
                .put("dexCount", dexCount)
                .put("hasNetworkSecurityConfig", hasNetworkSecConfig)
                .put("hasV1JarSignature", hasV1Sig)
                .put("abis", abiArr);
        } catch (Exception e) {
            try { info.put("ok", false).put("error", e.getClass().getSimpleName()); } catch (Exception ignored) {}
        }
        return info;
    }

    public static JSONObject audit(Context context, String packageName) {
        JSONObject out = new JSONObject();
        try {
            if (packageName == null || packageName.trim().isEmpty()) {
                return out.put("ok", false).put("error", "PACKAGE_NAME_REQUIRED");
            }
            String pkg = packageName.trim();
            PackageManager pm = context.getPackageManager();
            int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
            PackageInfo pi = pm.getPackageInfo(pkg, flags);
            ApplicationInfo ai = pi.applicationInfo;

            boolean debuggable = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            boolean allowBackup = (ai.flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
            boolean usesCleartextTraffic = Build.VERSION.SDK_INT >= 23
                && (ai.flags & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0;
            int targetSdk = ai.targetSdkVersion;
            int minSdk = Build.VERSION.SDK_INT >= 24 ? ai.minSdkVersion : 0;
            long versionCode = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            long apkSizeBytes = (ai.sourceDir != null && new File(ai.sourceDir).exists())
                ? new File(ai.sourceDir).length() : 0;
            String installer = getInstallerPackage(pm, pkg);
            JSONObject signing = inspectSigning(pm, pkg);
            boolean isDebugCert = signing.optBoolean("isDebugCertificate", false);

            // Identify main launcher activity so we don't flag it as an unprotected exported component
            String launcherActivity = "";
            Intent launchIntent = pm.getLaunchIntentForPackage(pkg);
            if (launchIntent != null && launchIntent.getComponent() != null) {
                launcherActivity = launchIntent.getComponent().getClassName();
            }

            // Requested dangerous permissions
            JSONArray dangerousRequested = new JSONArray();
            JSONArray dangerousGranted = new JSONArray();
            if (pi.requestedPermissions != null) {
                for (int i = 0; i < pi.requestedPermissions.length; i++) {
                    String perm = pi.requestedPermissions[i];
                    if (DANGEROUS_PERMISSIONS.contains(perm)) {
                        dangerousRequested.put(perm);
                        boolean granted = pi.requestedPermissionsFlags != null
                            && i < pi.requestedPermissionsFlags.length
                            && (pi.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                        if (granted) dangerousGranted.put(perm);
                    }
                }
            }

            // Detailed exported components without explicit permission guard (first-party vs SDK)
            JSONArray exportedList = new JSONArray();
            int unprotectedActivities = 0;
            int unprotectedServices = 0;
            int unprotectedReceivers = 0;
            int unprotectedProviders = 0;
            int firstPartyExported = 0;
            int sdkExported = 0;

            if (pi.activities != null) {
                for (ActivityInfo act : pi.activities) {
                    if (act.exported && (act.permission == null || act.permission.isEmpty()) && !act.name.equals(launcherActivity)) {
                        unprotectedActivities++;
                        boolean sdk = isKnownSdkComponent(act.name, pkg);
                        if (sdk) sdkExported++; else firstPartyExported++;
                        if (exportedList.length() < 40) {
                            exportedList.put(new JSONObject().put("type", "activity").put("name", act.name).put("origin", sdk ? "sdk" : "app"));
                        }
                    }
                }
            }
            if (pi.services != null) {
                for (ServiceInfo svc : pi.services) {
                    if (svc.exported && (svc.permission == null || svc.permission.isEmpty())) {
                        unprotectedServices++;
                        boolean sdk = isKnownSdkComponent(svc.name, pkg);
                        if (sdk) sdkExported++; else firstPartyExported++;
                        if (exportedList.length() < 40) {
                            exportedList.put(new JSONObject().put("type", "service").put("name", svc.name).put("origin", sdk ? "sdk" : "app"));
                        }
                    }
                }
            }
            if (pi.receivers != null) {
                for (ActivityInfo rec : pi.receivers) {
                    if (rec.exported && (rec.permission == null || rec.permission.isEmpty())) {
                        unprotectedReceivers++;
                        boolean sdk = isKnownSdkComponent(rec.name, pkg);
                        if (sdk) sdkExported++; else firstPartyExported++;
                        if (exportedList.length() < 40) {
                            exportedList.put(new JSONObject().put("type", "receiver").put("name", rec.name).put("origin", sdk ? "sdk" : "app"));
                        }
                    }
                }
            }
            if (pi.providers != null) {
                for (ProviderInfo prov : pi.providers) {
                    if (prov.exported
                        && (prov.readPermission == null || prov.readPermission.isEmpty())
                        && (prov.writePermission == null || prov.writePermission.isEmpty())) {
                        unprotectedProviders++;
                        boolean sdk = isKnownSdkComponent(prov.name, pkg);
                        if (sdk) sdkExported++; else firstPartyExported++;
                        if (exportedList.length() < 40) {
                            exportedList.put(new JSONObject().put("type", "provider").put("name", prov.name).put("authority", prov.authority == null ? "" : prov.authority).put("origin", sdk ? "sdk" : "app"));
                        }
                    }
                }
            }
            int totalUnprotectedExported = unprotectedActivities + unprotectedServices + unprotectedReceivers + unprotectedProviders;

            // Build accurate, low-false-positive defensive findings & score (0..100)
            int score = 100;
            JSONArray findings = new JSONArray();

            if (debuggable) {
                score -= 35;
                findings.put(new JSONObject()
                    .put("id", "MASVS-RESILIENCE-DEBUGGABLE")
                    .put("severity", "CRITICAL")
                    .put("title", "التطبيق مبني بوضع التصحيح (android:debuggable=true)")
                    .put("impact", "يسمح بقراءة ذاكرة التطبيق وحقن أوامر تصحيح محلياً عبر ADB.")
                    .put("recommendation", "عطّل android:debuggable في نسخة الإنتاج (release build) قبل النشر."));
            }
            if (isDebugCert) {
                score -= 25;
                findings.put(new JSONObject()
                    .put("id", "MASVS-CODE-DEBUG-CERT")
                    .put("severity", "CRITICAL")
                    .put("title", "التطبيق موقّع بشهادة تطوير تجريبية (Android Debug Certificate)")
                    .put("impact", "شهادة التطوير معروفة وغير صالحة للنشر الإنتاجي وتضعف الثقة في سلامة الحزمة.")
                    .put("recommendation", "وقّع التطبيق بمفتاح إطلاق إنتاجي (Release Keystore / Play App Signing)."));
            }
            if (unprotectedProviders > 0) {
                score -= 20;
                findings.put(new JSONObject()
                    .put("id", "MASVS-PLATFORM-PROVIDER")
                    .put("severity", "HIGH")
                    .put("title", "وجود " + unprotectedProviders + " ContentProvider مكشوف بدون صلاحية قراءة/كتابة")
                    .put("impact", "قد يسمح لتطبيقات أخرى على الجهاز بقراءة أو تعديل بيانات محلية داخل التطبيق.")
                    .put("recommendation", "اضبط android:exported=\"false\" أو أضف صلاحية صريحة (readPermission/writePermission) على الـ Provider."));
            }
            if (usesCleartextTraffic) {
                score -= 20;
                findings.put(new JSONObject()
                    .put("id", "MASVS-NETWORK-CLEARTEXT")
                    .put("severity", "HIGH")
                    .put("title", "التطبيق يسمح بالاتصال غير المشفر (usesCleartextTraffic=true)")
                    .put("impact", "يعرّض أي طلب HTTP أو رابط صور/مكتبة داخلية للتنصت أو التعديل (MITM) على شبكات Wi-Fi العامة.")
                    .put("recommendation", "اضبط android:usesCleartextTraffic=\"false\" واستخدم network_security_config لفرض HTTPS فقط."));
            }
            if (allowBackup) {
                score -= 10;
                findings.put(new JSONObject()
                    .put("id", "MASVS-STORAGE-BACKUP")
                    .put("severity", "MEDIUM")
                    .put("title", "النسخ الاحتياطي غير مقيد (android:allowBackup=true)")
                    .put("impact", "قد يسمح باستخراج بيانات وملفات جلسات المستخدم المحلية عبر النسخ الاحتياطي.")
                    .put("recommendation", "اضبط android:allowBackup=\"false\" أو قيّده بقواعد dataExtractionRules لاستثناء الملفات الحساسة."));
            }
            if (targetSdk > 0 && targetSdk < 33) {
                score -= 10;
                findings.put(new JSONObject()
                    .put("id", "ANDROID-TARGET-SDK-OLD")
                    .put("severity", "MEDIUM")
                    .put("title", "إصدار targetSdk قديم (" + targetSdk + ")")
                    .put("impact", "يفوّت على المستخدمين حمايات أذونات وخصوصية أندرويد 13/14/15 الحديثة.")
                    .put("recommendation", "حدّث targetSdkVersion إلى 34+ وفق سياسة Google Play."));
            }
            if (firstPartyExported > 0) {
                int penalty = Math.min(15, firstPartyExported * 3);
                score -= penalty;
                findings.put(new JSONObject()
                    .put("id", "MASVS-PLATFORM-EXPORTED-APP")
                    .put("severity", firstPartyExported >= 4 ? "HIGH" : "MEDIUM")
                    .put("title", "وجود " + firstPartyExported + " مكونات تابعة للتطبيق نفسه مكشوفة (exported=true) بدون صلاحية")
                    .put("impact", "يمكن لأي تطبيق آخر على الجهاز تشغيل هذه الشاشات أو الخدمات مباشرة وتمرير مدخلات Intent غير موثوقة لها.")
                    .put("recommendation", "راجع قائمة مكونات التطبيق أدناه؛ اجعل ما لا يلزم للروابط العميقة exported=\"false\" وتحقق من مدخلات Intent."));
            } else if (sdkExported > 0) {
                score -= 3;
                findings.put(new JSONObject()
                    .put("id", "MASVS-PLATFORM-EXPORTED-SDK")
                    .put("severity", "LOW")
                    .put("title", "وجود " + sdkExported + " مكونات تابعة لمكتبات خارجية (SDK) مكشوفة بدون صلاحية")
                    .put("impact", "مكونات من مكتبات طرف ثالث (مثل Google/Firebase/Ads) تزيد سطح التفاعل الخارجي.")
                    .put("recommendation", "تحقق من تحديث المكتبات وتقليل المكونات غير المستخدمة في Manifest Merger."));
            }
            if (dangerousRequested.length() >= 6) {
                score -= 10;
                findings.put(new JSONObject()
                    .put("id", "PRIVACY-EXCESSIVE-PERMISSIONS")
                    .put("severity", "MEDIUM")
                    .put("title", "يطلب التطبيق " + dangerousRequested.length() + " أذونات حساسة للخصوصية")
                    .put("impact", "يوسّع تعرض بيانات المستخدم (الموقع، الكاميرا، الميكروفون، جهات الاتصال) ويزيد متطلبات الامتثال لنظام حماية البيانات PDPL.")
                    .put("recommendation", "طبّق مبدأ أقل صلاحية (Least Privilege) وأزل الأذونات غير الضرورية للوظيفة الأساسية."));
            }

            if (score < 0) score = 0;

            out.put("ok", true)
                .put("schema", "adam.app-security-audit.v2")
                .put("packageName", pkg)
                .put("appLabel", String.valueOf(pm.getApplicationLabel(ai)))
                .put("versionName", pi.versionName == null ? "" : pi.versionName)
                .put("versionCode", versionCode)
                .put("targetSdk", targetSdk)
                .put("minSdk", minSdk)
                .put("apkSizeMb", NumberFormatHelper.round2(apkSizeBytes / (1024.0 * 1024.0)))
                .put("apkStructure", inspectLocalApkZip(ai.sourceDir))
                .put("installerPackage", installer == null ? "unknown/sideloaded" : installer)
                .put("signing", signing)
                .put("flags", new JSONObject()
                    .put("debuggable", debuggable)
                    .put("allowBackup", allowBackup)
                    .put("usesCleartextTraffic", usesCleartextTraffic))
                .put("permissions", new JSONObject()
                    .put("totalRequested", pi.requestedPermissions == null ? 0 : pi.requestedPermissions.length)
                    .put("dangerousRequestedCount", dangerousRequested.length())
                    .put("dangerousGrantedCount", dangerousGranted.length())
                    .put("dangerousRequested", dangerousRequested)
                    .put("dangerousGranted", dangerousGranted))
                .put("exportedUnprotected", new JSONObject()
                    .put("total", totalUnprotectedExported)
                    .put("firstPartyApp", firstPartyExported)
                    .put("thirdPartySdk", sdkExported)
                    .put("activities", unprotectedActivities)
                    .put("services", unprotectedServices)
                    .put("receivers", unprotectedReceivers)
                    .put("providers", unprotectedProviders)
                    .put("components", exportedList))
                .put("score", score)
                .put("grade", score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "D")
                .put("findings", findings);
            return out;
        } catch (PackageManager.NameNotFoundException e) {
            try { return out.put("ok", false).put("error", "APP_NOT_INSTALLED"); } catch (Exception ignored) { return out; }
        } catch (Exception e) {
            try { return out.put("ok", false).put("error", "SECURITY_AUDIT_ERROR").put("detail", e.getClass().getSimpleName()); } catch (Exception ignored) { return out; }
        }
    }

    private static final class NumberFormatHelper {
        static double round2(double v) {
            return Math.round(v * 100.0) / 100.0;
        }
    }
}
