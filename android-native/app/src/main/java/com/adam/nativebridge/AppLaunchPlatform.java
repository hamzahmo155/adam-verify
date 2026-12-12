package com.adam.nativebridge;

import android.app.AppOpsManager;
import android.content.Context;
import android.os.Build;
import org.json.JSONObject;

/** Read-only platform precondition. Never grants an app-op or executable authority. */
public final class AppLaunchPlatform {
    public static JSONObject status(Context context) throws Exception {
        String manufacturer = Build.MANUFACTURER.toLowerCase(java.util.Locale.ROOT);
        String state = "UNKNOWN", mechanism = "unsupported_platform", reason = "NO_VERIFIED_PLATFORM_ADAPTER";
        Integer mode = null;
        if (manufacturer.equals("xiaomi") || manufacturer.equals("redmi") || manufacturer.equals("poco")) {
            mechanism = "miui.background_activity_appop_10021";
            try {
                AppOpsManager ops = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
                // Vendor-exposed read-only own-UID query, also used by shipping MIUI clients.
                // No setAccessible, hidden-API exemptions, shell, root, or permission mutation.
                // If Android/vendor disallows this query, status stays UNKNOWN.
                mode = (Integer) AppOpsManager.class.getMethod("checkOpNoThrow", int.class, int.class, String.class)
                    .invoke(ops, 10021, android.os.Process.myUid(), context.getPackageName());
                state = mode == AppOpsManager.MODE_ALLOWED ? "AVAILABLE" : "UNAVAILABLE";
                reason = mode == AppOpsManager.MODE_ALLOWED ? "USER_GRANTED" : "NOT_ALLOWED";
            } catch (Exception unsupported) { reason = "PLATFORM_QUERY_UNAVAILABLE"; }
        }
        boolean foreground = NativeState.resumedActivities.get() > 0;
        return new JSONObject().put("ok", true).put("schema", "adam.app-launch-platform.v1")
            .put("callerForeground", foreground).put("backgroundState", state)
            .put("mechanism", mechanism).put("reason", reason).put("mode", mode == null ? JSONObject.NULL : mode)
            .put("launchAvailable", foreground || state.equals("AVAILABLE"));
    }
    private AppLaunchPlatform() {}
}
