package com.adam.nativebridge;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;

import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Shared process-local state for the ADAM Verify Native Bridge.
 */
public final class NativeState {
    public static volatile boolean accessibilityReady = false;
    // Stored in private app storage (allowBackup=false) so local automation keeps a stable token across updates.
    public static volatile String bridgeToken = "";
    public static final AtomicInteger resumedActivities = new AtomicInteger();

    public static synchronized void initialize(Context context) {
        if (!bridgeToken.isEmpty()) return;
        ((Application) context.getApplicationContext()).registerActivityLifecycleCallbacks(
            new Application.ActivityLifecycleCallbacks() {
                public void onActivityResumed(Activity a) { resumedActivities.incrementAndGet(); }
                public void onActivityPaused(Activity a) { resumedActivities.updateAndGet(n -> Math.max(0, n - 1)); }
                public void onActivityCreated(Activity a, Bundle b) {}
                public void onActivityStarted(Activity a) {}
                public void onActivityStopped(Activity a) {}
                public void onActivitySaveInstanceState(Activity a, Bundle b) {}
                public void onActivityDestroyed(Activity a) {}
            }
        );
        SharedPreferences prefs = context.getApplicationContext()
            .getSharedPreferences("adam_bridge", Context.MODE_PRIVATE);
        bridgeToken = prefs.getString("token", "");
        if (bridgeToken.isEmpty()) {
            bridgeToken = createBridgeToken();
            prefs.edit().putString("token", bridgeToken).apply();
        }
    }

    private static String createBridgeToken() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        StringBuilder value = new StringBuilder(48);
        for (byte b : bytes) value.append(String.format(java.util.Locale.ROOT, "%02x", b));
        return value.toString();
    }

    private NativeState() {}
}
