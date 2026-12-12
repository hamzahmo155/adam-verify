package com.adam.nativebridge;

import android.telecom.Call;
import android.content.Context;
import android.content.SharedPreferences;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicReference;

public final class NativeState {
    public static final AtomicReference<Call> activeCall = new AtomicReference<>(null);
    public static volatile String callState = "IDLE";
    public static volatile String lastNumber = null;
    public static volatile String lastContactName = null;
    public static volatile boolean accessibilityReady = false;
    // Stored in private app storage (and excluded from backups) so Termux does
    // not lose its authenticated bridge session after an APK update.
    public static volatile String bridgeToken = "";
    public static final java.util.concurrent.atomic.AtomicInteger resumedActivities = new java.util.concurrent.atomic.AtomicInteger();
    public static synchronized void initialize(Context context) {
        if (!bridgeToken.isEmpty()) return;
        ((android.app.Application) context.getApplicationContext()).registerActivityLifecycleCallbacks(new android.app.Application.ActivityLifecycleCallbacks() {
            public void onActivityResumed(android.app.Activity a) { resumedActivities.incrementAndGet(); }
            public void onActivityPaused(android.app.Activity a) { resumedActivities.updateAndGet(n -> Math.max(0, n - 1)); }
            public void onActivityCreated(android.app.Activity a, android.os.Bundle b) {}
            public void onActivityStarted(android.app.Activity a) {}
            public void onActivityStopped(android.app.Activity a) {}
            public void onActivitySaveInstanceState(android.app.Activity a, android.os.Bundle b) {}
            public void onActivityDestroyed(android.app.Activity a) {}
        });
        SharedPreferences prefs = context.getApplicationContext().getSharedPreferences("adam_bridge", Context.MODE_PRIVATE);
        bridgeToken = prefs.getString("token", "");
        if (bridgeToken.isEmpty()) {
            bridgeToken = createBridgeToken();
            prefs.edit().putString("token", bridgeToken).apply();
        }
    }
    private static String createBridgeToken() {
        byte[] bytes = new byte[24]; new SecureRandom().nextBytes(bytes);
        StringBuilder value = new StringBuilder();
        for (byte b : bytes) value.append(String.format("%02x", b));
        return value.toString();
    }
    private NativeState() {}
}
