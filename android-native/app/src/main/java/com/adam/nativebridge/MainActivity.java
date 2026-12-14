package com.adam.nativebridge;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Minimal, least-privilege launcher activity for the ADAM Verify Native Bridge.
 * Starts the loopback HTTP bridge (127.0.0.1:8765), displays Accessibility status,
 * and allows copying the device-local Bearer token without printing it on screen.
 */
public class MainActivity extends Activity {
    private static LocalHttpServer server;
    private TextView statusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        NativeState.initialize(this);
        startBridge();
        buildUi();
        refreshStatus();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
    }

    private synchronized void startBridge() {
        if (server == null || !server.isAlive()) {
            server = new LocalHttpServer(getApplicationContext(), 8765);
            server.start();
        }
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()
        ));
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#0B1120"));
        root.setPadding(dp(20), dp(28), dp(20), dp(20));

        TextView title = new TextView(this);
        title.setText("ADAM Verify Native Bridge");
        title.setTextColor(Color.parseColor("#F8FAFC"));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Loopback 127.0.0.1:8765 • Fail-Closed Accessibility & Security Auditor");
        subtitle.setTextColor(Color.parseColor("#94A3B8"));
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        subtitle.setPadding(0, dp(6), 0, dp(18));
        root.addView(subtitle);

        statusView = new TextView(this);
        statusView.setTextColor(Color.parseColor("#E2E8F0"));
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        statusView.setPadding(dp(14), dp(14), dp(14), dp(14));
        statusView.setBackgroundColor(Color.parseColor("#1E293B"));
        root.addView(statusView);

        LinearLayout.LayoutParams btnParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        btnParams.topMargin = dp(14);

        Button a11yBtn = new Button(this);
        a11yBtn.setText("Open Accessibility Settings");
        a11yBtn.setLayoutParams(btnParams);
        a11yBtn.setOnClickListener(v -> startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        root.addView(a11yBtn);

        Button copyTokenBtn = new Button(this);
        copyTokenBtn.setText("Copy Device-Local Bridge Token");
        copyTokenBtn.setLayoutParams(btnParams);
        copyTokenBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null && !NativeState.bridgeToken.isEmpty()) {
                cm.setPrimaryClip(ClipData.newPlainText("ADAM_BRIDGE_TOKEN", NativeState.bridgeToken));
                Toast.makeText(this, "Bridge token copied to clipboard", Toast.LENGTH_SHORT).show();
            }
        });
        root.addView(copyTokenBtn);

        Button refreshBtn = new Button(this);
        refreshBtn.setText("Refresh Status");
        refreshBtn.setLayoutParams(btnParams);
        refreshBtn.setOnClickListener(v -> refreshStatus());
        root.addView(refreshBtn);

        setContentView(root);
    }

    private void refreshStatus() {
        boolean bridgeAlive = server != null && server.isAlive();
        boolean a11yReady = AdamAccessibilityService.getInstance() != null;
        String tokenPreview = NativeState.bridgeToken.length() >= 8
            ? NativeState.bridgeToken.substring(0, 4) + "…***REDACTED***"
            : "(initializing)";
        statusView.setText(
            "Bridge Server: " + (bridgeAlive ? "RUNNING (127.0.0.1:8765)" : "STOPPED") + "\n" +
            "Accessibility Service: " + (a11yReady ? "ENABLED" : "DISABLED") + "\n" +
            "Device Token: " + tokenPreview
        );
    }
}
