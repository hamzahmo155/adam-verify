package com.adam.nativebridge;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.role.RoleManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.speech.RecognizerIntent;
import android.speech.tts.TextToSpeech;
import android.text.util.Linkify;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Locale;
import java.util.UUID;
import org.json.JSONObject;

/**
 * ADAM v4 Consumer Assistant UI + Local Native Bridge Host.
 * Keeps sensitive bridge token off the main screen (inside Settings) while
 * preserving canonical V4 /chat, /approve, LatestExchange, and view IDs.
 */
public class MainActivity extends Activity {
    private static final int REQ_PERMISSIONS = 42;
    private static final int REQ_DIALER_ROLE = 77;
    private static final int REQ_VOICE_INPUT = 88;

    private TextView badgeGateway;
    private TextView badgeA11y;
    private TextView stateBanner;
    private TextView agentReply;
    private EditText agentPrompt;
    private Button sendButton;
    private Button cancelButton;
    private Button speakToggleButton;
    private LinearLayout feedback;

    private String agentSessionId;
    private volatile boolean requestBusy;
    private volatile HttpURLConnection activeConnection;
    private String pendingMessageId;
    private String pendingAttemptText;
    private boolean autoSpeak = false;
    private boolean gatewayHealthy = false;
    private TextToSpeech tts;
    private boolean ttsReady = false;

    @Override
    public void onCreate(Bundle b) {
        super.onCreate(b);
        NativeState.initialize(this);
        agentSessionId = getAgentSessionId();
        initTts();
        buildUi();
        requestPermissionsIfNeeded();
        startBridge();
        refreshStatus();
        reloadConversation();
    }

    @Override
    public void onResume() {
        super.onResume();
        refreshStatus();
        if (!requestBusy) reloadConversation();
    }

    @Override
    protected void onDestroy() {
        if (tts != null) {
            try { tts.stop(); tts.shutdown(); } catch (Exception ignored) {}
        }
        super.onDestroy();
    }

    private void initTts() {
        tts = new TextToSpeech(getApplicationContext(), status -> {
            if (status == TextToSpeech.SUCCESS) {
                tts.setLanguage(Locale.forLanguageTag("ar-SA"));
                ttsReady = true;
            }
        });
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()
        ));
    }

    private GradientDrawable roundedBox(int fillColor, int strokeColor, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) gd.setStroke(dp(1), strokeColor);
        return gd;
    }

    private Button makePillButton(String text, int bgColor, int textColor) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setAllCaps(false);
        btn.setTextColor(textColor);
        btn.setTextSize(13);
        btn.setBackground(roundedBox(bgColor, 0, 20));
        btn.setPadding(dp(14), dp(8), dp(14), dp(8));
        btn.setMinHeight(dp(38));
        btn.setMinimumHeight(dp(38));
        return btn;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#F1F5F9"));
        root.setLayoutParams(new ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // ── Header Bar ────────────────────────────────────────────────────
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setBackgroundColor(Color.parseColor("#0F172A"));
        header.setPadding(dp(16), dp(18), dp(16), dp(14));

        LinearLayout headerTop = new LinearLayout(this);
        headerTop.setOrientation(LinearLayout.HORIZONTAL);
        headerTop.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titleCol.setLayoutParams(titleLp);

        TextView title = new TextView(this);
        title.setText("آدم — ADAM v4");
        title.setTextSize(20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.WHITE);
        titleCol.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("مساعدك الشخصي المحلي • تنفيذ موثّق بالأدلة");
        subtitle.setTextSize(12);
        subtitle.setTextColor(Color.parseColor("#94A3B8"));
        titleCol.addView(subtitle);

        Button browserBtn = makePillButton("🌐 المتصفح", Color.parseColor("#1E293B"), Color.WHITE);
        browserBtn.setId(R.id.open_browser);
        browserBtn.setOnClickListener(v -> startActivity(new Intent(this, BrowserActivity.class)));

        Button settingsBtn = makePillButton("⚙️ الإعدادات", Color.parseColor("#1E293B"), Color.WHITE);
        LinearLayout.LayoutParams setLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        setLp.setMarginStart(dp(8));
        settingsBtn.setLayoutParams(setLp);
        settingsBtn.setOnClickListener(v -> openSettingsDialog());

        headerTop.addView(titleCol);
        headerTop.addView(browserBtn);
        headerTop.addView(settingsBtn);
        header.addView(headerTop);

        // Live status badges
        LinearLayout badgeRow = new LinearLayout(this);
        badgeRow.setOrientation(LinearLayout.HORIZONTAL);
        badgeRow.setPadding(0, dp(10), 0, 0);

        badgeGateway = new TextView(this);
        badgeGateway.setTextSize(11);
        badgeGateway.setPadding(dp(10), dp(4), dp(10), dp(4));
        badgeRow.addView(badgeGateway);

        badgeA11y = new TextView(this);
        badgeA11y.setTextSize(11);
        badgeA11y.setPadding(dp(10), dp(4), dp(10), dp(4));
        LinearLayout.LayoutParams b2Lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        b2Lp.setMarginStart(dp(8));
        badgeA11y.setLayoutParams(b2Lp);
        badgeA11y.setOnClickListener(v -> {
            if (!NativeState.accessibilityReady) {
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            }
        });
        badgeRow.addView(badgeA11y);

        speakToggleButton = makePillButton("🔇 صامت", Color.parseColor("#1E293B"), Color.parseColor("#CBD5E1"));
        speakToggleButton.setTextSize(11);
        speakToggleButton.setPadding(dp(10), dp(4), dp(10), dp(4));
        speakToggleButton.setMinHeight(dp(28));
        speakToggleButton.setMinimumHeight(dp(28));
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        spLp.setMarginStart(dp(8));
        speakToggleButton.setLayoutParams(spLp);
        speakToggleButton.setOnClickListener(v -> {
            autoSpeak = !autoSpeak;
            speakToggleButton.setText(autoSpeak ? "🔊 نطق مفعّل" : "🔇 صامت");
            speakToggleButton.setBackground(roundedBox(
                autoSpeak ? Color.parseColor("#0F766E") : Color.parseColor("#1E293B"), 0, 20
            ));
            speakToggleButton.setTextColor(Color.WHITE);
        });
        badgeRow.addView(speakToggleButton);
        header.addView(badgeRow);
        root.addView(header);

        // ── Scrollable Body ───────────────────────────────────────────────
        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ));
        scroll.setFillViewport(true);

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(14), dp(14), dp(14), dp(14));

        // Quick-action chips
        HorizontalScrollView chipsScroll = new HorizontalScrollView(this);
        chipsScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout chipsRow = new LinearLayout(this);
        chipsRow.setOrientation(LinearLayout.HORIZONTAL);
        chipsRow.setPadding(0, 0, 0, dp(10));

        String[][] quickPrompts = new String[][] {
            {"🔋 البطارية", "ما نسبة البطارية الآن؟"},
            {"💾 الذاكرة", "كم الذاكرة المتوفرة في الجهاز؟"},
            {"📦 التخزين", "كم المساحة المتاحة على التخزين؟"},
            {"🏠 الرئيسية", "انتقل إلى الشاشة الرئيسية"},
            {"👋 مرحبا", "مرحبا آدم"}
        };
        for (int i = 0; i < quickPrompts.length; i++) {
            final String label = quickPrompts[i][0];
            final String promptText = quickPrompts[i][1];
            Button chip = makePillButton(label, Color.WHITE, Color.parseColor("#0F172A"));
            chip.setBackground(roundedBox(Color.WHITE, Color.parseColor("#CBD5E1"), 18));
            LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            if (i > 0) cLp.setMarginStart(dp(8));
            chip.setLayoutParams(cLp);
            chip.setOnClickListener(v -> {
                if (!requestBusy) {
                    agentPrompt.setText(promptText);
                    sendPrompt();
                }
            });
            chipsRow.addView(chip);
        }
        chipsScroll.addView(chipsRow);
        body.addView(chipsScroll);

        // State banner + Cancel button row
        LinearLayout stateRow = new LinearLayout(this);
        stateRow.setOrientation(LinearLayout.HORIZONTAL);
        stateRow.setGravity(Gravity.CENTER_VERTICAL);
        stateRow.setPadding(dp(4), 0, dp(4), dp(8));

        stateBanner = new TextView(this);
        stateBanner.setText("جاهز لاستقبال طلبك");
        stateBanner.setTextSize(12);
        stateBanner.setTextColor(Color.parseColor("#475569"));
        stateBanner.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        stateRow.addView(stateBanner);

        cancelButton = makePillButton("إيقاف ✕", Color.parseColor("#DC2626"), Color.WHITE);
        cancelButton.setTextSize(12);
        cancelButton.setVisibility(View.GONE);
        cancelButton.setOnClickListener(v -> cancelActiveRequest());
        stateRow.addView(cancelButton);
        body.addView(stateRow);

        // Conversation card (preserves R.id.agent_reply)
        LinearLayout replyCard = new LinearLayout(this);
        replyCard.setOrientation(LinearLayout.VERTICAL);
        replyCard.setBackground(roundedBox(Color.WHITE, Color.parseColor("#E2E8F0"), 16));
        replyCard.setPadding(dp(16), dp(16), dp(16), dp(16));
        replyCard.setMinimumHeight(dp(220));

        agentReply = new TextView(this);
        agentReply.setId(R.id.agent_reply);
        agentReply.setTextSize(16);
        agentReply.setLineSpacing(dp(4), 1.0f);
        agentReply.setTextColor(Color.parseColor("#0F172A"));
        agentReply.setTextIsSelectable(true);
        agentReply.setAutoLinkMask(Linkify.WEB_URLS);
        agentReply.setText("أهلاً بك! أنا آدم، مساعدك الشخصي المحلي.\nاكتب طلبك بالأسفل أو اضغط زر الميكروفون للتحدث بالعربية.");
        replyCard.addView(agentReply);
        body.addView(replyCard);

        // Research feedback chips
        feedback = new LinearLayout(this);
        feedback.setOrientation(LinearLayout.HORIZONTAL);
        feedback.setPadding(0, dp(10), 0, 0);
        feedback.setVisibility(View.GONE);

        Button satisfied = makePillButton("👍 الإجابة مرضية", Color.parseColor("#0F766E"), Color.WHITE);
        satisfied.setOnClickListener(v -> {
            if (!requestBusy) {
                agentPrompt.setText("الإجابة مرضية");
                sendPrompt();
            }
        });
        feedback.addView(satisfied);

        Button deeper = makePillButton("🔎 ابحث بشكل أفضل", Color.parseColor("#334155"), Color.WHITE);
        LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        dLp.setMarginStart(dp(8));
        deeper.setLayoutParams(dLp);
        deeper.setOnClickListener(v -> {
            if (!requestBusy) {
                agentPrompt.setText("ابحث بشكل أفضل");
                sendPrompt();
            }
        });
        feedback.addView(deeper);
        body.addView(feedback);

        scroll.addView(body);
        root.addView(scroll);

        // ── Bottom Composer Dock ──────────────────────────────────────────
        LinearLayout composer = new LinearLayout(this);
        composer.setOrientation(LinearLayout.HORIZONTAL);
        composer.setGravity(Gravity.CENTER_VERTICAL);
        composer.setBackgroundColor(Color.WHITE);
        composer.setPadding(dp(10), dp(10), dp(10), dp(12));

        Button micBtn = makePillButton("🎤", Color.parseColor("#E2E8F0"), Color.parseColor("#0F172A"));
        micBtn.setTextSize(16);
        micBtn.setPadding(dp(12), dp(8), dp(12), dp(8));
        micBtn.setOnClickListener(v -> startVoiceInput());
        composer.addView(micBtn);

        agentPrompt = new EditText(this);
        agentPrompt.setId(R.id.agent_prompt);
        agentPrompt.setHint("اطلب من آدم شيئاً…");
        agentPrompt.setSingleLine(false);
        agentPrompt.setMaxLines(4);
        agentPrompt.setTextSize(15);
        agentPrompt.setTextColor(Color.parseColor("#0F172A"));
        agentPrompt.setHintTextColor(Color.parseColor("#94A3B8"));
        agentPrompt.setBackground(roundedBox(Color.parseColor("#F8FAFC"), Color.parseColor("#CBD5E1"), 20));
        agentPrompt.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        pLp.setMarginStart(dp(8));
        pLp.setMarginEnd(dp(8));
        agentPrompt.setLayoutParams(pLp);
        composer.addView(agentPrompt);

        sendButton = makePillButton("إرسال", Color.parseColor("#0F766E"), Color.WHITE);
        sendButton.setTypeface(Typeface.DEFAULT_BOLD);
        sendButton.setOnClickListener(v -> sendPrompt());
        composer.addView(sendButton);

        root.addView(composer);
        setContentView(root);
    }

    private void startVoiceInput() {
        if (requestBusy) return;
        try {
            Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
            intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
            intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, "ar-SA");
            intent.putExtra(RecognizerIntent.EXTRA_PROMPT, "تحدث إلى آدم…");
            startActivityForResult(intent, REQ_VOICE_INPUT);
        } catch (Exception e) {
            Toast.makeText(this, "خدمة التعرف على الصوت غير متوفرة على هذا الجهاز", Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VOICE_INPUT && resultCode == RESULT_OK && data != null) {
            ArrayList<String> matches = data.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS);
            if (matches != null && !matches.isEmpty()) {
                String spoken = matches.get(0).trim();
                if (!spoken.isEmpty()) {
                    agentPrompt.setText(spoken);
                    sendPrompt();
                }
            }
        }
    }

    private void openSettingsDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(16), dp(20), dp(8));

        TextView info = new TextView(this);
        info.setTextSize(13);
        info.setTextColor(Color.parseColor("#334155"));
        info.setText(
            "• محرك ADAM v4 (:3100): " + (gatewayHealthy ? "متصل ✅" : "غير متصل (شغّله في Termux) ⚠️") + "\n" +
            "• صلاحية التحكم (Accessibility): " + (NativeState.accessibilityReady ? "مفعّلة ✅" : "غير مفعّلة ❌") + "\n" +
            "• الجسر المحلي: http://127.0.0.1:8765\n" +
            "• رمز الربط (ANDROID_BRIDGE_TOKEN): مخفي لحماية خصوصيتك"
        );
        info.setPadding(0, 0, 0, dp(14));
        box.addView(info);

        Button a11yBtn = makePillButton("1. فتح إعدادات Accessibility", Color.parseColor("#0F172A"), Color.WHITE);
        a11yBtn.setOnClickListener(v -> startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        box.addView(a11yBtn);

        Button bridgeBtn = makePillButton("2. تشغيل الجسر المحلي (:8765)", Color.parseColor("#0F766E"), Color.WHITE);
        LinearLayout.LayoutParams lpGap = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lpGap.topMargin = dp(8);
        bridgeBtn.setLayoutParams(lpGap);
        bridgeBtn.setOnClickListener(v -> {
            startBridge();
            Toast.makeText(this, "تم تشغيل الجسر المحلي على 127.0.0.1:8765", Toast.LENGTH_SHORT).show();
            refreshStatus();
        });
        box.addView(bridgeBtn);

        Button copyBtn = makePillButton("3. نسخ ANDROID_BRIDGE_TOKEN للحافظة", Color.parseColor("#334155"), Color.WHITE);
        copyBtn.setLayoutParams(lpGap);
        copyBtn.setOnClickListener(v -> {
            ClipboardManager cb = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cb.setPrimaryClip(ClipData.newPlainText("ADAM bridge token", NativeState.bridgeToken));
            Toast.makeText(this, "تم نسخ رمز الربط للحافظة", Toast.LENGTH_SHORT).show();
        });
        box.addView(copyBtn);

        Button dialerBtn = makePillButton("تطبيق الاتصال الافتراضي (اختياري)", Color.parseColor("#64748B"), Color.WHITE);
        dialerBtn.setLayoutParams(lpGap);
        dialerBtn.setOnClickListener(v -> requestDialerRole());
        box.addView(dialerBtn);

        new AlertDialog.Builder(this)
            .setTitle("إعدادات آدم المحلي")
            .setView(box)
            .setPositiveButton("تحديث الحالة", (d, w) -> refreshStatus())
            .setNegativeButton("إغلاق", null)
            .show();
    }

    private void requestDialerRole() {
        if (Build.VERSION.SDK_INT >= 29) {
            RoleManager rm = getSystemService(RoleManager.class);
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_DIALER) && !rm.isRoleHeld(RoleManager.ROLE_DIALER)) {
                startActivityForResult(rm.createRequestRoleIntent(RoleManager.ROLE_DIALER), REQ_DIALER_ROLE);
            }
        }
    }

    private void requestPermissionsIfNeeded() {
        if (Build.VERSION.SDK_INT >= 23) {
            requestPermissions(new String[] {
                Manifest.permission.READ_CONTACTS,
                Manifest.permission.CALL_PHONE,
                Manifest.permission.READ_PHONE_STATE,
                Manifest.permission.RECORD_AUDIO
            }, REQ_PERMISSIONS);
        }
    }

    private void startBridge() {
        Intent i = new Intent(this, VoiceForegroundService.class);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
    }

    private void updateBadgesUi() {
        badgeGateway.setText(gatewayHealthy ? "● المحرك متصل" : "● المحرك متوقف");
        badgeGateway.setTextColor(Color.WHITE);
        badgeGateway.setBackground(roundedBox(
            gatewayHealthy ? Color.parseColor("#059669") : Color.parseColor("#B45309"), 0, 14
        ));

        boolean a11y = NativeState.accessibilityReady;
        badgeA11y.setText(a11y ? "● التحكم مفعّل" : "● فعّل التحكم");
        badgeA11y.setTextColor(Color.WHITE);
        badgeA11y.setBackground(roundedBox(
            a11y ? Color.parseColor("#059669") : Color.parseColor("#B45309"), 0, 14
        ));
    }

    private void refreshStatus() {
        updateBadgesUi();
        new Thread(() -> {
            boolean ok = false;
            HttpURLConnection conn = null;
            try {
                conn = (HttpURLConnection) new URL("http://127.0.0.1:3100/health").openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(1500);
                conn.setReadTimeout(1500);
                ok = conn.getResponseCode() == 200;
            } catch (Exception ignored) {
                ok = false;
            } finally {
                if (conn != null) conn.disconnect();
            }
            final boolean healthy = ok;
            runOnUiThread(() -> {
                gatewayHealthy = healthy;
                updateBadgesUi();
            });
        }).start();
    }

    private void setBusyUi(boolean busy, String bannerText) {
        requestBusy = busy;
        stateBanner.setText(bannerText);
        sendButton.setEnabled(!busy);
        sendButton.setAlpha(busy ? 0.5f : 1.0f);
        cancelButton.setVisibility(busy ? View.VISIBLE : View.GONE);
    }

    private void cancelActiveRequest() {
        HttpURLConnection conn = activeConnection;
        activeConnection = null;
        if (conn != null) {
            new Thread(() -> {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }).start();
        }
        setBusyUi(false, "تم إيقاف الطلب");
    }

    private void speakIfEnabled(String text) {
        if (!autoSpeak || !ttsReady || tts == null || text == null || text.trim().isEmpty()) return;
        String clean = text.length() > 350 ? text.substring(0, 350) : text;
        tts.speak(clean, TextToSpeech.QUEUE_FLUSH, null, "adam_reply");
    }

    private void sendPrompt() {
        if (requestBusy) return;
        String prompt = agentPrompt.getText().toString().trim();
        if (prompt.isEmpty()) return;

        setBusyUi(true, "جارٍ التفكير والتنفيذ…");
        feedback.setVisibility(View.GONE);
        agentReply.setText("أنت:\n" + prompt + "\n\nآدم:\nجارٍ المعالجة…");

        String msgId;
        if (pendingMessageId != null && pendingAttemptText != null && pendingAttemptText.equals(prompt)) {
            msgId = pendingMessageId;
        } else {
            msgId = UUID.randomUUID().toString();
            pendingMessageId = msgId;
            pendingAttemptText = prompt;
        }
        final String attemptId = msgId;

        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("http://127.0.0.1:3100/chat").openConnection();
                activeConnection = connection;
                connection.setRequestMethod("POST");
                connection.setConnectTimeout(5000);
                connection.setReadTimeout(60000);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                connection.setDoOutput(true);
                byte[] body = new JSONObject()
                    .put("message", prompt)
                    .put("sessionId", agentSessionId)
                    .put("messageId", attemptId)
                    .toString()
                    .getBytes(StandardCharsets.UTF_8);
                OutputStream output = connection.getOutputStream();
                output.write(body);
                output.close();

                InputStream input = connection.getResponseCode() < 400
                    ? connection.getInputStream()
                    : connection.getErrorStream();
                String raw = new String(readAll(input), StandardCharsets.UTF_8);
                JSONObject response = new JSONObject(raw);
                String reply = response.optString("response", response.optString("message", "تعذر إكمال الطلب. حاول مرة أخرى."));
                String statusStr = response.optString("status", "completed");

                runOnUiThread(() -> {
                    activeConnection = null;
                    gatewayHealthy = true;
                    updateBadgesUi();
                    setBusyUi(false, statusLabel(statusStr));
                    agentReply.setText("أنت:\n" + prompt + "\n\nآدم:\n" + reply);
                    speakIfEnabled(reply);
                    reloadConversation();
                    feedback.setVisibility(response.optBoolean("researchFeedback", false) ? View.VISIBLE : View.GONE);

                    if ("completed".equals(statusStr) || "failed".equals(statusStr)
                            || "needs_approval".equals(statusStr) || "needs_clarification".equals(statusStr)) {
                        pendingMessageId = null;
                        pendingAttemptText = null;
                    }
                    if (("completed".equals(statusStr) || "needs_approval".equals(statusStr)
                            || "needs_clarification".equals(statusStr))
                            && agentPrompt.getText().toString().trim().equals(prompt)) {
                        agentPrompt.setText("");
                    }
                    agentPrompt.setHint("needs_clarification".equals(statusStr) ? "اكتب توضيحاً أدق…" : "اطلب من آدم شيئاً…");
                    if ("needs_approval".equals(statusStr) && !response.optString("approvalId").isEmpty()) {
                        showApproval(response.optString("approvalId"), reply);
                    }
                });
            } catch (Exception error) {
                final String detail = error instanceof java.net.SocketTimeoutException
                    ? "آدم لا يزال يعالج الطلب. حاول مجدداً بعد لحظات."
                    : "تعذر الاتصال بمحرك آدم (127.0.0.1:3100). تأكد من تشغيل npm start في Termux.";
                runOnUiThread(() -> {
                    activeConnection = null;
                    setBusyUi(false, "تعذر الاتصال بالمحرك");
                    agentReply.setText(detail);
                    refreshStatus();
                });
            } finally {
                if (connection != null) connection.disconnect();
            }
        }).start();
    }

    private String statusLabel(String status) {
        if ("needs_approval".equals(status)) return "⏳ بانتظار موافقتك الصريحة";
        if ("needs_clarification".equals(status)) return "❓ مطلوب توضيح إضافي";
        if ("failed".equals(status)) return "⚠️ لم يكتمل الطلب";
        return "✅ مكتمل";
    }

    // Restores ONLY the latest logical user/assistant exchange computed canonically
    // by the server from the single persisted SessionLedger.
    private void reloadConversation() {
        if (requestBusy) return;
        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("http://127.0.0.1:3100/chat?sessionId=" + agentSessionId).openConnection();
                connection.setRequestMethod("GET");
                connection.setConnectTimeout(5000);
                connection.setReadTimeout(15000);
                InputStream input = connection.getResponseCode() < 400
                    ? connection.getInputStream()
                    : connection.getErrorStream();
                JSONObject response = new JSONObject(new String(readAll(input), StandardCharsets.UTF_8));
                if (!"completed".equals(response.optString("status"))) return;
                JSONObject exchange = response.optJSONObject("latestExchange");
                if (exchange == null) return;
                JSONObject user = exchange.optJSONObject("user");
                if (user == null) return;
                StringBuilder sb = new StringBuilder();
                sb.append("أنت:\n").append(user.optString("content", ""));
                JSONObject assistant = exchange.optJSONObject("assistant");
                if (assistant != null) sb.append("\n\nآدم:\n").append(assistant.optString("content", ""));
                else sb.append("\n\nآدم:\n").append("لا يزال الطلب قيد التنفيذ؛ سأُثبّت النتيجة فور اكتمالها.");
                final String text = sb.toString().trim();
                runOnUiThread(() -> {
                    if (!text.isEmpty()) agentReply.setText(text);
                });
            } catch (Exception ignored) {
                // Best-effort reload; never clobber a live reply on failure
            } finally {
                if (connection != null) connection.disconnect();
            }
        }).start();
    }

    private void showApproval(String approvalId, String description) {
        setBusyUi(true, "⏳ بانتظار موافقتك…");
        new AlertDialog.Builder(this)
            .setTitle("موافقة مطلوبة قبل التنفيذ")
            .setMessage(description)
            .setCancelable(false)
            .setPositiveButton("موافقة ✅", (dialog, which) -> resolveApproval(approvalId, true))
            .setNegativeButton("إلغاء ❌", (dialog, which) -> resolveApproval(approvalId, false))
            .show();
    }

    private void resolveApproval(String approvalId, boolean approved) {
        agentReply.setText("جارٍ إرسال قرارك…");
        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("http://127.0.0.1:3100/approve").openConnection();
                connection.setRequestMethod("POST");
                connection.setConnectTimeout(5000);
                connection.setReadTimeout(60000);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                connection.setDoOutput(true);
                byte[] bytes = new JSONObject()
                    .put("approvalId", approvalId)
                    .put("sessionId", agentSessionId)
                    .put("approved", approved)
                    .toString()
                    .getBytes(StandardCharsets.UTF_8);
                try (OutputStream output = connection.getOutputStream()) {
                    output.write(bytes);
                }
                InputStream input = connection.getResponseCode() < 400
                    ? connection.getInputStream()
                    : connection.getErrorStream();
                JSONObject result = new JSONObject(new String(readAll(input), StandardCharsets.UTF_8));
                final String reply = result.optString("response", "تعذر إكمال القرار؛ قد يكون الطلب منتهي الصلاحية.");
                runOnUiThread(() -> {
                    setBusyUi(false, approved ? "✅ تم تنفيذ القرار" : "تم إلغاء الإجراء");
                    agentReply.setText(reply);
                    speakIfEnabled(reply);
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    setBusyUi(false, "⚠️ تعذر التحقق من القرار");
                    agentReply.setText("تعذر التحقق من نتيجة القرار. لا تكرر العملية تلقائيًا؛ تحقق من المحرك.");
                });
            } finally {
                if (connection != null) connection.disconnect();
            }
        }).start();
    }

    private byte[] readAll(InputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[2048];
        int count;
        while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
        input.close();
        return output.toByteArray();
    }

    private String getAgentSessionId() {
        android.content.SharedPreferences prefs = getSharedPreferences("adam_chat", MODE_PRIVATE);
        String id = prefs.getString("session_id", "");
        if (id.isEmpty()) {
            id = "phone_" + UUID.randomUUID();
            prefs.edit().putString("session_id", id).apply();
        }
        return id;
    }
}
