package com.adam.nativebridge;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.graphics.Path;
import android.os.Bundle;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import org.json.JSONArray;
import org.json.JSONObject;

public class AdamAccessibilityService extends AccessibilityService {
    private static AdamAccessibilityService instance;
    public static AdamAccessibilityService getInstance() { return instance; }

    @Override public void onServiceConnected() { instance = this; NativeState.accessibilityReady = true; }
    @Override public void onAccessibilityEvent(AccessibilityEvent event) {}
    @Override public void onInterrupt() {}
    @Override public void onDestroy() { NativeState.accessibilityReady = false; instance = null; super.onDestroy(); }

    public JSONObject screenState() {
        JSONObject out = new JSONObject();
        try {
            AccessibilityNodeInfo root = getRootInActiveWindow();
            out.put("ok", root != null);
            out.put("accessibilityReady", true);
            if (root != null) {
                String packageName = String.valueOf(root.getPackageName());
                // Keep the field name aligned with AndroidActionLayer and the
                // ADB bridge, so launch verification is transport-neutral.
                out.put("package", packageName);
                out.put("packageName", packageName);
                out.put("timestamp", System.currentTimeMillis());
                out.put("windowId", root.getWindowId());
                android.content.Intent home = new android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_HOME);
                android.content.pm.ResolveInfo launcher = getPackageManager().resolveActivity(home, android.content.pm.PackageManager.MATCH_DEFAULT_ONLY);
                out.put("launcherPackage", launcher == null ? "" : launcher.activityInfo.packageName);
                JSONArray nodes = new JSONArray();
                collect(root, nodes, 0, "0");
                out.put("nodeCount", nodes.length());
                out.put("nodes", nodes);
            }
        } catch (Exception e) { try { out.put("ok", false).put("error", e.toString()); } catch (Exception ignored) {} }
        return out;
    }

    private void collect(AccessibilityNodeInfo n, JSONArray arr, int depth, String nodeId) throws Exception {
        if (n == null || depth > 40 || arr.length() >= 400) return;
        JSONObject x = new JSONObject();
        x.put("nodeId", nodeId);
        x.put("className", String.valueOf(n.getClassName()));
        x.put("text", n.isPassword() || n.getText() == null ? "" : n.getText().toString());
        x.put("contentDescription", n.getContentDescription() == null ? "" : n.getContentDescription().toString());
        x.put("resourceId", n.getViewIdResourceName() == null ? "" : n.getViewIdResourceName());
        x.put("clickable", n.isClickable()); x.put("enabled", n.isEnabled()); x.put("focusable", n.isFocusable());
        x.put("editable", n.isEditable()); x.put("focused", n.isFocused()); x.put("scrollable", n.isScrollable());
        x.put("visible", n.isVisibleToUser()); x.put("password", n.isPassword());
        android.graphics.Rect r = new android.graphics.Rect(); n.getBoundsInScreen(r);
        x.put("bounds", new JSONObject().put("left",r.left).put("top",r.top).put("right",r.right).put("bottom",r.bottom));
        arr.put(x);
        for (int i=0;i<n.getChildCount();i++) collect(n.getChild(i), arr, depth+1, nodeId+"."+i);
    }

    private static TargetNodeValidator.NodeSnapshot snapshotOf(AccessibilityNodeInfo n, String nodeId) {
        if (n == null) return null;
        return new TargetNodeValidator.NodeSnapshot(
            nodeId,
            String.valueOf(n.getClassName()),
            TargetNodeValidator.nonNull(n.getText()),
            TargetNodeValidator.nonNull(n.getViewIdResourceName()),
            TargetNodeValidator.nonNull(n.getContentDescription()),
            n.isVisibleToUser(),
            n.isEnabled(),
            n.isPassword(),
            n.isClickable(),
            n.isEditable(),
            n.isFocused(),
            n.isScrollable()
        );
    }

    private static TargetNodeValidator.TargetSpec targetSpecOf(JSONObject target) throws Exception {
        return new TargetNodeValidator.TargetSpec(
            target.getString("packageName"),
            target.getInt("windowId"),
            target.getString("nodeId"),
            target.getString("className"),
            target.getString("text"),
            target.getString("resourceId"),
            target.getString("description"),
            target.has("focused") ? target.getBoolean("focused") : null,
            target.has("editable") ? target.getBoolean("editable") : null,
            target.has("clickable") ? target.getBoolean("clickable") : null,
            target.has("scrollable") ? target.getBoolean("scrollable") : null
        );
    }

    private static java.util.Map<String, Object> selectorMapOf(JSONObject selector) throws Exception {
        java.util.Map<String, Object> map = new java.util.HashMap<>();
        java.util.Iterator<String> keys = selector.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            map.put(k, selector.get(k));
        }
        return map;
    }

    /** A snapshot-local reference plus fingerprint prevents clicking a replacement node. */
    public JSONObject elementAction(JSONObject data) throws Exception {
        ActionExecutionEvidence evidence = new ActionExecutionEvidence(data, data.optString("action"));
        try {
            Long validUntil = data.has("validUntil") ? data.getLong("validUntil") : null;
            if (TargetNodeValidator.isGroundingExpired(validUntil, System.currentTimeMillis())) {
                return evidence.rejected("GROUNDING_EXPIRED");
            }
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) return evidence.rejected("OBSERVATION_UNAVAILABLE");

            TargetNodeValidator.TargetSpec spec = targetSpecOf(data.getJSONObject("target"));
            if (!TargetNodeValidator.isWindowGrounded(root.getWindowId(), String.valueOf(root.getPackageName()), spec)) {
                return evidence.rejected("STALE_TARGET");
            }

            int[] childPath = TargetNodeValidator.parseNodePath(spec.nodeId);
            if (childPath == null) return evidence.rejected("INVALID_TARGET");
            AccessibilityNodeInfo node = root;
            for (int childIdx : childPath) {
                if (node == null) break;
                node = node.getChild(childIdx);
            }
            if (node == null || !node.refresh()) return evidence.rejected("TARGET_UNAVAILABLE");

            TargetNodeValidator.NodeSnapshot snap = snapshotOf(node, spec.nodeId);
            if (!TargetNodeValidator.isNodeAvailable(snap)) return evidence.rejected("TARGET_UNAVAILABLE");
            if (!TargetNodeValidator.matchesFingerprint(snap, spec)) return evidence.rejected("STALE_TARGET");

            if (data.has("selector")) {
                java.util.Map<String, Object> selectorMap = selectorMapOf(data.getJSONObject("selector"));
                int[] visited = {0, 0};
                int count = countSelector(root, selectorMap, visited, 0, "0");
                if (visited[0] >= 400 || visited[1] != 0 || count != 1) {
                    return evidence.rejected(count > 1 ? "AMBIGUOUS_TARGET" : "TARGET_NOT_FOUND");
                }
                if (!node.refresh()) return evidence.rejected("STALE_TARGET");
                snap = snapshotOf(node, spec.nodeId);
                if (!TargetNodeValidator.selectorMatches(snap, selectorMap)) return evidence.rejected("STALE_TARGET");
                String postErr = TargetNodeValidator.validatePostRefreshFingerprint(snap, spec);
                if (postErr != null) return evidence.rejected(postErr);
            }

            String action = data.getString("action");
            String preErr = TargetNodeValidator.validateFlagsAndActionability(snap, spec, action);
            if (preErr != null) return evidence.rejected(preErr);

            evidence.validation = "VALID";
            if (TargetNodeValidator.isGroundingExpired(validUntil, System.currentTimeMillis())) {
                return evidence.rejected("GROUNDING_EXPIRED");
            }

            boolean accepted = false;
            if ("tap".equals(action)) {
                evidence.invoked = true;
                accepted = node.performAction(AccessibilityNodeInfo.ACTION_CLICK);
            } else if ("typeText".equals(action)) {
                Bundle b = new Bundle();
                b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, data.getString("text"));
                evidence.invoked = true;
                accepted = node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, b);
            } else if ("swipe".equals(action)) {
                evidence.invoked = true;
                int dir = "backward".equals(data.optString("direction", "forward"))
                    ? AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
                    : AccessibilityNodeInfo.ACTION_SCROLL_FORWARD;
                accepted = node.performAction(dir);
            }
            return evidence.operation(accepted);
        } catch (Exception e) {
            return evidence.invoked ? evidence.unknown("NATIVE_OPERATION_EXCEPTION") : evidence.rejected("NATIVE_VALIDATION_EXCEPTION");
        }
    }

    private int countSelector(AccessibilityNodeInfo n, java.util.Map<String, Object> selector, int[] visited, int depth, String nodePath) {
        if (n == null) return 0;
        if (depth > 40 || visited[0] >= 400) { visited[1] = 1; return 0; }
        visited[0]++;
        int count = TargetNodeValidator.selectorMatches(snapshotOf(n, nodePath), selector) ? 1 : 0;
        for (int i = 0; i < n.getChildCount(); i++) {
            count += countSelector(n.getChild(i), selector, visited, depth + 1, nodePath + "." + i);
        }
        return count;
    }

    public boolean click(int x, int y) {
        Path path = new Path(); path.moveTo(x, y);
        GestureDescription.StrokeDescription stroke = new GestureDescription.StrokeDescription(path, 0, 50);
        return dispatchGesture(new GestureDescription.Builder().addStroke(stroke).build(), null, null);
    }

    public boolean typeText(String text) {
        AccessibilityNodeInfo root = getRootInActiveWindow();
        AccessibilityNodeInfo focused = root == null ? null : root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
        if (focused == null || !focused.isEditable()) return false;
        Bundle b = new Bundle(); b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
        return focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, b);
    }

    /** End a visible system call only when the verified end-call control exists. */
    public boolean clickEndCallControl() {
        AccessibilityNodeInfo root = getRootInActiveWindow();
        return clickEndCallControl(root);
    }

    private boolean clickEndCallControl(AccessibilityNodeInfo node) {
        if (node == null) return false;
        String id = node.getViewIdResourceName() == null ? "" : node.getViewIdResourceName();
        String description = node.getContentDescription() == null ? "" : node.getContentDescription().toString();
        if (id.contains("end_call") || description.contains("إنهاء المكالمة") || description.toLowerCase().contains("end call")) {
            AccessibilityNodeInfo target = node;
            while (target != null && !target.isClickable()) target = target.getParent();
            return target != null && target.performAction(AccessibilityNodeInfo.ACTION_CLICK);
        }
        for (int i = 0; i < node.getChildCount(); i++) if (clickEndCallControl(node.getChild(i))) return true;
        return false;
    }

    public boolean globalAction(int action) { return performGlobalAction(action); }

    public boolean swipe(int x1, int y1, int x2, int y2, long duration) {
        Path path = new Path(); path.moveTo(x1, y1); path.lineTo(x2, y2);
        GestureDescription.StrokeDescription stroke = new GestureDescription.StrokeDescription(path, 0, Math.max(1, duration));
        return dispatchGesture(new GestureDescription.Builder().addStroke(stroke).build(), null, null);
    }

    /**
     * Read-only visual evidence capture via Android 11+ AccessibilityService.takeScreenshot().
     * Fails closed on unsupported SDKs, FLAG_SECURE surfaces, or timeouts.
     */
    public JSONObject captureScreenshot() {
        JSONObject out = new JSONObject();
        try {
            if (android.os.Build.VERSION.SDK_INT < 30) {
                return out.put("ok", false).put("error", "SCREENSHOT_REQUIRES_ANDROID_11");
            }
            java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.atomic.AtomicReference<JSONObject> ref = new java.util.concurrent.atomic.AtomicReference<>();
            takeScreenshot(
                android.view.Display.DEFAULT_DISPLAY,
                getMainExecutor(),
                new TakeScreenshotCallback() {
                    @Override
                    public void onSuccess(ScreenshotResult screenshot) {
                        android.graphics.Bitmap hw = null;
                        android.graphics.Bitmap soft = null;
                        android.graphics.Bitmap scaled = null;
                        try {
                            android.hardware.HardwareBuffer hb = screenshot.getHardwareBuffer();
                            hw = android.graphics.Bitmap.wrapHardwareBuffer(hb, screenshot.getColorSpace());
                            hb.close();
                            if (hw == null) {
                                ref.set(new JSONObject().put("ok", false).put("error", "SCREENSHOT_BITMAP_NULL"));
                                return;
                            }
                            soft = hw.copy(android.graphics.Bitmap.Config.ARGB_8888, false);
                            int w = soft.getWidth();
                            int h = soft.getHeight();
                            android.graphics.Bitmap target = soft;
                            if (w > 720) {
                                int newH = Math.max(1, (int) Math.round(h * (720.0 / w)));
                                scaled = android.graphics.Bitmap.createScaledBitmap(soft, 720, newH, true);
                                target = scaled;
                                w = 720;
                                h = newH;
                            }
                            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                            target.compress(android.graphics.Bitmap.CompressFormat.JPEG, 78, baos);
                            byte[] jpeg = baos.toByteArray();
                            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                            byte[] digest = md.digest(jpeg);
                            StringBuilder hex = new StringBuilder();
                            for (byte b : digest) hex.append(String.format(java.util.Locale.ROOT, "%02x", b));
                            String b64 = android.util.Base64.encodeToString(jpeg, android.util.Base64.NO_WRAP);
                            ref.set(new JSONObject()
                                .put("ok", true)
                                .put("schema", "adam.screenshot-evidence.v1")
                                .put("mimeType", "image/jpeg")
                                .put("width", w)
                                .put("height", h)
                                .put("bytes", jpeg.length)
                                .put("sha256", hex.toString())
                                .put("capturedAt", System.currentTimeMillis())
                                .put("base64", b64));
                        } catch (Exception e) {
                            try { ref.set(new JSONObject().put("ok", false).put("error", "SCREENSHOT_ENCODE_ERROR")); } catch (Exception ignored) {}
                        } finally {
                            if (scaled != null && scaled != soft) scaled.recycle();
                            if (soft != null) soft.recycle();
                            if (hw != null) hw.recycle();
                            latch.countDown();
                        }
                    }

                    @Override
                    public void onFailure(int errorCode) {
                        try {
                            ref.set(new JSONObject().put("ok", false).put("error", "SCREENSHOT_FAILED_" + errorCode));
                        } catch (Exception ignored) {}
                        latch.countDown();
                    }
                }
            );
            if (!latch.await(5, java.util.concurrent.TimeUnit.SECONDS)) {
                return out.put("ok", false).put("error", "SCREENSHOT_TIMEOUT");
            }
            JSONObject res = ref.get();
            return res != null ? res : out.put("ok", false).put("error", "SCREENSHOT_UNAVAILABLE");
        } catch (Exception e) {
            try { return out.put("ok", false).put("error", "SCREENSHOT_EXCEPTION"); } catch (Exception ignored) { return out; }
        }
    }
}
