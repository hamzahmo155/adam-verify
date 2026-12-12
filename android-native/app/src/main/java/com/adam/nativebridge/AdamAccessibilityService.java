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

    /** A snapshot-local reference plus fingerprint prevents clicking a replacement node. */
    public JSONObject elementAction(JSONObject data) throws Exception {
        ActionExecutionEvidence evidence=new ActionExecutionEvidence(data,data.optString("action"));
        try {
        if(data.has("validUntil")&&System.currentTimeMillis()>data.getLong("validUntil"))return evidence.rejected("GROUNDING_EXPIRED");
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return evidence.rejected("OBSERVATION_UNAVAILABLE");
        JSONObject target = data.getJSONObject("target");
        if (root.getWindowId() != target.getInt("windowId") || !String.valueOf(root.getPackageName()).equals(target.getString("packageName")))
            return evidence.rejected("STALE_TARGET");
        AccessibilityNodeInfo node = root;
        String[] path = target.getString("nodeId").split("\\.");
        if (path.length > 41 || !path[0].equals("0")) return evidence.rejected("INVALID_TARGET");
        for (int i=1; i<path.length && node!=null; i++) node=node.getChild(Integer.parseInt(path[i]));
        if (node==null || !node.refresh() || !node.isVisibleToUser() || !node.isEnabled() || node.isPassword()) return evidence.rejected("TARGET_UNAVAILABLE");
        String text=node.getText()==null?"":node.getText().toString();
        String id=node.getViewIdResourceName()==null?"":node.getViewIdResourceName();
        String desc=node.getContentDescription()==null?"":node.getContentDescription().toString();
        if (!text.equals(target.getString("text")) || !id.equals(target.getString("resourceId")) || !desc.equals(target.getString("description")) || !String.valueOf(node.getClassName()).equals(target.getString("className")))
            return evidence.rejected("STALE_TARGET");
        if(data.has("selector")){
            int[] visited={0,0};int count=countSelector(root,data.getJSONObject("selector"),visited,0,"0");
            if(visited[0]>=400||visited[1]!=0||count!=1)return evidence.rejected(count>1?"AMBIGUOUS_TARGET":"TARGET_NOT_FOUND");
            if(!node.refresh()||!selectorMatches(node,data.getJSONObject("selector"),target.getString("nodeId")))return evidence.rejected("STALE_TARGET");
            if(node.isPassword()||!node.isEnabled()||!node.isVisibleToUser()||!String.valueOf(node.getClassName()).equals(target.getString("className"))||!(node.getViewIdResourceName()==null?"":node.getViewIdResourceName()).equals(target.getString("resourceId"))||!(node.getText()==null?"":node.getText().toString()).equals(target.getString("text"))||!(node.getContentDescription()==null?"":node.getContentDescription().toString()).equals(target.getString("description")))return evidence.rejected("STALE_TARGET");
        }
        String action=data.getString("action"); boolean accepted=false;
        if(target.has("focused")&&node.isFocused()!=target.getBoolean("focused")||target.has("editable")&&node.isEditable()!=target.getBoolean("editable")||target.has("clickable")&&node.isClickable()!=target.getBoolean("clickable")||target.has("scrollable")&&node.isScrollable()!=target.getBoolean("scrollable"))return evidence.rejected("STALE_TARGET");
        if(!(action.equals("tap")&&node.isClickable()||action.equals("typeText")&&node.isEditable()||action.equals("swipe")&&node.isScrollable()))return evidence.rejected("TARGET_NOT_ACTIONABLE");
        evidence.validation="VALID";
        if(data.has("validUntil")&&System.currentTimeMillis()>data.getLong("validUntil"))return evidence.rejected("GROUNDING_EXPIRED");
        if (action.equals("tap")) {evidence.invoked=true;accepted=node.performAction(AccessibilityNodeInfo.ACTION_CLICK);}
        if (action.equals("typeText")) { Bundle b=new Bundle(); b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,data.getString("text"));evidence.invoked=true;accepted=node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,b); }
        if (action.equals("swipe")) {evidence.invoked=true;accepted=node.performAction(data.optString("direction","forward").equals("backward")?AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD:AccessibilityNodeInfo.ACTION_SCROLL_FORWARD);}
        return evidence.operation(accepted);
        }catch(Exception e){return evidence.invoked?evidence.unknown("NATIVE_OPERATION_EXCEPTION"):evidence.rejected("NATIVE_VALIDATION_EXCEPTION");}
    }

    private int countSelector(AccessibilityNodeInfo n,JSONObject selector,int[] visited,int depth,String nodePath)throws Exception{
        if(n==null)return 0;if(depth>40||visited[0]>=400){visited[1]=1;return 0;}visited[0]++;int count=selectorMatches(n,selector,nodePath)?1:0;
        for(int i=0;i<n.getChildCount();i++)count+=countSelector(n.getChild(i),selector,visited,depth+1,nodePath+"."+i);return count;
    }
    private boolean selectorMatches(AccessibilityNodeInfo n,JSONObject selector,String nodePath)throws Exception{
        if(!n.isVisibleToUser()||!n.isEnabled()||n.isPassword())return false;
        java.util.Iterator<String> keys=selector.keys();while(keys.hasNext()){
            String k=keys.next();Object value;
            switch(k){case "id":value=nodePath;break;case "resourceId":value=n.getViewIdResourceName()==null?"":n.getViewIdResourceName();break;case "className":value=String.valueOf(n.getClassName());break;case "text":value=n.getText()==null?"":n.getText().toString();break;case "description":value=n.getContentDescription()==null?"":n.getContentDescription().toString();break;case "editable":value=n.isEditable();break;case "focused":value=n.isFocused();break;case "scrollable":value=n.isScrollable();break;default:return false;}
            if(!value.equals(selector.get(k)))return false;
        }return selector.length()>0;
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
