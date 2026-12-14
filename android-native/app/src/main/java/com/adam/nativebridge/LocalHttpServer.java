package com.adam.nativebridge;

import android.accessibilityservice.AccessibilityService;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;

/**
 * Loopback-only, constant-time token-authenticated HTTP bridge for ADAM Verify.
 *
 * Hardened against local DoS and auth probing:
 * - Binds strictly to 127.0.0.1.
 * - Bounded worker thread pool (8 threads) + max concurrent connection gate (16).
 * - Constant-time Bearer token check + rolling 401 rate limiting (BridgeAuthGuard).
 * - Strict method allowlist and fail-closed physical action ledger.
 */
public class LocalHttpServer extends Thread {
    private static final int WORKER_THREADS = 8;
    private static final int MAX_CONCURRENT_SOCKETS = 16;

    private final Context context;
    private final int port;
    private final BridgeAuthGuard authGuard = new BridgeAuthGuard();
    private final ExecutorService workers = Executors.newFixedThreadPool(WORKER_THREADS);
    private final Semaphore connectionSlots = new Semaphore(MAX_CONCURRENT_SOCKETS);

    private volatile boolean running = true;
    private ServerSocket socket;

    public LocalHttpServer(Context context, int port) {
        this.context = context.getApplicationContext();
        this.port = port;
        NativeState.initialize(this.context);
        setName("adam-http-accept");
    }

    @Override
    public void run() {
        try {
            socket = new ServerSocket();
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port));
            Log.i("ADAMBridge", "LocalHttpServer bound on 127.0.0.1:" + port);
            while (running) {
                Socket client = socket.accept();
                if (!connectionSlots.tryAcquire()) {
                    try {
                        respond(client, 503, new JSONObject().put("ok", false).put("error", "BRIDGE_BUSY"));
                    } catch (Exception ignored) {
                    } finally {
                        closeQuietly(client);
                    }
                    continue;
                }
                workers.execute(() -> {
                    try {
                        handle(client);
                    } finally {
                        closeQuietly(client);
                        connectionSlots.release();
                    }
                });
            }
        } catch (Exception e) {
            if (running) {
                Log.e("ADAMBridge", "LocalHttpServer terminated: " + e.getClass().getSimpleName());
            }
        } finally {
            workers.shutdownNow();
        }
    }

    public void stopServer() {
        running = false;
        try {
            if (socket != null) socket.close();
        } catch (Exception ignored) {
        }
        workers.shutdownNow();
    }

    private void handle(Socket s) {
        try {
            s.setSoTimeout(8000);
            BufferedInputStream reader = new BufferedInputStream(s.getInputStream());
            String requestLine = readLine(reader);
            if (requestLine == null) return;

            String[] parts = requestLine.split(" ");
            String method = parts.length > 0 ? parts[0] : "";
            String target = parts.length > 1 ? parts[1] : "/";
            int contentLength = 0;
            String authHeader = "";
            int headerBytes = 0;

            String line;
            while ((line = readLine(reader)) != null && !line.isEmpty()) {
                headerBytes += line.length();
                if (headerBytes > BridgeAuthGuard.MAX_HEADER_BYTES) {
                    throw new IOException("HEADERS_TOO_LARGE");
                }
                String lower = line.toLowerCase(Locale.ROOT);
                if (lower.startsWith("transfer-encoding:")) {
                    throw new IOException("UNSUPPORTED_ENCODING");
                }
                if (lower.startsWith("content-length:")) {
                    contentLength = Integer.parseInt(line.split(":", 2)[1].trim());
                }
                if (lower.startsWith("authorization:")) {
                    authHeader = line.split(":", 2)[1].trim();
                }
            }

            if (contentLength < 0 || contentLength > BridgeAuthGuard.MAX_CONTENT_LENGTH) {
                respond(s, 413, new JSONObject().put("ok", false).put("error", "REQUEST_TOO_LARGE"));
                return;
            }

            String path = BridgeAuthGuard.stripQuery(target);
            BridgeAuthGuard.AuthDecision decision = authGuard.checkAuth(
                path, NativeState.bridgeToken, authHeader, System.currentTimeMillis()
            );
            if (decision == BridgeAuthGuard.AuthDecision.RATE_LIMITED) {
                respond(s, 429, new JSONObject().put("ok", false).put("error", "TOO_MANY_AUTH_FAILURES"));
                return;
            }
            if (decision == BridgeAuthGuard.AuthDecision.UNAUTHORIZED) {
                respond(s, 401, new JSONObject().put("ok", false).put("error", "UNAUTHORIZED"));
                return;
            }

            if (!BridgeAuthGuard.isKnownPath(path)) {
                respond(s, 404, unsupported("UNSUPPORTED_ENDPOINT"));
                return;
            }
            if (!BridgeAuthGuard.isMethodAllowed(method, path)) {
                respond(s, 405, new JSONObject().put("ok", false).put("error", "METHOD_NOT_ALLOWED"));
                return;
            }

            byte[] body = new byte[contentLength];
            int offset = 0;
            while (offset < contentLength) {
                int count = reader.read(body, offset, contentLength - offset);
                if (count < 0) throw new EOFException();
                offset += count;
            }
            respond(s, 200, route(target, new String(body, StandardCharsets.UTF_8)));
        } catch (Exception e) {
            Log.e("ADAMBridge", "Request failed: " + e.getClass().getSimpleName());
            try {
                respond(s, 500, new JSONObject()
                    .put("ok", false)
                    .put("error", "BRIDGE_ERROR")
                    .put("detail", e.getClass().getSimpleName()));
            } catch (Exception ignored) {
            }
        }
    }

    private void respond(Socket s, int status, JSONObject result) throws Exception {
        byte[] out = result.toString().getBytes(StandardCharsets.UTF_8);
        String reason = status == 200 ? "OK" : (status == 401 ? "Unauthorized" : (status == 429 ? "Too Many Requests" : "Error"));
        String header = "HTTP/1.1 " + status + " " + reason + "\r\n"
            + "Content-Type: application/json; charset=utf-8\r\n"
            + "Content-Length: " + out.length + "\r\n"
            + "X-Content-Type-Options: nosniff\r\n"
            + "Cache-Control: no-store\r\n"
            + "Connection: close\r\n\r\n";
        OutputStream os = s.getOutputStream();
        os.write(header.getBytes(StandardCharsets.UTF_8));
        os.write(out);
        os.flush();
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r') buf.write(c);
            if (buf.size() > BridgeAuthGuard.MAX_LINE_BYTES) throw new IOException("LINE_TOO_LARGE");
        }
        return c == -1 && buf.size() == 0 ? null : buf.toString("US-ASCII");
    }

    private static void closeQuietly(Socket s) {
        try {
            if (s != null) s.close();
        } catch (Exception ignored) {
        }
    }

    private JSONObject route(String target, String body) throws Exception {
        String path = BridgeAuthGuard.stripQuery(target);
        if (!BridgeAuthGuard.isPhysicalLedgerPath(path)) {
            return routeInner(target, body);
        }
        JSONObject data = (body == null || body.isEmpty()) ? new JSONObject() : new JSONObject(body);
        String id = data.optString("actionAttemptId", "");
        if (id.isEmpty()) {
            id = UUID.randomUUID().toString();
            data.put("actionAttemptId", id);
        }
        if (id.length() > 100) return unsupported("INVALID_ACTION_ATTEMPT_ID");

        String actionClass;
        if ("/input/element".equals(path)) actionClass = data.optString("action");
        else if ("/app/launch".equals(path)) actionClass = "openApp";
        else if ("/clipboard/set".equals(path)) actionClass = "clipboard.write";
        else actionClass = path.substring(path.lastIndexOf('/') + 1);

        if (!NativeActionEvidenceLedger.begin(id)) {
            return new ActionExecutionEvidence(data, actionClass).duplicate();
        }
        try {
            return routeInner(target, data.toString());
        } catch (Exception e) {
            return new ActionExecutionEvidence(data, actionClass).unknownBoundary("NATIVE_BOUNDARY_EXCEPTION");
        } finally {
            NativeActionEvidenceLedger.end(id);
        }
    }

    private JSONObject routeInner(String target, String body) throws Exception {
        String path = target;
        int q = path.indexOf('?');
        String query = q >= 0 ? path.substring(q + 1) : "";
        if (q >= 0) path = path.substring(0, q);
        JSONObject data = (body == null || body.isEmpty()) ? new JSONObject() : new JSONObject(body);
        AdamAccessibilityService a = AdamAccessibilityService.getInstance();

        switch (path) {
            case "/health":
                return new JSONObject()
                    .put("ok", true)
                    .put("service", "ADAM Native Bridge")
                    .put("authenticated", true)
                    .put("adbExecution", false)
                    .put("actionInFlightCount", NativeActionEvidenceLedger.inFlight())
                    .put("actionExecutionSchema", "adam.native-action-execution.v1");
            case "/action/evidence":
                return NativeActionEvidenceLedger.observation(param(query, "attemptId", data));
            case "/capabilities":
                return buildCapabilities(a);
            case "/device/info":
                return DeviceInformation.read(context, param(query, "section", data));
            case "/screen/state":
                return a == null ? disabled() : a.screenState();
            case "/screen/screenshot":
                return a == null ? disabled() : a.captureScreenshot();
            case "/input/element":
                return a == null
                    ? new ActionExecutionEvidence(data, data.optString("action")).rejected("ACCESSIBILITY_NOT_ENABLED")
                    : a.elementAction(data);
            case "/input/tap":
                return a == null ? disabled() : new JSONObject().put("ok", a.click(data.getInt("x"), data.getInt("y")));
            case "/input/swipe":
                return a == null ? disabled() : new JSONObject().put("ok", a.swipe(
                    data.getInt("x1"), data.getInt("y1"), data.getInt("x2"), data.getInt("y2"), data.optLong("duration", 300)
                ));
            case "/input/text":
                return a == null ? disabled() : new JSONObject().put("ok", a.typeText(data.optString("text")));
            case "/navigation/back":
                return global(a, AccessibilityService.GLOBAL_ACTION_BACK, data, "back");
            case "/navigation/home":
                return global(a, AccessibilityService.GLOBAL_ACTION_HOME, data, "home");
            case "/navigation/recent":
                return global(a, AccessibilityService.GLOBAL_ACTION_RECENTS, data, "recent");
            case "/app/launch-capability":
                return AppLaunchPlatform.status(context);
            case "/app/security-audit":
                return AppSecurityAuditor.audit(context, param(query, "packageName", data));
            case "/app/launch":
                return launchApplication(a, data);
            case "/app/resolve":
                return resolveApp(data.optString("name"));
            case "/clipboard/set":
                return setClipboard(data);
            case "/clipboard/get":
                return getClipboard();
            default:
                return unsupported("UNSUPPORTED_ENDPOINT");
        }
    }

    private JSONObject buildCapabilities(AdamAccessibilityService a) throws Exception {
        return new JSONObject()
            .put("ok", true)
            .put("schemaVersion", 2)
            .put("appLaunchPlatform", AppLaunchPlatform.status(context))
            .put("operations", new JSONObject()
                .put("clipboard.set", new JSONObject().put("available", true).put("verifications", new JSONArray().put("clipboard.state.v1")))
                .put("clipboard.get", new JSONObject().put("available", true).put("verifications", new JSONArray().put("clipboard.state.v1")))
                .put("app.resolve", new JSONObject().put("available", true).put("verifications", new JSONArray().put("app.resolve.v1")))
                .put("app.securityAudit", new JSONObject().put("available", true).put("verifications", new JSONArray().put("adam.app-security-audit.v2")))
                .put("device.battery.read", new JSONObject().put("available", true).put("verifications", new JSONArray().put("device.information.v1")))
                .put("device.memory.read", new JSONObject().put("available", true).put("verifications", new JSONArray().put("device.information.v1")))
                .put("device.storage.read", new JSONObject().put("available", true).put("verifications", new JSONArray().put("device.information.v1")))
                .put("device.os.read", new JSONObject().put("available", true).put("verifications", new JSONArray().put("device.information.v1")))
                .put("ui.goal", new JSONObject().put("available", a != null).put("verifications", new JSONArray().put("ui.state.v1"))));
    }

    private JSONObject getClipboard() throws Exception {
        ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData c = cm != null ? cm.getPrimaryClip() : null;
        String text = (c != null && c.getItemCount() > 0) ? String.valueOf(c.getItemAt(0).coerceToText(context)) : "";
        return new JSONObject().put("ok", true).put("text", text);
    }

    private JSONObject setClipboard(JSONObject data) throws Exception {
        ActionExecutionEvidence evidence = new ActionExecutionEvidence(data, "clipboard.write");
        Object text = data.opt("text");
        if (!(text instanceof String)) return evidence.rejected("INVALID_CLIPBOARD_TEXT");
        String value = (String) text;
        if (value.isEmpty() || value.length() > 256 || value.matches(".*[\\u0000-\\u001f\\u007f].*")) {
            return evidence.rejected("INVALID_CLIPBOARD_TEXT");
        }
        ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        evidence.validation = "VALID";
        evidence.invoked = true;
        try {
            cm.setPrimaryClip(ClipData.newPlainText("ADAM", value));
        } catch (Exception x) {
            return evidence.unknown("NATIVE_OPERATION_EXCEPTION");
        }
        JSONObject acknowledged = evidence.operation(true)
            .put("operation", "clipboard.set")
            .put("textLength", value.length());
        try {
            ClipData back = cm.getPrimaryClip();
            String read = (back != null && back.getItemCount() > 0)
                ? String.valueOf(back.getItemAt(0).coerceToText(context))
                : null;
            boolean verified = value.equals(read);
            return acknowledged.put("verified", verified).put("match", verified);
        } catch (Exception x) {
            return acknowledged.put("verified", false).put("match", false).put("postEvidenceStatus", "UNKNOWN");
        }
    }

    private String scopeFailure(AdamAccessibilityService a, JSONObject data) throws Exception {
        Long validUntil = data.has("validUntil") ? data.getLong("validUntil") : null;
        if (TargetNodeValidator.isGroundingExpired(validUntil, System.currentTimeMillis())) {
            return "GROUNDING_EXPIRED";
        }
        if (data.has("expectedPackage") || data.has("expectedWindowId")) {
            if (a == null) return "ACCESSIBILITY_NOT_ENABLED";
            JSONObject live = a.screenState();
            if (!live.optBoolean("ok")
                    || !data.has("expectedPackage")
                    || !data.has("expectedWindowId")
                    || !live.optString("packageName").equals(data.optString("expectedPackage"))
                    || live.optInt("windowId", -1) != data.optInt("expectedWindowId", -2)) {
                return "STALE_OBSERVATION";
            }
        }
        return null;
    }

    private JSONObject global(AdamAccessibilityService a, int action, JSONObject data, String actionClass) throws Exception {
        ActionExecutionEvidence e = new ActionExecutionEvidence(data, actionClass);
        if (a == null) return e.rejected("ACCESSIBILITY_NOT_ENABLED");
        String stale = scopeFailure(a, data);
        if (stale != null) return e.rejected(stale);
        try {
            e.validation = "VALID";
            e.invoked = true;
            return e.operation(a.globalAction(action));
        } catch (Exception x) {
            return e.unknown("NATIVE_OPERATION_EXCEPTION");
        }
    }

    private JSONObject launchApplication(AdamAccessibilityService a, JSONObject data) throws Exception {
        ActionExecutionEvidence e = new ActionExecutionEvidence(data, "openApp");
        try {
            String stale = scopeFailure(a, data);
            if (stale != null) return e.rejected(stale);
            String pkg = data.optString("packageName");
            Intent intent = context.getPackageManager().getLaunchIntentForPackage(pkg);
            if (intent == null) return e.rejected("APP_NOT_FOUND");
            JSONObject platform = AppLaunchPlatform.status(context);
            if (!platform.getBoolean("launchAvailable")) {
                String code = "UNKNOWN".equals(platform.getString("backgroundState"))
                    ? "APP_LAUNCH_CAPABILITY_UNKNOWN"
                    : "APP_BACKGROUND_LAUNCH_UNAVAILABLE";
                return e.rejected(code).put("platformPrecondition", platform);
            }
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            e.validation = "VALID";
            e.invoked = true;
            context.startActivity(intent);
            return e.operation(true)
                .put("platformPrecondition", platform)
                .put("packageName", pkg)
                .put("dispatched", true);
        } catch (Exception x) {
            return e.invoked ? e.unknown("NATIVE_OPERATION_EXCEPTION") : e.rejected("NATIVE_VALIDATION_EXCEPTION");
        }
    }

    private JSONObject resolveApp(String name) throws Exception {
        String q = normalizeAppText(name);
        if (q.isEmpty()) return new JSONObject().put("ok", false).put("matchState", "NO_MATCH").put("error", "APP_NOT_FOUND");
        PackageManager pm = context.getPackageManager();
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> apps = pm.queryIntentActivities(launcher, 0);
        List<JSONObject> exact = new ArrayList<>();
        List<JSONObject> partial = new ArrayList<>();
        for (ResolveInfo ri : apps) {
            String pkg = ri.activityInfo.packageName;
            String label = String.valueOf(ri.loadLabel(pm));
            String nLabel = normalizeAppText(label);
            String nPkg = normalizeAppText(pkg);
            JSONObject cand = new JSONObject().put("packageName", pkg).put("label", label);
            if (q.equals(nLabel) || q.equals(nPkg)) exact.add(cand);
            else if (nLabel.contains(q) || nPkg.contains(q)) partial.add(cand);
        }
        List<JSONObject> best = exact.isEmpty() ? partial : exact;
        if (best.size() == 1) {
            return new JSONObject()
                .put("ok", true)
                .put("matchState", "EXACTLY_ONE_MATCH")
                .put("packageName", best.get(0).getString("packageName"))
                .put("label", best.get(0).getString("label"));
        }
        if (best.isEmpty()) {
            return new JSONObject().put("ok", false).put("matchState", "NO_MATCH").put("error", "APP_NOT_FOUND");
        }
        return new JSONObject()
            .put("ok", false)
            .put("matchState", "AMBIGUOUS")
            .put("candidates", new JSONArray(best));
    }

    private static String normalizeAppText(String v) {
        if (v == null) return "";
        return v.toLowerCase(Locale.ROOT).replaceAll("[\\s_\\-]+", " ").trim();
    }

    private JSONObject disabled() throws Exception {
        return new JSONObject().put("ok", false).put("error", "ACCESSIBILITY_NOT_ENABLED");
    }

    private JSONObject unsupported(String error) throws Exception {
        return new JSONObject().put("ok", false).put("error", error);
    }

    private static String param(String query, String key, JSONObject body) {
        try {
            if (body.has(key)) return body.optString(key, "");
            for (String pair : query.split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2 && kv[0].equals(key)) {
                    return URLDecoder.decode(kv[1], "UTF-8");
                }
            }
        } catch (Exception ignored) {
        }
        return "";
    }
}
