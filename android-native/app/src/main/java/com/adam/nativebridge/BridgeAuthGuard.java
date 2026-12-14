package com.adam.nativebridge;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Pure-Java HTTP authentication, constant-time token comparison, brute-force 401 rate limiter,
 * and endpoint method allowlist for LocalHttpServer. Zero Android SDK dependencies.
 */
public final class BridgeAuthGuard {
    public static final int MAX_CONTENT_LENGTH = 65536;
    public static final int MAX_HEADER_BYTES = 16384;
    public static final int MAX_LINE_BYTES = 8192;

    private static final Set<String> READ_ONLY_PATHS = new HashSet<>(Arrays.asList(
        "/health",
        "/action/evidence",
        "/capabilities",
        "/screen/state",
        "/screen/screenshot",
        "/app/launch-capability",
        "/app/security-audit",
        "/clipboard/get",
        "/device/info"
    ));

    private static final Set<String> MUTATING_PATHS = new HashSet<>(Arrays.asList(
        "/input/element",
        "/input/tap",
        "/input/swipe",
        "/input/text",
        "/navigation/back",
        "/navigation/home",
        "/navigation/recent",
        "/app/launch",
        "/app/resolve",
        "/clipboard/set"
    ));

    private static final Set<String> PHYSICAL_LEDGER_PATHS = new HashSet<>(Arrays.asList(
        "/input/element",
        "/app/launch",
        "/navigation/home",
        "/navigation/back",
        "/navigation/recent",
        "/clipboard/set"
    ));

    private final int maxFailedAttempts;
    private final long windowMs;
    private int consecutiveFailures = 0;
    private long windowStartMs = 0L;

    public BridgeAuthGuard() {
        this(20, 60_000L);
    }

    public BridgeAuthGuard(int maxFailedAttempts, long windowMs) {
        this.maxFailedAttempts = maxFailedAttempts;
        this.windowMs = windowMs;
    }

    public static String stripQuery(String target) {
        if (target == null || target.isEmpty()) return "/";
        int q = target.indexOf('?');
        return q >= 0 ? target.substring(0, q) : target;
    }

    public static boolean isReadOnlyPath(String path) {
        return READ_ONLY_PATHS.contains(path);
    }

    public static boolean isKnownPath(String path) {
        return READ_ONLY_PATHS.contains(path) || MUTATING_PATHS.contains(path);
    }

    public static boolean isPhysicalLedgerPath(String path) {
        return PHYSICAL_LEDGER_PATHS.contains(path);
    }

    public static boolean isMethodAllowed(String method, String path) {
        if (method == null || path == null) return false;
        if (READ_ONLY_PATHS.contains(path)) return "GET".equals(method);
        if (MUTATING_PATHS.contains(path)) return "POST".equals(method);
        return false;
    }

    /**
     * Constant-time Bearer token verification using MessageDigest.isEqual.
     */
    public static boolean constantTimeBearerEquals(String expectedToken, String authHeader) {
        if (expectedToken == null || expectedToken.isEmpty() || authHeader == null) return false;
        byte[] expected = ("Bearer " + expectedToken).getBytes(StandardCharsets.UTF_8);
        byte[] provided = authHeader.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, provided);
    }

    public enum AuthDecision {
        ALLOW,
        UNAUTHORIZED,
        RATE_LIMITED
    }

    public synchronized AuthDecision checkAuth(String path, String expectedToken, String authHeader, long nowMs) {
        if ("/health".equals(path)) return AuthDecision.ALLOW;
        if (windowStartMs > 0L && (nowMs - windowStartMs) >= windowMs) {
            consecutiveFailures = 0;
            windowStartMs = 0L;
        }
        if (consecutiveFailures >= maxFailedAttempts) {
            return AuthDecision.RATE_LIMITED;
        }
        if (constantTimeBearerEquals(expectedToken, authHeader)) {
            consecutiveFailures = 0;
            windowStartMs = 0L;
            return AuthDecision.ALLOW;
        }
        if (windowStartMs == 0L) windowStartMs = nowMs;
        consecutiveFailures++;
        return AuthDecision.UNAUTHORIZED;
    }
}
