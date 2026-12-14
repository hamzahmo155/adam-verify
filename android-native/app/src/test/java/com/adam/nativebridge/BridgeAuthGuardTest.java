package com.adam.nativebridge;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class BridgeAuthGuardTest {

    @Test
    public void constantTimeBearerCheckEnforcesExactPrefixAndToken() {
        assertTrue(BridgeAuthGuard.constantTimeBearerEquals("secret-token-123", "Bearer secret-token-123"));
        assertFalse(BridgeAuthGuard.constantTimeBearerEquals("secret-token-123", "Bearer secret-token-124"));
        assertFalse(BridgeAuthGuard.constantTimeBearerEquals("secret-token-123", "secret-token-123"));
        assertFalse(BridgeAuthGuard.constantTimeBearerEquals("", "Bearer "));
        assertFalse(BridgeAuthGuard.constantTimeBearerEquals("secret-token-123", null));
    }

    @Test
    public void rateLimitsRepeatedAuthFailuresAndResetsAfterWindowOrSuccess() {
        BridgeAuthGuard guard = new BridgeAuthGuard(3, 10_000L);
        assertEquals(BridgeAuthGuard.AuthDecision.ALLOW, guard.checkAuth("/health", "tok", "", 1000L));
        assertEquals(BridgeAuthGuard.AuthDecision.UNAUTHORIZED, guard.checkAuth("/screen/state", "tok", "Bearer bad", 1000L));
        assertEquals(BridgeAuthGuard.AuthDecision.UNAUTHORIZED, guard.checkAuth("/screen/state", "tok", "Bearer bad", 1001L));
        assertEquals(BridgeAuthGuard.AuthDecision.UNAUTHORIZED, guard.checkAuth("/screen/state", "tok", "Bearer bad", 1002L));
        // 4th attempt inside window is rate-limited even with valid token
        assertEquals(BridgeAuthGuard.AuthDecision.RATE_LIMITED, guard.checkAuth("/screen/state", "tok", "Bearer tok", 1003L));
        // After window elapses, valid token succeeds again
        assertEquals(BridgeAuthGuard.AuthDecision.ALLOW, guard.checkAuth("/screen/state", "tok", "Bearer tok", 12_000L));
    }

    @Test
    public void methodAllowlistRejectsRemovedLegacyPathsAndWrongVerbs() {
        assertTrue(BridgeAuthGuard.isKnownPath("/screen/state"));
        assertTrue(BridgeAuthGuard.isMethodAllowed("GET", "/screen/state"));
        assertFalse(BridgeAuthGuard.isMethodAllowed("POST", "/screen/state"));

        assertTrue(BridgeAuthGuard.isKnownPath("/input/element"));
        assertTrue(BridgeAuthGuard.isMethodAllowed("POST", "/input/element"));
        assertFalse(BridgeAuthGuard.isMethodAllowed("GET", "/input/element"));

        // Legacy assistant endpoints MUST no longer exist
        assertFalse(BridgeAuthGuard.isKnownPath("/contacts/search"));
        assertFalse(BridgeAuthGuard.isKnownPath("/phone/call"));
        assertFalse(BridgeAuthGuard.isKnownPath("/voice/start"));
        assertFalse(BridgeAuthGuard.isKnownPath("/device/volume"));

        assertEquals("/app/security-audit", BridgeAuthGuard.stripQuery("/app/security-audit?packageName=com.demo"));
    }
}
