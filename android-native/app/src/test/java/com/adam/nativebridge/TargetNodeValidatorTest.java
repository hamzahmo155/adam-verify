package com.adam.nativebridge;

import org.junit.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class TargetNodeValidatorTest {

    private TargetNodeValidator.NodeSnapshot sampleButton() {
        return new TargetNodeValidator.NodeSnapshot(
                "0.2.1", "android.widget.Button", "Submit", "btn_submit", "Submit order",
                true, true, false, true, false, false, false);
    }

    private TargetNodeValidator.TargetSpec sampleTarget() {
        return new TargetNodeValidator.TargetSpec(
                "com.example.shop", 42, "0.2.1", "android.widget.Button", "Submit",
                "btn_submit", "Submit order", false, false, true, false);
    }

    @Test
    public void groundingExpiryAndWindowChecks() {
        assertFalse(TargetNodeValidator.isGroundingExpired(null, 1000L));
        assertFalse(TargetNodeValidator.isGroundingExpired(2000L, 2000L));
        assertTrue(TargetNodeValidator.isGroundingExpired(2000L, 2001L));

        assertTrue(TargetNodeValidator.isWindowGrounded(42, "com.example.shop", sampleTarget()));
        assertFalse(TargetNodeValidator.isWindowGrounded(99, "com.example.shop", sampleTarget()));
        assertFalse(TargetNodeValidator.isWindowGrounded(42, "com.other.app", sampleTarget()));
    }

    @Test
    public void parseNodePathValidatesRootDepthAndIntegers() {
        assertArrayEquals(new int[0], TargetNodeValidator.parseNodePath("0"));
        assertArrayEquals(new int[]{2, 1, 0}, TargetNodeValidator.parseNodePath("0.2.1.0"));
        assertNull(TargetNodeValidator.parseNodePath(null));
        assertNull(TargetNodeValidator.parseNodePath(""));
        assertNull(TargetNodeValidator.parseNodePath("1.0"));
        assertNull(TargetNodeValidator.parseNodePath("0.-1"));
        assertNull(TargetNodeValidator.parseNodePath("0.abc"));

        StringBuilder tooDeep = new StringBuilder("0");
        for (int i = 0; i < 42; i++) tooDeep.append(".0");
        assertNull(TargetNodeValidator.parseNodePath(tooDeep.toString()));
    }

    @Test
    public void availabilityBlocksPasswordHiddenAndDisabledNodes() {
        assertTrue(TargetNodeValidator.isNodeAvailable(sampleButton()));
        TargetNodeValidator.NodeSnapshot pwdNode = new TargetNodeValidator.NodeSnapshot(
                "0.1", "android.widget.EditText", "", "et_pin", "",
                true, true, true, true, true, true, false);
        assertFalse(TargetNodeValidator.isNodeAvailable(pwdNode));
        assertEquals("STALE_TARGET", TargetNodeValidator.validatePostRefreshFingerprint(pwdNode, sampleTarget()));
    }

    @Test
    public void fingerprintDetectsAnyTextIdDescriptionOrClassDrift() {
        TargetNodeValidator.NodeSnapshot ok = sampleButton();
        TargetNodeValidator.TargetSpec spec = sampleTarget();
        assertTrue(TargetNodeValidator.matchesFingerprint(ok, spec));
        assertNull(TargetNodeValidator.validatePostRefreshFingerprint(ok, spec));

        TargetNodeValidator.NodeSnapshot driftedText = new TargetNodeValidator.NodeSnapshot(
                "0.2.1", "android.widget.Button", "Cancel", "btn_submit", "Submit order",
                true, true, false, true, false, false, false);
        assertFalse(TargetNodeValidator.matchesFingerprint(driftedText, spec));
        assertEquals("STALE_TARGET", TargetNodeValidator.validatePostRefreshFingerprint(driftedText, spec));
    }

    @Test
    public void flagsAndActionabilityRejectMismatchedActions() {
        TargetNodeValidator.NodeSnapshot btn = sampleButton();
        TargetNodeValidator.TargetSpec spec = sampleTarget();
        assertNull(TargetNodeValidator.validateFlagsAndActionability(btn, spec, "tap"));
        assertEquals("TARGET_NOT_ACTIONABLE", TargetNodeValidator.validateFlagsAndActionability(btn, spec, "typeText"));
        assertEquals("TARGET_NOT_ACTIONABLE", TargetNodeValidator.validateFlagsAndActionability(btn, spec, "swipe"));

        TargetNodeValidator.TargetSpec driftedClickable = new TargetNodeValidator.TargetSpec(
                "com.example.shop", 42, "0.2.1", "android.widget.Button", "Submit",
                "btn_submit", "Submit order", null, null, false, null);
        assertEquals("STALE_TARGET", TargetNodeValidator.validateFlagsAndActionability(btn, driftedClickable, "tap"));
    }

    @Test
    public void selectorMatchesStrictFieldsAndRejectsUnknownOrEmptySelectors() {
        TargetNodeValidator.NodeSnapshot btn = sampleButton();
        assertFalse(TargetNodeValidator.selectorMatches(btn, Collections.<String, Object>emptyMap()));

        Map<String, Object> valid = new HashMap<>();
        valid.put("id", "0.2.1");
        valid.put("resourceId", "btn_submit");
        valid.put("text", "Submit");
        valid.put("editable", false);
        assertTrue(TargetNodeValidator.selectorMatches(btn, valid));

        Map<String, Object> unknownKey = new HashMap<>(valid);
        unknownKey.put("unknownField", "x");
        assertFalse(TargetNodeValidator.selectorMatches(btn, unknownKey));
    }
}
