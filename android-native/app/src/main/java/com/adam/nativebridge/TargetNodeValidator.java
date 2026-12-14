package com.adam.nativebridge;

import java.util.Map;

/**
 * Pure, deterministic target-node validation logic extracted from AdamAccessibilityService.
 * Zero Android SDK dependencies so every fail-closed invariant can be unit-tested on the JVM.
 */
public final class TargetNodeValidator {
    public static final int MAX_PATH_DEPTH = 41;

    private TargetNodeValidator() {}

    public static final class NodeSnapshot {
        public final String nodeId;
        public final String className;
        public final String text;
        public final String resourceId;
        public final String description;
        public final boolean visible;
        public final boolean enabled;
        public final boolean password;
        public final boolean clickable;
        public final boolean editable;
        public final boolean focused;
        public final boolean scrollable;

        public NodeSnapshot(
                String nodeId,
                String className,
                String text,
                String resourceId,
                String description,
                boolean visible,
                boolean enabled,
                boolean password,
                boolean clickable,
                boolean editable,
                boolean focused,
                boolean scrollable) {
            this.nodeId = nonNull(nodeId);
            this.className = nonNull(className);
            this.text = nonNull(text);
            this.resourceId = nonNull(resourceId);
            this.description = nonNull(description);
            this.visible = visible;
            this.enabled = enabled;
            this.password = password;
            this.clickable = clickable;
            this.editable = editable;
            this.focused = focused;
            this.scrollable = scrollable;
        }
    }

    public static final class TargetSpec {
        public final String packageName;
        public final int windowId;
        public final String nodeId;
        public final String className;
        public final String text;
        public final String resourceId;
        public final String description;
        public final Boolean focused;
        public final Boolean editable;
        public final Boolean clickable;
        public final Boolean scrollable;

        public TargetSpec(
                String packageName,
                int windowId,
                String nodeId,
                String className,
                String text,
                String resourceId,
                String description,
                Boolean focused,
                Boolean editable,
                Boolean clickable,
                Boolean scrollable) {
            this.packageName = nonNull(packageName);
            this.windowId = windowId;
            this.nodeId = nonNull(nodeId);
            this.className = nonNull(className);
            this.text = nonNull(text);
            this.resourceId = nonNull(resourceId);
            this.description = nonNull(description);
            this.focused = focused;
            this.editable = editable;
            this.clickable = clickable;
            this.scrollable = scrollable;
        }
    }

    public static String nonNull(CharSequence s) {
        return s == null ? "" : s.toString();
    }

    public static boolean isGroundingExpired(Long validUntilMs, long nowMs) {
        return validUntilMs != null && nowMs > validUntilMs;
    }

    public static boolean isWindowGrounded(int rootWindowId, String rootPackage, TargetSpec target) {
        if (target == null) return false;
        return rootWindowId == target.windowId && nonNull(rootPackage).equals(target.packageName);
    }

    /**
     * Parses a dot-separated nodeId ("0.1.3") into child indices ([1, 3]).
     * Returns null when malformed, rooted outside "0", negative, or exceeding MAX_PATH_DEPTH.
     */
    public static int[] parseNodePath(String nodeId) {
        if (nodeId == null || nodeId.isEmpty()) return null;
        String[] parts = nodeId.split("\\.", -1);
        if (parts.length > MAX_PATH_DEPTH || !"0".equals(parts[0])) return null;
        int[] indices = new int[parts.length - 1];
        for (int i = 1; i < parts.length; i++) {
            try {
                int idx = Integer.parseInt(parts[i]);
                if (idx < 0) return null;
                indices[i - 1] = idx;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return indices;
    }

    public static boolean isNodeAvailable(NodeSnapshot node) {
        return node != null && node.visible && node.enabled && !node.password;
    }

    public static boolean matchesFingerprint(NodeSnapshot node, TargetSpec target) {
        if (node == null || target == null) return false;
        return node.text.equals(target.text)
                && node.resourceId.equals(target.resourceId)
                && node.description.equals(target.description)
                && node.className.equals(target.className);
    }

    public static boolean matchesOptionalFlags(NodeSnapshot node, TargetSpec target) {
        if (node == null || target == null) return false;
        if (target.focused != null && node.focused != target.focused) return false;
        if (target.editable != null && node.editable != target.editable) return false;
        if (target.clickable != null && node.clickable != target.clickable) return false;
        if (target.scrollable != null && node.scrollable != target.scrollable) return false;
        return true;
    }

    public static boolean isActionableFor(NodeSnapshot node, String action) {
        if (node == null || action == null) return false;
        if ("tap".equals(action)) return node.clickable;
        if ("typeText".equals(action)) return node.editable;
        if ("swipe".equals(action)) return node.scrollable;
        return false;
    }

    public static boolean selectorMatches(NodeSnapshot node, Map<String, Object> selector) {
        if (!isNodeAvailable(node) || selector == null || selector.isEmpty()) return false;
        for (Map.Entry<String, Object> entry : selector.entrySet()) {
            String key = entry.getKey();
            Object expected = entry.getValue();
            Object actual;
            switch (key) {
                case "id": actual = node.nodeId; break;
                case "resourceId": actual = node.resourceId; break;
                case "className": actual = node.className; break;
                case "text": actual = node.text; break;
                case "description": actual = node.description; break;
                case "editable": actual = node.editable; break;
                case "focused": actual = node.focused; break;
                case "scrollable": actual = node.scrollable; break;
                default: return false;
            }
            if (!actual.equals(expected)) return false;
        }
        return true;
    }

    /**
     * Validates post-refresh availability + identity fingerprint (used after selector re-check).
     * Returns null if valid, or "STALE_TARGET" if anything drifted.
     */
    public static String validatePostRefreshFingerprint(NodeSnapshot node, TargetSpec target) {
        if (!isNodeAvailable(node) || !matchesFingerprint(node, target)) {
            return "STALE_TARGET";
        }
        return null;
    }

    /**
     * Validates optional boolean flags and actionability right before dispatching performAction.
     * Returns null when valid, or the exact pre-invocation failure code.
     */
    public static String validateFlagsAndActionability(NodeSnapshot node, TargetSpec target, String action) {
        if (!matchesOptionalFlags(node, target)) return "STALE_TARGET";
        if (!isActionableFor(node, action)) return "TARGET_NOT_ACTIONABLE";
        return null;
    }
}
