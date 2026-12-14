package com.adam.nativebridge;

import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ActionExecutionLedgerTest {

    @Test
    public void rejectedEvidenceRecordsPreInvocationAndFailureCode() throws Exception {
        JSONObject req = new JSONObject().put("actionAttemptId", "junit-rej-1");
        ActionExecutionEvidence ev = new ActionExecutionEvidence(req, "tap");
        JSONObject out = ev.rejected("STALE_TARGET");

        assertFalse(out.getBoolean("ok"));
        assertEquals("STALE_TARGET", out.getString("error"));
        JSONObject proof = out.getJSONObject("executionEvidence");
        assertEquals("EXECUTION_REJECTED", proof.getString("executionStatus"));
        assertEquals(false, proof.getBoolean("operationInvoked"));
        assertEquals("STALE_TARGET", proof.getString("failureCode"));
        assertEquals("REJECTED", proof.getString("nativeValidationStatus"));
        assertTrue(proof.isNull("operationResult"));
    }

    @Test
    public void unknownEvidenceFailsClosedWithNullOperationResult() throws Exception {
        JSONObject req = new JSONObject().put("actionAttemptId", "junit-unk-1");
        ActionExecutionEvidence ev = new ActionExecutionEvidence(req, "tap");
        ev.invoked = true;
        JSONObject out = ev.unknown("NATIVE_OPERATION_EXCEPTION");

        assertFalse(out.getBoolean("ok"));
        JSONObject proof = out.getJSONObject("executionEvidence");
        assertEquals("EXECUTION_UNKNOWN", proof.getString("executionStatus"));
        assertTrue(proof.isNull("operationResult"));
    }

    @Test
    public void ledgerPreventsConcurrentAndDuplicateActionAttempts() throws Exception {
        String id = "junit-ledger-unique-1";
        assertTrue(NativeActionEvidenceLedger.begin(id));
        // Concurrent duplicate rejected immediately
        assertFalse(NativeActionEvidenceLedger.begin(id));

        JSONObject req = new JSONObject().put("actionAttemptId", id);
        ActionExecutionEvidence ev = new ActionExecutionEvidence(req, "openApp");
        ev.validation = "VALID";
        ev.invoked = true;
        ev.operation(true);
        NativeActionEvidenceLedger.end(id);

        // Replay of completed attempt ID rejected permanently
        assertFalse(NativeActionEvidenceLedger.begin(id));
        JSONObject obs = NativeActionEvidenceLedger.observation(id);
        assertTrue(obs.getBoolean("receiptAvailable"));
        assertEquals("EXECUTION_ACKNOWLEDGED", obs.getJSONObject("receipt").getString("executionStatus"));
    }
}
