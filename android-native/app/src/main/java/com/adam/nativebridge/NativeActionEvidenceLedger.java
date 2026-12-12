package com.adam.nativebridge;
import java.util.*;import org.json.JSONObject;
/** Bounded volatile receipts only: no intents, text, selectors or screen history. */
public final class NativeActionEvidenceLedger {
    static final String instanceId=UUID.randomUUID().toString();
    private static final Set<String> active=new HashSet<>();
    private static final LinkedHashMap<String,String> receipts=new LinkedHashMap<>();
    public static synchronized boolean begin(String id){if(active.contains(id)||receipts.containsKey(id))return false;active.add(id);return true;}
    public static synchronized void end(String id){active.remove(id);}
    public static synchronized int inFlight(){return active.size();}
    public static synchronized void record(JSONObject proof)throws Exception{String id=proof.optString("actionAttemptId");if(id.isEmpty()||receipts.containsKey(id))return;receipts.put(id,proof.toString());while(receipts.size()>64)receipts.remove(receipts.keySet().iterator().next());}
    public static synchronized JSONObject observation(String id)throws Exception{return new JSONObject().put("ok",true).put("schema","adam.native-action-evidence-observation.v1").put("nativeInstanceId",instanceId).put("inFlightCount",active.size()).put("attemptInFlight",active.contains(id)).put("receiptAvailable",receipts.containsKey(id)).put("receipt",receipts.containsKey(id)?new JSONObject(receipts.get(id)):JSONObject.NULL);}
}
