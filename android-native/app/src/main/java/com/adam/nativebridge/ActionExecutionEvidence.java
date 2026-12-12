package com.adam.nativebridge;
import org.json.JSONObject;
/** Evidence of a public Android operation, deliberately independent of effect. */
public final class ActionExecutionEvidence {
    final String attemptId,actionClass; Boolean invoked=false; String validation="NOT_OBSERVED"; boolean recordReceipt=true;
    public ActionExecutionEvidence(JSONObject data,String actionClass){this.attemptId=data.optString("actionAttemptId","");this.actionClass=actionClass;}
    public JSONObject rejected(String code)throws Exception{validation="REJECTED";return finish(false,"EXECUTION_REJECTED",code,"NATIVE_VALIDATION");}
    public JSONObject unknown(String code)throws Exception{return finish(false,"EXECUTION_UNKNOWN",code,"EXECUTION");}
    public JSONObject unknownBoundary(String code)throws Exception{invoked=null;return unknown(code);}
    public JSONObject duplicate()throws Exception{recordReceipt=false;return unknownBoundary("DUPLICATE_ACTION_ATTEMPT");}
    public JSONObject operation(boolean accepted)throws Exception{return finish(accepted,accepted?"EXECUTION_ACKNOWLEDGED":"EXECUTION_REJECTED",accepted?null:"ANDROID_OPERATION_REJECTED","EXECUTION");}
    private JSONObject finish(boolean accepted,String status,String code,String stage)throws Exception{
        JSONObject proof=new JSONObject().put("schema","adam.native-action-execution.v1").put("actionAttemptId",attemptId).put("actionClass",actionClass).put("nativeRequestStatus","RECEIVED_AUTHENTICATED").put("nativeValidationStatus",validation).put("operationInvoked",invoked==null?JSONObject.NULL:invoked).put("nativeAccepted",accepted).put("executionStatus",status).put("operationResult",Boolean.TRUE.equals(invoked)&&!status.equals("EXECUTION_UNKNOWN")?accepted:JSONObject.NULL).put("failureStage",code==null?JSONObject.NULL:stage).put("failureCode",code==null?JSONObject.NULL:code);
        proof.put("nativeInstanceId",NativeActionEvidenceLedger.instanceId);if(recordReceipt)NativeActionEvidenceLedger.record(proof);
        JSONObject out=new JSONObject().put("ok",accepted).put("accepted",accepted).put("verified",false).put("executionEvidence",proof);if(code!=null)out.put("error",code);return out;
    }
}
