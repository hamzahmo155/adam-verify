package com.adam.nativebridge;

import android.accessibilityservice.AccessibilityService;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.media.AudioManager;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

/** Loopback-only, token-protected bridge for the on-device ADAM runtime. */
public class LocalHttpServer extends Thread {
    private final Context context; private final int port; private volatile boolean running=true; private ServerSocket socket;
    private final ContactService contacts; private final PhoneService phone; private final VoiceService voice;
    public LocalHttpServer(Context c,int p){context=c;NativeState.initialize(c);port=p;contacts=new ContactService(c);phone=new PhoneService(c);voice=new VoiceService(c);setName("adam-http");}
    public void run(){ try { socket=new ServerSocket(); socket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),port)); Log.i("ADAMBridge","LocalHttpServer bound on 127.0.0.1:"+port); while(running){ Socket s=socket.accept(); new Thread(()->handle(s)).start(); } } catch(Exception e){ Log.e("ADAMBridge","LocalHttpServer thread terminated: "+e.getClass().getName()+": "+e.getMessage(),e); } }
    public void stopServer(){running=false;try{if(socket!=null)socket.close();}catch(Exception ignored){}}
    private void handle(Socket s){ try{
        s.setSoTimeout(8000);
        BufferedInputStream r=new BufferedInputStream(s.getInputStream()); String line=readLine(r); if(line==null)return;
        String[] parts=line.split(" "); String target=parts.length>1?parts[1]:"/"; int len=0; String auth="";
        int headerBytes=0;
        while((line=readLine(r))!=null&&!line.isEmpty()){ headerBytes+=line.length(); if(headerBytes>16384)throw new IOException("HEADERS_TOO_LARGE"); String lower=line.toLowerCase(java.util.Locale.ROOT); if(lower.startsWith("transfer-encoding:"))throw new IOException("UNSUPPORTED_ENCODING"); if(lower.startsWith("content-length:")) len=Integer.parseInt(line.split(":",2)[1].trim()); if(lower.startsWith("authorization:")) auth=line.split(":",2)[1].trim(); }
        if(len<0 || len>65536) { respond(s,413,new JSONObject().put("ok",false).put("error","REQUEST_TOO_LARGE")); return; }
        if(!"/health".equals(target.split("\\?",2)[0]) && !("Bearer "+NativeState.bridgeToken).equals(auth)){ respond(s,401,new JSONObject().put("ok",false).put("error","UNAUTHORIZED")); return; }
        String path=target.split("\\?",2)[0];
        boolean readOnly=path.equals("/health")||path.equals("/action/evidence")||path.equals("/capabilities")||path.equals("/screen/state")||path.equals("/screen/screenshot")||path.equals("/app/launch-capability")||path.equals("/app/security-audit")||path.endsWith("/status")||path.equals("/clipboard/get")||path.equals("/device/info");
        if (!parts[0].equals(readOnly?"GET":"POST")) {respond(s,405,new JSONObject().put("ok",false).put("error","METHOD_NOT_ALLOWED"));return;}
        byte[] body=new byte[len]; int offset=0;
        while(offset<len){int count=r.read(body,offset,len-offset);if(count<0)throw new EOFException();offset+=count;}
        respond(s,200,route(target,new String(body,StandardCharsets.UTF_8)));
    }catch(Exception e){ Log.e("ADAMBridge", "Request failed: "+e.getClass().getSimpleName()); try{respond(s,500,new JSONObject().put("ok",false).put("error","BRIDGE_ERROR").put("detail",e.getClass().getSimpleName()));}catch(Exception ignored){} } finally { try{s.close();}catch(Exception ignored){} } }
    private void respond(Socket s,int status,JSONObject result)throws Exception{ byte[] out=result.toString().getBytes(StandardCharsets.UTF_8); OutputStream os=s.getOutputStream(); os.write(("HTTP/1.1 "+status+" OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "+out.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8)); os.write(out); os.flush(); }
    private String readLine(InputStream in)throws IOException {ByteArrayOutputStream b=new ByteArrayOutputStream();int c;while((c=in.read())!=-1){if(c=='\n')break;if(c!='\r')b.write(c);if(b.size()>8192)throw new IOException("LINE_TOO_LARGE");}return c==-1&&b.size()==0?null:b.toString("US-ASCII");}
    private JSONObject route(String target,String body)throws Exception{
        String path=target.split("\\?",2)[0];boolean physical=path.equals("/input/element")||path.equals("/app/launch")||path.equals("/navigation/home")||path.equals("/navigation/back")||path.equals("/navigation/recent")||path.equals("/clipboard/set");
        if(!physical)return routeInner(target,body);JSONObject data=body==null||body.isEmpty()?new JSONObject():new JSONObject(body);String id=data.optString("actionAttemptId","");if(id.isEmpty()){id=java.util.UUID.randomUUID().toString();data.put("actionAttemptId",id);}if(id.length()>100)return unsupported("INVALID_ACTION_ATTEMPT_ID");
        String actionClass=path.equals("/input/element")?data.optString("action"):path.equals("/app/launch")?"openApp":path.equals("/clipboard/set")?"clipboard.write":path.substring(path.lastIndexOf('/')+1);
        if(!NativeActionEvidenceLedger.begin(id))return new ActionExecutionEvidence(data,actionClass).duplicate();
        try{return routeInner(target,data.toString());}catch(Exception e){return new ActionExecutionEvidence(data,actionClass).unknownBoundary("NATIVE_BOUNDARY_EXCEPTION");}finally{NativeActionEvidenceLedger.end(id);}
    }
    private JSONObject routeInner(String target,String body)throws Exception{ String path=target; int q=path.indexOf('?'); String query=q>=0?path.substring(q+1):""; if(q>=0)path=path.substring(0,q); JSONObject data=body==null||body.isEmpty()?new JSONObject():new JSONObject(body); AdamAccessibilityService a=AdamAccessibilityService.getInstance();
        if(path.equals("/health"))return new JSONObject().put("ok",true).put("service","ADAM Native Bridge").put("authenticated",true).put("adbExecution",false).put("actionInFlightCount",NativeActionEvidenceLedger.inFlight()).put("actionExecutionSchema","adam.native-action-execution.v1");
        if(path.equals("/action/evidence"))return NativeActionEvidenceLedger.observation(param(query,"attemptId",data));
        if(path.equals("/capabilities"))return new JSONObject().put("ok",true).put("schemaVersion",1).put("appLaunchPlatform",AppLaunchPlatform.status(context))
            .put("permissions",new JSONObject().put("android.permission.READ_CONTACTS",contacts.canRead()))
            .put("operations",new JSONObject()
                .put("contacts.search",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("contacts.rows.v1")))
                .put("contacts.get",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("contacts.details.v1")))
                .put("clipboard.set",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("clipboard.state.v1")))
                .put("clipboard.get",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("clipboard.state.v1")))
                .put("app.resolve",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("app.resolve.v1")))
                .put("device.battery.read",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("device.information.v1")))
                .put("device.memory.read",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("device.information.v1")))
                .put("device.storage.read",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("device.information.v1")))
                .put("device.os.read",new JSONObject().put("available",true).put("verifications",new org.json.JSONArray().put("device.information.v1")))
                .put("ui.goal",new JSONObject().put("available",a!=null).put("verifications",new org.json.JSONArray().put("ui.state.v1"))));
        if(path.equals("/device/info"))return DeviceInformation.read(context,param(query,"section",data));
        if(path.equals("/contacts/search"))return contacts.search(data);
        if(path.equals("/contacts/get"))return contacts.get(data);
        if(path.equals("/screen/state"))return a==null?disabled():a.screenState();
        if(path.equals("/screen/screenshot"))return a==null?disabled():a.captureScreenshot();
        if(path.equals("/input/element"))return a==null?new ActionExecutionEvidence(data,data.optString("action")).rejected("ACCESSIBILITY_NOT_ENABLED"):a.elementAction(data);
        if(path.equals("/contacts/resolve"))return contacts.resolve(param(query,"query",data)); if(path.equals("/phone/call"))return phone.call(param(query,"number",data),data.optInt("simSlot",0)); if(path.equals("/phone/status"))return phone.status(); if(path.equals("/phone/end"))return phone.end();
        if(path.equals("/voice/start"))return voice.start(param(query,"language",data)); if(path.equals("/voice/stop"))return voice.stop(); if(path.equals("/voice/status"))return voice.status(); if(path.equals("/voice/speak"))return voice.speak(param(query,"text",data),param(query,"language",data));
        if(path.equals("/input/tap"))return a==null?disabled():new JSONObject().put("ok",a.click(data.getInt("x"),data.getInt("y"))); if(path.equals("/input/swipe"))return a==null?disabled():new JSONObject().put("ok",a.swipe(data.getInt("x1"),data.getInt("y1"),data.getInt("x2"),data.getInt("y2"),data.optLong("duration",300))); if(path.equals("/input/text"))return a==null?disabled():new JSONObject().put("ok",a.typeText(data.optString("text")));
        if(path.equals("/navigation/back"))return global(a,AccessibilityService.GLOBAL_ACTION_BACK,data,"back"); if(path.equals("/navigation/home"))return global(a,AccessibilityService.GLOBAL_ACTION_HOME,data,"home"); if(path.equals("/navigation/recent"))return global(a,AccessibilityService.GLOBAL_ACTION_RECENTS,data,"recent");
        if(path.equals("/app/launch-capability"))return AppLaunchPlatform.status(context);
        if(path.equals("/app/security-audit"))return AppSecurityAuditor.audit(context,param(query,"packageName",data));
        if(path.equals("/app/launch"))return launchApplication(a,data);
        if(path.equals("/app/resolve"))return resolveApp(data.optString("name"));
        if(path.equals("/clipboard/set"))return setClipboard(data); if(path.equals("/clipboard/get")){ClipData c=((ClipboardManager)context.getSystemService(Context.CLIPBOARD_SERVICE)).getPrimaryClip();return new JSONObject().put("ok",true).put("text",c!=null&&c.getItemCount()>0?String.valueOf(c.getItemAt(0).coerceToText(context)):"");}
        if(path.equals("/device/volume")){AudioManager am=(AudioManager)context.getSystemService(Context.AUDIO_SERVICE);am.setStreamVolume(data.optInt("stream",AudioManager.STREAM_MUSIC),data.getInt("level"),0);return new JSONObject().put("ok",true);} return unsupported("UNSUPPORTED_ENDPOINT"); }
    private JSONObject setClipboard(JSONObject data)throws Exception{
        ActionExecutionEvidence evidence=new ActionExecutionEvidence(data,"clipboard.write");
        Object text=data.opt("text");
        if(!(text instanceof String))return evidence.rejected("INVALID_CLIPBOARD_TEXT");
        String value=(String)text;
        if(value.isEmpty()||value.length()>256||value.matches(".*[\\u0000-\\u001f\\u007f].*"))return evidence.rejected("INVALID_CLIPBOARD_TEXT");
        ClipboardManager cm=(ClipboardManager)context.getSystemService(Context.CLIPBOARD_SERVICE);
        evidence.validation="VALID";evidence.invoked=true;
        try{cm.setPrimaryClip(ClipData.newPlainText("ADAM",value));}catch(Exception x){return evidence.unknown("NATIVE_OPERATION_EXCEPTION");}
        JSONObject acknowledged=evidence.operation(true).put("operation","clipboard.set").put("textLength",value.length());
        try{ClipData back=cm.getPrimaryClip();String read=back!=null&&back.getItemCount()>0?String.valueOf(back.getItemAt(0).coerceToText(context)):null;boolean verified=read!=null&&read.equals(value);return acknowledged.put("verified",verified).put("match",verified);}
        catch(Exception x){return acknowledged.put("verified",false).put("match",false).put("postEvidenceStatus","UNKNOWN");}
    }
    private String scopeFailure(AdamAccessibilityService a,JSONObject data)throws Exception{
        if(data.has("validUntil")&&System.currentTimeMillis()>data.getLong("validUntil"))return "GROUNDING_EXPIRED";
        if(data.has("expectedPackage")||data.has("expectedWindowId")){if(a==null)return "ACCESSIBILITY_NOT_ENABLED";JSONObject live=a.screenState();if(!live.optBoolean("ok")||!data.has("expectedPackage")||!data.has("expectedWindowId")||!live.optString("packageName").equals(data.optString("expectedPackage"))||live.optInt("windowId",-1)!=data.optInt("expectedWindowId",-2))return "STALE_OBSERVATION";}return null;
    }
    private JSONObject global(AdamAccessibilityService a,int action,JSONObject data,String actionClass)throws Exception{
        ActionExecutionEvidence e=new ActionExecutionEvidence(data,actionClass);if(a==null)return e.rejected("ACCESSIBILITY_NOT_ENABLED");String stale=scopeFailure(a,data);if(stale!=null)return e.rejected(stale);
        try{e.validation="VALID";e.invoked=true;return e.operation(a.globalAction(action));}catch(Exception x){return e.unknown("NATIVE_OPERATION_EXCEPTION");}
    }
    private JSONObject launchApplication(AdamAccessibilityService a,JSONObject data)throws Exception{
        ActionExecutionEvidence e=new ActionExecutionEvidence(data,"openApp");try{
            String stale=scopeFailure(a,data);if(stale!=null)return e.rejected(stale);
            String pkg=data.optString("packageName");Intent intent=context.getPackageManager().getLaunchIntentForPackage(pkg);if(intent==null)return e.rejected("APP_NOT_FOUND");
            JSONObject platform=AppLaunchPlatform.status(context);if(!platform.getBoolean("launchAvailable"))return e.rejected(platform.getString("backgroundState").equals("UNKNOWN")?"APP_LAUNCH_CAPABILITY_UNKNOWN":"APP_BACKGROUND_LAUNCH_UNAVAILABLE").put("platformPrecondition",platform);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);e.validation="VALID";e.invoked=true;context.startActivity(intent);return e.operation(true).put("platformPrecondition",platform).put("packageName",pkg).put("dispatched",true);
        }catch(Exception x){return e.invoked?e.unknown("NATIVE_OPERATION_EXCEPTION"):e.rejected("NATIVE_VALIDATION_EXCEPTION");}
    }
    private JSONObject disabled()throws Exception{return new JSONObject().put("ok",false).put("error","ACCESSIBILITY_NOT_ENABLED");} private JSONObject unsupported(String error)throws Exception{return new JSONObject().put("ok",false).put("error",error);}
    private String param(String query,String key,JSONObject body){try{if(body.has(key))return body.optString(key,"");for(String p:query.split("&")){String[]kv=p.split("=",2);if(kv.length==2&&kv[0].equals(key))return URLDecoder.decode(kv[1],"UTF-8");}}catch(Exception ignored){}return "";}

    /**
     * GENERIC installed-application resolver. Read-only: it inspects the
     * PackageManager's own installed launchable metadata and returns a package
     * only when exactly ONE launchable installed app matches the requested
     * human name. It never guesses, never ranks by popularity and never
     * substitutes a different target. Ambiguity is reported, not resolved.
     *
     * Matching is deterministic and evidence-based, over trusted local data:
     *   matchState EXACTLY_ONE_MATCH / NO_MATCH / AMBIGUOUS
     */
    private JSONObject resolveApp(String name)throws Exception{
        // Deterministic instance identity: the PRIMARY instance is the launch
        // target that belongs to the CURRENT Android user. A clone/dual instance
        // is the same package in a DIFFERENT user/profile. The app cannot enumerate
        // other users without cross-user permission, so only the primary target is
        // locally visible; the secondary is reported as platform-owned (unknown)
        // rather than guessed, and is NEVER the first arbitrary result.
        int currentUserId=android.os.Process.myUid()/100000;
        JSONObject out=new JSONObject().put("operation","app.resolve").put("name",name==null?"":name).put("currentUserId",currentUserId).put("secondaryAvailable","unknown");
        if(name==null||name.trim().isEmpty()||name.length()>120)return out.put("matchState","NO_MATCH").put("matches",new org.json.JSONArray()).put("instances",new org.json.JSONArray());
        String needle=normalizeAppText(name);
        // Two deterministic evidence tiers over TRUSTED local labels/packages:
        //   strong : the requested identity equals a launchable label or package
        //   partial: one side CONTAINS the other (either direction). Bidirectional
        //            containment lets a human identity that embeds the app name in
        //            surrounding words (an article, "the app X") still resolve to
        //            the one installed app; it is language-neutral and carries no
        //            per-application knowledge.
        java.util.LinkedHashMap<String,JSONObject> strong=new java.util.LinkedHashMap<>(),partial=new java.util.LinkedHashMap<>();
        android.content.pm.PackageManager pm=context.getPackageManager();
        Intent probe=new Intent(Intent.ACTION_MAIN); probe.addCategory(Intent.CATEGORY_LAUNCHER);
        java.util.List<android.content.pm.ResolveInfo> installed=pm.queryIntentActivities(probe,0);
        if(installed==null)installed=java.util.Collections.emptyList();
        java.util.Set<String> seen=new java.util.HashSet<>();
        for(android.content.pm.ResolveInfo info:installed){
            if(info==null||info.activityInfo==null||info.activityInfo.packageName==null)continue;
            String pkg=info.activityInfo.packageName;
            if(!seen.add(pkg))continue;
            // Deterministic installed-app evidence: the launch intent must exist.
            if(pm.getLaunchIntentForPackage(pkg)==null)continue;
            String label=pm.getApplicationLabel(info.activityInfo.applicationInfo).toString();
            String nLabel=normalizeAppText(label),nPkg=normalizeAppText(pkg);
            JSONObject candidate=new JSONObject().put("packageName",pkg).put("label",label).put("userId",currentUserId).put("instanceType","primary");
            // A contained app label/package must be a meaningful token before it
            // can be considered a partial match inside a longer human string: a
            // one/two character label (e.g. "X") must never make an unrelated
            // long string ("zzzz-not-installed-xyz") resolve to that app.
            boolean labelInsideNeedle=nLabel.length()>=3&&needle.contains(nLabel);
            boolean pkgInsideNeedle=nPkg.length()>=3&&needle.contains(nPkg);
            if(nLabel.equals(needle))strong.put(pkg,candidate);
            else if(nPkg.equals(needle))strong.put(pkg,candidate);
            else if(nLabel.contains(needle)||nPkg.contains(needle)||labelInsideNeedle||pkgInsideNeedle)partial.put(pkg,candidate);
        }
        java.util.LinkedHashMap<String,JSONObject> chosen=strong.isEmpty()?partial:strong;
        org.json.JSONArray matches=new org.json.JSONArray();
        for(JSONObject c:chosen.values())matches.put(c);
        if(chosen.isEmpty())return out.put("matchState","NO_MATCH").put("matches",matches).put("instances",new org.json.JSONArray());
        if(chosen.size()>1)return out.put("matchState","AMBIGUOUS").put("matchCount",chosen.size()).put("matches",matches).put("instances",matches);
        JSONObject only=chosen.values().iterator().next();
        return out.put("matchState","EXACTLY_ONE_MATCH").put("matchCount",1).put("matches",matches).put("instances",matches)
            .put("packageName",only.optString("packageName")).put("label",only.optString("label")).put("instanceType","primary");
    }

    /** Unicode/case/whitespace normalization for installed-app name matching. */
    private static String normalizeAppText(String value){
        String n=java.text.Normalizer.normalize(value==null?"":value,java.text.Normalizer.Form.NFKC).trim().toLowerCase(java.util.Locale.ROOT);
        StringBuilder sb=new StringBuilder(n.length());
        for(int i=0;i<n.length();i++){char ch=n.charAt(i); if(Character.isWhitespace(ch)||ch=='\u200f'||ch=='\u200e'||ch=='\u00a0'){ if(sb.length()>0&&sb.charAt(sb.length()-1)!=' ')sb.append(' '); continue; } if(Character.getType(ch)==Character.NON_SPACING_MARK)continue; sb.append(ch); }
        return sb.toString().trim();
    }
}
