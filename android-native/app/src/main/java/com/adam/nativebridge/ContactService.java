package com.adam.nativebridge;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.provider.ContactsContract;
import org.json.JSONObject;
import org.json.JSONArray;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.Handler;
import java.text.Normalizer;
import java.util.Locale;
import java.util.HashSet;

public class ContactService {
    private final Context context;
    public ContactService(Context c) { context = c; }
    public boolean canRead() { return context.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED; }
    private String normalized(String value) { return Normalizer.normalize(value,Normalizer.Form.NFKC).trim().toLowerCase(Locale.ROOT); }
    private JSONObject failure(String code) throws Exception { return new JSONObject().put("ok",false).put("error",code); }

    /** Read-only aggregated contacts. No Activity, Accessibility, phone numbers or NativeState writes. */
    public JSONObject search(JSONObject args) throws Exception {
        if (!(args.opt("query") instanceof String)) return failure("INVALID_QUERY");
        String input=args.getString("query");
        if(input.length()>80 || input.trim().isEmpty() || input.matches("(?s).*[\\x00-\\x1f\\x7f].*"))return failure("INVALID_QUERY");
        String query=normalized(input);
        Object limitValue=args.opt("limit"); int limit=limitValue==null?10:args.optInt("limit",-1);
        if(query.length()>80 || limit<1 || limit>20 || (limitValue!=null && (!(limitValue instanceof Number) || ((Number)limitValue).doubleValue()!=limit)))return failure("INVALID_ARGUMENTS");
        if(!canRead())return failure("NEEDS_PERMISSION").put("permissions",new JSONArray().put(Manifest.permission.READ_CONTACTS));
        CancellationSignal cancel=new CancellationSignal();Handler handler=new Handler(context.getMainLooper());Runnable timeout=()->cancel.cancel();handler.postDelayed(timeout,4000);
        JSONArray matches=new JSONArray();HashSet<String> ids=new HashSet<>();int scanned=0;boolean truncated=false;
        // Literal substring matching, not the filter URI's token/prefix semantics.
        // Escape LIKE wildcards; all user text remains a bound argument.
        Uri uri=ContactsContract.Contacts.CONTENT_URI.buildUpon().appendQueryParameter("limit","201").build();
        String like="%"+query.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%";
        String selection=ContactsContract.Contacts.DISPLAY_NAME_PRIMARY+" LIKE ? ESCAPE '\\'";
        String[] projection={ContactsContract.Contacts._ID,ContactsContract.Contacts.LOOKUP_KEY,ContactsContract.Contacts.DISPLAY_NAME_PRIMARY};
        try(Cursor cursor=context.getContentResolver().query(uri,projection,selection,new String[]{like},ContactsContract.Contacts.DISPLAY_NAME_PRIMARY+" ASC",cancel)) {
            if(cursor==null)return failure("PROVIDER_UNAVAILABLE");
            while(cursor.moveToNext()) {
                if(scanned>=200){truncated=true;break;}scanned++;
                String id=cursor.getString(0),key=cursor.getString(1),name=cursor.getString(2);
                if(id==null||key==null||name==null)return failure("MALFORMED_PROVIDER_RESULT");
                if(!normalized(name).contains(query))continue;
                if(name.length()>256||key.length()>256){truncated=true;continue;}
                if(!ids.add(id))continue;
                if(matches.length()>=limit){truncated=true;break;}
                matches.put(new JSONObject().put("contactId",id).put("lookupKey",key).put("displayName",name));
            }
            String state=matches.length()==0?"zero":matches.length()==1?"one":"multiple";
            return new JSONObject().put("ok",true).put("operation","contacts.search").put("query",query).put("limit",limit)
                .put("matches",matches).put("matchState",state).put("truncated",truncated)
                .put("provider",new JSONObject().put("completed",true).put("parsed",true).put("scanned",scanned).put("matchPolicy","display_name_contains_v1"));
        }catch(SecurityException e){return failure("NEEDS_PERMISSION").put("permissions",new JSONArray().put(Manifest.permission.READ_CONTACTS));}
        catch(android.os.OperationCanceledException e){return failure("PROVIDER_TIMEOUT");}
        catch(Exception e){return failure("PROVIDER_ERROR");}
        finally{handler.removeCallbacks(timeout);}
    }
    /** Read-only structured details for ONE already-grounded contact (lookupKey).
     *  Never opens Contacts UI, writes state, or selects a first result:
     *  an absent contact is an honest found:false, a missing field list is invalid. */
    public JSONObject get(JSONObject args) throws Exception {
        String key=args.optString("lookupKey","");
        if(key.isEmpty()||key.length()>256||key.matches("(?s).*[\\x00-\\x1f\\x7f].*"))return failure("INVALID_ARGUMENTS");
        JSONArray requested=new JSONArray();
        if(!args.has("fields")){requested.put("phones");requested.put("emails");}
        else{
            Object fieldsValue=args.opt("fields");
            if(!(fieldsValue instanceof JSONArray))return failure("INVALID_ARGUMENTS");
            JSONArray fields=(JSONArray)fieldsValue;
            if(fields.length()<1||fields.length()>2)return failure("INVALID_ARGUMENTS");
            HashSet<String> seen=new HashSet<>();
            for(int i=0;i<fields.length();i++){
                Object f=fields.opt(i);
                if(!(f instanceof String))return failure("INVALID_ARGUMENTS");
                String s=((String)f).toLowerCase(Locale.ROOT);
                if(!s.equals("phones")&&!s.equals("emails")||!seen.add(s))return failure("INVALID_ARGUMENTS");
                requested.put(s);
            }
        }
        if(!canRead())return failure("NEEDS_PERMISSION").put("permissions",new JSONArray().put(Manifest.permission.READ_CONTACTS));
        CancellationSignal cancel=new CancellationSignal();Handler handler=new Handler(context.getMainLooper());Runnable timeout=()->cancel.cancel();handler.postDelayed(timeout,4000);
        try {
            // Stable identity: the exact LOOKUP_KEY the verified search returned,
            // never CONTACT_ID (which changes on aggregation/sync).
            Uri lookupUri=ContactsContract.Contacts.CONTENT_URI;
            String contactId=null,displayName=null;
            try(Cursor c=context.getContentResolver().query(lookupUri,new String[]{ContactsContract.Contacts._ID,ContactsContract.Contacts.DISPLAY_NAME_PRIMARY},ContactsContract.Contacts.LOOKUP_KEY+" = ?",new String[]{key},null,cancel)){
                if(c==null)return failure("PROVIDER_UNAVAILABLE");
                if(c.moveToFirst()){contactId=c.getString(0);displayName=c.getString(1);
                    if(contactId==null||displayName==null||displayName.isEmpty()||displayName.length()>256)return failure("MALFORMED_PROVIDER_RESULT");}
            }
            if(contactId==null)return new JSONObject().put("ok",true).put("operation","contacts.get").put("lookupKey",key)
                .put("found",false).put("contactId",JSONObject.NULL).put("displayName",JSONObject.NULL)
                .put("phones",new JSONArray()).put("emails",new JSONArray()).put("truncated",false)
                .put("provider",new JSONObject().put("completed",true).put("parsed",true).put("scanned",0).put("matchPolicy","lookup_key_exact_v1").put("truncated",false));
            JSONArray phones=new JSONArray(),emails=new JSONArray();int scanned=0;boolean truncated=false;
            for(int i=0;i<requested.length();i++){
                String field=requested.getString(i);int rowScanned=0;boolean rowTruncated=false;
                if(field.equals("phones")){
                    try(Cursor c=context.getContentResolver().query(ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                        new String[]{ContactsContract.CommonDataKinds.Phone.NUMBER,ContactsContract.CommonDataKinds.Phone.TYPE,ContactsContract.CommonDataKinds.Phone.LABEL},
                        ContactsContract.CommonDataKinds.Phone.CONTACT_ID+" = ?",new String[]{contactId},ContactsContract.CommonDataKinds.Phone.NUMBER+" ASC",cancel)){
                        if(c==null)return failure("PROVIDER_UNAVAILABLE");
                        while(c.moveToNext()){
                            if(rowScanned>=200){rowTruncated=true;break;}rowScanned++;
                            String value=c.getString(0);int type=c.getInt(1);String label=c.getString(2);
                            if(value==null)value="";
                            value=value.trim();
                            if(value.isEmpty()||value.length()>256){rowTruncated=true;continue;}
                            if(phones.length()>=20){rowTruncated=true;continue;}
                            phones.put(detailItem(value,phoneTypeToken(type),(type==ContactsContract.CommonDataKinds.Phone.TYPE_CUSTOM&&label!=null)?label:""));
                        }
                    }
                }else{
                    try(Cursor c=context.getContentResolver().query(ContactsContract.CommonDataKinds.Email.CONTENT_URI,
                        new String[]{ContactsContract.CommonDataKinds.Email.ADDRESS,ContactsContract.CommonDataKinds.Email.TYPE,ContactsContract.CommonDataKinds.Email.LABEL},
                        ContactsContract.CommonDataKinds.Email.CONTACT_ID+" = ?",new String[]{contactId},ContactsContract.CommonDataKinds.Email.ADDRESS+" ASC",cancel)){
                        if(c==null)return failure("PROVIDER_UNAVAILABLE");
                        while(c.moveToNext()){
                            if(rowScanned>=200){rowTruncated=true;break;}rowScanned++;
                            String value=c.getString(0);int type=c.getInt(1);String label=c.getString(2);
                            if(value==null)value="";
                            value=value.trim();
                            if(value.isEmpty()||value.length()>256){rowTruncated=true;continue;}
                            if(emails.length()>=20){rowTruncated=true;continue;}
                            emails.put(detailItem(value,emailTypeToken(type),(type==ContactsContract.CommonDataKinds.Email.TYPE_CUSTOM&&label!=null)?label:""));
                        }
                    }
                }
                scanned+=rowScanned;truncated=truncated||rowTruncated;
            }
            return new JSONObject().put("ok",true).put("operation","contacts.get").put("lookupKey",key)
                .put("found",true).put("contactId",contactId).put("displayName",displayName)
                .put("phones",phones).put("emails",emails).put("truncated",truncated)
                .put("provider",new JSONObject().put("completed",true).put("parsed",true).put("scanned",scanned).put("matchPolicy","lookup_key_exact_v1").put("truncated",truncated));
        }catch(SecurityException e){return failure("NEEDS_PERMISSION").put("permissions",new JSONArray().put(Manifest.permission.READ_CONTACTS));}
        catch(android.os.OperationCanceledException e){return failure("PROVIDER_TIMEOUT");}
        catch(Exception e){return failure("PROVIDER_ERROR");}
        finally{handler.removeCallbacks(timeout);}
    }
    private JSONObject detailItem(String value,String type,String label)throws Exception{
        return new JSONObject().put("value",value).put("type",type).put("label",label==null?"":label);
    }
    private String phoneTypeToken(int t){
        switch(t){
            case ContactsContract.CommonDataKinds.Phone.TYPE_HOME:return "home";
            case ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE:return "mobile";
            case ContactsContract.CommonDataKinds.Phone.TYPE_WORK:return "work";
            case ContactsContract.CommonDataKinds.Phone.TYPE_WORK_MOBILE:return "work_mobile";
            case ContactsContract.CommonDataKinds.Phone.TYPE_MAIN:return "main";
            case ContactsContract.CommonDataKinds.Phone.TYPE_FAX_HOME:return "home_fax";
            case ContactsContract.CommonDataKinds.Phone.TYPE_FAX_WORK:return "work_fax";
            case ContactsContract.CommonDataKinds.Phone.TYPE_PAGER:return "pager";
            case ContactsContract.CommonDataKinds.Phone.TYPE_OTHER:return "other";
            case ContactsContract.CommonDataKinds.Phone.TYPE_CUSTOM:return "custom";
            default:return "other";
        }
    }
    private String emailTypeToken(int t){
        switch(t){
            case ContactsContract.CommonDataKinds.Email.TYPE_HOME:return "home";
            case ContactsContract.CommonDataKinds.Email.TYPE_WORK:return "work";
            case ContactsContract.CommonDataKinds.Email.TYPE_OTHER:return "other";
            case ContactsContract.CommonDataKinds.Email.TYPE_MOBILE:return "mobile";
            case ContactsContract.CommonDataKinds.Email.TYPE_CUSTOM:return "custom";
            default:return "other";
        }
    }
    public JSONObject resolve(String query) throws Exception {
        JSONObject out = new JSONObject(); out.put("query", query);
        if (context.checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED)
            return out.put("ok", false).put("error", "READ_CONTACTS_PERMISSION_REQUIRED");
        String sel = ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME + " LIKE ? OR " + ContactsContract.CommonDataKinds.Phone.NUMBER + " LIKE ?";
        String like = "%" + query + "%";
        try (Cursor c = context.getContentResolver().query(ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                new String[]{ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER}, sel,
                new String[]{like, like}, ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME + " LIMIT 10")) {
            if (c != null && c.moveToFirst()) {
                String name = c.getString(0); String number = c.getString(1);
                NativeState.lastContactName = name; NativeState.lastNumber = number;
                return out.put("ok", true).put("name", name).put("number", number);
            }
        }
        return out.put("ok", false).put("error", "CONTACT_NOT_FOUND");
    }
}
