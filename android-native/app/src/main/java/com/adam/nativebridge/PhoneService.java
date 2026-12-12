package com.adam.nativebridge;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.telecom.TelecomManager;
import android.telecom.PhoneAccountHandle;
import android.telecom.PhoneAccount;
import android.telecom.Call;
import android.telecom.InCallService;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import java.util.List;
import org.json.JSONObject;

public class PhoneService {
    private final Context context;
    public PhoneService(Context c) { context = c; }

    private PhoneAccountHandle accountForSimSlot(TelecomManager telecom, int simSlot) throws Exception {
        if (simSlot < 1) return null;
        SubscriptionManager subscriptions = context.getSystemService(SubscriptionManager.class);
        if (subscriptions == null) throw new IllegalStateException("SUBSCRIPTION_MANAGER_UNAVAILABLE");
        List<SubscriptionInfo> active = subscriptions.getActiveSubscriptionInfoList();
        SubscriptionInfo selected = null;
        if (active != null) for (SubscriptionInfo info : active) if (info.getSimSlotIndex() == simSlot - 1) { selected = info; break; }
        if (selected == null) throw new IllegalStateException("SIM_SLOT_UNAVAILABLE");
        List<PhoneAccountHandle> accounts = telecom.getCallCapablePhoneAccounts();
        if (accounts != null) for (PhoneAccountHandle handle : accounts) {
            Integer subscriptionId = subscriptionIdFor(telecom, handle);
            if (subscriptionId != null && subscriptionId == selected.getSubscriptionId()) return handle;
        }
        throw new IllegalStateException("SIM_SLOT_MAPPING_UNAVAILABLE");
    }

    private Integer subscriptionIdFor(TelecomManager telecom, PhoneAccountHandle handle) {
        try { return Integer.valueOf(handle.getId()); } catch (Exception ignored) { }
        try {
            PhoneAccount account = telecom.getPhoneAccount(handle);
            if (account == null || account.getExtras() == null) return null;
            android.os.Bundle extras = account.getExtras();
            String[] keys = { "android.telephony.extra.SUBSCRIPTION_INDEX", "android.telecom.extra.SUBSCRIPTION_ID", "subscription_id" };
            for (String key : keys) if (extras.containsKey(key)) return extras.getInt(key);
        } catch (Exception ignored) { }
        return null;
    }
    public JSONObject call(String number, int simSlot) throws Exception {
        if (context.checkSelfPermission(Manifest.permission.CALL_PHONE) != PackageManager.PERMISSION_GRANTED)
            return new JSONObject().put("ok", false).put("error", "CALL_PHONE_PERMISSION_REQUIRED");
        Uri uri = Uri.parse("tel:" + Uri.encode(number));
        TelecomManager tm = (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                android.os.Bundle extras = new android.os.Bundle();
                if (simSlot > 0) extras.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, accountForSimSlot(tm, simSlot));
                tm.placeCall(uri, extras);
            }
            else { Intent i = new Intent(Intent.ACTION_CALL, uri); i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); context.startActivity(i); }
            NativeState.lastNumber = number; NativeState.callState = "DIALING";
            return new JSONObject().put("ok", true).put("number", number).put("state", NativeState.callState).put("simSlot", simSlot > 0 ? simSlot : JSONObject.NULL);
        } catch (SecurityException e) { return new JSONObject().put("ok", false).put("error", "CALL_NOT_ALLOWED").put("detail", e.toString()); }
        catch (IllegalStateException e) { return new JSONObject().put("ok", false).put("error", e.getMessage()).put("requestedSimSlot", simSlot); }
    }
    public JSONObject status() throws Exception {
        TelecomManager telecom = (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
        if (telecom != null && !telecom.isInCall()) { NativeState.activeCall.set(null); NativeState.callState = "IDLE"; }
        return new JSONObject().put("ok", true).put("state", NativeState.callState).put("number", NativeState.lastNumber == null ? "" : NativeState.lastNumber).put("connected", "ACTIVE".equals(NativeState.callState));
    }
    public JSONObject end() throws Exception {
        Call c = NativeState.activeCall.get();
        if (c != null) { c.disconnect(); NativeState.callState = "DISCONNECTING"; return new JSONObject().put("ok", true).put("state", NativeState.callState).put("method", "incall_service"); }
        AdamAccessibilityService accessibility = AdamAccessibilityService.getInstance();
        if (accessibility != null && accessibility.clickEndCallControl()) {
            NativeState.callState = "DISCONNECTING";
            return new JSONObject().put("ok", true).put("state", NativeState.callState).put("method", "accessibility_fallback");
        }
        return new JSONObject().put("ok", false).put("error", "NO_ACTIVE_CALL");
    }
}
