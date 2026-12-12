package com.adam.nativebridge;

import android.telecom.Call;
import android.telecom.InCallService;

public class AdamInCallService extends InCallService {
    @Override public void onCallAdded(Call call) {
        NativeState.activeCall.set(call); update(call.getState());
        call.registerCallback(new Call.Callback() { @Override public void onStateChanged(Call c, int state) { update(state); } });
    }
    @Override public void onCallRemoved(Call call) { if (NativeState.activeCall.compareAndSet(call, null)) NativeState.callState = "IDLE"; }
    private void update(int state) {
        switch (state) {
            case Call.STATE_DIALING: NativeState.callState="DIALING"; break;
            case Call.STATE_RINGING: NativeState.callState="RINGING"; break;
            case Call.STATE_ACTIVE: NativeState.callState="ACTIVE"; break;
            case Call.STATE_HOLDING: NativeState.callState="HOLDING"; break;
            case Call.STATE_DISCONNECTED: NativeState.callState="DISCONNECTED"; break;
            default: NativeState.callState="UNKNOWN";
        }
    }
}
