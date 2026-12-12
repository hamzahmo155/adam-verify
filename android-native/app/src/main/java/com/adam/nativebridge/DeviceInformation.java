package com.adam.nativebridge;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Build;
import android.os.StatFs;
import android.net.ConnectivityManager;
import android.net.Network;
import android.provider.Settings;
import org.json.JSONObject;

/** Bounded, non-personal platform snapshots. No actions or persistent receiver. */
final class DeviceInformation {
    static JSONObject read(Context context,String section)throws Exception {
        JSONObject result=new JSONObject().put("ok",true).put("schema","adam.device-information.v1")
            .put("section",section).put("observedAt",System.currentTimeMillis());
        if("battery".equals(section)){
            Intent i=context.registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if(i==null)return unavailable();
            int level=i.getIntExtra(BatteryManager.EXTRA_LEVEL,-1),scale=i.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
            int status=i.getIntExtra(BatteryManager.EXTRA_STATUS,-1),plugged=i.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1);
            if(level<0||scale<=0||level>scale||status<1||status>5||plugged<0||plugged>15)return unavailable();
            return result.put("source","android.protected.ACTION_BATTERY_CHANGED")
                .put("level",level).put("scale",scale).put("status",status).put("plugged",plugged);
        }
        if("memory".equals(section)){
            ActivityManager manager=(ActivityManager)context.getSystemService(Context.ACTIVITY_SERVICE);
            if(manager==null)return unavailable();
            ActivityManager.MemoryInfo info=new ActivityManager.MemoryInfo();manager.getMemoryInfo(info);
            if(info.totalMem<=0||info.availMem<0||info.availMem>info.totalMem||info.threshold<0)return unavailable();
            return result.put("source","android.ActivityManager.getMemoryInfo").put("unit","BYTES")
                .put("totalBytes",info.totalMem).put("availableBytes",info.availMem)
                .put("thresholdBytes",info.threshold).put("lowMemory",info.lowMemory);
        }
        if("storage".equals(section)){
            StatFs stats=new StatFs(context.getFilesDir().getAbsolutePath());long total=stats.getTotalBytes(),available=stats.getAvailableBytes();
            if(total<=0||available<0||available>total)return unavailable();
            return result.put("source","android.os.StatFs.appFilesVolume").put("unit","BYTES").put("scope","APP_FILES_VOLUME").put("totalBytes",total).put("availableBytes",available);
        }
        if("os".equals(section)){
            String release=Build.VERSION.RELEASE,patch=Build.VERSION.SECURITY_PATCH;
            if(release==null||release.isEmpty())return unavailable();
            return result.put("source","android.os.Build.VERSION").put("sdkInt",Build.VERSION.SDK_INT).put("release",release).put("securityPatch",patch==null||patch.isEmpty()?JSONObject.NULL:patch);
        }
        if("isolation".equals(section)){
            ConnectivityManager manager=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
            Intent battery=context.registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if(manager==null||battery==null)return unavailable();
            Network[] networks=manager.getAllNetworks();if(networks==null)return unavailable();
            int plugged=battery.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1);
            if(plugged<0||plugged>15)return unavailable();
            return result.put("source","android.public.connectivity-power.v1")
                .put("airplaneMode",Settings.Global.getInt(context.getContentResolver(),Settings.Global.AIRPLANE_MODE_ON,0)==1)
                .put("visibleNetworkCount",networks.length).put("activeNetworkPresent",manager.getActiveNetwork()!=null)
                .put("plugged",plugged).put("scope","CALLER_VISIBLE_NETWORKS_AND_CHARGING_ONLY")
                .put("usbDataLinkProven",false);
        }
        return new JSONObject().put("ok",false).put("error","UNSUPPORTED_INFORMATION_SECTION");
    }
    private static JSONObject unavailable()throws Exception{return new JSONObject().put("ok",false).put("error","PLATFORM_INFORMATION_UNAVAILABLE");}
}
