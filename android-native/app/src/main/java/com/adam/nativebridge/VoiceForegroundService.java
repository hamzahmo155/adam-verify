package com.adam.nativebridge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

public class VoiceForegroundService extends Service {
    public static final String CHANNEL="adam_native";
    private LocalHttpServer server;
    @Override public void onCreate(){ super.onCreate(); createChannel(); server=new LocalHttpServer(this,8765); server.start(); Notification n=new Notification.Builder(this,CHANNEL).setContentTitle("ADAM Native Bridge").setContentText("Android execution layer is running").setSmallIcon(android.R.drawable.ic_btn_speak_now).setContentIntent(PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE)).build(); if(Build.VERSION.SDK_INT>=26) startForeground(7,n); }
    @Override public int onStartCommand(Intent i,int f,int id){ return START_STICKY; }
    @Override public void onDestroy(){ if(server!=null) server.stopServer(); super.onDestroy(); }
    @Override public IBinder onBind(Intent i){ return null; }
    private void createChannel(){ if(Build.VERSION.SDK_INT>=26){ NotificationManager nm=getSystemService(NotificationManager.class); nm.createNotificationChannel(new NotificationChannel(CHANNEL,"ADAM Native",NotificationManager.IMPORTANCE_LOW)); } }
}
