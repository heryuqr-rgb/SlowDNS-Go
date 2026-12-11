package io.github.heryuqr.slowdns;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

import io.github.heryuqr.slowdns.mobile.Mobile;

public class TunnelService extends Service {

    public static final String ACTION_START = "io.github.heryuqr.slowdns.START";
    public static final String ACTION_STOP = "io.github.heryuqr.slowdns.STOP";
    public static final String EXTRA_RESOLVER = "resolver";
    public static final String EXTRA_ZONE = "zone";
    public static final String EXTRA_PASSWORD = "password";
    public static final String EXTRA_LISTEN = "listen";

    private static final String CHANNEL_ID = "slowdns";
    private static final int NOTIFICATION_ID = 1;

    public static volatile String listenAddr = "";
    public static volatile String lastError = null;

    public static boolean isRunning() {
        try {
            return Mobile.Running();
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            return START_NOT_STICKY;
        }

        String resolver = intent == null ? null : intent.getStringExtra(EXTRA_RESOLVER);
        String zone = intent == null ? null : intent.getStringExtra(EXTRA_ZONE);
        String password = intent == null ? null : intent.getStringExtra(EXTRA_PASSWORD);
        String listen = intent == null ? null : intent.getStringExtra(EXTRA_LISTEN);
        if (listen == null || listen.isEmpty()) {
            listen = "127.0.0.1:1080";
        }
        if (resolver == null || zone == null || password == null) {
            stopSelf();
            return START_NOT_STICKY;
        }

        startForeground(NOTIFICATION_ID, buildNotification());
        try {
            Mobile.Start(resolver, zone, password, listen);
            listenAddr = listen;
            lastError = null;
        } catch (Exception e) {
            lastError = e.toString();
            stopTunnel();
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void stopTunnel() {
        try {
            Mobile.Stop();
        } catch (Throwable ignored) {
        }
        listenAddr = "";
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        try {
            Mobile.Stop();
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }

    private Notification buildNotification() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }

        Intent open = new Intent(this, MainActivity.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, flags);

        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return b.setContentTitle(getString(R.string.notification_title))
                .setContentText(getString(R.string.notification_text))
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setOngoing(true)
                .setContentIntent(pi)
                .build();
    }
}
