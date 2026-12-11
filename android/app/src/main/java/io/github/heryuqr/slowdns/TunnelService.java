package io.github.heryuqr.slowdns;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import io.github.heryuqr.slowdns.mobile.Mobile;

public class TunnelService extends VpnService {

    public static final String ACTION_START = "io.github.heryuqr.slowdns.START";
    public static final String ACTION_STOP = "io.github.heryuqr.slowdns.STOP";
    public static final String EXTRA_RESOLVER = "resolver";
    public static final String EXTRA_ZONE = "zone";
    public static final String EXTRA_USERNAME = "username";
    public static final String EXTRA_PASSWORD = "password";
    public static final String EXTRA_SSH_PORT = "ssh_port";
    public static final String EXTRA_PUBKEY = "pubkey";
    public static final String EXTRA_DNS = "dns";

    private static final String TAG = "SlowDNS";
    private static final String CHANNEL_ID = "slowdns";
    private static final int NOTIFICATION_ID = 1;
    private static final int MTU = 1500;
    private static final String TUN_ADDRESS = "10.0.0.2";
    private static final String TUN_DNS = "10.0.0.1";

    public static volatile String dnsTarget = "";
    public static volatile String sshTarget = "";
    public static volatile String lastError = null;

    private boolean tunnelStarted = false;

    public static boolean isRunning() {
        try {
            return Mobile.running();
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            shutdown();
            return START_NOT_STICKY;
        }

        String resolver = intent == null ? null : intent.getStringExtra(EXTRA_RESOLVER);
        String zone = intent == null ? null : intent.getStringExtra(EXTRA_ZONE);
        String username = intent == null ? null : intent.getStringExtra(EXTRA_USERNAME);
        String password = intent == null ? null : intent.getStringExtra(EXTRA_PASSWORD);
        String sshPortText = intent == null ? null : intent.getStringExtra(EXTRA_SSH_PORT);
        String pubkey = intent == null ? null : intent.getStringExtra(EXTRA_PUBKEY);
        String dns = intent == null ? null : intent.getStringExtra(EXTRA_DNS);
        if (dns == null || dns.isEmpty()) {
            dns = "1.1.1.1:53";
        }
        if (resolver == null || zone == null || password == null
                || username == null || username.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (pubkey == null) {
            pubkey = "";
        }
        int sshPort = 22;
        try {
            if (sshPortText != null && !sshPortText.isEmpty()) {
                sshPort = Integer.parseInt(sshPortText);
            }
        } catch (NumberFormatException ex) {
            sshPort = 0;
        }
        if (sshPort < 1 || sshPort > 65535) {
            lastError = getString(R.string.error_ssh_port);
            stopSelf();
            return START_NOT_STICKY;
        }

        startForeground(NOTIFICATION_ID, buildNotification());
        try {
            startTunnel(resolver, zone, password, dns, username, sshPort, pubkey);
            tunnelStarted = true;
            lastError = null;
        } catch (Throwable t) {
            lastError = t.toString();
            shutdown();
        }
        return START_NOT_STICKY;
    }

    private void startTunnel(String resolver, String zone, String password, String dns,
                             String username, int sshPort, String pubkey) throws Exception {
        Builder builder = new Builder();
        builder.setSession("SlowDNS");
        builder.setMtu(MTU);
        builder.addAddress(TUN_ADDRESS, 32);
        builder.addDnsServer(TUN_DNS);
        builder.addRoute("0.0.0.0", 0);
        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false);
        }
        // Keep this app's own packets outside the tunnel so the DNS tunnel does
        // not loop back into itself.
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
            Log.w(TAG, "cannot exclude own app from the VPN", ignored);
        }

        ParcelFileDescriptor pfd = builder.establish();
        if (pfd == null) {
            throw new IllegalStateException(getString(R.string.error_vpn_permission));
        }
        int fd = pfd.detachFd();
        try {
            Mobile.startVpn(fd, MTU, resolver, zone, password, dns, username, pubkey, sshPort);
        } catch (Exception e) {
            try {
                pfd.close();
            } catch (Throwable ignored) {
            }
            throw e;
        }
        dnsTarget = dns;
        sshTarget = username + "@" + resolver;
    }

    private void shutdown() {
        try {
            Mobile.stop();
        } catch (Throwable ignored) {
        }
        dnsTarget = "";
        sshTarget = "";
        tunnelStarted = false;
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onRevoke() {
        shutdown();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (tunnelStarted) {
            try {
                Mobile.stop();
            } catch (Throwable ignored) {
            }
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
