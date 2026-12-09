package dev.pluggedin.probe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import dev.pluggedin.surface.PluggedInLowLatencyLock;

/**
 * Foreground service keeping the Android probe active in low-latency mode using
 * {@link PluggedInLowLatencyLock} ({@code WIFI_MODE_FULL_LOW_LATENCY} + partial wake lock).
 */
public final class ProbeForegroundService extends Service {
    public static final String EXTRA_WIFI_LOCK = "wifi_lock";
    private static final String CHANNEL_ID = "plugged_in_probe";
    private static final int NOTIFICATION_ID = 1001;

    private static final PluggedInLowLatencyLock LOW_LATENCY_LOCK =
            new PluggedInLowLatencyLock("PluggedInProbe");

    public static boolean isWifiLockHeld() {
        return LOW_LATENCY_LOCK.isWifiLockHeld();
    }

    public static String getWifiSummary() {
        return LOW_LATENCY_LOCK.getWifiSummary();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        boolean wantWifiLock = intent == null || intent.getBooleanExtra(EXTRA_WIFI_LOCK, true);
        startForegroundWithType(wantWifiLock);
        LOW_LATENCY_LOCK.acquire(this, wantWifiLock);
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        LOW_LATENCY_LOCK.release();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "Plugged-In Probe Session",
                NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("Keeps hardware HEVC streaming and low-latency Wi-Fi lock active");
        nm.createNotificationChannel(ch);
    }

    private void startForegroundWithType(boolean wifiLockEnabled) {
        Notification notif = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Plugged-In Probe Active")
                .setContentText(wifiLockEnabled
                        ? "HW HEVC viewer + WIFI_MODE_FULL_LOW_LATENCY"
                        : "HW HEVC viewer (Wi-Fi lock disabled)")
                .setSmallIcon(android.R.drawable.ic_media_play)
                .setOngoing(true)
                .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notif);
        }
    }
}
