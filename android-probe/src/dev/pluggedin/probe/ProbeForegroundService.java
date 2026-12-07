package dev.pluggedin.probe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;

/**
 * Foreground service keeping the Android viewer active in low-latency mode with
 * {@link WifiManager#WIFI_MODE_FULL_LOW_LATENCY} and a partial wake lock when enabled.
 */
public final class ProbeForegroundService extends Service {
    public static final String TAG = "PluggedInProbe";
    public static final String EXTRA_WIFI_LOCK = "wifi_lock";
    private static final String CHANNEL_ID = "plugged_in_probe";
    private static final int NOTIFICATION_ID = 1001;

    private static volatile boolean sWifiLockHeld = false;
    private static volatile String sWifiSummary = "wifi=unknown";

    private WifiManager.WifiLock wifiLock;
    private PowerManager.WakeLock wakeLock;

    public static boolean isWifiLockHeld() {
        return sWifiLockHeld;
    }

    public static String getWifiSummary() {
        return sWifiSummary;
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
        applyLocks(wantWifiLock);
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        releaseLocks();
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

    @SuppressWarnings("deprecation")
    private void applyLocks(boolean wantWifiLock) {
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);

        if (wantWifiLock) {
            if (wm != null && wifiLock == null) {
                wifiLock = wm.createWifiLock(
                        WifiManager.WIFI_MODE_FULL_LOW_LATENCY,
                        "PluggedInProbe:LowLatencyWifi");
                wifiLock.setReferenceCounted(false);
            }
            if (wifiLock != null && !wifiLock.isHeld()) {
                wifiLock.acquire();
            }
            sWifiLockHeld = wifiLock != null && wifiLock.isHeld();

            if (pm != null && wakeLock == null) {
                wakeLock = pm.newWakeLock(
                        PowerManager.PARTIAL_WAKE_LOCK,
                        "PluggedInProbe:WakeLock");
                wakeLock.setReferenceCounted(false);
            }
            if (wakeLock != null && !wakeLock.isHeld()) {
                wakeLock.acquire();
            }
        } else {
            releaseLocks();
        }

        String wifiDetails = queryWifiInfo(wm);
        sWifiSummary = wifiDetails;
        Log.i(TAG, "ProbeForegroundService: WIFI_MODE_FULL_LOW_LATENCY held="
                + sWifiLockHeld + " requested=" + wantWifiLock + " | " + wifiDetails);
    }

    @SuppressWarnings("deprecation")
    private static String queryWifiInfo(WifiManager wm) {
        if (wm == null) {
            return "wifi=unavailable";
        }
        try {
            WifiInfo info = wm.getConnectionInfo();
            if (info == null) {
                return "wifi=disconnected";
            }
            return "rssi=" + info.getRssi() + "dBm freq=" + info.getFrequency()
                    + "MHz link=" + info.getLinkSpeed() + "Mbps";
        } catch (SecurityException e) {
            return "wifi=permission_denied";
        }
    }

    private void releaseLocks() {
        if (wifiLock != null && wifiLock.isHeld()) {
            wifiLock.release();
        }
        wifiLock = null;
        sWifiLockHeld = false;

        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        wakeLock = null;
        Log.i(TAG, "ProbeForegroundService: released Wi-Fi and wake locks");
    }
}
