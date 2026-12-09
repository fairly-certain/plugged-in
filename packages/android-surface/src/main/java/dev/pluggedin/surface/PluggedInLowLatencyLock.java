package dev.pluggedin.surface;

import android.content.Context;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.PowerManager;
import android.util.Log;

/**
 * Reusable low-latency lock controller acquiring {@link WifiManager#WIFI_MODE_FULL_LOW_LATENCY}
 * and {@link PowerManager#PARTIAL_WAKE_LOCK} for uninterrupted 120 Hz Android streaming.
 */
public final class PluggedInLowLatencyLock {
    private static final String TAG = "PluggedInSurface";

    private final String tagPrefix;
    private WifiManager.WifiLock wifiLock;
    private PowerManager.WakeLock wakeLock;
    private volatile boolean wifiLockHeld = false;
    private volatile String wifiSummary = "wifi=unknown";

    public PluggedInLowLatencyLock() {
        this("PluggedInSurface");
    }

    public PluggedInLowLatencyLock(String tagPrefix) {
        this.tagPrefix = (tagPrefix != null && !tagPrefix.isEmpty()) ? tagPrefix : "PluggedInSurface";
    }

    public boolean isWifiLockHeld() {
        return wifiLockHeld;
    }

    public String getWifiSummary() {
        return wifiSummary;
    }

    @SuppressWarnings("deprecation")
    public synchronized void acquire(Context context, boolean enableWifiLock) {
        Context appCtx = context.getApplicationContext();
        WifiManager wm = (WifiManager) appCtx.getSystemService(Context.WIFI_SERVICE);
        PowerManager pm = (PowerManager) appCtx.getSystemService(Context.POWER_SERVICE);

        if (enableWifiLock) {
            if (wm != null && wifiLock == null) {
                wifiLock = wm.createWifiLock(
                        WifiManager.WIFI_MODE_FULL_LOW_LATENCY,
                        tagPrefix + ":LowLatencyWifi");
                wifiLock.setReferenceCounted(false);
            }
            if (wifiLock != null && !wifiLock.isHeld()) {
                wifiLock.acquire();
            }
            wifiLockHeld = wifiLock != null && wifiLock.isHeld();

            if (pm != null && wakeLock == null) {
                wakeLock = pm.newWakeLock(
                        PowerManager.PARTIAL_WAKE_LOCK,
                        tagPrefix + ":WakeLock");
                wakeLock.setReferenceCounted(false);
            }
            if (wakeLock != null && !wakeLock.isHeld()) {
                wakeLock.acquire();
            }
        } else {
            release();
        }

        wifiSummary = queryWifiInfo(wm);
        Log.i(TAG, "LowLatencyLock: WIFI_MODE_FULL_LOW_LATENCY held="
                + wifiLockHeld + " requested=" + enableWifiLock + " | " + wifiSummary);
    }

    public synchronized void release() {
        if (wifiLock != null && wifiLock.isHeld()) {
            wifiLock.release();
        }
        wifiLock = null;
        wifiLockHeld = false;

        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        wakeLock = null;
        Log.i(TAG, "LowLatencyLock: released Wi-Fi and wake locks");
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
}
