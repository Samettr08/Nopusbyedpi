package com.nopusbyedpi.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

class NopusVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.nopusbyedpi.app.START"
        const val ACTION_STOP = "com.nopusbyedpi.app.STOP"
        const val ACTION_UPDATE_PRESET = "com.nopusbyedpi.app.UPDATE_PRESET"
        const val ACTION_STATE_CHANGED = "com.nopusbyedpi.app.STATE_CHANGED"

        private const val CHANNEL_ID = "nopus_vpn_channel"
        private const val NOTIF_ID = 101

        @Volatile
        var stateListener: ((Boolean, String?) -> Unit)? = null

        @Volatile
        var lastError: String? = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnInternal()
                return START_NOT_STICKY
            }
            ACTION_UPDATE_PRESET -> {
                val preset = Prefs.getPreset(this)
                if (NopusNative.isRunning()) {
                    NopusNative.updatePreset(preset)
                    updateNotification(preset)
                    notifyState(true, null)
                }
                return START_STICKY
            }
            else -> {
                val preset = Prefs.getPreset(this)
                promoteForeground(preset)
                startVpnInternal(preset)
                return START_STICKY
            }
        }
    }

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Nopusbyedpi",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Nopusbyedpi bağlantı durumu"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(preset: String): Notification {
        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, NopusVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Nopusbyedpi · Bağlı")
            .setContentText("Aktif Mod: $preset")
            .setSmallIcon(R.drawable.ic_stat_nopus)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(Notification.Action.Builder(null, "Kes", stopPi).build())

        if (Build.VERSION.SDK_INT >= 31) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun promoteForeground(preset: String) {
        ensureChannel()
        val notif = buildNotification(preset)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(preset: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID, buildNotification(preset))
    }

    private fun startVpnInternal(preset: String) {
        if (NopusNative.isRunning()) {
            NopusNative.updatePreset(preset)
            lastError = null
            notifyState(true, null)
            return
        }

        val pfd = try {
            val builder = Builder()
                .setSession("Nopusbyedpi")
                .setMtu(1500)
                .addAddress("10.10.10.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("10.10.10.1")
                .addAddress("fd00:10:10::2", 128)
                .addRoute("::", 0)

            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Throwable) {
            }

            builder.establish()
        } catch (t: Throwable) {
            null
        }

        if (pfd == null) {
            lastError = "VPN arayüzü başlatılamadı"
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            notifyState(false, lastError)
            return
        }

        val tunFd = pfd.detachFd()
        val ok = NopusNative.startVpn(this, tunFd, preset)
        if (!ok) {
            lastError = "Motor başlatılamadı"
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            notifyState(false, lastError)
        } else {
            lastError = null
            notifyState(true, null)
        }
    }

    private fun stopVpnInternal() {
        NopusNative.stopVpn()
        lastError = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        notifyState(false, null)
    }

    private fun notifyState(active: Boolean, err: String?) {
        stateListener?.invoke(active, err)
        sendBroadcast(Intent(ACTION_STATE_CHANGED).apply {
            setPackage(packageName)
        })
    }

    override fun onRevoke() {
        stopVpnInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        NopusNative.stopVpn()
        notifyState(false, lastError)
        super.onDestroy()
    }

    /**
     * Rust JNI tarafından yedek şifreli DoH çözümleme için çağrılır.
     * addDisallowedApplication(packageName) sayesinde VPN döngüsüne girmez.
     */
    @Suppress("unused")
    fun dohPostNative(urlStr: String, query: ByteArray): ByteArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 3000
                readTimeout = 3000
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(query) }
            if (conn.responseCode !in 200..299) {
                return null
            }
            val out = ByteArrayOutputStream()
            conn.inputStream.use { ins ->
                val buf = ByteArray(1024)
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                }
            }
            out.toByteArray()
        } catch (_: Throwable) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
