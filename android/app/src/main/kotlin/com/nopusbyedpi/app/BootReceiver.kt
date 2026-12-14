package com.nopusbyedpi.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val act = intent?.action ?: return
        if (act != Intent.ACTION_BOOT_COMPLETED && act != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        if (!Prefs.isAutoStart(context)) {
            return
        }
        // VPN izni kullanıcı tarafından daha önce verildiyse açılışta otomatik bağlan
        if (VpnService.prepare(context) == null) {
            val svc = Intent(context, NopusVpnService::class.java).apply {
                action = NopusVpnService.ACTION_START
            }
            context.startForegroundService(svc)
        }
    }
}
