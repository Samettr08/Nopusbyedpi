package com.nopusbyedpi.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONObject

class MainActivity : Activity() {

    private lateinit var webView: WebView
    private var uiReady = false
    private var triedInitialAutoStart = false

    companion object {
        private const val REQ_VPN = 7001
        private const val REQ_NOTIF = 7002
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = 0xFF050505.toInt()
        window.navigationBarColor = 0xFF050505.toInt()

        webView = WebView(this).apply {
            setBackgroundColor(0xFF050505.toInt())
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = false
            overScrollMode = WebView.OVER_SCROLL_NEVER
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    uiReady = true
                    pushState()
                }
            }
            addJavascriptInterface(Bridge(), "AndroidIpc")
        }
        setContentView(webView)
        webView.loadUrl("file:///android_asset/ui.html")

        NopusVpnService.stateListener = { _, _ ->
            runOnUiThread { pushState() }
        }

        requestNotifPermissionIfNeeded()

        if (!triedInitialAutoStart && Prefs.isAutoStart(this) && !NopusNative.isRunning()) {
            triedInitialAutoStart = true
            ensureVpnPermissionAndStart()
        }
    }

    override fun onResume() {
        super.onResume()
        pushState()
    }

    override fun onDestroy() {
        NopusVpnService.stateListener = null
        super.onDestroy()
    }

    private fun requestNotifPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
            }
        }
    }

    private fun ensureVpnPermissionAndStart() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, NopusVpnService::class.java).apply {
            action = NopusVpnService.ACTION_START
        }
        startForegroundService(intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, NopusVpnService::class.java).apply {
            action = NopusVpnService.ACTION_STOP
        }
        startService(intent)
    }

    @Deprecated("Platform Activity API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                startVpnService()
            } else {
                NopusVpnService.lastError = "VPN izni verilmedi"
                pushState()
            }
        }
    }

    private fun pushState() {
        if (!uiReady) return
        val active = NopusNative.isRunning()
        val preset = Prefs.getPreset(this)
        val autoStart = Prefs.isAutoStart(this)
        val err = NopusVpnService.lastError

        val payload = JSONObject().apply {
            put("snap", JSONObject().apply {
                put("active", active)
            })
            put("cfg", JSONObject().apply {
                put("preset", preset)
                put("auto_start_bypass", autoStart)
            })
            if (err != null) {
                put("error", err)
            }
        }
        val js = "window.__updateState && window.__updateState($payload);"
        webView.evaluateJavascript(js, null)
    }

    inner class Bridge {
        @JavascriptInterface
        fun postMessage(rawJson: String) {
            val msg = try {
                JSONObject(rawJson)
            } catch (_: Throwable) {
                return
            }
            when (msg.optString("type")) {
                "ready" -> runOnUiThread {
                    uiReady = true
                    pushState()
                }
                "toggle" -> runOnUiThread {
                    if (NopusNative.isRunning()) {
                        stopVpnService()
                    } else {
                        ensureVpnPermissionAndStart()
                    }
                }
                "preset" -> runOnUiThread {
                    val p = msg.optString("preset", "Otomatik")
                    Prefs.setPreset(this@MainActivity, p)
                    if (NopusNative.isRunning()) {
                        val upd = Intent(this@MainActivity, NopusVpnService::class.java).apply {
                            action = NopusVpnService.ACTION_UPDATE_PRESET
                        }
                        startService(upd)
                    }
                    pushState()
                }
                "set_auto_start" -> runOnUiThread {
                    val enabled = msg.optBoolean("enabled", true)
                    Prefs.setAutoStart(this@MainActivity, enabled)
                    if (enabled && !NopusNative.isRunning()) {
                        ensureVpnPermissionAndStart()
                    }
                    pushState()
                }
            }
        }
    }
}
