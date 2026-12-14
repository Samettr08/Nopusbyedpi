package com.nopusbyedpi.app

object NopusNative {
    init {
        System.loadLibrary("nopus_android")
    }

    @JvmStatic
    external fun startVpn(service: NopusVpnService, tunFd: Int, preset: String): Boolean

    @JvmStatic
    external fun stopVpn()

    @JvmStatic
    external fun updatePreset(preset: String)

    @JvmStatic
    external fun isRunning(): Boolean
}
