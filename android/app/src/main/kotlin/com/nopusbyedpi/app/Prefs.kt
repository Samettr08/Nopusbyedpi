package com.nopusbyedpi.app

import android.content.Context

object Prefs {
    private const val FILE = "nopus_prefs"
    private const val KEY_PRESET = "preset"
    private const val KEY_AUTO_START = "auto_start"

    fun getPreset(ctx: Context): String {
        val raw = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            .getString(KEY_PRESET, "Otomatik") ?: "Otomatik"
        return when (raw) {
            "GameMod", "GuardPass", "Otomatik" -> raw
            else -> "Otomatik"
        }
    }

    fun setPreset(ctx: Context, preset: String) {
        val clean = when (preset) {
            "GameMod", "GuardPass" -> preset
            else -> "Otomatik"
        }
        ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PRESET, clean)
            .apply()
    }

    fun isAutoStart(ctx: Context): Boolean {
        return ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTO_START, true)
    }

    fun setAutoStart(ctx: Context, enabled: Boolean) {
        ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_AUTO_START, enabled)
            .apply()
    }
}
