package com.screenlink.tablet.state

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

data class SavedHostProfile(
    val id: String,
    val name: String,
    val host: String,
    val controlPort: Int,
    val mediaPort: Int,
    val os: String, // "macos" | "windows" | "linux"
    val tokenBase64: String,
    val preferredWidth: Int = 1920,
    val preferredHeight: Int = 1080,
    val preferredFps: Int = 60,
    val preferredMode: Int = 0, // 0=Extend, 1=Mirror
) {
    fun tokenBytes(): ByteArray? =
        tokenBase64.takeIf { it.isNotBlank() }?.let { Base64.decode(it, Base64.NO_WRAP) }
}

/**
 * Persists paired MacBook & Desktop PC host profiles for 1-tap switching.
 */
class SavedHostsStore(context: Context) {
    private val prefs = context.getSharedPreferences("screenlink_saved_hosts", Context.MODE_PRIVATE)

    fun loadAll(): List<SavedHostProfile> {
        val raw = prefs.getString("hosts_json", "[]") ?: "[]"
        val out = mutableListOf<SavedHostProfile>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                out.add(
                    SavedHostProfile(
                        id = obj.getString("id"),
                        name = obj.getString("name"),
                        host = obj.getString("host"),
                        controlPort = obj.optInt("controlPort", 19800),
                        mediaPort = obj.optInt("mediaPort", 19801),
                        os = obj.optString("os", "linux"),
                        tokenBase64 = obj.optString("tokenBase64", ""),
                        preferredWidth = obj.optInt("preferredWidth", 1920),
                        preferredHeight = obj.optInt("preferredHeight", 1080),
                        preferredFps = obj.optInt("preferredFps", 60),
                        preferredMode = obj.optInt("preferredMode", 0),
                    )
                )
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun upsert(profile: SavedHostProfile): List<SavedHostProfile> {
        val updated = loadAll().filterNot { it.host == profile.host && it.controlPort == profile.controlPort } + profile
        saveAll(updated)
        return updated
    }

    fun remove(id: String): List<SavedHostProfile> {
        val updated = loadAll().filterNot { it.id == id }
        saveAll(updated)
        return updated
    }

    private fun saveAll(list: List<SavedHostProfile>) {
        val arr = JSONArray()
        for (p in list) {
            arr.put(
                JSONObject().apply {
                    put("id", p.id)
                    put("name", p.name)
                    put("host", p.host)
                    put("controlPort", p.controlPort)
                    put("mediaPort", p.mediaPort)
                    put("os", p.os)
                    put("tokenBase64", p.tokenBase64)
                    put("preferredWidth", p.preferredWidth)
                    put("preferredHeight", p.preferredHeight)
                    put("preferredFps", p.preferredFps)
                    put("preferredMode", p.preferredMode)
                }
            )
        }
        prefs.edit().putString("hosts_json", arr.toString()).apply()
    }
}
