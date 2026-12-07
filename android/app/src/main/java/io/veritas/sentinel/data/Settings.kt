package io.veritas.sentinel.data

import android.content.Context

/** Where the Veritas server is and how to authenticate to it. Persisted across launches. */
class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("veritas", Context.MODE_PRIVATE)

    /** The hosted demo unless the user chose another server under Settings › Advanced. */
    var baseUrl: String
        get() = prefs.getString(KEY_URL, null)?.takeUnless { it in RETIRED_DEFAULTS } ?: DEFAULT_URL
        set(value) = prefs.edit().putString(KEY_URL, normalize(value)).apply()

    var apiKey: String
        get() = prefs.getString(KEY_API_KEY, "") ?: ""
        set(value) = prefs.edit().putString(KEY_API_KEY, value.trim()).apply()

    val usingHosted: Boolean get() = baseUrl == DEFAULT_URL

    fun resetToHosted() = prefs.edit().remove(KEY_URL).remove(KEY_API_KEY).apply()

    companion object {
        private const val KEY_URL = "base_url"
        private const val KEY_API_KEY = "api_key"

        /** Public demo on Render (render.yaml); open without a key. */
        const val DEFAULT_URL = "https://veritas-tqvq.onrender.com"
        const val EMULATOR_URL = "http://10.0.2.2:8000"

        /** Earlier builds defaulted to a PC on the home network; treat a saved copy as "not chosen". */
        private val RETIRED_DEFAULTS = setOf("http://192.168.31.133:8000")

        /** Accepts "192.168.1.5:8000" as well as a full URL. */
        fun normalize(raw: String): String {
            val trimmed = raw.trim().trimEnd('/')
            return if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) trimmed
            else "http://$trimmed"
        }
    }
}
