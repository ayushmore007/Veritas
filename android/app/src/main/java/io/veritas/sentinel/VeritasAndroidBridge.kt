package io.veritas.sentinel

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.webkit.JavascriptInterface
import android.widget.Toast

/**
 * Secure native Android JavaScript interface bridge (Step 13).
 * Exposes device haptics, native share sheets, and notification dispatch to web scripts.
 */
class VeritasAndroidBridge(
    private val context: Context,
    private val notificationHelper: NotificationHelper,
    private val onServerUrlChanged: (newUrl: String) -> Unit
) {

    @JavascriptInterface
    fun isAndroidApp(): Boolean = true

    @JavascriptInterface
    fun getAppVersion(): String = "1.0.0 (Native Android)"

    @JavascriptInterface
    fun showToast(message: String) {
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
    }

    @JavascriptInterface
    fun sendNotification(title: String, message: String, isCritical: Boolean) {
        notificationHelper.sendSecurityNotification(title, message, isCritical)
    }

    @JavascriptInterface
    fun shareReport(targetHost: String, reportContent: String) {
        val sendIntent: Intent = Intent().apply {
            action = Intent.ACTION_SEND
            putExtra(Intent.EXTRA_TITLE, "Veritas Sentinel Audit: $targetHost")
            putExtra(Intent.EXTRA_SUBJECT, "Veritas Sentinel Forensic Audit Report: $targetHost")
            putExtra(Intent.EXTRA_TEXT, reportContent)
            type = "text/plain"
        }
        val shareIntent = Intent.createChooser(sendIntent, "Share Veritas Security Report")
        shareIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(shareIntent)
    }

    @JavascriptInterface
    fun triggerHaptic(type: String) {
        try {
            val vibrator = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vibratorManager = context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as VibratorManager
                vibratorManager.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                context.getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val effect = when (type.lowercase()) {
                    "heavy", "alert", "error" -> VibrationEffect.createPredefined(VibrationEffect.EFFECT_HEAVY_CLICK)
                    "tick" -> VibrationEffect.createPredefined(VibrationEffect.EFFECT_TICK)
                    else -> VibrationEffect.createPredefined(VibrationEffect.EFFECT_CLICK)
                }
                vibrator.vibrate(effect)
            } else {
                @Suppress("DEPRECATION")
                vibrator.vibrate(40)
            }
        } catch (ignored: Exception) {}
    }

    @JavascriptInterface
    fun notifyServerUrlChanged(newUrl: String) {
        onServerUrlChanged(newUrl)
    }
}
