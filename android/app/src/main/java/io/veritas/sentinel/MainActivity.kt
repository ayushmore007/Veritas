package io.veritas.sentinel

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.webkit.ConsoleMessage
import android.webkit.JsResult
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.webkit.WebViewAssetLoader
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import io.veritas.sentinel.databinding.ActivityMainBinding

/**
 * Main Android host activity for Veritas Sentinel.
 * Fulfills Mobile UX & Robustness requirements (Steps 11-15 in docs/web-app-errors.md).
 */
class MainActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "veritas_sentinel_prefs"
        private const val KEY_SERVER_URL = "backend_server_url"
        // 10.0.2.2 is Android Studio Emulator alias to the host machine localhost
        const val DEFAULT_EMULATOR_URL = "http://10.0.2.2:8000"
        const val LOCALHOST_URL = "http://127.0.0.1:8000"
        const val BUNDLED_ASSETS_URL = "https://appassets.androidplatform.net/assets/web/index.html"
    }

    private lateinit var binding: ActivityMainBinding
    private lateinit var prefs: SharedPreferences
    private lateinit var notificationHelper: NotificationHelper
    private lateinit var connectivityMonitor: NetworkConnectivityMonitor
    private lateinit var assetLoader: WebViewAssetLoader

    private var currentServerUrl: String = DEFAULT_EMULATOR_URL
    private var isUsingBundledAssets: Boolean = false

    private val requestNotificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted: Boolean ->
        if (isGranted) {
            notificationHelper.sendSecurityNotification(
                "Veritas Sentinel Active",
                "Mobile alert channels initialized. Ready to receive audit alerts."
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        currentServerUrl = prefs.getString(KEY_SERVER_URL, DEFAULT_EMULATOR_URL) ?: DEFAULT_EMULATOR_URL

        notificationHelper = NotificationHelper(this)
        requestNotificationPermission()

        setupAssetLoader()
        setupWebView()
        setupUIControls()
        setupBackNavigation()
        setupConnectivityMonitor()

        // Load configured server
        loadTargetUrl(currentServerUrl)
    }

    private fun setupAssetLoader() {
        assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun setupWebView() {
        val webView = binding.mainWebView
        val settings = webView.settings

        settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            useWideViewPort = true
            loadWithOverviewMode = true
            allowFileAccess = false
            allowContentAccess = false
            cacheMode = WebSettings.LOAD_DEFAULT
            mediaPlaybackRequiresUserGesture = false
            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
            userAgentString = "${settings.userAgentString} VeritasSentinelApp/1.0.0"
        }

        // Attach native Android JavaScript Bridge (Step 13)
        val bridge = VeritasAndroidBridge(this, notificationHelper) { newUrl ->
            saveServerUrl(newUrl)
        }
        webView.addJavascriptInterface(bridge, "AndroidBridge")

        // WebViewClient handles navigation and asset interception
        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse? {
                // Intercept bundled local asset requests under appassets.androidplatform.net
                return assetLoader.shouldInterceptRequest(request.url)
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val url = request.url.toString()
                // Internal navigation stays inside WebView
                if (url.startsWith("http://10.0.2.2") ||
                    url.startsWith("http://127.0.0.1") ||
                    url.startsWith("http://localhost") ||
                    url.contains("internal.test") ||
                    url.startsWith("https://appassets.androidplatform.net")
                ) {
                    return false
                }

                // External links open in default system browser
                return try {
                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    startActivity(intent)
                    true
                } catch (e: Exception) {
                    false
                }
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                binding.webProgressBar.visibility = View.VISIBLE
                binding.offlineContainer.visibility = View.GONE
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                binding.webProgressBar.visibility = View.GONE
                binding.swipeRefresh.isRefreshing = false

                // Notify web UI that Android bridge is active
                view?.evaluateJavascript(
                    """
                    if (window.onAndroidBridgeReady) {
                        window.onAndroidBridgeReady('$currentServerUrl');
                    }
                    """.trimIndent(), null
                )
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                super.onReceivedError(view, request, error)
                // Only show offline container if main frame navigation failed
                if (request?.isForMainFrame == true) {
                    binding.webProgressBar.visibility = View.GONE
                    binding.swipeRefresh.isRefreshing = false
                    showOfflineView("Failed to reach: ${request.url}")
                }
            }
        }

        // WebChromeClient handles progress and dialogs
        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                binding.webProgressBar.progress = newProgress
                if (newProgress >= 100) {
                    binding.webProgressBar.visibility = View.GONE
                }
            }

            override fun onJsAlert(
                view: WebView?,
                url: String?,
                message: String?,
                result: JsResult?
            ): Boolean {
                MaterialAlertDialogBuilder(this@MainActivity)
                    .setTitle(R.string.app_name)
                    .setMessage(message ?: "")
                    .setPositiveButton(android.R.string.ok) { _, _ -> result?.confirm() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }

            override fun onJsConfirm(
                view: WebView?,
                url: String?,
                message: String?,
                result: JsResult?
            ): Boolean {
                MaterialAlertDialogBuilder(this@MainActivity)
                    .setTitle(R.string.app_name)
                    .setMessage(message ?: "")
                    .setPositiveButton(android.R.string.ok) { _, _ -> result?.confirm() }
                    .setNegativeButton(android.R.string.cancel) { _, _ -> result?.cancel() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }

            override fun onConsoleMessage(consoleMessage: ConsoleMessage?): Boolean {
                android.util.Log.d("VeritasWeb", "${consoleMessage?.message()} -- line ${consoleMessage?.lineNumber()}")
                return true
            }
        }
    }

    private fun setupUIControls() {
        // Swipe to Refresh
        binding.swipeRefresh.setColorSchemeResources(
            R.color.veritas_cyan,
            R.color.veritas_blue
        )
        binding.swipeRefresh.setProgressBackgroundColorSchemeResource(R.color.veritas_surface)
        binding.swipeRefresh.setOnRefreshListener {
            binding.mainWebView.reload()
        }

        // Top bar buttons
        binding.btnRefresh.setOnClickListener {
            binding.mainWebView.reload()
        }
        binding.btnSettings.setOnClickListener {
            showServerConfigDialog()
        }

        // Offline screen controls
        binding.btnOfflineRetry.setOnClickListener {
            loadTargetUrl(currentServerUrl)
        }
        binding.btnOfflineConfig.setOnClickListener {
            showServerConfigDialog()
        }
        binding.btnLoadBundledAssets.setOnClickListener {
            loadBundledAssets()
        }
    }

    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (binding.mainWebView.canGoBack()) {
                    binding.mainWebView.goBack()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })
    }

    private fun setupConnectivityMonitor() {
        connectivityMonitor = NetworkConnectivityMonitor(this) { isConnected ->
            runOnUiThread {
                if (isConnected) {
                    binding.txtStatusPill.text = "🟢 Live Sentinel Online"
                    binding.txtStatusPill.setTextColor(ContextCompat.getColor(this, R.color.veritas_green))
                } else {
                    binding.txtStatusPill.text = "🔴 Network Disconnected"
                    binding.txtStatusPill.setTextColor(ContextCompat.getColor(this, R.color.veritas_red))
                }
            }
        }
        connectivityMonitor.start()
    }

    private fun loadTargetUrl(url: String) {
        isUsingBundledAssets = false
        binding.offlineContainer.visibility = View.GONE
        binding.mainWebView.visibility = View.VISIBLE
        binding.mainWebView.loadUrl(url)
    }

    private fun loadBundledAssets() {
        isUsingBundledAssets = true
        binding.offlineContainer.visibility = View.GONE
        binding.mainWebView.visibility = View.VISIBLE
        binding.txtStatusPill.text = "🟡 Bundled Offline Mode"
        binding.txtStatusPill.setTextColor(ContextCompat.getColor(this, R.color.veritas_yellow))
        binding.mainWebView.loadUrl(BUNDLED_ASSETS_URL)
        Toast.makeText(this, "Loaded local Veritas demo nodes", Toast.LENGTH_SHORT).show()
    }

    private fun showOfflineView(detail: String) {
        binding.mainWebView.visibility = View.GONE
        binding.offlineContainer.visibility = View.VISIBLE
        binding.txtOfflineDetail.text = "$detail\n\nEnsure that the Python server is running on the host machine:\n`python -m web.server --port 8000`"
        binding.txtStatusPill.text = "🔴 Backend Unreachable"
        binding.txtStatusPill.setTextColor(ContextCompat.getColor(this, R.color.veritas_red))
    }

    private fun showServerConfigDialog() {
        val dialogView = LayoutInflater.from(this).inflate(R.layout.dialog_server_config, null)
        val editUrl = dialogView.findViewById<TextInputEditText>(R.id.editServerUrl)
        val btnEmulator = dialogView.findViewById<View>(R.id.btnPresetEmulator)
        val btnLocalhost = dialogView.findViewById<View>(R.id.btnPresetLocalhost)

        editUrl.setText(currentServerUrl)

        btnEmulator.setOnClickListener {
            editUrl.setText(DEFAULT_EMULATOR_URL)
        }
        btnLocalhost.setOnClickListener {
            editUrl.setText(LOCALHOST_URL)
        }

        AlertDialog.Builder(this)
            .setView(dialogView)
            .setPositiveButton(R.string.btn_save) { _, _ ->
                val newUrl = editUrl.text?.toString()?.trim() ?: ""
                if (newUrl.isNotEmpty()) {
                    saveServerUrl(newUrl)
                    loadTargetUrl(newUrl)
                }
            }
            .setNegativeButton(R.string.btn_cancel, null)
            .show()
    }

    private fun saveServerUrl(url: String) {
        currentServerUrl = url.trim().trimEnd('/')
        prefs.edit().putString(KEY_SERVER_URL, currentServerUrl).apply()
        Toast.makeText(this, "Target set to: $currentServerUrl", Toast.LENGTH_SHORT).show()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                requestNotificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    override fun onDestroy() {
        connectivityMonitor.stop()
        binding.mainWebView.destroy()
        super.onDestroy()
    }
}
