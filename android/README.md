# Veritas Sentinel — Native Android App (Kotlin)

A native Android Studio application for **Veritas Sentinel: Real-Time Server Penetration Testing, Provenance Grounding & AI SOC Analyst**.

Built with modern **Kotlin**, **AndroidX WebKit**, **Material Design 3**, and a typed **JavaScript Native Bridge** connecting mobile hardware features (haptics, system notification channels, and Android Share Sheets) with the Veritas defense engine.

---

## Architecture & How It Works

```
┌────────────────────────────────────────────────────────┐
│               Android Studio Kotlin App                │
│       io.veritas.sentinel (SDK 24 - 34)                │
├───────────────────────────┬────────────────────────────┤
│ Native Android Layer      │ Hybrid Web Layer           │
│ - MainActivity.kt         │ - WebView (WebKit 1.10)    │
│ - VeritasAndroidBridge.kt │ - Bundled Offline Shell    │
│ - NotificationHelper.kt   │ - Real-Time Dashboard      │
│ - ConnectivityMonitor.kt  │ - Live SSE Monitor Feed    │
└─────────────┬─────────────┴─────────────┬──────────────┘
              │                           │
              │ HTTP / SSE                │ Asset Loader
              ▼                           ▼
   Veritas Python Server         appassets.androidplatform.net
   http://10.0.2.2:8000          (100% Offline Resilience)
```

---

## Steps 11–15 Implementation (from `docs/web-app-errors.md`)

This Android project natively solves all mobile issues identified in `docs/web-app-errors.md`:

| Step | Requirement | Android Studio Implementation |
|---|---|---|
| **11** | **No PWA / offline assets** | Bundled inside `app/src/main/assets/web/` using `WebViewAssetLoader`. App opens and runs 100% offline with zero initial network required. |
| **12** | **Mobile UX & small screens** | Minimum 44px touch targets across all buttons and inputs. Dark cyber theme matching `#030712`. Pull-to-refresh (`SwipeRefreshLayout`) and Android back button navigation (`onBackPressedDispatcher`). |
| **13** | **XSS & Bridge Security** | Secure `@JavascriptInterface` bridge in `VeritasAndroidBridge.kt`. Strict URL scheme isolation: internal schemes remain in-app; external links open safely in system browser. |
| **14** | **Push Notifications & Scans** | Native Android Notification Channels (`veritas_alerts_channel` for critical prompt injection tripwires and `veritas_scans_channel` for scan completions). Fully compliant with Android 13+ `POST_NOTIFICATIONS` runtime permissions. |
| **15** | **Offline screen & server config** | `NetworkConnectivityMonitor.kt` tracks connection in real-time. Native Cyber Offline error layout with **Retry**, **Load Bundled Demo Nodes**, and **Configure Backend Host** dialog (with one-tap `10.0.2.2:8000` emulator and `127.0.0.1:8000` localhost presets). |

---

## How to Run in Android Studio

### 1. Start the Veritas Backend Server
On your host PC (inside `d:\Veritas`), start the backend server:
```bash
veritas-api --port 8000     # or: python web/server.py
```

### 2. Open in Android Studio
1. Launch **Android Studio**.
2. Select **File -> Open...** and choose the folder:
   ```
   d:\Veritas\android
   ```
3. Android Studio will automatically recognize the Gradle build (`settings.gradle.kts`, `build.gradle.kts`).
4. Wait for Gradle Sync to complete.

### 3. Run on an Android Emulator or Physical Device
1. Open **Device Manager** in Android Studio and start any Android Virtual Device (AVD, API 24 to 34).
2. Click the green **Run (▶)** button (or press `Shift + F10`).
3. The app will launch in full-screen standalone mode. By default, it connects to:
   ```
   http://10.0.2.2:8000
   ```
   *(In Android emulators, `10.0.2.2` automatically routes to your PC's `localhost:8000`).*

### 4. Testing Offline or Custom Hosts
- Tap the **Settings (⚙️)** icon in the top bar to change the server URL (e.g. to a LAN IP like `http://192.168.1.50:8000` for physical testing).
- If the server is offline, tap **"Launch Offline Demo Nodes"** to interact with the pre-bundled digital twin testbed (`cdn-edge-3.internal.test` and `api-sync-7.internal.test`).

---

## Project Structure

```
d:\Veritas\android/
├── build.gradle.kts                   # Top-level Gradle configuration
├── settings.gradle.kts                 # Root project and repository settings
├── gradle.properties                  # AndroidX & JVM memory settings
├── app/
│   ├── build.gradle.kts               # Module dependencies (WebKit, Material, Coroutines)
│   ├── proguard-rules.pro             # Preserves JavascriptInterface methods
│   └── src/
│       └── main/
│           ├── AndroidManifest.xml    # Permissions (INTERNET, POST_NOTIFICATIONS)
│           ├── java/io/veritas/sentinel/
│           │   ├── MainActivity.kt                # WebView & lifecycle management
│           │   ├── VeritasAndroidBridge.kt        # Native JS interface (haptics, toast, share)
│           │   ├── NotificationHelper.kt          # System notification channels
│           │   └── NetworkConnectivityMonitor.kt  # Real-time network reachability
│           ├── res/
│           │   ├── layout/activity_main.xml       # Top bar, webview, progress & offline view
│           │   ├── layout/dialog_server_config.xml# Server URL modal dialog
│           │   ├── values/colors.xml              # Veritas cyber dark palette
│           │   ├── values/strings.xml             # UI strings & channel descriptions
│           │   ├── values/themes.xml              # Dark Material theme
│           │   └── xml/network_security_config.xml# Allows local emulator cleartext HTTP
│           └── assets/web/                        # 100% offline bundled assets
│               ├── index.html
│               ├── styles.css
│               ├── app.js
│               ├── icon.svg
│               ├── manifest.webmanifest
│               └── sw.js
└── README.md
```
