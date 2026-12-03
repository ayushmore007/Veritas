# Add project specific ProGuard rules here.
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class io.veritas.sentinel.VeritasAndroidBridge { *; }
