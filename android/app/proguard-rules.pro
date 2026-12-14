-keep class com.nopusbyedpi.app.NopusNative { *; }
-keep class com.nopusbyedpi.app.NopusVpnService {
    public boolean protect(int);
    public byte[] dohPostNative(java.lang.String, byte[]);
}
-keepclassmembers class com.nopusbyedpi.app.MainActivity$Bridge {
    @android.webkit.JavascriptInterface <methods>;
}
