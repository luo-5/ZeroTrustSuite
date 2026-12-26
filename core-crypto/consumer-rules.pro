# Consumer ProGuard / R8 rules for :core-crypto (allow shrinking & obfuscation while keeping reflection-sensitive crypto/lifecycle symbols)
-keepattributes Signature,InnerClasses,EnclosingMethod

# SecureBiometricActivity subclasses (manifest-instantiated activities)
-keepclassmembers class * extends net.zerotrust.crypto.SecureBiometricActivity {
    public <init>();
}

# BouncyCastle Argon2id KDF classes
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.** { *; }

# Kotlin Companion objects
-keepclassmembers class **$Companion {
    *;
}

# AndroidX Lifecycle ViewModel subclasses
-keep class * extends androidx.lifecycle.ViewModel {
    public <init>(...);
}

# Enum values() / valueOf()
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Strip Android log output in release builds
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static int println(...);
}
