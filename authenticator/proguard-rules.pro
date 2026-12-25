# Keep generic annotations and signatures needed by Kotlin coroutines / Compose
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable
-renamesourcefileattribute ZT

# Keep ViewModel constructors instantiated reflectively by androidx.lifecycle.ViewModelProvider
-keepclassmembers class * extends androidx.lifecycle.ViewModel {
    public <init>(...);
}

# Preserve enums used in serialized models / preferences
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# BouncyCastle Argon2id entrypoints
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters** { *; }
-dontwarn org.bouncycastle.**

# ZXing & CameraX minimal warnings suppression (consumer rules handle reflection)
-dontwarn com.google.zxing.**
-dontwarn androidx.camera.**
