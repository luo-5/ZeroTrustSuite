# Consumer ProGuard / R8 rules for :core-sync
-keepattributes Signature,InnerClasses,EnclosingMethod

# Enum values() / valueOf()
-keepclassmembers enum net.zerotrust.sync.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
