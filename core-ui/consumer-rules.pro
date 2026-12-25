# Consumer ProGuard / R8 rules for :core-ui
-keepattributes Signature,InnerClasses,EnclosingMethod

# Enum values() / valueOf()
-keepclassmembers enum net.zerotrust.ui.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
