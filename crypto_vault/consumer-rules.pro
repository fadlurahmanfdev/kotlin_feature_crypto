# Tink 1.24 refers to the Android 17 platform HPKE classes (X-Wing). An app built with an older compileSdk does
# not have them, so R8 would stop with "Missing classes". The classes are only needed on a device that has them.
-dontwarn android.crypto.hpke.Hpke
-dontwarn android.crypto.hpke.Message
