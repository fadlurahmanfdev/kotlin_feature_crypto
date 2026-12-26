package com.fadlurahmanfdev.crypto_vault.model

/**
 * How an Android Keystore key is protected. The settings are fixed when the key is made: to change them, make a
 * new key.
 *
 * @property strongBoxBacked Store the key in StrongBox (API 28+). Not available for Ed25519 and X25519.
 * @property userAuthenticationValiditySeconds `null` means no user authentication. `0` means the user
 *   authenticates for every use: use the `init...` method of the vault and `BiometricPrompt.CryptoObject`. ECDH
 *   and X25519 keys do not support `0`. A positive value lets the key be used for that many seconds after the
 *   user authenticates.
 * @property unlockedDeviceRequired The key can only be used while the device is unlocked (API 28+). Older
 *   versions throw `ALGORITHM_NOT_SUPPORTED`. Do not use it for work that must run while the screen is locked.
 * @property userAuthenticationType Which authentication unlocks the key. Before Android 11 (API 30) Android
 *   fixes it: `0` seconds works only with `BIOMETRIC_STRONG`, and a positive value only with
 *   `BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL`. Other combinations throw `ALGORITHM_NOT_SUPPORTED`.
 * @property invalidatedByBiometricEnrollment `true`, the Android default, makes the key unusable for good when
 *   a new biometric is enrolled or all are removed. Android documents this for keys with `0` seconds and
 *   `BIOMETRIC_STRONG`, and ignores it when the device credential can unlock the key.
 *
 * [userAuthenticationType] and [invalidatedByBiometricEnrollment] need [userAuthenticationValiditySeconds].
 * Changing them without it throws `INVALID_ARGUMENT`.
 */
data class KeyProtection(
    val strongBoxBacked: Boolean = false,
    val userAuthenticationValiditySeconds: Int? = null,
    val unlockedDeviceRequired: Boolean = false,
    val userAuthenticationType: UserAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL,
    val invalidatedByBiometricEnrollment: Boolean = true,
) {
    /** The constructor of 4.0.0, kept so that code compiled against it still runs. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(
        strongBoxBacked: Boolean,
        userAuthenticationValiditySeconds: Int? = null,
        unlockedDeviceRequired: Boolean = false,
    ) : this(
        strongBoxBacked,
        userAuthenticationValiditySeconds,
        unlockedDeviceRequired,
        UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL,
        true,
    )

    /** The `copy` of 4.0.0, kept so that code compiled against it still runs. It keeps the newer settings. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(
        strongBoxBacked: Boolean = this.strongBoxBacked,
        userAuthenticationValiditySeconds: Int? = this.userAuthenticationValiditySeconds,
        unlockedDeviceRequired: Boolean = this.unlockedDeviceRequired,
    ): KeyProtection =
        KeyProtection(
            strongBoxBacked,
            userAuthenticationValiditySeconds,
            unlockedDeviceRequired,
            userAuthenticationType,
            invalidatedByBiometricEnrollment,
        )
}
