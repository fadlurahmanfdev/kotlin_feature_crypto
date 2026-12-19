package com.fadlurahmanfdev.crypto_vault.model

/**
 * Which side of the key agreement you are. It fixes the order of the two public keys in the key derivation,
 * so both sides derive the same key. The two sides must pass different roles.
 */
enum class ECDHRole {
    /** The side that sends the first message of the exchange. */
    INITIATOR,

    /** The side that answers. */
    RESPONDER,
}
