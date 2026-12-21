package com.fadlurahmanfdev.example.domain.contract

import java.util.UUID

/**
 * Sample contract: a Keystore key that lives for one block. Crypto Vault only makes and deletes keys; when a key
 * is deleted is the app's choice. This app deletes it as soon as the block ends, also when the block throws.
 *
 * @param generate makes the key under the alias it is given, for example `vault.generateKey(alias)`.
 * @param delete removes the key under the alias, for example `vault::deleteKey`.
 */
fun <P, T> withEphemeralKey(
    generate: (keyStoreAlias: String) -> P,
    delete: (keyStoreAlias: String) -> Unit,
    block: (keyStoreAlias: String, generated: P) -> T,
): T {
    val alias = "example.ephemeral.${UUID.randomUUID()}"
    val generated = generate(alias)
    try {
        return block(alias, generated)
    } finally {
        delete(alias)
    }
}
