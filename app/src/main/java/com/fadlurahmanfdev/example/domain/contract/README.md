# Contract of the sample app

This package is the sample app's contract: labels, versions, key IDs, field layouts, the bytes behind `aad`, `info`,
salt and the signed message, and the wire form of a signature.

Crypto Vault owns none of this. It signs, encrypts and derives the exact bytes you pass. Copy these files, change them,
or write your own. Your app and your server only have to build the same bytes.

Nothing here imports `crypto_vault.internal`. It uses the public API only, as your app would.
