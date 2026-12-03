# Implementation Notes

This document collects the checks and constraints a conforming application MUST implement beyond the pure encoding rules of the format documents. The format documents define how data is laid out and encrypted; this document defines what an application verifies before trusting that data and what it must observe when writing. The [Threat Model and Security Considerations](security-considerations.md) explain which attacks each rule prevents.

All rules in this document are normative. They are independent of the configured formats; a format specification may carry its own *Implementation Notes* section with format-specific rules that apply in addition to this document (see e.g. [AES-SIV-512-B64URL](file-name-encryption/AES-SIV-512-B64URL.md#implementation-notes)).

To *reject* an object means not to use it and not to expose anything derived from it. Rejecting `vault.uvf` means not unlocking the vault. Rejecting a file, a name or a metadata object affects only the node it belongs to: this node is not exposed, while all other nodes remain accessible. How the failure is reported is left to the application.

## Vault Metadata

### Validation on Unlock

Every application MUST validate `vault.uvf` on every unlock, before deriving any key from its content, and MUST reject the file if any check fails. Validation consists of the checks listed below in addition to the JWE integrity check and the format checks stated in [Encrypted Payload](vault-metadata/README.md#encrypted-payload).

* The protected header contains the parameters listed in [JOSE Header](vault-metadata/README.md#jose-header) with the values listed there, in particular `uvf.spec.version` is supported, and `zip` is absent. Any further parameter MUST be ignored if the application does not understand it and is no reason to reject the file.
* Every element of the `recipients` array has a unique `kid`, and the set of these `kid` values equals the set of member names of `recipientDetails` in the payload.
* Every element of the `recipients` array has an `alg` equal to the `alg` of its `recipientDetails` entry.
* Every entry of `recipientDetails` contains a `jwk` if and only if its `alg` wraps the CEK with a public key, and if that `jwk` has an `alg` member, it equals the entry's `alg`.
* `seeds` is not empty, every seed is 32 bytes long, and every ID equals the first 4 bytes of `kdf(seed, 32, "seedDigest")` for its seed (see [Seed IDs](vault-metadata/README.md#seed-ids)).
* `initialSeed` and `latestSeed` reference IDs present in `seeds`.
* `kdfSalt` is 32 bytes long.
* The [pinning](#seed-pinning) check below passes.

### Seed Pinning

`vault.uvf` carries no version counter. A [former recipient](vault-metadata/README.md#removing-recipients-and-compromised-vault-keys) with continued write access to the storage can restore an earlier `vault.uvf`, dropping seeds added since and reverting `latestSeed`, or can author a new `vault.uvf` for any public-key recipient whose key it learned before its removal. Remaining recipients would then keep writing new data under a seed the adversary knows.

Since every security-relevant change to `vault.uvf` (key rotation, recipient removal) adds a seed, and since the full 32-byte seed digest cannot be forged for a seed the adversary does not know, the set of seed digests is a reliable freshness indicator. Applications MUST therefore:

1. persist, outside the vault, the digests `kdf(seed, 32, "seedDigest")` of all seeds they have observed in a successfully validated `vault.uvf`,
2. reject a `vault.uvf` unless, for every persisted digest, `seeds` contains a seed with that digest,
3. add the digests of newly observed seeds to the persisted set after successful validation.

Seed digests reveal nothing about the seeds or any key derived from them (see [Seed IDs](vault-metadata/README.md#seed-ids)), so the persisted set needs no confidentiality. It MUST however be protected against modification and deletion by other parties, since an adversary who can replace or remove pins defeats pinning. It therefore MUST NOT be stored on the same storage as the vault.

> [!NOTE]
> Pinning only protects users who have observed the newer `vault.uvf`. A user who unlocks a vault for the first time, or who has been offline since before a rotation, has no basis for rejecting an older or forged version. Applications SHOULD be fed with the expected seed digests out of band, e.g. as part of a vault invitation or from a key-management service. At minimum this is the digest of `initialSeed`, which never changes; the digest of the current `latestSeed` is required to also detect a rollback. See [Forged vault metadata](security-considerations.md#forged-vault-metadata).

### Writing

An application MUST only write `vault.uvf` based on a version it has read and [validated](#validation-on-unlock). Every write MUST:

1. generate a fresh random CEK and a fresh random `iv`,
2. wrap the CEK for every recipient listed in the validated `recipientDetails`, plus added recipients, minus removed recipients, if any,
3. use only the algorithms and public keys contained in the validated `recipientDetails` for wrapping, never values from any unprotected header; adding a recipient means adding its `recipientDetails` entry and its `recipients` element in the same write,
4. carry over all seeds of the validated version, since `seeds` is append-only,
5. carry over all protected header parameters of the validated version, including vendor-specific ones the application does not understand,
6. carry over all payload members of the validated version that the application does not understand, including vendor-specific ones; this also applies to the members of every `recipientDetails` entry whose recipient is not removed,
7. when removing a recipient, add a new seed and set `latestSeed` to its ID in the same write (see [Removing Recipients and Compromised Vault Keys](vault-metadata/README.md#removing-recipients-and-compromised-vault-keys)).

Since the CEK is wrapped anew, the writing application MUST hold the vault key of every symmetric recipient. An application that unlocked the vault with a different recipient's vault key, e.g. a recovery key, therefore MUST NOT write `vault.uvf` unless it replaces every symmetric recipient it cannot re-wrap for, e.g. by setting a new password.

When adding a seed, an application MUST draw a new seed if the derived ID already exists in `seeds` with a different value.

### Key Derivation Parameters

Parameters of password-based key derivation such as `p2c` or an application's Argon2 parameters are read from the per-recipient unprotected header before any integrity check is possible. Tampering with them can only cause the unlock to fail, but applications SHOULD bound such parameters to avoid being driven into excessive memory or CPU consumption.

When re-wrapping the CEK for such a recipient, an application MUST NOT copy these parameters from the per-recipient unprotected header. It uses parameters it chose itself or, if the application commits them as vendor-specific members of the recipient's `recipientDetails` entry, the committed ones.

## File Content

### File Header

When decrypting, a file MUST be rejected if the spec version in its header is not supported by the application or if its seed ID is not present in the `seeds` map of the vault metadata.

### File Body

The structural validation of the file body, in particular the EOF block and the block layout derived from the ciphertext size, is defined by the [general requirements](file-content-encryption/README.md#general-requirements) of file content encryption and by the decryption procedure of the format in use (e.g. [AES-256-GCM](file-content-encryption/AES-256-GCM.md#file-body-decryption)).

## File Names

### Decrypted Names

Decrypted names are untrusted input: another recipient of a shared vault can store arbitrary values, and the storage provider can replay existing objects into other positions. Before exposing a decrypted name to the file system, an application MUST reject it if it

* is empty,
* equals `.` or `..`,
* contains `/` or a NUL byte,
* is not in Unicode [Normalization Form C](https://unicode.org/reports/tr15/#Norm_Forms).

Applications MUST additionally reject names that are invalid on the local file system, e.g. containing `\` or `:` where applicable.

The NFC rule follows from name encryption being deterministic over the NFC-encoded name (e.g. [AES-SIV-512-B64URL](file-name-encryption/AES-SIV-512-B64URL.md#encryption-of-node-names)): an application normalizes a name before encrypting it for a lookup, so a stored name in any other form decrypts fine but can never be looked up, created over, renamed or deleted by name. Listing it would expose an entry that no subsequent operation can reach. Conversely, applications need not distinguish normalization forms on input; all forms of a name denote the same node.

### Symlink Targets

Symlink targets are stored verbatim and may legitimately point outside the vault. Applications SHOULD validate symlink targets and warn the user on first use if the target points outside the vault.
