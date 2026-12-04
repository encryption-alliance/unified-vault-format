# Vault Metadata

Each vault contains one vault metadata file, which holds essential information like encryption parameters.

> [!NOTE]
> In order to decrypt this file, a _vault key_ is required, i.e. the secret a recipient possesses to unwrap the JWE Content Encryption Key (CEK) and thereby unlock the vault, e.g. a password or a private key. Retrieval of the vault key is application-specific and the workflow is not part of this specification. A vault key MAY change any time. Changing a vault key alone does not revoke anything, see [Removing Recipients and Compromised Vault Keys](#removing-recipients-and-compromised-vault-keys).

The vault metadata file is the entry point for vault access, as it contains the material required to derive the keys that all subsequent cryptographic operations depend upon:

```mermaid
flowchart TD
    vk0[Vault Key 1<br><small>e.g. password</small>]
    vk1[Vault Key 2<br><small>e.g. user's private key</small>]
    vk2[...]

    subgraph JWE [vault.uvf]
        subgraph Recipients [Per-Recipient Unprotected Header]
            r0["alg: PBES2-HS512+A256KW<br>p2c: 100000<br>p2s: ..."]
            r1["alg: HPKE-9-KE<br>ek: ..."]
            r2[...]
        end

        subgraph Payload [Payload]
            fileFormat[file format]
            nameFormat[name format]
            seeds@{ shape: processes, label: "Seed 0..n" }
            kdf[KDF]
            otherPayloadMembers[...]
        end
        r0 -->|unwrap encrypted_key| CEK
        r1 -->|unwrap encrypted_key| CEK
        r2 -->|unwrap encrypted_key| CEK
        CEK -->|decrypt| Payload
    end

    vk0 --> r0
    vk1 --> r1
    vk2 --> r2

    seeds -->|kdf| k0[Header Key]
    seeds -->|kdf| k1[SIV Key]
    seeds -->|kdf| k2[HMAC Key]
    seeds -->|kdf| k3[...]

    style vk2 fill:none,stroke:none
    style r2 fill:none,stroke:none
```

## Filename and Location

The metadata file MUST be stored in the vault root, i.e. the top-level directory of the encrypted vault structure, for applications to retrieve it from remote storage without traversing deep hierarchies. Furthermore, it helps the user to understand the purpose of the directory.

The file SHOULD be named `vault.uvf`, however application vendors may decide to use custom names matching their brand or file extensions that are registered with their applications.

## File Format

The file is formatted in _JWE JSON Serialization_ format ([RFC 7516, Section 3.2](https://datatracker.ietf.org/doc/html/rfc7516#section-3.2)), as it is an easy-to-implement, flexible, broadly-used and mature standard that allows to store arbitrary public metadata in its header as well as sensitive data in its ciphertext.

> [!NOTE]
> While the _JWE Compact Serialization_ is more broadly adopted, the JSON serialization is more flexible, allowing multiple distinct vault keys or even vault key types to be used in parallel.

### Vendor-Specific Names

Vendors MAY extend the file with their own header parameters, payload members and `kid` values, where the respective sections below allow it. The same naming rule applies to all of them: a vendor-specific name MUST use reverse domain name notation, i.e. begin with a domain name controlled by the vendor, written in reverse order and followed by a dot, e.g. `com.example.`. This makes it a Collision-Resistant Name as defined in [RFC 7515, Section 2](https://datatracker.ietf.org/doc/html/rfc7515#section-2).

The prefix `uvf.` is reserved for names defined by this specification.

### JOSE Header

With this version of the UVF specification, the following header parameters are required:

| Location | Header Parameter | Allowed Values | Remark |
|---|---|---|---|
| Per-Recipient Unprotected Header | `alg` | any | Application-dependent |
| Per-Recipient Unprotected Header | `kid` | any, if prefixed | MUST be a [vendor-specific name](#vendor-specific-names), MUST be unique within the file and MUST have an entry in [`recipientDetails`](#recipient-details) |
| Protected Header | `enc` | `A256GCM` | Further encryption algorithms may be added in future versions |
| Protected Header | `cty` | `json` | `application/json` formally correct but `application/` SHOULD be omitted [as per RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.10) |
| Protected Header | `crit` | `["uvf.spec.version"]` | |
| Protected Header | `uvf.spec.version` | `1` | Version of this specification, an integer from `1` to `255`, to be increased with newer versions. Any other value does not denote compliance with a released version; `0` is reserved for unreleased drafts |

`zip` MUST be absent (disallowing compression of the payload)

Any recipient-specific header parameter, such as further `alg`-specific ones, MUST be placed in the per-recipient unprotected header. Any parameter shared by all recipients SHOULD be placed in the protected header. This specification defines no parameters for the shared `unprotected` header: applications ignore its content and need not preserve it when writing the file. Public keys of recipients MUST NOT be stored in any unencrypted part of the file, e.g. in a `jwk` header parameter; they belong into [`recipientDetails`](#recipient-details).

> [!IMPORTANT]
> Even if only a single recipient exists, it MUST be added to the `recipients` array. Consequently, `alg` and `kid` MUST NOT be part of the `protected` nor the `unprotected` header.

> [!NOTE]
> UVF-specific header parameters such as `uvf.spec.version` are not IANA-registered and therefore Public Header Parameter Names as per [RFC 7516, Section 4.2](https://datatracker.ietf.org/doc/html/rfc7516#section-4.2). The `uvf.` prefix makes them collision-resistant.
>
> Vendor-specific parameters MAY be added to the protected header as well as to the per-recipient unprotected header, named as specified in [Vendor-Specific Names](#vendor-specific-names). Since the value of `crit` is predefined, they cannot be marked critical: applications ignore header parameters they do not understand, but preserve those of the protected header when writing the file (see [Writing](../implementation-notes.md#writing)).

#### Example Protected Header

As the current version of this specification only allows for predefined values of the required parameters, a protected header without vendor-specific parameters differs in nothing but the parameter order. Its base64url-encoded version for spec version 1 should therefore be this:

```json
"protected": "eyJlbmMiOiJBMjU2R0NNIiwiY3R5IjoianNvbiIsImNyaXQiOlsidXZmLnNwZWMudmVyc2lvbiJdLCJ1dmYuc3BlYy52ZXJzaW9uIjoxfQ"
```

#### Example Per-Recipient Unprotected Header

This is an example for the `recipients` section of the metadata file that contains two alternative methods that the `com.example` application employs in order to unwrap the CEK.

```json
"recipients": [
    {
        "header": {
            "alg": "PBES2-HS512+A256KW",
            "kid": "com.example.vaultpassword",
            "p2s": "...",
            "p2c": "..."
        },
        "encrypted_key": "..."
    },
    {
        "header": {
            "alg": "ECDH-ES+A256KW",
            "kid": "com.example.userkey.42",
            "epk": {...}
        },
        "encrypted_key": "..."
    }
]
```

> [!TIP]
> Applications that produce a symmetric key in any other way, e.g. using Argon2 may use `"alg": "A256KW"`. It is recommended to document how a key is produced or where it is stored in order to avoid vendor lock-ins.

### Encrypted Payload

The JWE Ciphertext decrypts to a JSON object (as denoted by the `cty` header parameter), referred to as the payload in this specification. Any sensitive metadata MUST be added to it.

With this version of the UVF specification, the payload MUST contain at least the following data:

* `fileFormat` (immutable): The content encryption format of each [encrypted file](../file-content-encryption/README.md)
* `nameFormat` (immutable): The name encryption format of [file names](../file-name-encryption/README.md)
* `seeds` (append-only, not empty): A map of IDs and seeds:
   * the value is the seed, i.e. the pre-key material, a sequence of 32 bytes generated by a CSPRNG
   * the name is the seed's ID, a sequence of 4 bytes derived from the seed using the [KDF](../kdf/README.md) (see [Seed IDs](#seed-ids))
* `initialSeed` (immutable): The ID of the initial seed (may be used for non-rotating keys)
* `latestSeed`: The ID of the most recently added seed. Used to derive keys for newly added files (changing it allows [key rotation](../security-considerations.md#key-rotation-does-not-re-key-existing-data))
* `kdf` (immutable): A (fast) [KDF](../kdf/README.md) to derive purpose-built subkeys from the seeds. The key length depends on `fileFormat` and `nameFormat`
* `kdfSalt` (immutable): A 32 byte random value for salting the [KDF](../kdf/README.md) which can in turn be used to generate further salts or IVs, avoiding reuse
* `recipientDetails`: A map of `kid` values to per-recipient details, see [Recipient Details](#recipient-details)

Optionally, the payload MAY contain:

* `nameShorteningThreshold` (immutable): An integer that enables [file name shortening](../file-name-shortening/README.md) and sets its threshold `T` in bytes. It MUST be either `-1` or at least 46, and 220 is recommended. `-1` explicitly disables shortening, which has the same effect as omitting the member. An application that does not implement file name shortening MUST NOT access a vault in which shortening is enabled

> [!NOTE]
> When values such as byte sequences have no native representation in JSON, they are base64url-encoded without padding.

> [!IMPORTANT]
> Applications MUST parse this JSON object leniently with regard to unknown members. Further members MAY be added to the payload for vendor-specific use, named as specified in [Vendor-Specific Names](#vendor-specific-names). Applications preserve payload members they do not understand when writing the file (see [Writing](../implementation-notes.md#writing)).
>
> If `fileFormat`, `nameFormat`, or `kdf` values are not defined in the version of this specification denoted by `uvf.spec.version`, the application MUST reject the file.

```json
{
    "fileFormat": "AES-256-GCM-32k",
    "nameFormat": "AES-SIV-512-B64URL",
    "seeds": {
        "DU3kfQ": "ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs",
        "YuRlmw": "PiPoFgA5WUoziU9lZOGxNIu9egCI1CxKy3PurtWcAJ0",
        "q8ZMqw": "Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y"
    },
    "initialSeed": "DU3kfQ",
    "latestSeed": "q8ZMqw",
    "kdf": "HKDF-SHA512",
    "kdfSalt": "NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8",
    "nameShorteningThreshold": 220,
    "recipientDetails": {
        "com.example.vaultpassword": {
            "alg": "PBES2-HS512+A256KW"
        },
        "com.example.userkey.42": {
            "alg": "ECDH-ES+A256KW",
            "jwk": { "kty": "OKP", "crv": "X25519", "x": "..." }
        }
    },
    "org.example.customfield": 42
}
```

#### Seed IDs

The ID of a seed is a deterministic function of the seed value, namely the first 4 bytes of its 32 byte digest:

```ts
let seedDigest = kdf(secret: seed, len: 32, context: "seedDigest")
let seedId = seedDigest[0..4]
```

The ID is stored unencrypted in the [file header](../file-content-encryption/README.md#file-header) of every encrypted file and therefore public. The digest is a PRF output of the seed and reveals nothing about the seed or any key derived from it beyond the PRF assumption on the KDF, so applications can store it outside the vault to recognise seeds they have seen before (see [Seed Pinning](../implementation-notes.md#seed-pinning)). The 4 byte ID is too short to serve this purpose, as a colliding seed can be found by brute force.

Deriving IDs from seed values makes concurrent additions mergeable: the union of two `seeds` maps is well-defined, and an application that finds its own seed missing after a concurrent write can re-add it, which yields an identical entry.

#### Recipient Details

`recipientDetails` holds, for every element of the `recipients` array, a member named by the recipient's `kid`, whose value is an object:

* The object MUST contain the recipient's key management algorithm in an `alg` member, equal to the `alg` of the recipient's unprotected header.
* For recipients whose `alg` wraps the CEK with a public key, the object MUST contain the recipient's public key as a JWK ([RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517)) in a `jwk` member. If the JWK contains an `alg` member, it MUST equal the object's `alg`.
* For recipients using a symmetric `alg`, the object MUST NOT contain a `jwk` member.
* Further members MAY be added for vendor-specific use, named as specified in [Vendor-Specific Names](#vendor-specific-names), e.g. to commit the parameters of a password-based key derivation.

The recipient list is part of the encrypted payload for two reasons. First, the per-recipient unprotected headers are not covered by the JWE integrity protection, so an adversary with write access to the storage could alter them, e.g. replace a recipient's public key by its own so that the next application writing the file wraps the CEK for the adversary, or downgrade a recipient's `alg` and key derivation parameters. Second, whoever knows a recipient's public key can author a `vault.uvf` that this recipient will decrypt successfully. Public keys of recipients are therefore confidential to the vault's recipients: they MUST NOT be stored in any unencrypted part of the file and MUST NOT be disclosed beyond the parties entitled to write `vault.uvf`. When wrapping the CEK, applications use only the algorithms and public keys from `recipientDetails` (see [Writing](../implementation-notes.md#writing)).

## Validation and Writing

The checks an application performs on unlock and the rules it observes when writing `vault.uvf` are specified in the [Implementation Notes](../implementation-notes.md#vault-metadata).

## Removing Recipients and Compromised Vault Keys

A former recipient, or whoever holds a compromised vault key (both referred to as the former key holder below), knows the CEK and all seeds contained in the payload at that time. Merely deleting the entry from the `recipients` array therefore protects nothing, even though the fresh CEK of the next write is no longer wrapped for it.

In both cases, a new seed MUST be added and `latestSeed` set to its ID in the same write that removes the recipient or replaces the compromised vault key.

This protects files and directories created afterwards, provided that applications enforce [Seed Pinning](../implementation-notes.md#seed-pinning): without it, the former key holder can restore the previous `vault.uvf` or author a new one for a public-key recipient and thereby undo the removal. It does not protect:

* data already written (see [Key rotation](../security-considerations.md#key-rotation-does-not-re-key-existing-data)),
* names of nodes added to pre-existing directories, since a directory's seed is immutable,
* content written to pre-existing files whose file header is retained, since the header references the old seed (see [Header retention](../file-content-encryption/AES-256-GCM.md#security-considerations)).

Whether to rewrite a pre-existing file with a new header (and thus under the new seed) when modifying it is left to the application, trading full re-encryption against continued exposure to the former key holder.
