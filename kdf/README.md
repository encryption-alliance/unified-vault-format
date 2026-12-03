# Key Derivation Functions

The KDF is used to
1. derive subkeys from the vault's seeds, which are stored in the `seeds` payload member of the [vault metadata file](../vault-metadata/README.md),
2. expand these subkeys to meet the length requirements for specific algorithms, or
3. deterministically derive other high-entropy data such as salts or IVs

> [!WARNING]
> The KDFs listed below are fast by design and therefore unsuitable for low-entropy inputs such as passwords. They MUST only be used for the aforementioned use cases, where the input is guaranteed to be a high-entropy, uniformly random secret key.

## Usage

In the context of this specification `kdf()` is a ternary function with the following three parameters:
* `secret`: an input key
* `len`: an output length in bytes
* `context`: a context

Other parameters, such as the internally used hash function, are constant and defined during vault creation.

### Context Strings

The context separates the keys derived from one seed. The following contexts are defined by this version of the specification:

| Context | Output length | Defined in |
|---|---|---|
| `seedDigest` | 32 | [vault metadata](../vault-metadata/README.md#seed-ids) |
| `rootDirId` | 32 | [AES-SIV-512-B64URL](../file-name-encryption/AES-SIV-512-B64URL.md#directory-id) |
| `fileHeader`, `dirHeader`, `symlinkHeader` | 32 | [file content encryption](../file-content-encryption/README.md#general-requirements) |
| `siv`, `hmac` | 64 | [AES-SIV-512-B64URL](../file-name-encryption/AES-SIV-512-B64URL.md#deriving-encryption-keys) |

A context MUST NOT be used with more than one output length, since the KDFs listed below produce outputs where a shorter one is a prefix of a longer one. Contexts introduced by future formats MUST be unique across all formats and SHOULD include the format ID.

## Available KDFs

The KDF for a given vault is specified by the `kdf` payload member of its [vault metadata file](../vault-metadata/README.md). This is an exhaustive list of functions that conforming applications MUST support:

| ID          | Description                       |
|-------------|-----------------------------------|
| HKDF-SHA512 | HKDF as defined in [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869) using SHA-512, <br/> salted by the `kdfSalt` value defined in the [vault metadata file](../vault-metadata/README.md#encrypted-payload) |

> [!NOTE]
> Future versions of this specification might add further KDFs or deprecate existing ones.
> 
> When such a future KDF doesn't support a context, it MUST be appended to the salt. When it doesn't support a salt, the salt MUST be appended to the input key.