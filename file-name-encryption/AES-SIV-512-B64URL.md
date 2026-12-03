# File Name Encryption using AES-SIV-512 + Base64-URL-Encoding

## Directory Metadata

Every directory requires certain metadata that affects the file name encryption of its direct children:

* the seed used to derive keys
* the directory ID

This data is immutable and therefore linked with a directory eternally, surviving renames/moves. This data is stored in a file called `dir.uvf`, which is stored in two places:
1. Within the parent directory (except for the root directory), where it serves as a link to the child directory
2. In the child directory itself (allowing disaster recovery without the parent). 

Both copies contain the same `dirId` and reference the same seed ID. During traversal, only the copy within the parent directory is used; the copy within the child directory is used for recovery only (see [Implementation Notes](#implementation-notes)).

> [!NOTE]
> **Disaster recovery without the parent:**
> Imagine cleartext directory structure `a/b/c/` but sync fails and `a/b/` gets lost. With this information, `?/?/c/` and 
> all its children can still be recovered. The `dirId` required for name decryption would otherwise only be available 
> within the lost parent directory.

The exact file structure of `dir.uvf` will be discussed in more detail [below](#format-of-diruvf-and-symlinkuvf).

### Directory Seed

At creation time, a directory's seed is always the seed referenced by `latestSeed` in the [vault metadata file](../vault-metadata/README.md#encrypted-payload). In case of the root directory this happens to also be the one referenced by `initialSeed`.

When navigating into a directory, the seed is read from the corresponding `dir.uvf`'s file header. More precisely, the header contains the seed ID, and the seed can then be looked up in the `seeds` of the [vault metadata file](../vault-metadata/README.md#encrypted-payload).

> [!NOTE]
> A directory's seed is used to derive file name encryption keys used to encrypt the directory's direct children's names. Since the seed is immutable, new child nodes added at a later time will use the same file name encryption keys as old children.
>
> Consequently, key rotation only affects file names of nodes added to newly created directories. Key rotation is ineffective for children added to preexisting directories.

### Directory ID

The directory ID is a unique sequence of 32 random bytes (taking the birthday paradox into account, collision probability is therefore $2^{-128}$).

```ts
let dirId = csprng(bytes: 32)
```

The only exception to this is the root directory ID, which is deterministically derived from the seed referenced by `initialSeed` using the [KDF](../kdf/README.md):

```ts
let rootDirId = kdf(secret: seeds[initialSeed], len: 32, context: "rootDirId")
```

## Deriving Encryption Keys

All file names are encrypted using AES-SIV, which requires a 512-bit key (which is internally split into two 256-bit AES keys). Furthermore we need a 512-bit key for HMAC computations. We use the directory-specific seed from `dir.uvf` and feed it into the [KDF](../kdf/README.md):

```ts
let sivKey = kdf(secret: seed, len: 64, context: "siv")
let hmacKey = kdf(secret: seed, len: 64, context: "hmac")
```

## Mapping Directory IDs to Paths

When traversing directories, the directory ID of a given subdirectory is processed in four steps to determine its ciphertext path inside the vault:

1. Compute the HMAC of the `dirId` using SHA-256 and the `hmacKey`
1. Truncate the result. Keep the leftmost 160 bits, discard the remaining 96 bits
1. Encode the truncated hash with Base32 to get a string of printable chars
1. Construct the ciphertext path by resolving substrings of the encoded hash relative to `{vaultRoot}/d/`
    * split off the first two characters of the encoded hash (allowing for a total of 1024 directories within `d/`)
    * use the remaining 30 characters of the encoded hash as the second level directory

```ts
let dirIdHash = hmacSha256(data: dirId, key: hmacKey)
let truncatedHash = dirIdHash[0..20]
let dirIdString = base32(data: truncatedHash)
let dirPath = vaultRoot + '/d/' + dirIdString[0..2] + '/' + dirIdString[2..32]
```

> [!NOTE]
> Due to the nature of hierarchical data structures, traversing file trees is an inherently top-down process, allowing the use of one-way hash functions.
>
> Base32 is used to get an encoding that works with case insensitive file systems and limits the number of nodes within `d/` to $32^2$.
>
> The truncation of the hash is done to balance sufficient collision resistance and output length (to accommodate systems that have path length limitations).

> [!TIP]
> Splitting the `dirIdString` into a path like `d/AB/CDEFGHIJKLMNOPQRSTUVWXYZ234567` is inspired by Cryptomator's former vault formats and serves two purposes:
> 1. Gather all data within the single directory `d/`, uncluttering the vault root
> 2. Having at most $32^2$ subdirectories within `d/`

Regardless of the hierarchy of cleartext paths, directories are always stored in a flattened structure. All directories will therefore effectively be siblings (or cousins, to be precise).


## Encryption of Node Names

The cleartext name of a node gets encoded using UTF-8 in [Normalization Form C](https://unicode.org/reports/tr15/#Norm_Forms) to get a unique binary representation.

The byte sequence is then encrypted using AES-SIV as defined in [RFC 5297](https://datatracker.ietf.org/doc/html/rfc5297). In order to bind the node to the containing directory, preventing undetected manipulation of the directory structure, the directory ID of the parent directory is used as associated data.
The associated data vector passed to S2V ([RFC 5297, Section 2.4](https://datatracker.ietf.org/doc/html/rfc5297#section-2.4)) MUST consist of exactly one component, the 32 byte `parentDirId`. No nonce is used.

Lastly, the ciphertext is encoded with unpadded base64url and a file extension is added.

```ts
let ciphertext = aesSiv(cleartext: cleartextName, ad: parentDirId, key: sivKey)
let ciphertextName = base64url(data: ciphertext) + '.uvf'
```

Decoding MUST be canonical, see [Implementation Notes](#implementation-notes).

## Ciphertext Directory Structure

### Node Types

Depending on the [type of a cleartext node](README.md#node-types), the encrypted name is then either used to create a file or a directory:

| cleartext node type | ciphertext structure                |
|---------------------|-------------------------------------|
| file                | file                                |
| directory           | directory containing `dir.uvf`      |
| symlink             | directory containing `symlink.uvf`  |

### Format of `dir.uvf` and `symlink.uvf`

`dir.uvf` is the directory metadata object and `symlink.uvf` the symlink metadata object of this format. Both are encrypted using the [content encryption format](../file-content-encryption/README.md#content-encryption-formats) configured for the vault, with the header key derived using the KDF context `dirHeader` or `symlinkHeader` respectively (see [General requirements](../file-content-encryption/README.md#general-requirements)).

The cleartext content of `dir.uvf` is the 32 byte dirId. The seed referenced by this file's header doubles as the seed of the child directory.

The cleartext content of `symlink.uvf` is an UTF-8 string in Normalization Form C, denoting the cleartext target of the symlink. See [Implementation Notes](../implementation-notes.md#file-names) for how applications treat decrypted names and targets.

> [!CAUTION]
> The two `dir.uvf` copies of a directory contain the same dirId but MUST NOT be copies of each other: each has a file header of its own (see [General requirements](../file-content-encryption/README.md#general-requirements)). Identical ciphertexts would link a directory to its entry in the parent directory and thereby leak the nested directory structure.

### Example Directory Structure

Thus, for a given cleartext directory structure like this...

```txt
.
├─ File.txt
├─ Symlink
├─ Subdirectory
│  └─ ...
└─ ...
```

...the corresponding ciphertext directory structure will be:

```txt
.
├─ vault.uvf
└─ d
   ├─ BZ
   │  └─ R4VZSS5PEF7TU3PMFIMON5GJRNBDWA     # Root Directory
   │     ├─ dir.uvf                         # Root Directory's metadata
   │     ├─ 5TyvCyF255sRtfrIv83ucADQ.uvf    # File.txt
   │     ├─ FHTa55bHsUfVDbEb0gTL9hZ8nho.uvf # Subdirectory
   │     │  └─ dir.uvf                      # Subdirectory's metadata
   │     └─ gLeOGMCN358UBf2Qk9cWCQl.uvf     # Symlink
   │        └─ symlink.uvf                  # Symlink's target
   ├─ FC
   │  └─ ZKZRLZUODUUYTYA4457CSBPZXB5A77     # Subdirectory
   │     ├─ dir.uvf                         # Subdirectory's metadata
   |     └─ ...                             # Subdirectory's children
   └─ ...
```

### Traversing the Example Directory Structure

#### List contents of `/`:

1. Use the seed referenced by `initialSeed` as the seed for the root directory
1. compute `rootDirId` and corresponding ciphertext path -> `d/BZ/R4VZSS5PEF7TU3PMFIMON5GJRNBDWA`
1. list direct children within `d/BZ/R4VZSS5PEF7TU3PMFIMON5GJRNBDWA`
    * `dir.uvf` (file)
    * `5TyvCyF255sRtfrIv83ucADQ.uvf` (file)
    * `FHTa55bHsUfVDbEb0gTL9hZ8nho.uvf` (directory)
    * `gLeOGMCN358UBf2Qk9cWCQl.uvf` (directory)
1. for each `*.uvf/` directory, determine the node type
    * `FHTa55bHsUfVDbEb0gTL9hZ8nho.uvf` denotes a directory (contains `dir.uvf`)
    * `gLeOGMCN358UBf2Qk9cWCQl.uvf` denotes a symlink (contains `symlink.uvf`)
1. strip file extension and decrypt file names
    * `File.txt`
    * `Subdirectory`
    * `Symlink`

#### List contents of `/Subdirectory/`:

1. read seed and decrypt `d/BZ/R4VZSS5PEF7TU3PMFIMON5GJRNBDWA/FHTa55bHsUfVDbEb0gTL9hZ8nho.uvf/dir.uvf`
1. read `dirId` from said file and compute ciphertext path -> `d/FC/ZKZRLZUODUUYTYA4457CSBPZXB5A77`
1. Repeat the directory listing procedure for `d/FC/ZKZRLZUODUUYTYA4457CSBPZXB5A77`

#### Read target of `/Symlink`:

1. decrypt file `d/BZ/R4VZSS5PEF7TU3PMFIMON5GJRNBDWA/gLeOGMCN358UBf2Qk9cWCQl.uvf/symlink.uvf`

#### Read content of `/File.txt`:

1. decrypt file `d/BZ/R4VZSS5PEF7TU3PMFIMON5GJRNBDWA/5TyvCyF255sRtfrIv83ucADQ.uvf`

## Overview

### Derivation of Directory Seed and Directory ID
```mermaid
---
title: Choosing a Seed and Directory ID
---
flowchart TD
    subgraph "Which Seed?"
        isRoot1{is root dir?}
        isRoot1 -->|y| initialSeed[/initial seed/]
        isRoot1 -->|n| isExistingDir1

        isExistingDir1{is existing dir?}
        isExistingDir1 -->|y| readSeed
        isExistingDir1 -->|n| latestSeed[/latest seed/]

        readSeed[read seed from dir.uvf]
        readSeed --> dirFileSeed[/seed from dir.uvf/]
    end

    subgraph "Which dirId?"
        isRoot2{is root dir?}
        isRoot2 -->|n| isExistingDir2
        isRoot2 -->|y| kdfRootDirId

        isExistingDir2{is existing dir?}
        isExistingDir2 -->|y| readDirId
        isExistingDir2 -->|n| csprng32
        
        csprng32 --> randomDirId[/random dirId/]
        csprng32["csprng(32)"]

        kdfRootDirId["kdf(seeds[initialSeed],32,'rootDirId')"]
        kdfRootDirId --> rootDirId[/root dirId/]

        readDirId["read dirId from dir.uvf"]
        readDirId --> dirFileId[/dirId from dir.uvf/]
    end
```

### Mapping Directory IDs to Paths, Encryption of Directory Names and Directory Metadata
```mermaid
flowchart TD
   directorySeed[/directorySeed/] -->|secret:| kdfHmac
   kdfHmac["kdf(secret,64,'hmac')"]
   kdfHmac --> hmacKey@{ shape: odd, label: "hmacKey" }
   hmacKey -->|key:| hmacSha256
   hmacSha256
   hmacSha256 --> dirIdHash
   dirIdHash --> truncate
   truncate["_[0..20]"]
   truncate --> base32
   base32
   base32 --> dirIdString[/dirIdString/]
   dirIdString --> head[/"_[0..2]"/]
   dirIdString --> tail[/"_[2..32]"/]
   head -->|$0:| pattern
   tail -->|$1:| pattern
   pattern["d/$0/$1"]
   pattern --> dirPath[/dirPath/]

   directorySeed -->|secret:| kdfSiv
   kdfSiv["kdf(secret,64,'siv')"]
   kdfSiv --> sivKey@{ shape: odd, label: "sivKey" }
   sivKey -->|key:| aesSiv
   parentDirId[/parentDirId/] -->|ad:| aesSiv
   cleartextName[/cleartextName/] -->|cleartext:| aesSiv
   aesSiv --> base64Url
   base64Url --> appendFileExt["append '.uvf'"]
   appendFileExt --> ciphertextName[/ciphertextName/]

   directorySeed -->|seed:| fileContentEncryption[[fileContentEncryption]]
   dirId[/dirId/] -->|cleartext:| fileContentEncryption
   fileContentEncryption --> dirUvf[/dir.uvf contents/]
```

## Implementation Notes

These rules apply in addition to the general [Implementation Notes](../implementation-notes.md).

* **Canonical decoding.** When decoding a ciphertext name, the base64url decoder MUST reject padding characters, characters outside the base64url alphabet, and non-zero trailing bits, so that every ciphertext has exactly one encoded representation and the file system's name uniqueness applies to it.
* **Directory metadata.** A `dir.uvf` whose cleartext is not exactly 32 bytes long MUST be rejected.
* **Node type.** A `*.uvf/` directory containing both `dir.uvf` and `symlink.uvf`, or neither, MUST be rejected.
* **Metadata copies.** During traversal, only the `dir.uvf` copy within the parent directory is used. When recovering from the copy within the child directory, an application MUST verify that the [path derived](#mapping-directory-ids-to-paths) from the recovered seed and `dirId` equals the path the copy was found under.

## Security Considerations

These considerations apply in addition to the general [Threat Model and Security Considerations](../security-considerations.md).

* **Primitives.** AES-SIV with two 256-bit AES keys and HMAC-SHA256, both leaving roughly 128-bit security against Grover's algorithm.
* **Determinism and parent binding.** AES-SIV is deterministic, so equal names within one directory produce equal ciphertext names (see [Metadata leakage](../security-considerations.md#metadata-leakage)). Using the parent `dirId` as associated data binds each name to its directory.
* **Name length.** Unpadded base64url maps ciphertext length to byte length one-to-one, so the exact UTF-8 byte length of a cleartext name is recoverable from its ciphertext name.
* **Directory paths.** The directory path is a keyed HMAC of the `dirId` truncated to 160 bits; it cannot be linked to a `dirId` without the `hmacKey`. Truncation to 160 bits keeps the probability of two directories colliding on the same path negligible (birthday paradox: $2^{-80}$) while shortening the resulting path.
