# File Content Encryption using AES-256-GCM

## Format-specific file header fields

Following the [general header fields](README.md#file-header), this format requires 60 additional bytes for its format-specific header fields:

* 12 byte nonce
* 32 byte encrypted file content key
* 16 byte tag

The header needs to be encrypted using a 256-bit key derived from the seed using the KDF defined in the [vault metadata file](../vault-metadata/README.md). The KDF context `headerContext` is `"fileHeader"`, `"dirHeader"` or `"symlinkHeader"` depending on the node type (see [General requirements](README.md#general-requirements)).

```ts
let headerKey = kdf(secret: seeds[latestSeed], len: 32, context: headerContext)
let headerNonce = csprng(bytes: 12)
let fileContentKey = csprng(bytes: 32)
let [encryptedFileContentKey, tag] = aesGcm(cleartext: fileContentKey, key: headerKey, nonce: headerNonce, ad: generalHeaderFields)
let header = generalHeaderFields + headerNonce + encryptedFileContentKey + tag
```

```mermaid
---
title: Derivation of Encrypted File Content Key for AES-256-GCM-XXk format
---
flowchart TD
    seed -->|secret:| kdf0
    kdf0{{"kdf(secret,32,headerContext)"}}
    kdf0 --> headerKey
    headerKey -->|key:| aesGcm
    aesGcm{{aesGcm}}
    aesGcm --> encryptedFileContentKey
    csprng32{{"csprng(32)"}}
    csprng32 --> fileContentKey
    fileContentKey -->|cleartext:| aesGcm
    csprng12{{"csprng(12)"}}
    csprng12 --> headerNonce
    headerNonce -->|nonce:| aesGcm
    generalHeaderFields -->|ad:| aesGcm
```

## File Body Encryption

The body is split up into ciphertext blocks. Each ciphertext block consists of:

* 12 byte nonce
* `n` bytes ciphertext (see subsections)
* 16 bytes tag

```ts
let cleartextBlockSize = ...
let cleartextBlocks[] = split(data: cleartext, maxBytes: cleartextBlockSize)
if (length(cleartext) mod cleartextBlockSize == 0) {
    // append a zero-byte EOF block iff the cleartext ends with a full block (or is empty)
    cleartextBlocks.append(emptyByteArray)
}
for (let i = 0; i < length(cleartextBlocks); i++) {
    let blockNonce = csprng(bytes: 12)
    let ad = bigEndian(i) + headerNonce
    let [ciphertext, tag] = aesGcm(cleartext: cleartextBlocks[i], key: fileContentKey, nonce: blockNonce, ad: ad)
    ciphertextBlocks[i] = blockNonce + ciphertext + tag
}
let body = join(ciphertextBlocks[])
```

### 32k

This variant uses a cleartext block size of 32740 bytes (resulting in a ciphertext block size of 32768 bytes).
The block number `i` is an unsigned 32-bit big-endian integer (resulting in a maximum cleartext file size of 140,617,229,271,039 bytes, just under 128 TiB). This bounds a single version of the file to $2^{32}$ blocks. NIST SP 800-38D (Section 8.3) limits the file content key to $2^{32}$ nonces over its entire lifetime, so if the header is retained across modifications, every re-encrypted block counts against the same budget (see [Security Considerations](#security-considerations)).

If the cleartext file size is a multiple of the cleartext block size (0, 32740, 65480, ... bytes), a zero-byte EOF block MUST be appended.

> [!NOTE]
> The exact cleartext size can be derived from the ciphertext size `S` without decrypting the body.
> Strip the 68-byte file header (`body = S - 68`), then split the body into `f = floor(body / 32768)` full ciphertext blocks and a last ciphertext block of `c = body mod 32768` bytes; the cleartext length is `L = 32740 · f + (c - 28)`.
> A well-formed file always satisfies `S >= 96` and `c >= 28`. A last ciphertext block of `c == 0` bytes means the EOF block is missing (the file was truncated on a block boundary), and `c` in `1..27` is an impossible ciphertext block size — both indicate a truncated or tampered file.
> This is a structural check only and does not authenticate the content; see [File Body Decryption](#file-body-decryption).

## File Body Decryption

Decryption assumes the file header has already been decrypted, yielding `fileContentKey` and `headerNonce` (see [Format-specific file header fields](#format-specific-file-header-fields)). It realises the validation rule for decryption from the [general requirements](README.md#general-requirements): because the block layout is fully determined by the ciphertext size, the structure and the EOF block are validated upfront — before the remaining blocks are decrypted — and every ciphertext block is authenticated against its block number.

```ts
let cleartextBlockSize = ...                              // 32740 for the 32k variant
let ciphertextBlockSize = 12 + cleartextBlockSize + 16    // 32768 for the 32k variant

// 1. Derive the block layout from the ciphertext size and reject impossible sizes upfront
let body = fileSize - 68                                  // strip the 68-byte file header
let nFullBlocks = floor(body / ciphertextBlockSize)
let lastCiphertextBlockSize = body mod ciphertextBlockSize
if (body < 28 || lastCiphertextBlockSize < 28) {
    reject("truncated or corrupted")                      // lastCiphertextBlockSize == 0: EOF block missing; 1..27: impossible size
}
let nBlocks = nFullBlocks + 1                             // total number of blocks, including the last one
let hasEofBlock = (lastCiphertextBlockSize == 28)         // last ciphertext block holds a zero-byte cleartext block

// 2. Authenticate the last block first: its block number is bound into the ad,
//    so any truncation (including whole removed ciphertext blocks) is detected here, before the remaining blocks are decrypted
let lastCleartextBlock = decryptBlock(index: nBlocks - 1)
if (hasEofBlock && length(lastCleartextBlock) != 0) {
    reject("EOF block must be empty")
}

// 3. Decrypt and concatenate the remaining blocks in order
let cleartext = emptyByteArray
for (let i = 0; i < nBlocks - 1; i++) {
    cleartext = cleartext + decryptBlock(index: i)
}
if (!hasEofBlock) {
    cleartext = cleartext + lastCleartextBlock            // last block is a partial block
}
return cleartext

// decryptBlock reads ciphertext block `index`, verifies its authenticity against the block number, and returns the cleartext block
function decryptBlock(index) {
    let [blockNonce, ciphertext, tag] = parse(ciphertextBlocks[index])   // 12 | n | 16 bytes
    let ad = bigEndian(index) + headerNonce
    let cleartextBlock = aesGcm(ciphertext: ciphertext, tag: tag, key: fileContentKey, nonce: blockNonce, ad: ad)
    if (cleartextBlock == AUTHENTICATION_FAILURE) {
        reject("block authentication failed")
    }
    return cleartextBlock
}
```

## Overview

```mermaid
---
title: File Content Encryption for AES-256-GCM-XXk format
---
erDiagram
    FILE["encrypted file"]
    FILE_HEADER["file header"]
    FILE_BODY["encrypted body"]
    FILE ||--|| FILE_HEADER: has
    FILE ||--|| FILE_BODY: has

    FILE_HEADER ||--|| GENERALHEADERFIELDS: has
    FILE_HEADER ||--|| FORMATSPECIFICHEADERFIELDS: has

    FILE_BODY ||--|{ CIPHERTEXTBLOCK: "consists of at least one"

    GENERALHEADERFIELDS["general header fields"] {
        byte(3) fileSignature "ASCII `uvf` magic bytes"
        byte(1) spec "spec version (1-255, 0 for drafts)"
        byte(4) seedId "ID of the seed used to derive the header key"
    }

    FORMATSPECIFICHEADERFIELDS["format-specific header fields"] {
        byte(12) headerNonce "header nonce"
        byte(32) encryptedFileContentKey "encrypted file content key"
        byte(16) tag "tag for verification"
    }

    CIPHERTEXTBLOCK["ciphertext block"] {
        byte(12) blockNonce "block nonce"
        byte(n) ciphertext "n bytes ciphertext"
        byte(16) tag "tag"
    }
```

## Security Considerations

These considerations apply in addition to the general [Threat Model and Security Considerations](../security-considerations.md).

* **Primitives.** AES-256-GCM only. The 256-bit keys leave roughly 128-bit security against Grover's algorithm.
* **Nonce budget.** NIST SP 800-38D (Section 8.3) limits a key used with random 96-bit nonces to $2^{32}$ encryptions. For the file content key, a single version of a file stays within this limit by construction (see [32k](#32k)); the cumulated count across modifications under a retained header is an accepted risk, see header retention below. The header key derived from a seed is shared by every object of the same node type written under that seed and uses a random 96-bit nonce per object, so the same limit applies to the number of headers written under a single seed and node type; applications approaching that count MUST rotate the seed.
* **Length-revealing.** The exact cleartext size is derivable from the ciphertext size without the key (see the note under [32k](#32k)).
* **Header retention.** Modifying a file does not require a new header. Retaining the header (and thus `fileContentKey` and `headerNonce`) has three consequences:
  * ciphertext blocks of earlier versions remain valid at their original position and can be spliced into the current version by an adversary retaining old ciphertexts (see [Rollback and replay](../security-considerations.md#rollback-and-replay-no-freshness)),
  * every re-encrypted block draws a fresh random nonce under the same file content key. The total number of blocks ever encrypted under a retained header is cumulated across all applications that ever modified the file and cannot be observed by any of them, so the $2^{32}$ limit cannot be enforced. The probability of a nonce collision after $N$ blocks in total is about $N^2 / 2^{97}$, i.e. $2^{-33}$ at $2^{32}$ blocks (about 131,000 complete rewrites of a 1 GiB file). A collision reveals the XOR of the two colliding cleartext blocks and allows forging ciphertext at those two positions; it does not reveal the file content key, so the remaining blocks and all other files stay unaffected (see [Compromise granularity](../security-considerations.md#compromise-granularity)). This is an accepted risk of in-place modification,
  * the file stays under the seed referenced by its header, so key rotation and recipient removal do not apply to content written afterwards (see [Removing Recipients and Compromised Vault Keys](../vault-metadata/README.md#removing-recipients-and-compromised-vault-keys)).

  Writing a new header on modification, i.e. re-encrypting the whole file under a fresh file content key, avoids all three. Applications SHOULD do so where feasible, e.g. for small files, or when the user prefers security over write performance.
