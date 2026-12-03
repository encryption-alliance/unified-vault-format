# File Name Encryption

## Approved Name Encryption Formats

Name encryption formats are specified by the [vault metadata file](../vault-metadata/README.md) in its `nameFormat` payload member.

This is an exhaustive list of name encryption formats that have been defined in this version of the specification and MUST be supported by conforming applications:

| Format ID | Description | Properties | Restrictions |
|---|---|---|---|
| [AES-SIV-512-B64URL](AES-SIV-512-B64URL.md) | encrypt using AES-SIV, then base64url-encode file name, case-sensitive | just ASCII characters in ciphertext; case-sensitive | 16 byte overhead<br>4/3 expansion |

## Node Types

A cleartext node is one of the following types:

| Node type | Cleartext | Encrypted representation |
|---|---|---|
| regular file | content | an encrypted file, see [file content encryption](../file-content-encryption/README.md) |
| directory | its children | defined by the name encryption format, typically including a directory metadata object |
| symlink | its target | defined by the name encryption format, typically a symlink metadata object holding the target |

A name encryption format defines how directories and symlinks are represented in the ciphertext structure and which metadata objects it stores for them. Such metadata objects MUST be encrypted using the vault's content encryption format, with the header key derived for the respective node type (see [General requirements](../file-content-encryption/README.md#general-requirements) of file content encryption).

## General requirements

All current and future formats MUST fulfil the following requirements:

* A format MUST be deterministic: the same cleartext name, parent `dirId` and seed MUST always yield the same ciphertext name.
  This is required for stable lookup, O(1) file-system collision detection, version restoration and efficient directory listing.
* A format MUST bind the ciphertext name to the parent `dirId`, so that a name cannot be moved to another directory undetected.

## Validation of Decrypted Names and Symlink Targets

Decrypted names and symlink targets are untrusted input: another recipient of a shared vault can store arbitrary values, and the storage provider can replay existing objects into other positions. The checks an application performs before exposing them to the file system are specified in the [Implementation Notes](../implementation-notes.md#file-names).

## Possible Future Formats

> [!NOTE]
> Future versions of this specification might add further formats or deprecate existing ones. Existing formats MUST NOT be changed while keeping the same ID, though.

| Format ID | Description | Properties | Restrictions |
|---|---|---|---|
| NONE | No file name encryption, just file extensions | - | no confidentiality |
| AES-SIV-512-B32-CI | encrypt using AES-SIV, then base32-encode, apply case information on encoded ciphertext | just ASCII characters in ciphertext; case-insensitive | :warning: leaks case information <br>16 byte overhead<br>8/5 expansion |
| AES-SIV-512-B4K | encrypt using AES-SIV, then base4k-encode | short file names (using multi-byte chars); case-sensitive | 16 bytes overhead<br>unicode required |
| ... | ... | ... | ... |