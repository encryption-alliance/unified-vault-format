# File Content Encryption

## File Header

Each encrypted file MUST have a file header at offset 0 containing:

* 8 bytes general header fields:
  * 3 byte: ASCII `uvf` [file signature / magic bytes](https://en.wikipedia.org/wiki/List_of_file_signatures)
    identifying this file as encrypted data according to this specification
  * 1 byte: version of this specification: `0x01` to `0xFF` for the released versions 1 to 255 (the same number as [`uvf.spec.version`](../vault-metadata/README.md#jose-header)), `0x00` is reserved for unreleased drafts
  * 4 byte: ID of the seed used to derive the header key
* n bytes format-specific header fields (the number of bytes depends on the content encryption format)
    * e.g. IVs
    * ...

The checks an application performs on the file header are specified in the [Implementation Notes](../implementation-notes.md#file-header).

## Content Encryption Formats

Content encryption formats are specified by the [vault metadata file](../vault-metadata/README.md) in its `fileFormat` payload member.

This is an exhaustive list of content encryption formats that have been defined in this version of the specification and MUST be supported by conforming applications:

| Format ID                         | Description                       |
|-----------------------------------|-----------------------------------|
| [AES-256-GCM-32k](AES-256-GCM.md#32k) | AES-GCM with ciphertext blocks of 32 KiB |

> [!NOTE]
> Future versions of this specification might add further formats or deprecate existing ones. Existing formats MUST NOT be changed while keeping the same ID, though.


### General requirements

All current and future formats MUST fulfil the following requirements:

* [content encryption formats](#content-encryption-formats) MUST be AEAD and MUST authenticate the [general header fields](#file-header)
* The header key, i.e. the key used to encrypt the file header, MUST be derived from the seed using the [KDF](../kdf/README.md) with a context that depends on the [node type](../file-name-encryption/README.md#node-types) the encrypted object belongs to:

  | Encrypted object | KDF context |
  |---|---|
  | content of a regular file | `fileHeader` |
  | directory metadata | `dirHeader` |
  | symlink metadata | `symlinkHeader` |

  This prohibits presenting an object of one node type as another, e.g. a regular file as a symlink target or as directory metadata.
* The file header MUST be generated anew for every file, so that no two files share a header. Copying a file by copying its ciphertext is therefore not allowed.
  Files sharing a header share the file content key, which would allow moving ciphertext blocks between them unnoticed and would reveal that they have, or once had, the same content.
* The block number (the first block has block number zero) MUST be mixed into each ciphertext block.
  This prohibits unnoticed tampering of block positions within a ciphertext file.
* A zero-byte EOF block MUST be appended whenever the cleartext would otherwise end with a full block, i.e. whenever the cleartext length is a multiple of the cleartext block size.
  The empty file is such a multiple, so it consists of the EOF block alone.
* When decrypting, an application MUST validate this structure, so that the cleartext size is authenticated and can be reliably derived from the ciphertext.
  It MUST reject a file that ends with a full block not followed by the zero-byte EOF block (this indicates truncation), and it MUST reject a zero-byte block occurring anywhere other than as the last block following a full block, or as the sole block of an empty file.
