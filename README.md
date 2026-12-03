## Goals
* Define a common vendor-independent standard for encrypted directories on a per-file basis
* Discuss pros and cons of file formats and cipher choices
* Make the format be as simple as possible and the spec as clear as possible
  * Keep MAY or SHOULD requirements to a minimum to avoid diverging feature sets of different implementations
  * Easier implementation means fewer bugs and incompatibilities
  * Lean on the underlying file system as much as possible
* Create testcases to verify compliance to the format

## Non-Goals
* Invent any new ciphers or cryptographic operations
* Define container formats (such as encrypted block devices)
* Create an application

## Why?
* Give users freedom of choice regarding their preferred software
* Ease migration between different file encryption applications
* Simplify development and auditing of software

## Who is supporting this?
The standardization process is supported by some well-known FOSS products that share the common vision:
* [Cryptomator](https://github.com/cryptomator/cryptomator)
* [Cyberduck](https://github.com/cyberduck/)
* [gocryptfs](https://github.com/rfjakob/gocryptfs/)
* [rclone](https://github.com/rclone/rclone/)

## Conventions
The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY in this specification are to be interpreted as described in BCP 14 ([RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119), [RFC 8174](https://datatracker.ietf.org/doc/html/rfc8174)) when, and only when, they appear in all capitals.

## Specification
* [Vault Metadata](vault-metadata/README.md)
* [Key Derivation](kdf/README.md)
* [File Content Encryption](file-content-encryption/README.md)
* [File Name Encryption](file-name-encryption/README.md)
* [File Name Shortening](file-name-shortening/README.md) (optional): a cryptography-free middleware between name encryption and storage, which keeps stored names short. It can be combined with any file name encryption format whose names do not use the [reserved suffixes](file-name-shortening/README.md#implementation-notes)

## Contribute
* :memo: Read about the [Design Requirements](Requirements.md)
* :lock: Read the [Threat Model and Security Considerations](security-considerations.md)
* :white_check_mark: Read the [Implementation Notes](implementation-notes.md) for the checks and constraints an application must observe
* :speech_balloon: Join our [discussions](https://github.com/encryption-alliance/unified-vault-format/discussions)
* :speaking_head: Invite other tool vendors to join the effort
* :stethoscope:	Security audits and enhancements are highly welcome :wink:
