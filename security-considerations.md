# Threat Model and Security Considerations

This document describes the adversaries UVF is designed to resist, the properties it does and does not provide, and the residual risks that implementers and users must account for.
It is normative for implementers only where it uses the key words defined under [Conventions](README.md#conventions); the rest is explanatory.

This document covers the properties of the overall design, independent of the configured formats. Each format specification carries its own *Security Considerations* section with format-specific details such as primitives, usage limits and leakage characteristics; these apply in addition to this document and MUST be observed for the formats in use (see [AES-256-GCM](file-content-encryption/AES-256-GCM.md#security-considerations) and [AES-SIV-512-B64URL](file-name-encryption/AES-SIV-512-B64URL.md#security-considerations)).

> [!NOTE]
> UVF encrypts each node individually and leans on the underlying file system (see [Design Requirements](Requirements.md)).
> Several of the limitations below are direct, deliberate consequences of that choice — they are the price of atomic, O(1) file-system operations and are unlikely to be "fixed" without abandoning core design goals.

## Threat Model

### Assets

UVF aims to protect the confidentiality and the integrity/authenticity of:

* **A1 — File contents and symlink targets**
* **A2 — Node names** (files, directories, symlinks).
* **A3 — Directory structure** — which node is nested where.

### Adversaries

* **T1 — Passive storage provider (honest-but-curious).** Can read every ciphertext object and every historical version retained by the sync/storage backend. Holds no vault keys.
* **T2 — Active storage provider.** In addition to T1, can write, reorder, duplicate, roll back, relocate, and delete ciphertext objects arbitrarily and at any time. Holds no vault keys. **This is the primary adversary UVF is designed against.**
* **T3 — Malicious recipient (insider).** Possesses a valid vault key and can therefore decrypt the metadata payload, derive every subkey, and produce validly-encrypted objects. Relevant to shared vaults with more than one recipient.

A network attacker with read/write access to the transport is subsumed by T1/T2; securing the transport (e.g. TLS) is the application's responsibility and out of scope.

A **former recipient**, i.e. one that was [removed](vault-metadata/README.md#removing-recipients-and-compromised-vault-keys) from the vault, typically retains write access to the storage and thus combines the capabilities of T2 with knowledge of every key and public key it had access to before its removal. It is the adversary that [Seed Pinning](implementation-notes.md#seed-pinning) is designed against (see [Forged vault metadata](#forged-vault-metadata)).

### Trust assumptions (out of scope)

* **Key material retrieval is sound.** How each recipient retrieves its vault key and unwraps the JWE Content Encryption Key (CEK) with it is application-specific and assumed correct; see [Vault Metadata](vault-metadata/README.md).
* **The cryptographic primitives are secure** (for the configured content encryption, name encryption and KDF), and the CSPRNG used for seeds, dirIds, keys, and nonces is cryptographically strong.
* **The client endpoint is trusted** — its memory, its random source, its persisted state such as [seed pins](implementation-notes.md#seed-pinning), and its correct implementation of this specification. Endpoint compromise and side channels (timing, cache) are out of scope.
* **Availability is not guaranteed.** An active provider (T2) can always withhold, corrupt, or delete data; denial of service is out of scope.

### Security goals (against a keyless adversary, T1/T2)

* **G1** Confidentiality of file/symlink contents (A1).
* **G2** Confidentiality of node names (A2).
* **G3** A directory's ciphertext path can't be linked to its position in the cleartext hierarchy (A3).
* **G4** Per-object integrity: no undetected modification or [truncation](#truncation-and-the-eof-block) of the bytes of a single object, other than by [replaying](#rollback-and-replay-no-freshness) that object's own earlier versions.
* **G5** Name–parent binding: a node name cannot be undetectably relocated to a different directory (A3).

### Non-goals (explicitly NOT provided)

* **N1** Freshness / rollback resistance for files and for the vault as a whole (see [Rollback and replay](#rollback-and-replay-no-freshness)). The one exception is `vault.uvf` for an application that has observed the current version (see [Seed Pinning](implementation-notes.md#seed-pinning)).
* **N2** Binding of a regular file's *content* to its *name or location* (see [File content is not bound to its name](#file-content-is-not-bound-to-its-name-or-location)).
* **N3** Metadata hiding — exact file sizes, node counts, per-directory fan-out, name lengths, name equality over time, and access patterns/timing are all observable (see [Metadata leakage](#metadata-leakage)).
* **N4** Availability / denial-of-service resistance.
* **N5** Forward secrecy or post-compromise security for data already written, for names added to pre-existing directories, or for content written to pre-existing files under a retained header (see [Key rotation](#key-rotation-does-not-re-key-existing-data)).
* **N6** Protection against a malicious recipient (T3) (see [Shared vaults](#shared-vaults-and-malicious-recipients)).

## Security Considerations

### File content is not bound to its name or location

Nothing binds a regular file's ciphertext to the name or directory it occupies. An active provider (T2) can therefore, using only the vault's own genuine ciphertexts:

* swap the content of two files within a directory (names unchanged),
* relocate a file's content into a different directory, or
* present a file where a directory previously stood.

All such objects still authenticate, and the application detects nothing.
This is a structural consequence of Requirement 2 (renaming/moving a node must not rewrite its content) combined with deterministic name encryption (a node's ciphertext name must be a function of its cleartext name and parent only, so that the file system can enforce name uniqueness in O(1)).
Binding content to location would break atomic moves; binding it to the name would break O(1) collision detection.
A keyless adversary is limited to **replaying the user's own existing objects**; it cannot forge new content.

### Directory relocation

A node's type is inferred from structure (a plain file; a directory containing `dir.uvf`; a directory containing `symlink.uvf`), and a directory's subtree is located from the `dirId` read out of its `dir.uvf`.
The node type is bound to the object through the header key's KDF context (see [General requirements](file-content-encryption/README.md#general-requirements)), so a regular file cannot be presented as a symlink target or as directory metadata, and vice versa.
Nothing binds the `dirId` to the name slot the node occupies, though.
An active provider (T2) can therefore relocate one directory's subtree under another name, or make two names point to the same subtree, by substituting a `dir.uvf` harvested elsewhere in the same vault.

### Rollback and replay (no freshness)

UVF carries no monotonic version counter, timestamp, or generation number inside any authenticated object.
`uvf.spec.version` versions the *specification*, not the vault contents.
An active provider (T2) that retains earlier versions can therefore, undetectably:

* roll a single file back to earlier content (same node identity → passes every check),
* roll individual ciphertext blocks of a file back to an earlier version, splicing old and new content or shortening the file to an earlier version's length, provided the file header was retained when the file was modified (ciphertext blocks are bound to their file and position, but not to a version),
* roll a symlink back to an earlier target,
* restore an earlier `vault.uvf` — reverting `latestSeed` and dropping seeds added since — thereby undoing a key rotation or a recipient removal, unless the application has observed the newer version (see [Seed Pinning](implementation-notes.md#seed-pinning)), or
* restore an earlier self-consistent snapshot of the whole vault.

This is the fork/rollback-consistency limitation inherent to per-file, sync-oriented encryption: a version counter inside per-file authenticated data is defeated by rolling back the entire snapshot.
Block-level rollback is an accepted risk: the adversary cannot read the ciphertext blocks it splices, so the result is vandalism rather than a targeted modification.

> [!IMPORTANT]
> Rollback of `vault.uvf` is the one case the format does address, because it would let an adversary steer applications towards writing new data under a seed it knows. Applications MUST pin the digests of the seeds they have observed, as specified in [Seed Pinning](implementation-notes.md#seed-pinning). Rollback of individual files or of the whole vault snapshot remains undetected.

### Forged vault metadata

A JWE provides no proof of who created it. Whoever holds a recipient's public key can author a `vault.uvf` of their choosing that this recipient decrypts successfully, containing seeds the author knows. The format limits who can do so and makes the result detectable:

* Recipient public keys are part of the encrypted payload and confidential to the vault's recipients (see [Recipient Details](vault-metadata/README.md#recipient-details)). A keyless adversary (T1/T2) therefore cannot author `vault.uvf` at all; it is limited to rolling back genuine versions.
* A former recipient knows the public keys and all seeds from before its removal. It can author a `vault.uvf` that contains the genuine old seeds, so that the vault appears intact, plus seeds of its own choosing under IDs colliding with those it reads from post-removal file headers, which is cheap for 4-byte IDs. [Seed Pinning](implementation-notes.md#seed-pinning) therefore pins the 32-byte seed digest rather than the ID: a forged file cannot contain a seed matching the digest of a seed the author does not know, so any application that has observed the genuine post-removal `vault.uvf` rejects the forgery, just as it rejects a rollback.

The residual risk is an application without pins, i.e. a first-time or long-offline user, facing a former recipient with write access to the storage. Such an application cannot distinguish a genuine `vault.uvf` from a forged or rolled-back one by inspection; it needs the expected seed digests from a source independent of the storage, see the note under [Seed Pinning](implementation-notes.md#seed-pinning).

### Truncation and the EOF block

A zero-byte EOF block is appended whenever the cleartext would otherwise end with a full block (and the empty file consists of the EOF block alone), letting an application authenticate the exact cleartext size — see the rules for encryption and decryption under [General requirements](file-content-encryption/README.md#general-requirements).
The property holds because applications are **required** to enforce it: a conforming application MUST reject a file that ends with a full block not followed by the EOF block (truncation), and MUST reject a zero-byte block in any other position.
An active provider (T2) that strips ciphertext blocks from the end of a file therefore yields a file that fails validation rather than one that silently decrypts short.

> [!NOTE]
> This detects truncation of a given file version, not [rollback](#rollback-and-replay-no-freshness) to an earlier, validly-terminated version — an active provider can still replace a file wholesale with a shorter earlier version it retained, or (if the file header was retained on modification) reattach an earlier version's EOF block at its original position.

### Metadata leakage

Against a keyless adversary (T1/T2), UVF does not hide:

* **Exact file sizes.** The construction is length-preserving — a fixed header and a format-specific overhead.
* **Per-directory node counts.** Directory paths are one-way derivations of the `dirId`, which hides *nesting*, but the number of directories and the number of entries in each are visible.
* **Name lengths**, depending on the format's encoding.
* **Name equality over time.** Name encryption is deterministic, so within one directory a recurring ciphertext name reveals that the same cleartext name recurred (e.g. delete-then-recreate, or rename-away-and-back). Cross-directory correlation is prevented by the distinct parent `dirId`.
* **Node types.** The file names `dir.uvf` and `symlink.uvf` are unencrypted, so whether a node is a regular file, a directory or a symlink is visible, as is the length of each symlink target.
* **Seed epochs.** The seed ID in every file header is unencrypted, so the seed under which each file and directory was written is visible, revealing the key rotation history and grouping objects by creation epoch.
* **Access patterns and timing.**

Determinism is required for stable lookup, O(1) file-system collision detection, version restoration and efficient directory listing including file size.

### Compromise granularity

The key hierarchy bounds what the exposure or misuse of a single key reveals:

| Exposed key | Derived from | Exposes |
|---|---|---|
| file content key | random, per file | the content of that one file |
| header key | seed, per node type | the file content keys, and thus the content, of every object of that node type written under that seed |
| name keys (`siv`, `hmac`) | seed | the names and ciphertext paths of every directory whose seed it is |
| seed | random, per rotation | everything written under it: header keys, name keys, and `rootDirId` for the initial seed |
| CEK or any recipient's vault key | `vault.uvf` | every seed, i.e. the entire vault |

Keys are derived top-down only. No derived key reveals the seed it came from, and no seed reveals another, so exposure never propagates upwards or sideways in this hierarchy.

The same bound applies to cryptographic misuse within a format, such as a nonce collision under a file content key: AEAD nonce reuse breaks the mode for the affected messages, not the cipher, so it reveals or allows forging the colliding blocks of that file but neither the file content key nor anything above it (see the format's security considerations, e.g. [AES-256-GCM](file-content-encryption/AES-256-GCM.md#security-considerations)).

### Key rotation does not re-key existing data

Rotation appends a seed and advances `latestSeed`.
Directory seeds are immutable and existing objects are not re-encrypted, so rotation affects only newly created directories and newly created files.
Names of nodes added to a pre-existing directory stay under that directory's seed, and content written to a pre-existing file whose header is retained stays under the header's seed; whether to rewrite such a file under a new header is an application decision.
Every seed ever used remains in the append-only `seeds` map and stays decryptable from the current `vault.uvf`.
Rotation therefore provides **no forward secrecy and no remediation for a leaked seed** — the old seed still decrypts all data written under it.

> [!IMPORTANT]
> Recovering confidentiality after a seed compromise requires re-encrypting affected data under a fresh seed; rotation alone does not achieve this.
> A compromised vault key additionally exposes the CEK of the `vault.uvf` it unlocks. Every write of `vault.uvf` uses a fresh CEK (see [Writing](implementation-notes.md#writing)), so this exposure ends with the next write that no longer wraps the CEK for the compromised vault key, but the seeds contained in the exposed payload remain known (see [Removing Recipients and Compromised Vault Keys](vault-metadata/README.md#removing-recipients-and-compromised-vault-keys)).

### Shared vaults and malicious recipients

In a multi-recipient vault the CEK is shared: every recipient can derive every seed and thus decrypt the entire vault, and — holding valid keys — can also produce valid new ciphertext (T3).
Sharing a vault is full mutual trust with respect to the vault's contents.
It is not trust in the other recipient's machine: a recipient can craft names or symlink targets that would escape the vault's root directory on another recipient's endpoint, which is why decrypted names and targets are validated (see [Decrypted Names](implementation-notes.md#decrypted-names) and [Symlink Targets](implementation-notes.md#symlink-targets)).

Removing a recipient requires a new seed (see [Removing Recipients and Compromised Vault Keys](vault-metadata/README.md#removing-recipients-and-compromised-vault-keys)), since the former recipient retains knowledge of all previous seeds. A former recipient typically also retains write access to the storage and can therefore act as T2 with knowledge of all previous keys; the removal is only effective against such an adversary if the remaining applications enforce [Seed Pinning](implementation-notes.md#seed-pinning) (see [Forged vault metadata](#forged-vault-metadata)).
Per the section above, this does not retroactively protect data that the former recipient could already read, and the former recipient can continue to decrypt names of nodes added to pre-existing directories as well as content written to pre-existing files under a retained header.

### Cryptographic agility and quantum resistance

All currently defined content encryption formats, name encryption formats and KDFs retain roughly 128-bit security against a quantum adversary (Grover); see the security considerations of each. The exposure is the JWE key-management layer:

* The metadata payload holds **all seeds** — immutable and append-only — so it is the vault's long-lived master secret. Any recipient `alg` that is broken later exposes the vault's entire history retroactively (harvest-now-decrypt-later).

> [!WARNING]
> Recipient key-wrapping algorithms based on RSA or (EC)DH are broken by a quantum adversary (Shor) and subject to harvest-now-decrypt-later against the all-seeds payload.
> Applications with long-lived confidentiality requirements SHOULD prefer post-quantum or hybrid key wrapping. Known-broken algorithms (e.g. RSA1_5) MUST NOT be used.
