This is the specification for the `didlog` module in this repository.

The `didlog` module provides data structures for a DID Log and its entries according to the [did:webvh v1.0][did-webvh-v1-0] specification, in the Swiss profile used by the SWIYU trust infrastructure.

[did-webvh-v1-0]: https://identity.foundation/didwebvh/v1.0/

---

# Log entry format

A log entry is a JSON object:

```json
{
  "versionId":   "1-<hash>",
  "versionTime": "2024-...",
  "parameters":  { },
  "state":       { },
  "proof":       [ ]
}
```

`state` is the full DID document of this version.

---

# `DIDLogEntry`

A single entry in the DID log.

```rust
pub struct DIDLogEntry {
    version_id:            String,
    version_time:          String,
    parameters:            LogParameters,
    did_doc:               Value,
    data_integrity_proofs: Vec<Value>,
}
```

## Constructors

```rust
DIDLogEntry::new(
    version_id: String,
    version_time: String,
    parameters: LogParameters,
    did_doc: Value,
    data_integrity_proofs: Vec<Value>,
) -> Self
```

`new_genesis`, `new_rotation`, `new_pre_rotation_end` and `new_deactivation` build the unsigned entries `swiyu-cli` writes (see "Implementation in this crate").

## Parsing

```rust
impl TryFrom<&Value> for DIDLogEntry {
    type Error = DIDLogError;
}
```

The value must be a JSON object, and its `state` must be a JSON object. Anything else, including the five-element arrays of the retired did:tdw 0.3 method, is rejected with `DIDLogError::InvalidFormat`.

## Serialisation

```rust
impl From<DIDLogEntry> for Value
```

Emits the JSON object shown above.

## Getters

```rust
fn version_id(&self)             -> &str
fn version_time(&self)           -> &str
fn parameters(&self)             -> &LogParameters
fn did_doc(&self)                -> &Value
fn data_integrity_proofs(&self)  -> &[Value]
```

---

# `DIDLog`

The full DID log: a sequential list of entries stored as JSON Lines (`did.jsonl`).

```rust
pub struct DIDLog {
    entries: Vec<DIDLogEntry>,
}
```

## Constructor

```rust
DIDLog::new(entries: Vec<DIDLogEntry>) -> Self
impl FromStr for DIDLog  // parses JSONL text
```

## Getters

```rust
fn entries(&self) -> &[DIDLogEntry]
fn into_entries(self) -> Vec<DIDLogEntry>
fn did(&self) -> Option<String>        // id of the newest DID document
fn update_keys(&self) -> Vec<String>   // update keys in force, carried forward
```

---

# `LogParameters`

The `parameters` field of a log entry. All fields are optional; only those present in a given entry are serialised.

```rust
pub struct LogParameters {
    method:          Option<String>,
    scid:            Option<String>,
    update_keys:     Option<Vec<String>>,
    prerotation:     Option<bool>,
    next_key_hashes: Option<Vec<String>>,
    portable:        Option<bool>,
    deactivated:     Option<bool>,
    ttl:             Option<u64>,
    witness:         Option<Value>,
    watchers:        Option<Vec<String>>,
}
```

Getters are provided for all fields.

---

# `DIDLogError`

```rust
pub enum DIDLogError {
    InvalidFormat(String),
    MissingField(String),
    InvalidFieldType(String),
}
```

---

# Support for SCIDs

Add a module `didlog::scid`.

Provide a struct for a SCID with an `impl` block:
- No constructors
- `FromStr` implementation for parsing
- `Display` implementation
- Getters for the hash algorithm, hash length, and raw hash value

---

# Lessons Learned

Notes on details that are easy to get wrong from a casual read of the did:webvh 1.0 spec. The reference for the entry format is what DID Toolbox 2.3.0 produces and the SWIYU Sandbox accepts; `tests/fixtures/valid_webvh_log.jsonl` is such a log, and `tests/webvh_toolbox_parity.rs` rebuilds its genesis entry.

## Shape of a genesis log entry

- `versionId` — the string `"1-<entryHash>"` (see below; `<entryHash>` is *not* the SCID).
- `versionTime` — ISO-8601 UTC, **strictly in the past**. The registry rejects entries whose `versionTime` is not strictly less than its own clock; backdate by a few seconds to absorb skew.
- `parameters` — `method` (`did:webvh:1.0`), `scid`, `updateKeys`, and `portable: false` written explicitly.
- `state` — the DID document itself. In the Swiss profile it has no `@context`, carries `profile_version: "swiss-profile-anchor:1.0.0"`, and has two `JsonWebKey2020` P-256 verification methods, `#auth-key-01` (referenced from `authentication`) and `#assert-key-01` (referenced from `assertionMethod`); their JWKs carry `kid` `auth-key-01` / `assert-key-01`.
- `proof` — array of one DataIntegrityProof.

## Two distinct hashes: SCID and entryHash

The genesis entry uses **two different** base58btc-multihash-SHA256 values, both computed over the entry object **without its `proof` field** (removed entirely — *not* an empty array `[]`):

1. **SCID** — hash of the *preliminary* entry, where:
   - `versionId` is the literal placeholder `"{SCID}"` (not `"1-{SCID}"`),
   - every SCID-bearing position (`parameters.scid`, the DID `id`, verification-method `id`s, …) is `"{SCID}"`.

2. **entryHash** — hash of the same entry after substituting the actual SCID everywhere, *except* `versionId`, which becomes the **bare SCID with no `"1-"` prefix**. The spec rule: "set versionId to the previous entry's versionId; for the genesis entry, set it to the SCID."

Both hashes are computed as `base58btc(multihash(SHA-256(JCS(entry)), 0x12))`, using JCS canonicalisation (RFC 8785).

After entryHash is known, the on-disk `versionId` is `"1-" + entryHash`.

## Data Integrity Proof

- `cryptosuite: "eddsa-jcs-2022"`, signed by an authorized Ed25519 key from `updateKeys`.
- `verificationMethod` references the key as `did:key:<multikey>#<multikey>`.
- `proofPurpose: "assertionMethod"` and **no `challenge`**.
- Signed bytes are `SHA256(JCS(proofConfig)) ‖ SHA256(JCS(entry without proof))`, i.e. the **whole entry without `proof`**, with the final `versionId`. If the document had an `@context`, it would be copied into the proof config; the Swiss profile has none.
- `proofValue` is `"z" + base58btc(signature)`.

## Update entries

Without pre-rotation, `parameters` holds only what changes and is `{}` when nothing does; `scid` must not appear. `state` is the full new DID document. The entry is signed by the update keys active *before* it, so a new `updateKeys` value takes effect from the next entry. The proof is built as for genesis. `versionTime` must be strictly later than the previous entry's. `DIDDoc::new_with_key_ids` takes the key ids, so a rotation can name a new key `assert-key-02`. A deactivation entry has `parameters` `{"deactivated": true, "updateKeys": []}` and, following the DID Toolbox, a `state` reduced to `id` and `profile_version`. `tests/fixtures/valid_webvh_rotated_log.jsonl` is a log with one rotation entry, created by `swiyu-cli` and accepted by the Sandbox; no Toolbox-produced update entry has been compared yet.

## SWIYU registry interaction

- `POST /api/v1/identifier/business-entities/<partner>/identifier-entries` allocates the DID space and returns an `identifierRegistryUrl`. The trailing UUID becomes part of the DID's path component.
- `PUT /api/v1/identifier/business-entities/<partner>/identifier-entries/<uuid>` uploads the JSONL log. Content-Type: `application/jsonl+json`. Bearer auth with an access token for the identifier registry.

## Pitfalls that cost real time

- **Treating SCID and entryHash as the same value.** They aren't, even for the genesis entry. SCID has placeholder positions; entryHash has the real SCID everywhere except `versionId` (where it's the bare SCID).
- **Including an empty `[]` proof when hashing.** The `proof` field must be removed, not present-but-empty.
- **Putting `"1-{SCID}"` in the preliminary `versionId`.** It must be just `"{SCID}"`.
- **Relying on `serde_json::to_string` as a JCS substitute.** With the default `BTreeMap`-backed `serde_json::Map` and ASCII-only content the bytes usually match JCS — but only by coincidence. Always use `serde_jcs::to_vec` for hashing inputs.
- **Wrapping the document as `state.value`.** did:webvh 1.0 places the DID document directly under `state` and rejects entries that wrap it in `value`.

## Implementation in this crate

- `swiyu_core::didlog::scid::derive_scid(&Value) -> String` — preliminary-entry hasher (input contract documented on the function).
- `swiyu_core::didlog::scid::derive_entry_hash(&Value) -> String` — same algorithm, different input contract (SCID substituted; `versionId` is the previous entry's `versionId` or the bare SCID for genesis).
- Both are pinned to the DID Toolbox vector by unit tests in `scid.rs`.
- `DIDLogEntry::new_genesis`, `new_rotation`, `new_pre_rotation_end` and `new_deactivation` build the unsigned entry; `new_rotation` takes the complete new DID document (`DIDDoc::new_with_key_ids`), an optional new update key and optional `nextKeyHashes`.
- `new_genesis` takes the hashes of the next keys; without any, `nextKeyHashes` is omitted. `new_pre_rotation_end` announces a committed key, sets `nextKeyHashes` to `[]` and keeps the DID document. With pre-rotation active, a deactivation needs this entry before it.
- `entry_edits::finish_genesis_entry` and `entry_edits::finish_update_entry` turn them into the final signed entry: SCID (genesis only), entry hash, `versionId`, proof. `entry_edits::sign_entry` holds the proof rules. Callers such as `swiyu-cli` do not assemble entries or proofs themselves.
- `DIDLog::verify` (in `verify.rs`) checks a fetched log: SCID, entry hashes, `versionId` sequence, DID `id`, and every proof against the update keys in force.
- `DIDLog::verify` requires `method` in the genesis entry and rejects any value other than `did:webvh:1.0`, in every entry.
- `DIDLog::verify` rejects `portable: true` and a `witness` parameter that is not empty, in every entry, as the SWIYU DID resolver does. The Swiss profile ([Swiss Profile Anchor 1.0](https://swiyu-admin-ch.github.io/specifications/swiss-profile-anchor/)) supports neither. An empty `witness` is `{}`, `null` or `{"threshold": 0, "witnesses": []}`. `watchers` is ignored, because it does not affect whether a log is valid.
- `DIDLog::verify` enforces key pre-rotation. While the previous entry has non-empty `nextKeyHashes`, an entry must state `updateKeys` and `nextKeyHashes`, every update key must match a hash of the previous entry (`scid::derive_key_hash`: base58btc multihash of SHA-256 over the multikey string), and one of the entry's own update keys signs it. An empty `nextKeyHashes` ends pre-rotation from the next entry on.
- `DIDLog::verify` checks every `versionTime`: an ISO-8601 time in UTC (`Z` or `+00:00`), strictly later than the previous entry's, and at most 5 minutes ahead of the system clock (did:webvh leaves the tolerance to the implementation).
- `DIDLog::verify` rejects any entry after one with `deactivated: true`, even if the deactivation left `updateKeys` in force.
- `tests/webvh_test_suite.rs` checks `DIDLog::verify` and `DID` against the did:webvh test suite (`tests/fixtures/didwebvh-test-suite`). Its valid logs that use portability or witnesses must be rejected.
