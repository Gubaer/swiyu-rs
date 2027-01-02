# Changelog

All notable changes to `swiyu-core` are listed here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.1] - 2027-01-02

### Added

- `CompactJwsError::UnsupportedCriticalExtension`.
- `MultibaseError::TooLong`.
- `PublicKeyMultibase` implements `From<&ed25519_dalek::VerifyingKey>`.

### Changed

- Parsing a `CompactJws`, a trust statement, a trust list or a status list rejects a header with `crit`, as RFC 7515 demands for extensions that are not supported.
- Parsing a `PublicKeyMultibase` rejects a text of more than 11189 characters. A key of up to 8192 bytes never needs more.
- A `publicKeyMultibase` that is not a string is a `DIDDocError::InvalidFieldType` instead of a `DIDDocError::MissingField`.

### Fixed

- `DIDLog::verify` returns an error instead of panicking for a number that has no canonical JSON form. Such numbers can only occur if the feature `arbitrary_precision` of `serde_json` is enabled.

### Security

- `DIDLog::verify` rejects a key or signature in a proof that is longer than an Ed25519 key or signature can be, before decoding it. Decoding takes quadratic time, so a DID log of 1 MiB could keep a CPU core busy for minutes. Anyone who can supply a log, or change one on the way to the verifier, could do this without a key; it was not possible to make a forged log pass. Version 0.9.0 is affected, and at least 0.3.1 has the same code; the versions in between were not checked. The limit for `PublicKeyMultibase` above closes the same gap for keys in DID documents.

## [0.9.0] - 2027-01-02

### Added

- `VerifiedTrustStatement` and `VerifiedTrustList`, the results of `TrustStatement::verify` and `TrustList::verify`. Their methods `statement` and `list` give read access to the content. `VerifiedTrustStatement` is also available at the crate root.
- `VerifiedStatusList` is also available at the crate root.

### Changed

- **Breaking:** `TrustStatement::verify` and `TrustList::verify` consume the statement or list and return a `VerifiedTrustStatement` or `VerifiedTrustList` instead of `()`. The checks and errors are the same.
- **Breaking:** the fields of `StatementEnvelope`, `IdentityTrustStatement`, `VerificationQueryPublicStatement`, `ProtectedVerificationAuthorization`, `ProtectedIssuanceAuthorization`, `NonComplianceTrustList` and `ProtectedIssuanceTrustList` are private, so that a statement cannot be changed between parsing and verifying it. Read them with the methods of the same name; `sub` is now `subject`.
- **Breaking:** `check_content` of `VerificationQueryPublicStatement`, `ProtectedVerificationAuthorization` and `ProtectedIssuanceAuthorization` is now `check_content_rules`. It checks the rules for the content only, not the signature, the issuer, the validity period or the revocation status.

## [0.8.0] - 2027-01-01

The changes are relative to 0.7.0. Both versions are only available from the Git repository.

### Added

- `VerifiedDIDLog`, the result of `DIDLog::verify`. Its method `did_doc` returns the current DID document, or an error for a deactivated DID.
- `VerifiedDIDLog::create`, `rotate_keys` and `deactivate` create and update DID logs, with `Genesis`, `KeyRotation` and `DIDLogUpdateError`. They reject a new key that would serve both for authentication and as assertion key.
- `VerifiedStatusList` verifies a status list JWT and looks up a status in it.
- `TrustStatement::verify` and `TrustList::verify` check the signature, the validity period, the status and, for trust statements, the rules for the content. `StatementEnvelope::verify_signature` and `ValidityPeriod::check` do single checks.
- The error types `DocumentError`, `IssuerSignatureError`, `StatusListJwtError`, `StatementVerifyError` and `ValidityError`.
- `DIDError::InvalidScid`.
- `diddoc::DocumentKey`.
- `jws::Base64UrlError`.
- At the crate root: `DID`, `DIDDoc`, `DIDLog`, `VerifiedDIDLog`, `StatusList`, `TrustStatement` and the crates `p256` and `ed25519_dalek`.
- `Display` for `DIDLogEntry`, `Clone` for `DIDLog`, `From<&p256::ecdsa::VerifyingKey>` for `EcKey`, `Debug` for `SigningKey` (without the key), and `Eq` for all public types that only had `PartialEq`.
- Documentation with examples for the whole public API.

### Changed

- **Breaking:** `DIDLog::verify` consumes the log and returns a `VerifiedDIDLog`. `did_doc`, `is_deactivated`, `update_keys` and `next_key_hashes` moved there from `DIDLog`. `update_keys` returns `&[String]`.
- **Breaking:** a DID with a malformed SCID is rejected, including the placeholder `{SCID}` and an empty SCID. `DID::with_scid` returns a `Result`.
- **Breaking:** `DIDLogEntry::did_doc` is now `state`.
- **Breaking:** `DIDDoc::new_with_key_ids` takes two `DocumentKey`s.
- **Breaking:** renamed `PublicKeyJWK`, `ECKey`, `OKPKey`, `RSAKey`, `ECKeyError` and `DIDError::MissingSCID` to `PublicKeyJwk`, `EcKey`, `OkpKey`, `RsaKey`, `EcKeyError` and `DIDError::MissingScid`.
- **Breaking:** P-256 public keys are passed as `p256::ecdsa::VerifyingKey`, which is always a valid key.
- **Breaking:** `EcKeyError`, `JwsVerifyError` and `CompactJwsError` contain a `Base64UrlError` instead of the error of the crate `base64`.
- **Breaking:** the modules `didlog::scid` and `didlog::verify` are private. `derive_key_hash`, `DIDLogVerifyError` and `ProofError` are in `didlog`.
- **Breaking:** `StatusListPointer::new` takes the type as `Option<String>`.
- **Breaking:** `truststatement::check_verification_query_content` is now `VerificationQueryPublicStatement::check_draft`.
- **Breaking:** the public error enums and the structs that only the crate creates are `#[non_exhaustive]`.
- **Breaking:** the modules `proof` and `multibase` are private. Their error types are `didlog::ProofError` and `diddoc::MultibaseError`.

### Removed

- **Breaking:** the modules `didjwk`, `oid4vci` and `sd_jwt`.
- **Breaking:** the module `didlog::entry_edits` and the constructors of `DIDLogEntry`. Use `VerifiedDIDLog::create`, `rotate_keys` and `deactivate`.
- **Breaking:** `didlog::scid::derive_scid` and `didlog::scid::derive_entry_hash`, `jws::decode_header`, `LogParameters::new` and `LogParameters::prerotation`.
- **Breaking:** `DIDLog::new`, `DIDLog::into_entries` and `DIDDoc::new_genesis`.
- **Breaking:** `StatusListJwtHeader` and `StatusListJwtPayload`. Use `VerifiedStatusList::from_jwt` to verify a status list JWT.
- **Breaking:** `P256PublicKey` and `EcKey::from_p256_coordinates`. Use `p256::ecdsa::VerifyingKey` and `EcKey::from`.
- **Breaking:** the aliases `DIDResult`, `DIDDocResult` and `DIDLogResult`.
- **Breaking:** `ed25519_verifying_key_to_multikey`. Use `PublicKeyMultibase::from_ed25519_bytes`.

[0.9.1]: https://github.com/Gubaer/swiyu-rs/tree/swiyu-core-v0.9.1/swiyu-core
[0.9.0]: https://github.com/Gubaer/swiyu-rs/tree/swiyu-core-v0.9.0/swiyu-core
[0.8.0]: https://github.com/Gubaer/swiyu-rs/tree/swiyu-core-v0.8.0/swiyu-core
