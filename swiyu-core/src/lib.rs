//! Building blocks for [SWIYU](https://www.eid.admin.ch/), the trust infrastructure of the Swiss
//! e-ID: `did:webvh` DIDs and their logs, DID documents, trust statements and status lists.
//!
//! # Modules
//!
//! - [`did`]: the identifiers, [`DID`].
//! - [`didlog`]: the log that holds the history of a DID, [`DIDLog`], and how to verify and extend
//!   it.
//! - [`diddoc`]: DID documents, [`DIDDoc`], and the public keys in them.
//! - [`truststatement`]: the signed statements of the Trust Protocol 2.0, such as
//!   [`TrustStatement`].
//! - [`statuslist`]: status lists, [`StatusList`], which tell whether a credential or statement has
//!   been revoked.
//! - [`jws`]: signing and verifying JSON Web Signatures.
//! - [`key_id`] and [`key_role`]: how keys are named, and what they are for.
//!
//! # What the caller has to do
//!
//! The crate does no I/O: the caller fetches logs, statements and status lists, stores keys and
//! publishes results.
//!
//! **Parsing is not verification.** Parsing a log, a statement or a status list checks its form
//! only. Before you trust the content, verify it as shown below.
//!
//! # Supported DIDs
//!
//! The only supported DID method is [`did:webvh` 1.0](https://identity.foundation/didwebvh/v1.0/)
//! in the Swiss profile, which excludes portable DIDs and witnesses.
//!
//! # Examples
//!
//! Verify the log of a DID and read its current DID document:
//!
//! ```
//! # use std::error::Error;
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! # let text = include_str!(concat!(
//! #     env!("CARGO_MANIFEST_DIR"),
//! #     "/tests/fixtures/valid_webvh_log.jsonl"
//! # ));
//! use swiyu_core::{DID, DIDLog};
//!
//! // `text` is the content of the `did.jsonl` file served at `did.log_url()`.
//! # let did = "did:webvh:QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9:\
//! #     identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:\
//! #     2b8e9049-1505-49a7-bcc1-a2bc73a987b8";
//! let did: DID = did.parse()?;
//! let log: DIDLog = text.parse()?;
//! log.verify(&did)?;
//!
//! if log.is_deactivated() {
//!     return Err("the keys of this DID must no longer be trusted".into());
//! }
//! let document = log.did_doc()?.ok_or("the log is empty")?;
//! assert_eq!(document.id(), did.to_string());
//! #
//! #     Ok(())
//! # }
//! ```
//!
//! Verify the signature of a trust statement with the key in the DID document of its issuer:
//!
//! ```
//! # use std::error::Error;
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! # let jwt = include_str!(concat!(
//! #     env!("CARGO_MANIFEST_DIR"),
//! #     "/tests/fixtures/identity_trust_statement.jwt"
//! # ));
//! # let issuer_log = include_str!(concat!(
//! #     env!("CARGO_MANIFEST_DIR"),
//! #     "/tests/fixtures/trust_statement_issuer_did.jsonl"
//! # ));
//! use swiyu_core::diddoc::VerificationRelationship;
//! use swiyu_core::jws::VerifyingKey;
//! use swiyu_core::{DIDLog, TrustStatement};
//!
//! let statement: TrustStatement = jwt.parse()?;
//! let envelope = statement.envelope();
//!
//! // The caller decides which issuers to trust, and fetches the log of `envelope.issuer()`.
//! let issuer_log: DIDLog = issuer_log.parse()?;
//! issuer_log.verify(envelope.issuer())?;
//! let document = issuer_log.did_doc()?.ok_or("the log is empty")?;
//! let method = document
//!     .method_for(
//!         VerificationRelationship::AssertionMethod,
//!         &envelope.kid.to_string(),
//!     )
//!     .ok_or("the issuer does not list the key")?;
//!
//! let key = VerifyingKey::try_from(method)?;
//! key.verify(envelope.signing_input.as_bytes(), &envelope.signature)?;
//! #
//! #     Ok(())
//! # }
//! ```
//!
//! A complete check also covers the validity period and the revocation status, see
//! [`truststatement`].
//!
//! # Cryptographic keys
//!
//! Keys are the types of the crates [`p256`] and [`ed25519_dalek`]. Both are re-exported, so that
//! you can use the same versions as this crate.

// Every public item is documented, see CLAUDE.md, "Public API of swiyu-core".
#![warn(missing_docs, clippy::missing_errors_doc)]

pub mod did;
pub mod diddoc;
pub mod didlog;
pub mod jws;
pub mod key_id;
pub mod key_role;
mod multibase;
mod proof;
pub mod statuslist;
pub mod truststatement;

pub use did::DID;
pub use diddoc::DIDDoc;
pub use didlog::DIDLog;
pub use key_role::KeyRole;
pub use statuslist::StatusList;
pub use truststatement::TrustStatement;

pub use ed25519_dalek;
pub use p256;
