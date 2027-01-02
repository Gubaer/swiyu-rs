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
//! only. Before you trust the content, verify it: with [`DIDLog::verify`],
//! [`VerifiedStatusList::from_jwt`], [`TrustStatement::verify`] or
//! [`TrustList::verify`][truststatement::TrustList::verify]. Each returns a type of its own, such
//! as [`VerifiedTrustStatement`], so that the compiler tells verified from unverified content.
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
//! let log = text.parse::<DIDLog>()?.verify(&did)?;
//! // An error if the DID is deactivated, because its keys must no longer be trusted.
//! let document = log.did_doc()?;
//! assert_eq!(document.id(), did.to_string());
//! #
//! #     Ok(())
//! # }
//! ```
//!
//! More examples:
//!
//! - [Create a DID and replace its keys][didlog#examples]
//! - [Verify a trust statement][truststatement#trusting-a-statement]
//! - [Look up the status of a credential][statuslist#examples]
//!
//! # Cryptographic keys
//!
//! Keys are the types of the crates [`p256`] and [`ed25519_dalek`]. Both are re-exported, so that
//! you can use the same versions as this crate.

// Every public item is documented, see CLAUDE.md, "Public API of the library crates".
#![warn(missing_docs, clippy::missing_errors_doc)]

mod base64url;
pub mod did;
pub mod diddoc;
pub mod didlog;
pub mod jws;
pub mod key_id;
pub mod key_role;
mod multibase;
mod proof;
pub mod statuslist;
#[cfg(test)]
mod test_support;
pub mod truststatement;

pub use did::DID;
pub use diddoc::DIDDoc;
pub use didlog::{DIDLog, VerifiedDIDLog};
pub use key_role::KeyRole;
pub use statuslist::{StatusList, VerifiedStatusList};
pub use truststatement::{TrustStatement, VerifiedTrustStatement};

pub use ed25519_dalek;
pub use p256;

// Runs the example of the README as a test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
