//! The Identifier Registry, which hosts the DID logs of `did:webvh` DIDs.
//!
//! Each DID of a business partner has its own identifier entry. The registry creates one entry when
//! the business partner registers; [`allocate_identifier_entry`][allocate] creates more. Publishing
//! a DID log puts a DID into the entry.
//!
//! The registry has two hosts: the protected API, which is the base URL of the client, and the
//! public one that serves the DID logs. The DID itself says where its log is.
//!
//! [allocate]: IdentifierRegistryClient::allocate_identifier_entry
//!
//! # Examples
//!
//! Find an entry that has no DID yet:
//!
//! ```
//! use swiyu_registries::identifier::IdentifierEntry;
//! use swiyu_registries::{AccessToken, IdentifierRegistryClient, RegistryError};
//!
//! async fn oldest_free_entry(
//!     client: &IdentifierRegistryClient,
//!     token: &AccessToken,
//!     partner_id: &str,
//! ) -> Result<Option<IdentifierEntry>, RegistryError> {
//!     let mut entries = client.list_identifier_entries(token, partner_id).await?;
//!     entries.retain(IdentifierEntry::is_not_initialized);
//!     entries.sort_by(IdentifierEntry::cmp_by_creation);
//!     Ok(entries.into_iter().next())
//! }
//! ```
//!
//! # Verify a DID log
//!
//! [`fetch_log`][IdentifierRegistryClient::fetch_log] returns the log as the server sent it.
//! [`DIDLog::verify`][swiyu_core::DIDLog::verify] checks that it belongs to the DID and that
//! nobody changed it:
//!
//! ```
//! # use std::error::Error;
//! #
//! use swiyu_registries::IdentifierRegistryClient;
//! use swiyu_registries::swiyu_core::{DID, DIDLog, VerifiedDIDLog};
//!
//! async fn resolve(
//!     client: &IdentifierRegistryClient,
//!     did: &DID,
//! ) -> Result<VerifiedDIDLog, Box<dyn Error>> {
//!     let log: DIDLog = client.fetch_log(did).await?.parse()?;
//!     Ok(log.verify(did)?)
//! }
//! ```

mod allocate;
mod fetch;
mod list;
mod publish;

pub use allocate::Allocation;
pub use list::IdentifierEntry;

use crate::common::{RegistryError, default_http_client, parse_base_url, parse_https_base_url};

/// A client for the Identifier Registry.
///
/// See the [module][self] for an example.
#[derive(Debug, Clone)]
pub struct IdentifierRegistryClient {
    base_url: String,
    http: reqwest::Client,
}

impl IdentifierRegistryClient {
    /// Creates a client with the HTTP settings described in the
    /// [crate documentation][crate#http-client].
    ///
    /// `base_url` is the URL of the protected API, such as
    /// `https://identifier-reg-api.trust-infra.swiyu-int.admin.ch`.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidBaseUrl`] if `base_url` is not an HTTPS URL, or contains
    ///   credentials, a query or a fragment.
    /// - [`RegistryError::Transport`] if the HTTP client cannot be set up.
    pub fn new(base_url: &str) -> Result<Self, RegistryError> {
        let base_url = parse_https_base_url(base_url)?;
        let http = default_http_client(concat!(
            "swiyu-identifier-registry-client/",
            env!("CARGO_PKG_VERSION")
        ))?;
        Ok(Self { base_url, http })
    }

    /// Creates a client that uses your own HTTP client, with its timeouts and its rules for HTTPS
    /// and redirects.
    ///
    /// Plain HTTP is accepted, for tests with a local server.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidBaseUrl`] if `base_url` is not an HTTP or HTTPS URL, or
    /// contains credentials, a query or a fragment.
    pub fn with_http(base_url: &str, http: reqwest::Client) -> Result<Self, RegistryError> {
        let base_url = parse_base_url(base_url)?;
        Ok(Self { base_url, http })
    }

    /// The URL of the protected API, without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}
