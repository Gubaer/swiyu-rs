//! Async HTTP clients for the registries of [SWIYU](https://www.eid.admin.ch/), the trust
//! infrastructure of the Swiss e-ID.
//!
//! - [`IdentifierRegistryClient`] creates and lists the identifier entries of a business partner,
//!   publishes DID logs and fetches them.
//! - [`TrustRegistryClient`] fetches trust statements and trust lists. Anyone may read them.
//! - [`TrustRegistryApiClient`] takes part in the trust onboarding and publishes verification query
//!   public statements, on behalf of a business partner.
//!
//! The data types, such as [`DID`][swiyu_core::DID], and everything that needs cryptography are in
//! the crate [`swiyu_core`].
//!
//! # Fetching is not verification
//!
//! DID logs, statements and trust lists are returned as the registry sent them. Before you trust
//! the content, verify it with [`swiyu_core`], see
//! [Verify a DID log][identifier#verify-a-did-log] and
//! [Verify trust statements][trust#verify-trust-statements].
//!
//! # Examples
//!
//! Create an identifier entry and publish a DID log in it:
//!
//! ```no_run
//! # use std::error::Error;
//! #
//! use swiyu_registries::{AccessToken, IdentifierRegistryClient};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn Error>> {
//! # let (access_token, log) = (String::new(), "");
//! let client = IdentifierRegistryClient::new(
//!     "https://identifier-reg-api.trust-infra.swiyu-int.admin.ch",
//! )?;
//! // From your OAuth2 client.
//! let token = AccessToken::new(access_token);
//! let partner_id = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
//!
//! let entry = client.allocate_identifier_entry(&token, partner_id).await?;
//! // Create the DID for `entry.identifier_registry_url` with `swiyu_core`. `log` is its DID log.
//! client.publish_log(&token, partner_id, &entry.id, log).await?;
//! #
//! #     Ok(())
//! # }
//! ```
//!
//! # Access tokens
//!
//! The methods of the protected APIs take an [`AccessToken`] with each call, so that one client can
//! serve several business partners. The crate neither requests nor refreshes tokens. Methods
//! without this parameter send none.
//!
//! # Errors and retries
//!
//! Every call returns a [`RegistryError`] if it fails. The clients do not retry. To do so yourself,
//! check [`RegistryError::is_retryable`], and whether the method is idempotent:
//!
//! ```
//! use swiyu_registries::swiyu_core::DID;
//! use swiyu_registries::{IdentifierRegistryClient, RegistryError};
//!
//! // `fetch_log` is idempotent.
//! async fn fetch_log_with_retry(
//!     client: &IdentifierRegistryClient,
//!     did: &DID,
//! ) -> Result<String, RegistryError> {
//!     match client.fetch_log(did).await {
//!         Err(error) if error.is_retryable() => client.fetch_log(did).await,
//!         result => result,
//!     }
//! }
//! ```
//!
//! # HTTP client
//!
//! The constructors named `new` set up an HTTP client that only uses HTTPS, does not follow
//! redirects, and gives up after 30 seconds, or 10 seconds while connecting. With `with_http` you
//! bring your own [`reqwest::Client`], for example with a proxy or other timeouts. **None of these
//! settings apply to it**, so set them yourself:
//!
//! ```
//! # use std::error::Error;
//! #
//! use std::time::Duration;
//!
//! use swiyu_registries::TrustRegistryClient;
//! use swiyu_registries::reqwest::{Client, redirect::Policy};
//!
//! # fn main() -> Result<(), Box<dyn Error>> {
//! let http = Client::builder()
//!     .https_only(true)
//!     .redirect(Policy::none())
//!     .timeout(Duration::from_secs(5))
//!     .build()?;
//! let client = TrustRegistryClient::with_http(
//!     "https://trust-reg.trust-infra.swiyu-int.admin.ch",
//!     http,
//! )?;
//! #
//! #     Ok(())
//! # }
//! ```
//!
//! A response larger than 1 MiB is an error with either constructor.
//!
//! The crates [`reqwest`] and [`swiyu_core`] are re-exported, so that you can use the same versions
//! as this crate. The clients need a [Tokio](https://tokio.rs) runtime.

// Every public item is documented, see CLAUDE.md, "Public API of the library crates".
#![warn(missing_docs, clippy::missing_errors_doc)]

mod common;
pub mod identifier;
pub mod trust;

#[cfg(test)]
mod test_support;

pub use common::{AccessToken, RegistryError};
pub use identifier::IdentifierRegistryClient;
pub use trust::{TrustRegistryApiClient, TrustRegistryClient};

pub use reqwest;
pub use swiyu_core;

// Runs the example of the README as a test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
