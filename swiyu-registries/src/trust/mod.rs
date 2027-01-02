//! The Trust Registry, which publishes the trust statements of the Trust Protocol 2.0.
//!
//! The registry has two hosts, with a client each:
//!
//! - [`TrustRegistryClient`] reads the published statements and trust lists. It needs no access
//!   token.
//! - [`TrustRegistryApiClient`] uses the protected API of a business partner: it submits the proofs
//!   of possession for the trust onboarding, and verification query public statements (vqPS) for
//!   publication.
//!
//! # Verify trust statements
//!
//! [`fetch_statements`][TrustRegistryClient::fetch_statements] returns the statements as signed
//! JWTs. Nothing about them is checked, not even that they are about the requested DID. To verify
//! one, you need the verified DID log of an issuer you trust and, if the statement refers to one,
//! its status list. This crate does not fetch status lists:
//!
//! ```
//! # use std::error::Error;
//! #
//! use swiyu_registries::TrustRegistryClient;
//! use swiyu_registries::swiyu_core::{
//!     DID, TrustStatement, VerifiedDIDLog, VerifiedStatusList, VerifiedTrustStatement,
//! };
//! use swiyu_registries::trust::{StatementFilter, SubjectStatementType};
//!
//! # async fn fetch(_url: &str) -> Result<String, Box<dyn Error>> {
//! #     Err("no network".into())
//! # }
//! // `issuer` is the log of the trust statement issuer, whose DID comes from your configuration.
//! // `now` is the current time in Unix seconds.
//! async fn identity_statements(
//!     client: &TrustRegistryClient,
//!     subject: &DID,
//!     issuer: &VerifiedDIDLog,
//!     now: u64,
//! ) -> Result<Vec<VerifiedTrustStatement>, Box<dyn Error>> {
//!     let jwts = client
//!         .fetch_statements(
//!             SubjectStatementType::Identity,
//!             subject,
//!             StatementFilter::ActiveOnly,
//!         )
//!         .await?;
//!     let mut verified = Vec::new();
//!     for jwt in jwts {
//!         let statement: TrustStatement = jwt.parse()?;
//!         let TrustStatement::Identity(identity) = &statement else {
//!             return Err("not an identity trust statement".into());
//!         };
//!         if identity.subject() != subject {
//!             return Err("the statement is about another DID".into());
//!         }
//!         let status_list = match statement.status() {
//!             Some(pointer) => {
//!                 let url = pointer.uri();
//!                 // `fetch` stands for your HTTP client.
//!                 let jwt = fetch(url).await?;
//!                 Some(VerifiedStatusList::from_jwt(&jwt, url, issuer, now)?)
//!             }
//!             None => None,
//!         };
//!         verified.push(statement.verify(issuer, status_list.as_ref(), now)?);
//!     }
//!     Ok(verified)
//! }
//! ```
//!
//! # Publish a verification query public statement
//!
//! The registry signs and publishes the statement after it accepted the submission. So submit it
//! once, then ask for its status until it is no longer pending:
//!
//! ```
//! # use std::error::Error;
//! #
//! use std::time::Duration;
//!
//! use swiyu_registries::trust::VqpsSubmissionRequest;
//! use swiyu_registries::{AccessToken, TrustRegistryApiClient};
//!
//! async fn publish(
//!     client: &TrustRegistryApiClient,
//!     token: &AccessToken,
//!     request: &VqpsSubmissionRequest,
//! ) -> Result<String, Box<dyn Error>> {
//!     let mut submission = client.submit_vqps(token, request).await?;
//!     // A real program gives up after some time.
//!     while submission.is_pending() {
//!         tokio::time::sleep(Duration::from_secs(2)).await;
//!         submission = client.fetch_vqps_submission(token, &submission.id).await?;
//!     }
//!     match submission.publication_result {
//!         Some(result) => Ok(result.jwt),
//!         None => Err(format!("not published: {}", submission.status).into()),
//!     }
//! }
//! ```
//!
//! # Trust onboarding
//!
//! Prove that the business partner controls the DIDs selected in the SWIYU Service Portal:
//!
//! ```
//! use swiyu_registries::{AccessToken, RegistryError, TrustRegistryApiClient};
//!
//! # fn create_proof(_did: &str, _nonce: &str) -> String {
//! #     String::new()
//! # }
//! async fn submit_proofs(
//!     client: &TrustRegistryApiClient,
//!     token: &AccessToken,
//! ) -> Result<(), RegistryError> {
//!     let mut proofs = Vec::new();
//!     for challenge in client.fetch_onboarding_challenges(token).await? {
//!         // `create_proof` stands for your code that signs a JWT with the key of the DID.
//!         proofs.push(create_proof(&challenge.did, &challenge.nonce));
//!     }
//!     let submission = client.submit_proofs_of_possession(token, &proofs).await?;
//!     for challenge in &submission.proof_of_possessions {
//!         println!("{}: {}", challenge.did, challenge.status);
//!     }
//!     Ok(())
//! }
//! ```

mod fetch;
mod onboarding;
mod vqps_submission;

pub use fetch::{StatementFilter, SubjectStatementType};
pub use onboarding::{ProofOfPossessionChallenge, TrustOnboardingSubmission};
pub use vqps_submission::{VqpsPublicationResult, VqpsSubmission, VqpsSubmissionRequest};

use crate::common::{RegistryError, default_http_client, parse_base_url, parse_https_base_url};

/// A client for the public part of the Trust Registry: the published statements and trust lists.
///
/// For onboarding and submissions, use [`TrustRegistryApiClient`].
///
/// See the [module][self#verify-trust-statements] for an example.
#[derive(Debug, Clone)]
pub struct TrustRegistryClient {
    base_url: String,
    http: reqwest::Client,
}

impl TrustRegistryClient {
    /// Creates a client with the HTTP settings described in the
    /// [crate documentation][crate#http-client].
    ///
    /// `base_url` is the URL of the public registry, such as
    /// `https://trust-reg.trust-infra.swiyu-int.admin.ch`.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidBaseUrl`] if `base_url` is not an HTTPS URL, or contains
    ///   credentials, a query or a fragment.
    /// - [`RegistryError::Transport`] if the HTTP client cannot be set up.
    pub fn new(base_url: &str) -> Result<Self, RegistryError> {
        let base_url = parse_https_base_url(base_url)?;
        let http = default_http_client(concat!(
            "swiyu-trust-registry-client/",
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

    /// The URL of the public registry, without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

/// A client for the protected API of the Trust Registry, for business partners.
///
/// To read published statements, use [`TrustRegistryClient`].
///
/// See the [module][self#publish-a-verification-query-public-statement] for an example.
#[derive(Debug, Clone)]
pub struct TrustRegistryApiClient {
    base_url: String,
    http: reqwest::Client,
}

impl TrustRegistryApiClient {
    /// Creates a client with the HTTP settings described in the
    /// [crate documentation][crate#http-client].
    ///
    /// `base_url` is the URL of the protected API, such as
    /// `https://trust-reg-api.trust-infra.swiyu-int.admin.ch`.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidBaseUrl`] if `base_url` is not an HTTPS URL, or contains
    ///   credentials, a query or a fragment.
    /// - [`RegistryError::Transport`] if the HTTP client cannot be set up.
    pub fn new(base_url: &str) -> Result<Self, RegistryError> {
        let base_url = parse_https_base_url(base_url)?;
        let http = default_http_client(concat!(
            "swiyu-trust-registry-client/",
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
