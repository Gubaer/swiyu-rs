//! SWIYU trust statements (Trust Protocol 2.0).
//!
//! [`IdentityTrustStatement`] decodes the identity trust statement the SWIYU
//! trust statement issuer publishes to vouch for the real-world entity behind
//! a DID: its name, its state-actor flag and its registry identifiers, plus
//! the JWS parts needed to verify the statement's signature.
//!
//! Pure: no I/O, no async, no signature verification. Fetching from the trust
//! registry and verifying signatures live in the consuming application.

mod identity;

pub use identity::{
    IDENTITY_TRUST_STATEMENT_TYP, IdentityTrustStatement, IdentityTrustStatementError, RegistryId,
};
