mod checks;
pub mod lists;
pub mod lookup;
pub mod onboard;
#[cfg(test)]
mod test_support;
mod trust_list;
pub mod verify;
pub mod vqps;

use std::cmp::Reverse;
use std::io;
use std::path::PathBuf;

use clap::ValueEnum;
use swiyu_core::did::DID;
use swiyu_core::diddoc::DIDDocError;
use swiyu_core::jws::CompactJwsError;
use swiyu_core::key_id::KeyIdError;
use swiyu_core::statuslist::StatusListError;
use swiyu_core::truststatement::{TrustStatement, TrustStatementError};
use swiyu_registries::common::RegistryError;
use swiyu_registries::trust::SubjectStatementType;

use crate::cmd::didlog::LogError;
use crate::cmd::http::FetchError;
use crate::keystore::KeyStoreError;
use checks::IssuerKeyError;

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("--trust-registry-url or SWIYU_TRUST_REGISTRY_URL is required")]
    TrustRegistryUrlMissing,
    #[error("--trust-issuer or SWIYU_TRUST_ISSUER_DID is required")]
    TrustIssuerMissing,
    #[error(
        "--transparency-issuer or SWIYU_TRANSPARENCY_ISSUER_DID is required to verify verification \
         query public statements"
    )]
    TransparencyIssuerMissing,
    #[error("provide one of --did, --jwt or --jwt-file")]
    NothingToVerify,
    #[error("cannot read '{}': {source}", path.display())]
    ReadJwt {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot verify the JWT: {0}")]
    Jwt(#[source] TrustStatementError),
    #[error("{} #{n} is malformed: {source}", statement_type.title())]
    Statement {
        statement_type: StatementType,
        n: usize,
        #[source]
        source: TrustStatementError,
    },
    #[error("a trust list is not about a DID; remove --did")]
    ListHasNoSubject,
    #[error("the {title} is malformed: {source}")]
    List {
        title: &'static str,
        #[source]
        source: TrustStatementError,
    },
    // Without the list, nobody can tell whether the entity is trusted.
    #[error("the non-compliance trust list cannot be used: {0}")]
    NonComplianceListInvalid(String),
    #[error("cannot load the DID log of '{did}': {source}")]
    SubjectResolution {
        did: Box<DID>,
        #[source]
        source: Box<LogError>,
    },
    #[error("cannot resolve the DID log of issuer '{issuer}': {source}")]
    IssuerResolution {
        issuer: Box<DID>,
        #[source]
        source: Box<LogError>,
    },
    #[error("the DID log of issuer '{0}' is empty")]
    IssuerLogEmpty(Box<DID>),
    #[error("the DID of issuer '{0}' is deactivated; its keys are no longer valid")]
    IssuerDeactivated(Box<DID>),
    #[error("status list at '{url}' is malformed: {reason}")]
    StatusListMalformed { url: String, reason: String },
    #[error("status list at '{url}' is malformed: {source}")]
    StatusListJws {
        url: String,
        #[source]
        source: CompactJwsError,
    },
    #[error("status list at '{url}' is malformed: kid '{kid}' is invalid: {source}")]
    StatusListKid {
        url: String,
        kid: String,
        #[source]
        source: KeyIdError,
    },
    #[error("status list at '{url}': issuer key resolution: {source}")]
    StatusListIssuerKey {
        url: String,
        #[source]
        source: IssuerKeyError,
    },
    #[error("status list at '{url}' cannot be used: {reason}")]
    StatusListNotUsable { url: String, reason: String },
    #[error("status list signature verification failed")]
    StatusListSignatureInvalid,
    #[error(transparent)]
    StatusList(#[from] StatusListError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    DidDoc(#[from] DIDDocError),
}

// The statement types `trust lookup` and `trust verify` cover, in the order they are shown. As a
// CLI argument, a type has the name that `trust lookup --raw` uses, too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StatementType {
    /// Identity trust statements.
    Identity,
    /// Verification query public statements (vqPS).
    VerificationQuery,
    /// Protected verification authorization trust statements (pvaTS).
    VerificationAuthorization,
    /// Protected issuance authorization trust statements (piaTS).
    IssuanceAuthorization,
}

impl StatementType {
    fn name(self) -> String {
        self.to_possible_value()
            .expect("no variant is skipped")
            .get_name()
            .to_string()
    }

    fn title(self) -> &'static str {
        match self {
            Self::Identity => "identity trust statement",
            Self::VerificationQuery => "verification query public statement",
            Self::VerificationAuthorization => {
                "protected verification authorization trust statement"
            }
            Self::IssuanceAuthorization => "protected issuance authorization trust statement",
        }
    }

    fn section_title(self) -> &'static str {
        match self {
            Self::Identity => "Identity trust statements",
            Self::VerificationQuery => "Verification query public statements",
            Self::VerificationAuthorization => "Protected verification authorizations",
            Self::IssuanceAuthorization => "Protected issuance authorizations",
        }
    }
}

impl From<StatementType> for SubjectStatementType {
    fn from(statement_type: StatementType) -> Self {
        match statement_type {
            StatementType::Identity => Self::Identity,
            StatementType::VerificationQuery => Self::VerificationQuery,
            StatementType::VerificationAuthorization => Self::VerificationAuthorization,
            StatementType::IssuanceAuthorization => Self::IssuanceAuthorization,
        }
    }
}

impl From<&TrustStatement> for StatementType {
    fn from(statement: &TrustStatement) -> Self {
        match statement {
            TrustStatement::Identity(_) => Self::Identity,
            TrustStatement::VerificationQuery(_) => Self::VerificationQuery,
            TrustStatement::VerificationAuthorization(_) => Self::VerificationAuthorization,
            TrustStatement::IssuanceAuthorization(_) => Self::IssuanceAuthorization,
        }
    }
}

// The doc comments are the help texts of the CLI argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TrustListKind {
    /// The protected credential types (alias: pi).
    #[value(alias = "pi")]
    ProtectedIssuance,
    /// The non-compliant actors (aliases: nc, non-compliant).
    #[value(aliases = ["nc", "non-compliant"])]
    NonCompliance,
}

impl TrustListKind {
    fn title(self) -> &'static str {
        match self {
            Self::ProtectedIssuance => "protected issuance trust list",
            Self::NonCompliance => "non-compliance trust list",
        }
    }
}

// `index` is the position in the registry's list, for the error message.
fn parse_statement(
    statement_type: StatementType,
    index: usize,
    jwt: &str,
) -> Result<TrustStatement, TrustError> {
    // Parsed as the requested type, not by `typ`, so that the registry cannot pass off one type as
    // another.
    let parsed = match statement_type {
        StatementType::Identity => jwt.parse().map(TrustStatement::Identity),
        StatementType::VerificationQuery => jwt.parse().map(TrustStatement::VerificationQuery),
        StatementType::VerificationAuthorization => {
            jwt.parse().map(TrustStatement::VerificationAuthorization)
        }
        StatementType::IssuanceAuthorization => {
            jwt.parse().map(TrustStatement::IssuanceAuthorization)
        }
    };
    parsed.map_err(|source| TrustError::Statement {
        statement_type,
        n: index + 1,
        source,
    })
}

// Parses the statements, newest first. Verification queries with the same scope follow each other,
// so that duplicates are easy to see.
fn parse_statements(
    statement_type: StatementType,
    jwts: &[String],
) -> Result<Vec<TrustStatement>, TrustError> {
    let mut statements = Vec::with_capacity(jwts.len());
    for (index, jwt) in jwts.iter().enumerate() {
        statements.push(parse_statement(statement_type, index, jwt)?);
    }
    statements.sort_by_key(|statement| Reverse(statement.envelope().validity.iat));

    let scopes: Vec<Option<String>> = statements
        .iter()
        .map(|statement| statement.scope().map(String::from))
        .collect();
    statements.sort_by_key(|statement| {
        scopes
            .iter()
            .position(|scope| scope.as_deref() == statement.scope())
    });
    Ok(statements)
}
