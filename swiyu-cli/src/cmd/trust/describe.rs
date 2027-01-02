// Describes the content of statements and trust lists, for the output of the `trust` commands.
//
// The functions return separate lines, so that a line break in a claim cannot pass for a new line.

use std::fmt::Display;

use swiyu_core::truststatement::{
    CredentialQuery, IdentityTrustStatement, LocalizedText, ProtectedIssuanceAuthorization,
    TrustStatement, VerificationQueryPublicStatement,
};

// The claims that depend on the type of the statement.
pub(crate) fn describe_content(statement: &TrustStatement) -> Vec<String> {
    match statement {
        TrustStatement::Identity(statement) => describe_identity(statement),
        TrustStatement::VerificationQuery(statement) => describe_verification_query(statement),
        TrustStatement::VerificationAuthorization(statement) => vec![field(
            "authorized fields:",
            statement.authorized_fields().join(", "),
        )],
        TrustStatement::IssuanceAuthorization(statement) => {
            describe_issuance_authorization(statement)
        }
    }
}

fn describe_identity(statement: &IdentityTrustStatement) -> Vec<String> {
    let mut lines = describe_text("entity name:", statement.entity_name());
    let state_actor = if statement.is_state_actor() {
        "yes"
    } else {
        "no"
    };
    lines.push(field("state actor:", state_actor));
    for (index, registry_id) in statement.registry_ids().iter().enumerate() {
        let label = if index == 0 { "registry ids:" } else { "" };
        lines.push(field(
            label,
            format!("{} {}", registry_id.type_, registry_id.value),
        ));
    }
    lines
}

fn describe_verification_query(statement: &VerificationQueryPublicStatement) -> Vec<String> {
    let mut lines = describe_text("purpose:", statement.purpose_name());
    lines.extend(describe_text(
        "description:",
        statement.purpose_description(),
    ));
    lines.push(field("scope:", &statement.request().scope));
    for credential in &statement.request().query.credentials {
        lines.extend(describe_credential_query(credential));
    }
    lines
}

fn describe_issuance_authorization(statement: &ProtectedIssuanceAuthorization) -> Vec<String> {
    let mut lines = vec![field("may issue:", statement.vct())];
    lines.extend(describe_text("credential name:", statement.vct_name()));
    if let Some(reason) = statement.reason() {
        lines.extend(describe_text("reason:", reason));
    }
    lines
}

fn describe_credential_query(credential: &CredentialQuery) -> Vec<String> {
    let claims: Vec<String> = credential
        .claims
        .iter()
        .map(|claim| claim.path.to_string())
        .collect();
    let claims = if claims.is_empty() {
        "(none named)".to_string()
    } else {
        claims.join(", ")
    };
    vec![
        field(
            "credential:",
            format!("{} ({})", credential.id, credential.format),
        ),
        field(
            "",
            format!("types: {}", credential.meta.vct_values.join(", ")),
        ),
        field("", format!("claims: {claims}")),
    ]
}

fn describe_text(label: &str, text: &LocalizedText) -> Vec<String> {
    let mut lines = vec![field(label, &text.default)];
    for (language_tag, translation) in &text.localized {
        lines.push(field("", format!("{language_tag}: {translation}")));
    }
    lines
}

pub(crate) fn field(label: &str, value: impl Display) -> String {
    format!("  {label:<19} {value}")
}
