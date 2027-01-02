use std::collections::BTreeMap;
use std::fmt::Display;

use clap::ValueEnum;
use swiyu_core::did::DID;
use swiyu_core::truststatement::{
    CredentialQuery, IdentityTrustStatement, LocalizedText, TrustStatement,
    VerificationQueryPublicStatement,
};
use swiyu_registries::TrustRegistryClient;
use swiyu_registries::trust::StatementFilter;

use crate::cmd::block_on;
use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::{StatementType, TrustError, parse_statement, parse_statements};

// Re-export the shared error type as `LookupError` for clarity at call sites.
pub use super::TrustError as LookupError;

pub struct LookupArgs {
    pub did: DIDTarget,
    // Empty for all types.
    pub statement_types: Vec<StatementType>,
    pub scope: Option<String>,
    pub include_inactive: bool,
    pub trust_registry_url: Option<String>,
    pub raw: bool,
}

#[derive(Debug)]
pub enum LookupOutcome {
    Found,
    NoStatements,
}

// The JWTs of one statement type, as received.
struct FetchedStatements {
    statement_type: StatementType,
    jwts: Vec<String>,
}

pub fn cmd_lookup(store: &KeyStore, args: LookupArgs) -> Result<LookupOutcome, LookupError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let did = store.resolve_did(&args.did)?;
    let client = TrustRegistryClient::new(&base_url)?;

    let filter = if args.include_inactive {
        StatementFilter::IncludeInactive
    } else {
        StatementFilter::ActiveOnly
    };
    let mut fetched = Vec::new();
    for &statement_type in StatementType::value_variants() {
        if !args.statement_types.is_empty() && !args.statement_types.contains(&statement_type) {
            continue;
        }
        let mut jwts = block_on(client.fetch_statements(statement_type.into(), &did, filter))?;
        if let Some(scope) = &args.scope
            && statement_type == StatementType::VerificationQuery
        {
            jwts = with_scope(jwts, scope)?;
        }
        fetched.push(FetchedStatements {
            statement_type,
            jwts,
        });
    }
    process_statements(&did, &fetched, args.raw)
}

fn with_scope(jwts: Vec<String>, scope: &str) -> Result<Vec<String>, LookupError> {
    let mut matching = Vec::new();
    for (index, jwt) in jwts.into_iter().enumerate() {
        let statement = parse_statement(StatementType::VerificationQuery, index, &jwt)?;
        if statement.scope() == Some(scope) {
            matching.push(jwt);
        }
    }
    Ok(matching)
}

fn process_statements(
    did: &DID,
    fetched: &[FetchedStatements],
    raw: bool,
) -> Result<LookupOutcome, LookupError> {
    if fetched.iter().all(|statements| statements.jwts.is_empty()) {
        let types: Vec<String> = fetched
            .iter()
            .map(|statements| statements.statement_type.name())
            .collect();
        eprintln!(
            "no trust statements found for {did} (searched: {})",
            types.join(", ")
        );
        return Ok(LookupOutcome::NoStatements);
    }

    if raw {
        println!("{}", terminal::escape_lines(&raw_json(fetched)));
        return Ok(LookupOutcome::Found);
    }

    // Parsed before anything is printed, so that a malformed statement leaves no partial output.
    let mut sections = Vec::new();
    for FetchedStatements {
        statement_type,
        jwts,
    } in fetched
    {
        sections.push((statement_type, parse_statements(*statement_type, jwts)?));
    }

    println!("Trust registry statements for {did}");
    let mut number = 0;
    for (statement_type, statements) in &sections {
        if statements.is_empty() {
            continue;
        }
        println!();
        println!("{} ({})", statement_type.section_title(), statements.len());
        for statement in statements {
            number += 1;
            println!();
            for line in describe_statement(number, statement, did) {
                terminal::print_line(&line);
            }
        }
    }
    Ok(LookupOutcome::Found)
}

// One array of JWTs per searched type, also if it is empty.
fn raw_json(fetched: &[FetchedStatements]) -> String {
    let by_type: BTreeMap<String, &Vec<String>> = fetched
        .iter()
        .map(|statements| (statements.statement_type.name(), &statements.jwts))
        .collect();
    serde_json::to_string_pretty(&by_type).expect("a map of string arrays is serialisable")
}

// Returns separate lines, so that a line break in a claim cannot pass for a new line.
fn describe_statement(
    number: usize,
    statement: &TrustStatement,
    requested_did: &DID,
) -> Vec<String> {
    let envelope = statement.envelope();
    let validity = envelope.validity();
    let subject = statement.subject();

    let mut lines = vec![format!(
        "#{number}  {} ({})",
        StatementType::from(statement).title(),
        envelope.profile_version()
    )];
    lines.push(field("issuer:", envelope.issuer()));
    lines.push(field("signing key:", envelope.kid()));
    if subject == requested_did {
        lines.push(field("subject:", subject));
    } else {
        lines.push(field(
            "subject:",
            format!("{subject} (not the requested DID)"),
        ));
    }
    lines.push(field("id (jti):", envelope.jti()));
    lines.push(field("iat (issued at):", unix_time::iso8601(validity.iat)));
    if let Some(not_before) = validity.nbf {
        lines.push(field("nbf (not before):", unix_time::iso8601(not_before)));
    }
    lines.push(field("exp (expires):", unix_time::iso8601(validity.exp)));
    match statement {
        TrustStatement::Identity(statement) => lines.extend(describe_identity(statement)),
        TrustStatement::VerificationQuery(statement) => {
            lines.extend(describe_verification_query(statement));
        }
        TrustStatement::VerificationAuthorization(statement) => {
            lines.push(field(
                "authorized fields:",
                statement.authorized_fields().join(", "),
            ));
        }
        TrustStatement::IssuanceAuthorization(statement) => {
            lines.push(field("may issue:", statement.vct()));
            lines.extend(describe_text("credential name:", statement.vct_name()));
            if let Some(reason) = statement.reason() {
                lines.extend(describe_text("reason:", reason));
            }
        }
    }
    if let Some(status) = statement.status() {
        lines.push(field("status:", format!("idx={}", status.idx())));
        lines.push(field("", status.uri()));
    }
    lines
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

fn field(label: &str, value: impl Display) -> String {
    format!("  {label:<18} {value}")
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        SUBJECT, build_identity_statement_jwt, build_issuance_authorization_jwt,
        build_verification_authorization_jwt, build_verification_query_jwt, did,
    };
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    use std::str::FromStr;

    fn identity(jwts: Vec<String>) -> Vec<FetchedStatements> {
        vec![FetchedStatements {
            statement_type: StatementType::Identity,
            jwts,
        }]
    }

    fn verification_query_jwt(scope: &str, payload_overrides: serde_json::Value) -> String {
        build_verification_query_jwt(scope, payload_overrides, &generate_ecdsa_key_pair().0)
    }

    fn describe(jwt: &str, requested_did: &str) -> String {
        let statement = TrustStatement::from_str(jwt).unwrap();
        describe_statement(1, &statement, &did(requested_did)).join("\n")
    }

    #[test]
    fn no_statements_is_reported_as_such() {
        let outcome = process_statements(&did(SUBJECT), &identity(Vec::new()), false).unwrap();
        assert!(matches!(outcome, LookupOutcome::NoStatements));
    }

    #[test]
    fn a_statement_of_any_type_is_found() {
        let mut fetched = identity(Vec::new());
        fetched.push(FetchedStatements {
            statement_type: StatementType::VerificationQuery,
            jwts: vec![verification_query_jwt("a", json!({}))],
        });
        let outcome = process_statements(&did(SUBJECT), &fetched, false).unwrap();
        assert!(matches!(outcome, LookupOutcome::Found));
    }

    #[test]
    fn a_malformed_statement_names_its_type_and_position() {
        let good = build_identity_statement_jwt(SUBJECT, json!({}));
        let fetched = identity(vec![good, "not.a.jwt".into()]);
        let error = process_statements(&did(SUBJECT), &fetched, false).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("identity trust statement #2 is malformed: "),
            "{error}"
        );
    }

    #[test]
    fn a_statement_of_another_type_than_requested_is_rejected() {
        let fetched = identity(vec![verification_query_jwt("a", json!({}))]);
        assert!(matches!(
            process_statements(&did(SUBJECT), &fetched, false),
            Err(TrustError::Statement { n: 1, .. })
        ));
    }

    #[test]
    fn a_trust_protocol_1_statement_is_rejected_with_a_clear_message() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"vc+sd-jwt","alg":"ES256"}"#);
        let v1 = format!("{header}.e30.c2ln~");
        let error = process_statements(&did(SUBJECT), &identity(vec![v1]), false).unwrap_err();
        assert!(error.to_string().contains("Trust Protocol 1.0"));
    }

    #[test]
    fn statements_are_sorted_newest_first() {
        let older = build_identity_statement_jwt(SUBJECT, json!({ "iat": 1000u64 }));
        let newer = build_identity_statement_jwt(SUBJECT, json!({ "iat": 2000u64 }));
        let statements = parse_statements(StatementType::Identity, &[older, newer]).unwrap();
        assert_eq!(statements[0].envelope().validity().iat, 2000);
        assert_eq!(statements[1].envelope().validity().iat, 1000);
    }

    #[test]
    fn verification_queries_with_the_same_scope_follow_each_other() {
        let jwts = [
            verification_query_jwt("a", json!({ "iat": 1000u64 })),
            verification_query_jwt("b", json!({ "iat": 2000u64 })),
            verification_query_jwt("a", json!({ "iat": 3000u64 })),
        ];
        let statements = parse_statements(StatementType::VerificationQuery, &jwts).unwrap();
        let order: Vec<(Option<&str>, u64)> = statements
            .iter()
            .map(|statement| (statement.scope(), statement.envelope().validity().iat))
            .collect();
        assert_eq!(
            order,
            [(Some("a"), 3000), (Some("a"), 1000), (Some("b"), 2000)]
        );
    }

    #[test]
    fn only_verification_queries_with_the_scope_are_kept() {
        let wanted = verification_query_jwt("wanted", json!({}));
        let other = verification_query_jwt("wanted.not", json!({}));
        let jwts = with_scope(vec![other, wanted.clone()], "wanted").unwrap();
        assert_eq!(jwts, [wanted]);
    }

    #[test]
    fn raw_output_has_an_array_for_every_searched_type() {
        let mut fetched = identity(vec!["jwt".into()]);
        fetched.push(FetchedStatements {
            statement_type: StatementType::VerificationQuery,
            jwts: Vec::new(),
        });
        let output: serde_json::Value = serde_json::from_str(&raw_json(&fetched)).unwrap();
        assert_eq!(
            output,
            json!({ "identity": ["jwt"], "verification-query": [] })
        );
    }

    #[test]
    fn description_shows_the_claims() {
        let jwt = build_identity_statement_jwt(
            SUBJECT,
            json!({
                "entity_name": "Example AG",
                "entity_name#fr-CH": "Exemple SA",
                "is_state_actor": true,
                "registry_ids": [{ "type": "UID", "value": "CHE-123.456.789" }],
            }),
        );
        let text = describe(&jwt, SUBJECT);

        assert!(text.starts_with("#1  identity trust statement (swiss-profile-trust:1.0.0)\n"));
        assert!(text.contains("  issuer:            did:webvh:QmUDAWNjsG9ZPLYqcqScPJR3q6jcFXcw7pAEi9yFefRKB4:trust.example.com\n"));
        assert!(text.contains(&format!("  subject:           {SUBJECT}\n")));
        assert!(text.contains("  entity name:       Example AG\n"));
        assert!(text.contains("                     fr-CH: Exemple SA\n"));
        assert!(text.contains("  state actor:       yes\n"));
        assert!(text.contains("  registry ids:      UID CHE-123.456.789\n"));
        assert!(text.contains("  status:            idx=7\n"));
    }

    #[test]
    fn description_of_a_verification_query_shows_what_is_asked_for() {
        let text = describe(&verification_query_jwt("age", json!({})), SUBJECT);

        let expected = "\
  purpose:           Age check
                     de-CH: Alterskontrolle
  description:       We check that you are over 18.
  scope:             age
  credential:        eid (dc+sd-jwt)
                     types: urn:vct:example, example-sdjwt
                     claims: age_over_18, address.town";
        assert!(text.ends_with(expected), "{text}");
    }

    #[test]
    fn description_of_an_authorization_shows_what_is_allowed() {
        let key = generate_ecdsa_key_pair().0;
        let url = "https://status.example.com/1.jwt";

        let verification = build_verification_authorization_jwt(&["ahv", "other"], url, &key);
        let text = describe(&verification, SUBJECT);
        assert!(
            text.contains("\n  authorized fields: ahv, other\n"),
            "{text}"
        );
        assert!(text.contains("\n  status:            idx=7\n"), "{text}");

        let issuance = build_issuance_authorization_jwt("urn:vct:example", url, &key);
        let expected = "\
  may issue:         urn:vct:example
  credential name:   Example ID
                     de-CH: Beispiel-ID
  reason:            Official issuer
  status:            idx=7";
        let text = describe(&issuance, SUBJECT);
        assert!(text.contains(expected), "{text}");
    }

    #[test]
    fn description_flags_a_statement_about_another_did() {
        let jwt = build_identity_statement_jwt(SUBJECT, json!({}));
        let text = describe(
            &jwt,
            "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com",
        );
        assert!(text.contains("(not the requested DID)"));
    }

    #[test]
    fn lookup_without_a_trust_registry_url_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        let args = LookupArgs {
            did: DIDTarget::from_str(SUBJECT).unwrap(),
            statement_types: Vec::new(),
            scope: None,
            include_inactive: false,
            trust_registry_url: None,
            raw: false,
        };
        assert!(matches!(
            cmd_lookup(&store, args),
            Err(TrustError::TrustRegistryUrlMissing)
        ));
    }
}
