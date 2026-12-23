use swiyu_core::did::DID;
use swiyu_core::truststatement::IdentityTrustStatement;

use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::{TrustError, parse_statements};

// Re-export the shared error type as `LookupError` for clarity at call sites.
pub use super::TrustError as LookupError;

pub struct LookupArgs {
    pub did: DIDTarget,
    pub trust_registry_url: Option<String>,
    pub raw: bool,
}

#[derive(Debug)]
pub enum LookupOutcome {
    Found,
    NoStatements,
}

pub fn cmd_lookup(store: &KeyStore, args: LookupArgs) -> Result<LookupOutcome, LookupError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let did = store.resolve_did(&args.did)?;
    let jwts = super::fetch_statements(&base_url, &did)?;
    process_statements(&did, jwts, args.raw)
}

fn process_statements(
    did: &DID,
    jwts: Vec<String>,
    raw: bool,
) -> Result<LookupOutcome, LookupError> {
    if jwts.is_empty() {
        eprintln!("no trust statements found for {did}");
        return Ok(LookupOutcome::NoStatements);
    }

    if raw {
        let pretty =
            serde_json::to_string_pretty(&jwts).expect("an array of strings is serialisable");
        println!("{}", terminal::escape_lines(&pretty));
        return Ok(LookupOutcome::Found);
    }

    let statements = parse_statements(&jwts)?;
    println!("Trust statements for {did}");
    for (index, statement) in statements.iter().enumerate() {
        println!();
        for line in describe_statement(index + 1, statement, did) {
            terminal::print_line(&line);
        }
    }
    Ok(LookupOutcome::Found)
}

// Returns separate lines, so that a line break in a claim cannot pass for a new line.
fn describe_statement(
    n: usize,
    statement: &IdentityTrustStatement,
    requested_did: &DID,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "#{n}  identity trust statement ({})",
        statement.envelope.profile_version
    ));
    lines.push(format!(
        "  issuer:            {}",
        statement.envelope.issuer()
    ));
    lines.push(format!("  signing key:       {}", statement.envelope.kid));
    if statement.sub == *requested_did {
        lines.push(format!("  subject:           {}", statement.sub));
    } else {
        lines.push(format!(
            "  subject:           {} (not the requested DID)",
            statement.sub
        ));
    }
    lines.push(format!("  id (jti):          {}", statement.envelope.jti));
    lines.push(format!(
        "  iat (issued at):   {}",
        unix_time::iso8601(statement.envelope.validity.iat)
    ));
    if let Some(not_before) = statement.envelope.validity.nbf {
        lines.push(format!(
            "  nbf (not before):  {}",
            unix_time::iso8601(not_before)
        ));
    }
    lines.push(format!(
        "  exp (expires):     {}",
        unix_time::iso8601(statement.envelope.validity.exp)
    ));
    lines.push(format!(
        "  entity name:       {}",
        statement.entity_name.default
    ));
    for (language_tag, name) in &statement.entity_name.localized {
        lines.push(format!("                     {language_tag}: {name}"));
    }
    let state_actor = if statement.is_state_actor {
        "yes"
    } else {
        "no"
    };
    lines.push(format!("  state actor:       {state_actor}"));
    for (index, registry_id) in statement.registry_ids.iter().enumerate() {
        let label = if index == 0 { "registry ids:" } else { "" };
        lines.push(format!(
            "  {label:<18} {} {}",
            registry_id.type_, registry_id.value
        ));
    }
    lines.push(format!(
        "  status:            idx={}",
        statement.status.idx()
    ));
    lines.push(format!("                     {}", statement.status.uri()));
    lines
}

#[cfg(test)]
mod tests {
    use super::super::test_support::build_identity_statement_jwt;
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    use std::str::FromStr;

    const SUBJECT: &str = "did:webvh:QmSubject:actor.example.com";

    fn subject() -> DID {
        DID::from_str(SUBJECT).unwrap()
    }

    fn statement(payload_overrides: serde_json::Value) -> IdentityTrustStatement {
        build_identity_statement_jwt(SUBJECT, payload_overrides)
            .parse()
            .unwrap()
    }

    #[test]
    fn no_statements_is_reported_as_such() {
        let outcome = process_statements(&subject(), Vec::new(), false).unwrap();
        assert!(matches!(outcome, LookupOutcome::NoStatements));
    }

    #[test]
    fn a_statement_is_found() {
        let jwt = build_identity_statement_jwt(SUBJECT, json!({}));
        let outcome = process_statements(&subject(), vec![jwt], false).unwrap();
        assert!(matches!(outcome, LookupOutcome::Found));
    }

    #[test]
    fn a_malformed_statement_names_its_position() {
        let good = build_identity_statement_jwt(SUBJECT, json!({}));
        let error =
            process_statements(&subject(), vec![good, "not.a.jwt".into()], false).unwrap_err();
        assert!(matches!(error, TrustError::IdentityStatement { n: 2, .. }));
    }

    #[test]
    fn a_trust_protocol_1_statement_is_rejected_with_a_clear_message() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"vc+sd-jwt","alg":"ES256"}"#);
        let v1 = format!("{header}.e30.c2ln~");
        let error = process_statements(&subject(), vec![v1], false).unwrap_err();
        assert!(error.to_string().contains("Trust Protocol 1.0"));
    }

    #[test]
    fn statements_are_sorted_newest_first() {
        let older = build_identity_statement_jwt(SUBJECT, json!({ "iat": 1000u64 }));
        let newer = build_identity_statement_jwt(SUBJECT, json!({ "iat": 2000u64 }));
        let statements = parse_statements(&[older, newer]).unwrap();
        assert_eq!(statements[0].envelope.validity.iat, 2000);
        assert_eq!(statements[1].envelope.validity.iat, 1000);
    }

    #[test]
    fn description_shows_the_claims() {
        let statement = statement(json!({
            "entity_name": "Example AG",
            "entity_name#fr-CH": "Exemple SA",
            "is_state_actor": true,
            "registry_ids": [{ "type": "UID", "value": "CHE-123.456.789" }],
        }));
        let text = describe_statement(1, &statement, &subject()).join("\n");

        assert!(text.starts_with("#1  identity trust statement (swiss-profile-trust:1.0.0)\n"));
        assert!(text.contains("  issuer:            did:webvh:QmIssuer:trust.example.com\n"));
        assert!(text.contains(&format!("  subject:           {SUBJECT}\n")));
        assert!(text.contains("  entity name:       Example AG\n"));
        assert!(text.contains("                     fr-CH: Exemple SA\n"));
        assert!(text.contains("  state actor:       yes\n"));
        assert!(text.contains("  registry ids:      UID CHE-123.456.789\n"));
        assert!(text.contains("  status:            idx=7\n"));
    }

    #[test]
    fn description_flags_a_statement_about_another_did() {
        let statement = statement(json!({}));
        let text = describe_statement(
            1,
            &statement,
            &DID::from_str("did:webvh:QmOther:other.example.com").unwrap(),
        )
        .join("\n");
        assert!(text.contains("(not the requested DID)"));
    }

    #[test]
    fn lookup_without_a_trust_registry_url_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        let args = LookupArgs {
            did: DIDTarget::from_str(SUBJECT).unwrap(),
            trust_registry_url: None,
            raw: false,
        };
        assert!(matches!(
            cmd_lookup(&store, args),
            Err(TrustError::TrustRegistryUrlMissing)
        ));
    }
}
