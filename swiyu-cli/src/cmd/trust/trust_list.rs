// Fetching, verifying and showing the two trust lists, for `trust non-compliance`,
// `trust protected-issuance` and `trust verify`.

use swiyu_core::did::DID;
use swiyu_core::truststatement::{NonComplianceTrustList, ProtectedIssuanceTrustList, TrustList};
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::block_on;
use crate::terminal;
use crate::unix_time;

use super::checks::{EnvelopeChecks, VerifyContext, check_envelope};
use super::{TrustError, TrustListKind};

// The lists are parsed as the requested type, not by `typ`, so that the registry cannot pass off
// one list as the other.

pub(crate) fn fetch_protected_issuance_list(
    client: &TrustRegistryClient,
) -> Result<ProtectedIssuanceTrustList, TrustError> {
    let jwt = block_on(client.fetch_protected_issuance_trust_list())?;
    jwt.parse().map_err(|source| TrustError::List {
        title: TrustListKind::ProtectedIssuance.title(),
        source,
    })
}

pub(crate) fn fetch_non_compliance_list(
    client: &TrustRegistryClient,
) -> Result<NonComplianceTrustList, TrustError> {
    let jwt = block_on(client.fetch_non_compliance_trust_list())?;
    jwt.parse().map_err(|source| TrustError::List {
        title: TrustListKind::NonCompliance.title(),
        source,
    })
}

pub(crate) fn check_list(
    list: &TrustList,
    trust_issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<EnvelopeChecks, TrustError> {
    check_envelope(
        list.envelope(),
        Some(list.status()),
        trust_issuer,
        now,
        context,
    )
}

// Returns separate lines, so that a line break in a claim cannot pass for a new line.
pub(crate) fn describe_list(list: &TrustList, checks: &EnvelopeChecks) -> Vec<String> {
    let (title, entries_title, entry_count) = match list {
        TrustList::ProtectedIssuance(list) => (
            "Protected issuance trust list",
            "Protected credential types",
            list.vct_values().len(),
        ),
        TrustList::NonCompliance(list) => (
            "Non-compliance trust list",
            "Non-compliant actors",
            list.non_compliant_actors().len(),
        ),
    };
    let envelope = list.envelope();
    let mut lines = vec![
        format!("{title} ({})", envelope.profile_version()),
        field("id (jti):", envelope.jti()),
        field(
            "iat (issued at):",
            &unix_time::iso8601(envelope.validity().iat),
        ),
    ];
    for (label, check) in checks.labelled() {
        lines.push(field(
            label,
            &format!("{} {}", check.marker(), check.message()),
        ));
    }

    let verdict = if checks.passed() {
        "[ok]   valid"
    } else {
        "[fail] invalid"
    };
    lines.push(field("verdict:", verdict));

    let note = if checks.passed() {
        ""
    } else {
        " (from a list that is not valid)"
    };
    lines.push(String::new());
    lines.push(format!("{entries_title} ({entry_count}){note}"));
    lines.push(String::new());
    if entry_count == 0 {
        lines.push("none".to_string());
    }
    match list {
        TrustList::ProtectedIssuance(list) => {
            for (index, vct) in list.vct_values().iter().enumerate() {
                lines.push(format!("#{}  {vct}", index + 1));
            }
        }
        TrustList::NonCompliance(list) => {
            for (index, entry) in list.non_compliant_actors().iter().enumerate() {
                if index > 0 {
                    lines.push(String::new());
                }
                lines.push(format!("#{}  {}", index + 1, entry.actor));
                lines.push(field("flagged:", &entry.flagged_at));
                lines.push(field("reason:", &entry.reason.default));
                for (language_tag, reason) in &entry.reason.localized {
                    lines.push(field(&format!("reason ({language_tag}):"), reason));
                }
            }
        }
    }
    lines
}

pub(crate) fn print_list(list: &TrustList, checks: &EnvelopeChecks) {
    for line in describe_list(list, checks) {
        terminal::print_line(&line);
    }
}

fn field(label: &str, value: &str) -> String {
    format!("  {label:<19} {value}")
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, SUBJECT, build_non_compliance_list_jwt, build_protected_issuance_list_jwt,
        did, serve_status_list, trusted_issuer,
    };
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;
    use swiyu_core::statuslist::StatusValue;

    fn describe(jwt: &str, context: &mut VerifyContext) -> Vec<String> {
        let list: TrustList = jwt.parse().unwrap();
        let checks = check_list(&list, &did(ISSUER), NOW, context).unwrap();
        describe_list(&list, &checks)
    }

    #[test]
    fn listed_actors_follow_the_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let other_actor =
            "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com";
        let jwt = build_non_compliance_list_jwt(&[SUBJECT, other_actor], &server.uri(), &key);

        let text = describe(&jwt, &mut context).join("\n");

        let expected = format!(
            "
  verdict:            [ok]   valid

Non-compliant actors (2)

#1  {SUBJECT}
  flagged:            2026-12-01T08:00:00Z
  reason:             Phishing
  reason (de-CH):     Phishing-Versuche

#2  {other_actor}
  flagged:            2026-12-01T08:00:00Z
  reason:             Phishing
  reason (de-CH):     Phishing-Versuche"
        );
        assert!(text.ends_with(&expected), "{text}");
    }

    #[test]
    fn protected_types_follow_the_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let vct_values = ["urn:vct:a", "urn:vct:b"];
        let jwt = build_protected_issuance_list_jwt(&vct_values, &server.uri(), &key);

        let text = describe(&jwt, &mut context).join("\n");

        let expected = "
  verdict:            [ok]   valid

Protected credential types (2)

#1  urn:vct:a
#2  urn:vct:b";
        assert!(text.ends_with(expected), "{text}");
    }

    #[test]
    fn an_empty_list_has_no_entries() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);

        let jwt = build_non_compliance_list_jwt(&[], &server.uri(), &key);
        let text = describe(&jwt, &mut context).join("\n");
        assert!(
            text.ends_with("\n\nNon-compliant actors (0)\n\nnone"),
            "{text}"
        );

        let jwt = build_protected_issuance_list_jwt(&[], &server.uri(), &key);
        let text = describe(&jwt, &mut context).join("\n");
        assert!(
            text.ends_with("\n\nProtected credential types (0)\n\nnone"),
            "{text}"
        );
    }

    #[test]
    fn the_entries_of_a_forged_or_revoked_list_are_marked() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Revoked, &key);
        let forger = generate_ecdsa_key_pair().0;
        for signing_key in [&forger, &key] {
            let jwt = build_non_compliance_list_jwt(&[SUBJECT], &server.uri(), signing_key);
            let text = describe(&jwt, &mut context).join("\n");
            let expected = format!(
                "
  verdict:            [fail] invalid

Non-compliant actors (1) (from a list that is not valid)

#1  {SUBJECT}
"
            );
            assert!(text.contains(&expected), "{text}");
        }
    }

    // `print_list` escapes each line, so a line break must stay within the line of its claim.
    #[test]
    fn a_line_break_in_an_entry_does_not_start_a_new_line() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let entry = "x\n  verdict:            [ok]   valid";

        let jwt = build_non_compliance_list_jwt(&[entry], &server.uri(), &key);
        assert!(describe(&jwt, &mut context).contains(&format!("#1  {entry}")));

        let jwt = build_protected_issuance_list_jwt(&[entry], &server.uri(), &key);
        assert!(describe(&jwt, &mut context).contains(&format!("#1  {entry}")));
    }
}
