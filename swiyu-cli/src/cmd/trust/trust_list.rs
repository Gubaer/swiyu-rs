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
    let title = match list {
        TrustList::ProtectedIssuance(_) => "Protected issuance trust list",
        TrustList::NonCompliance(_) => "Non-compliance trust list",
    };
    let envelope = list.envelope();
    let mut lines = vec![
        format!("{title} ({})", envelope.profile_version),
        field("id (jti):", &envelope.jti),
        field(
            "iat (issued at):",
            &unix_time::iso8601(envelope.validity.iat),
        ),
    ];
    for (label, check) in checks.labelled() {
        lines.push(field(
            label,
            &format!("{} {}", check.marker(), check.message()),
        ));
    }

    let (label, entries) = match list {
        TrustList::ProtectedIssuance(list) => ("protected types:", list.vct_values.clone()),
        TrustList::NonCompliance(list) => {
            let mut entries = Vec::new();
            for actor in &list.non_compliant_actors {
                entries.push(actor.actor.clone());
                entries.push(format!("  flagged: {}", actor.flagged_at));
                entries.push(format!("  reason: {}", actor.reason.default));
                for (language_tag, reason) in &actor.reason.localized {
                    entries.push(format!("  {language_tag}: {reason}"));
                }
            }
            ("listed actors:", entries)
        }
    };
    if entries.is_empty() {
        lines.push(field(label, "none"));
    }
    for (index, entry) in entries.iter().enumerate() {
        lines.push(field(if index == 0 { label } else { "" }, entry));
    }

    let verdict = if checks.passed() {
        "[ok]   valid"
    } else {
        "[fail] invalid"
    };
    lines.push(field("verdict:", verdict));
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

    #[test]
    fn a_valid_list_is_shown_with_its_entries() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let url = server.uri();
        let mut describe = |jwt: String| {
            let list: TrustList = jwt.parse().unwrap();
            let checks = check_list(&list, &did(ISSUER), NOW, &mut context).unwrap();
            assert!(checks.passed(), "{checks:?}");
            describe_list(&list, &checks).join("\n")
        };

        let text = describe(build_protected_issuance_list_jwt(
            &["urn:vct:a", "urn:vct:b"],
            &url,
            &key,
        ));
        let expected = "  protected types:    urn:vct:a\n                      urn:vct:b\n";
        assert!(text.contains(expected), "{text}");
        assert!(text.ends_with("  verdict:            [ok]   valid"));

        let text = describe(build_non_compliance_list_jwt(&[SUBJECT], &url, &key));
        assert!(text.contains(&format!("  listed actors:      {SUBJECT}\n")));
        assert!(text.contains("                        reason: Phishing\n"));

        let text = describe(build_non_compliance_list_jwt(&[], &url, &key));
        assert!(text.contains("  listed actors:      none\n"), "{text}");
    }

    #[test]
    fn a_forged_or_revoked_list_is_invalid() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Revoked, &key);
        let forger = generate_ecdsa_key_pair().0;
        for signing_key in [&forger, &key] {
            let list: TrustList = build_non_compliance_list_jwt(&[], &server.uri(), signing_key)
                .parse()
                .unwrap();
            let checks = check_list(&list, &did(ISSUER), NOW, &mut context).unwrap();
            assert!(!checks.passed());
        }
    }
}
