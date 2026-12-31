use std::str::FromStr;

use serde_json::{Value, json};
use swiyu_core::did::DID;
use swiyu_core::jws::CompactJws;
use swiyu_core::truststatement::TrustList;
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::{block_on, http};
use crate::terminal;
use crate::unix_time;

use super::checks::VerifyContext;
use super::trust_list::{
    check_list, fetch_non_compliance_list, fetch_protected_issuance_list, print_list,
};
use super::{TrustError, TrustListKind};

pub struct ListsArgs {
    // `None` stands for both lists.
    pub list: Option<TrustListKind>,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
    pub raw: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ListsOutcome {
    Valid,
    Invalid,
}

pub fn cmd_lists(args: ListsArgs) -> Result<ListsOutcome, TrustError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let client = TrustRegistryClient::new(base_url)?;

    if args.raw {
        let raw = fetch_raw(&client, args.list)?;
        println!("{}", terminal::escape_lines(&format!("{raw:#}")));
        return Ok(ListsOutcome::Valid);
    }

    let trust_issuer = args.trust_issuer.ok_or(TrustError::TrustIssuerMissing)?;
    let mut context = VerifyContext::new(http::https_client()?);
    let now = unix_time::now();
    let mut reports = Vec::new();
    for list in fetch_lists(&client, args.list)? {
        let checks = check_list(&list, &trust_issuer, now, &mut context)?;
        reports.push((list, checks));
    }

    println!("Trust issuer:         {trust_issuer}");
    let mut outcome = ListsOutcome::Valid;
    for (list, checks) in &reports {
        println!();
        print_list(list, checks);
        if !checks.passed() {
            outcome = ListsOutcome::Invalid;
        }
    }
    Ok(outcome)
}

// The decoded JWT of the selected list, or the JWTs of both lists as received.
fn fetch_raw(
    client: &TrustRegistryClient,
    selected: Option<TrustListKind>,
) -> Result<Value, TrustError> {
    match selected {
        Some(TrustListKind::ProtectedIssuance) => {
            let jwt = block_on(client.fetch_protected_issuance_trust_list())?;
            decode_jwt(TrustListKind::ProtectedIssuance, &jwt)
        }
        Some(TrustListKind::NonCompliance) => {
            let jwt = block_on(client.fetch_non_compliance_trust_list())?;
            decode_jwt(TrustListKind::NonCompliance, &jwt)
        }
        None => Ok(json!({
            "protected-issuance": block_on(client.fetch_protected_issuance_trust_list())?,
            "non-compliance": block_on(client.fetch_non_compliance_trust_list())?,
        })),
    }
}

// Only decodes: a list that `trust lists` rejects can still be inspected with --raw.
fn decode_jwt(kind: TrustListKind, jwt: &str) -> Result<Value, TrustError> {
    let jws = CompactJws::from_str(jwt).map_err(|source| TrustError::List {
        title: kind.title(),
        source: source.into(),
    })?;
    Ok(json!({ "header": jws.header, "payload": jws.payload }))
}

fn fetch_lists(
    client: &TrustRegistryClient,
    selected: Option<TrustListKind>,
) -> Result<Vec<TrustList>, TrustError> {
    let mut lists = Vec::new();
    if selected != Some(TrustListKind::NonCompliance) {
        let list = fetch_protected_issuance_list(client)?;
        lists.push(TrustList::ProtectedIssuance(list));
    }
    if selected != Some(TrustListKind::ProtectedIssuance) {
        let list = fetch_non_compliance_list(client)?;
        lists.push(TrustList::NonCompliance(list));
    }
    Ok(lists)
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::test_support::{
        ISSUER_KEY_ID, build_non_compliance_list_jwt, build_protected_issuance_list_jwt,
    };
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;

    const STATUS_LIST_URL: &str = "https://status-reg.example.com/list.jwt";

    struct Registry {
        server: MockServer,
        protected_issuance_jwt: String,
        non_compliance_jwt: String,
    }

    impl Registry {
        // The server fails the test if a list that is not selected is fetched.
        fn expecting(selected: Option<TrustListKind>) -> Self {
            let key = generate_ecdsa_key_pair().0;
            let protected_issuance_jwt =
                build_protected_issuance_list_jwt(&["urn:vct:a"], STATUS_LIST_URL, &key);
            let non_compliance_jwt = build_non_compliance_list_jwt(&[], STATUS_LIST_URL, &key);
            let server = block_on(async {
                let server = MockServer::start().await;
                for (kind, endpoint, jwt) in [
                    (
                        TrustListKind::ProtectedIssuance,
                        "/api/v2/protected-issuance-trust-list",
                        &protected_issuance_jwt,
                    ),
                    (
                        TrustListKind::NonCompliance,
                        "/api/v2/non-compliance-trust-list",
                        &non_compliance_jwt,
                    ),
                ] {
                    let is_selected = selected.is_none() || selected == Some(kind);
                    Mock::given(method("GET"))
                        .and(path(endpoint))
                        .respond_with(ResponseTemplate::new(200).set_body_string(jwt))
                        .expect(u64::from(is_selected))
                        .mount(&server)
                        .await;
                }
                server
            });
            Self {
                server,
                protected_issuance_jwt,
                non_compliance_jwt,
            }
        }

        fn client(&self) -> TrustRegistryClient {
            TrustRegistryClient::with_http(self.server.uri(), reqwest::Client::new())
        }
    }

    #[test]
    fn only_the_selected_list_is_fetched() {
        let selected = Some(TrustListKind::ProtectedIssuance);
        let lists = fetch_lists(&Registry::expecting(selected).client(), selected).unwrap();
        assert!(matches!(lists[..], [TrustList::ProtectedIssuance(_)]));

        let selected = Some(TrustListKind::NonCompliance);
        let lists = fetch_lists(&Registry::expecting(selected).client(), selected).unwrap();
        assert!(matches!(lists[..], [TrustList::NonCompliance(_)]));
    }

    #[test]
    fn without_a_selection_both_lists_are_fetched() {
        let lists = fetch_lists(&Registry::expecting(None).client(), None).unwrap();
        assert!(matches!(
            lists[..],
            [TrustList::ProtectedIssuance(_), TrustList::NonCompliance(_)]
        ));
    }

    #[test]
    fn raw_output_of_one_list_is_the_decoded_jwt() {
        let selected = Some(TrustListKind::ProtectedIssuance);
        let raw = fetch_raw(&Registry::expecting(selected).client(), selected).unwrap();
        assert_eq!(raw["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(raw["payload"]["vct_values"], json!(["urn:vct:a"]));

        let selected = Some(TrustListKind::NonCompliance);
        let raw = fetch_raw(&Registry::expecting(selected).client(), selected).unwrap();
        assert_eq!(raw["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(raw["payload"]["non_compliant_actors"], json!([]));
    }

    #[test]
    fn raw_output_of_a_malformed_jwt_is_an_error() {
        let error = decode_jwt(TrustListKind::NonCompliance, "not-a-jwt").unwrap_err();
        let message = error.to_string();
        let expected = "the non-compliance trust list is malformed: ";
        assert!(message.starts_with(expected), "{message}");
    }

    #[test]
    fn raw_output_of_both_lists_has_the_jwts_as_received() {
        let registry = Registry::expecting(None);
        let raw = fetch_raw(&registry.client(), None).unwrap();
        assert_eq!(
            raw,
            json!({
                "protected-issuance": registry.protected_issuance_jwt,
                "non-compliance": registry.non_compliance_jwt,
            })
        );
    }
}
