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

pub struct ShowListArgs {
    pub kind: TrustListKind,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
    pub raw: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShowListOutcome {
    Valid,
    Invalid,
}

pub fn cmd_show_list(args: ShowListArgs) -> Result<ShowListOutcome, TrustError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let client = TrustRegistryClient::new(base_url)?;

    if args.raw {
        let raw = fetch_raw(&client, args.kind)?;
        println!("{}", terminal::escape_lines(&format!("{raw:#}")));
        return Ok(ShowListOutcome::Valid);
    }

    let trust_issuer = args.trust_issuer.ok_or(TrustError::TrustIssuerMissing)?;
    let mut context = VerifyContext::new(http::https_client()?);
    let list = fetch_list(&client, args.kind)?;
    let checks = check_list(&list, &trust_issuer, unix_time::now(), &mut context)?;

    println!("Trust issuer:         {trust_issuer}");
    println!();
    print_list(&list, &checks);
    if checks.passed() {
        Ok(ShowListOutcome::Valid)
    } else {
        Ok(ShowListOutcome::Invalid)
    }
}

// Only decodes: a list that fails the checks or lacks a claim can still be inspected with --raw.
fn fetch_raw(client: &TrustRegistryClient, kind: TrustListKind) -> Result<Value, TrustError> {
    let jwt = match kind {
        TrustListKind::ProtectedIssuance => block_on(client.fetch_protected_issuance_trust_list())?,
        TrustListKind::NonCompliance => block_on(client.fetch_non_compliance_trust_list())?,
    };
    let jws = CompactJws::from_str(&jwt).map_err(|source| TrustError::List {
        title: kind.title(),
        source: source.into(),
    })?;
    Ok(json!({ "header": jws.header, "payload": jws.payload }))
}

fn fetch_list(client: &TrustRegistryClient, kind: TrustListKind) -> Result<TrustList, TrustError> {
    match kind {
        TrustListKind::ProtectedIssuance => {
            fetch_protected_issuance_list(client).map(TrustList::ProtectedIssuance)
        }
        TrustListKind::NonCompliance => {
            fetch_non_compliance_list(client).map(TrustList::NonCompliance)
        }
    }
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
    const PROTECTED_ISSUANCE_PATH: &str = "/api/v2/protected-issuance-trust-list";
    const NON_COMPLIANCE_PATH: &str = "/api/v2/non-compliance-trust-list";

    // Has only the list at `endpoint`: fetching the other one fails.
    fn serve_list(endpoint: &str, jwt: &str) -> MockServer {
        block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(endpoint))
                .respond_with(ResponseTemplate::new(200).set_body_string(jwt))
                .expect(1)
                .mount(&server)
                .await;
            server
        })
    }

    fn client(server: &MockServer) -> TrustRegistryClient {
        TrustRegistryClient::with_http(server.uri(), reqwest::Client::new())
    }

    fn protected_issuance_jwt() -> String {
        let key = generate_ecdsa_key_pair().0;
        build_protected_issuance_list_jwt(&["urn:vct:a"], STATUS_LIST_URL, &key)
    }

    fn non_compliance_jwt() -> String {
        let key = generate_ecdsa_key_pair().0;
        build_non_compliance_list_jwt(&[], STATUS_LIST_URL, &key)
    }

    #[test]
    fn only_the_requested_list_is_fetched() {
        let server = serve_list(PROTECTED_ISSUANCE_PATH, &protected_issuance_jwt());
        let list = fetch_list(&client(&server), TrustListKind::ProtectedIssuance).unwrap();
        assert!(matches!(list, TrustList::ProtectedIssuance(_)));

        let server = serve_list(NON_COMPLIANCE_PATH, &non_compliance_jwt());
        let list = fetch_list(&client(&server), TrustListKind::NonCompliance).unwrap();
        assert!(matches!(list, TrustList::NonCompliance(_)));
    }

    #[test]
    fn raw_output_is_the_decoded_jwt() {
        let server = serve_list(PROTECTED_ISSUANCE_PATH, &protected_issuance_jwt());
        let raw = fetch_raw(&client(&server), TrustListKind::ProtectedIssuance).unwrap();
        assert_eq!(raw["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(raw["payload"]["vct_values"], json!(["urn:vct:a"]));

        let server = serve_list(NON_COMPLIANCE_PATH, &non_compliance_jwt());
        let raw = fetch_raw(&client(&server), TrustListKind::NonCompliance).unwrap();
        assert_eq!(raw["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(raw["payload"]["non_compliant_actors"], json!([]));
    }

    #[test]
    fn raw_output_of_a_malformed_jwt_is_an_error() {
        let server = serve_list(NON_COMPLIANCE_PATH, "not-a-jwt");
        let error = fetch_raw(&client(&server), TrustListKind::NonCompliance).unwrap_err();
        let message = error.to_string();
        let expected = "the non-compliance trust list is malformed: ";
        assert!(message.starts_with(expected), "{message}");
    }
}
