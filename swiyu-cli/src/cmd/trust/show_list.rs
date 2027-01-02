use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use swiyu_core::did::DID;
use swiyu_core::jws::CompactJws;
use swiyu_core::truststatement::TrustList;
use swiyu_registries::TrustRegistryClient;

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
    pub output: ShowListOutput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowListOutput {
    // The checks, the verdict and the entries. The only output that needs a trust issuer.
    Verified,
    // The decoded parts of the JWT, not verified.
    Json,
    // The JWT as received, neither verified nor decoded.
    Jwt,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShowListOutcome {
    Valid,
    Invalid,
    // Printed without checking it.
    Fetched,
}

pub fn cmd_show_list(args: ShowListArgs) -> Result<ShowListOutcome, TrustError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let client = TrustRegistryClient::new(&base_url)?;

    match args.output {
        ShowListOutput::Verified => {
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
        ShowListOutput::Json => {
            let json = decode_parts(args.kind, &fetch_jwt(&client, args.kind)?)?;
            println!("{}", terminal::escape_lines(&format!("{json:#}")));
            Ok(ShowListOutcome::Fetched)
        }
        ShowListOutput::Jwt => {
            terminal::print_line(&fetch_jwt(&client, args.kind)?);
            Ok(ShowListOutcome::Fetched)
        }
    }
}

fn fetch_jwt(client: &TrustRegistryClient, kind: TrustListKind) -> Result<String, TrustError> {
    let jwt = match kind {
        TrustListKind::ProtectedIssuance => block_on(client.fetch_protected_issuance_trust_list())?,
        TrustListKind::NonCompliance => block_on(client.fetch_non_compliance_trust_list())?,
    };
    Ok(jwt)
}

// Only decodes: a list that fails the checks or lacks a claim can still be inspected with --json.
fn decode_parts(kind: TrustListKind, jwt: &str) -> Result<Value, TrustError> {
    let jws = CompactJws::from_str(jwt).map_err(|source| TrustError::List {
        title: kind.title(),
        source: source.into(),
    })?;
    Ok(json!({
        "header": jws.header,
        "payload": jws.payload,
        "signature": URL_SAFE_NO_PAD.encode(&jws.signature),
    }))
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
    use std::fs;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::test_support::{
        ISSUER_KEY_ID, build_non_compliance_list_jwt, build_protected_issuance_list_jwt, did,
    };
    use super::super::verify::{VerifyArgs, VerifyOutcome, cmd_verify};
    use super::*;
    use crate::crypto::generate_ecdsa_key_pair;
    use crate::keystore::KeyStore;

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
        TrustRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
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
    fn json_output_has_the_three_parts_of_the_jwt() {
        let jwt = protected_issuance_jwt();
        let json = decode_parts(TrustListKind::ProtectedIssuance, &jwt).unwrap();
        assert_eq!(json["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(json["payload"]["vct_values"], json!(["urn:vct:a"]));
        let (_, signature) = jwt.rsplit_once('.').unwrap();
        assert_eq!(json["signature"], signature);
        assert_eq!(json.as_object().unwrap().len(), 3);

        let jwt = non_compliance_jwt();
        let json = decode_parts(TrustListKind::NonCompliance, &jwt).unwrap();
        assert_eq!(json["header"]["kid"], ISSUER_KEY_ID);
        assert_eq!(json["payload"]["non_compliant_actors"], json!([]));
        let (_, signature) = jwt.rsplit_once('.').unwrap();
        assert_eq!(json["signature"], signature);
    }

    #[test]
    fn json_output_of_a_malformed_jwt_is_an_error() {
        let error = decode_parts(TrustListKind::NonCompliance, "not-a-jwt").unwrap_err();
        let message = error.to_string();
        let expected = "the non-compliance trust list is malformed: ";
        assert!(message.starts_with(expected), "{message}");
    }

    #[test]
    fn jwt_output_does_not_need_a_decodable_jwt() {
        let server = serve_list(NON_COMPLIANCE_PATH, "not-a-jwt");
        let jwt = fetch_jwt(&client(&server), TrustListKind::NonCompliance).unwrap();
        assert_eq!(jwt, "not-a-jwt");
    }

    // The list names another issuer than expected, so `trust verify` reads it but fetches nothing.
    #[test]
    fn a_saved_jwt_can_be_read_by_trust_verify() {
        let lists = [
            (
                TrustListKind::ProtectedIssuance,
                PROTECTED_ISSUANCE_PATH,
                protected_issuance_jwt(),
            ),
            (
                TrustListKind::NonCompliance,
                NON_COMPLIANCE_PATH,
                non_compliance_jwt(),
            ),
        ];
        for (kind, endpoint, jwt) in lists {
            let server = serve_list(endpoint, &jwt);
            let printed = terminal::escape(&fetch_jwt(&client(&server), kind).unwrap());
            assert_eq!(printed, jwt);

            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("list.jwt");
            fs::write(&path, format!("{printed}\n")).unwrap();
            let store = KeyStore::open_or_create(directory.path()).unwrap();
            let outcome = cmd_verify(
                &store,
                VerifyArgs {
                    did: None,
                    jwt: None,
                    jwt_file: Some(path),
                    scope: None,
                    trust_registry_url: None,
                    trust_issuer: Some(did(
                        "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com",
                    )),
                    transparency_issuer: None,
                },
            );
            assert_eq!(outcome.unwrap(), VerifyOutcome::Untrusted);
        }
    }
}
