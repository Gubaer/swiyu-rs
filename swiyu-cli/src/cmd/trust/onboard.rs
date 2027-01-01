use std::num::NonZeroU64;
use std::str::FromStr;

use swiyu_core::did::{DID, DIDError};
use swiyu_registries::common::{AccessToken, RegistryError};
use swiyu_registries::trust::{
    ProofOfPossessionChallenge, TrustOnboardingSubmission, TrustRegistryClient,
};

use crate::cmd::block_on;
use crate::cmd::pop::{PopJwtError, create_pop_jwt};
use crate::keystore::{KeyRole, KeyStore, KeyStoreEntry, KeyStoreError};
use crate::swiyu::{self, SwiyuError};
use crate::terminal;

pub struct OnboardArgs {
    pub trust_registry_api_url: Option<String>,
    pub ttl: NonZeroU64,
    pub dry_run: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum OnboardError {
    #[error("--trust-registry-api-url or SWIYU_TRUST_REGISTRY_API_URL is required")]
    ApiUrlMissing,
    #[error(
        "the trust onboarding submission lists no DIDs; select the DIDs in the SWIYU Service Portal first"
    )]
    NoChallenges,
    #[error(
        "no key store entry for {0}; the proofs of possession must be submitted together, so none were sent"
    )]
    KeysMissing(String),
    #[error("the trust onboarding submission lists '{did}', which swiyu-cli cannot use: {source}")]
    Did {
        did: String,
        #[source]
        source: DIDError,
    },
    #[error("cannot create the proof of possession for {did}: {source}")]
    Pop {
        did: Box<DID>,
        #[source]
        source: Box<PopJwtError>,
    },
    #[error("the trust registry did not accept the proof of possession for {0}")]
    Rejected(String),
    #[error(transparent)]
    Swiyu(#[from] SwiyuError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

// Submitting the application itself stays a step in the Service Portal.
pub fn cmd_onboard(store: &KeyStore, args: OnboardArgs) -> Result<(), OnboardError> {
    let api_url = args
        .trust_registry_api_url
        .ok_or(OnboardError::ApiUrlMissing)?;

    let (client, token) = swiyu::connect_trust_registry(&api_url)?;
    let create_proof = |entry: &KeyStoreEntry, nonce: &str| {
        create_pop_jwt(entry, KeyRole::Assertion, None, None, nonce, args.ttl)
    };
    onboard(store, &client, &token, args.dry_run, create_proof)
}

// `create_proof` gets a key store entry and the nonce its proof of possession must carry. It is a
// parameter because the real one fetches the DID log over HTTPS, which tests cannot do.
fn onboard(
    store: &KeyStore,
    client: &TrustRegistryClient,
    token: &AccessToken,
    dry_run: bool,
    create_proof: impl Fn(&KeyStoreEntry, &str) -> Result<String, PopJwtError>,
) -> Result<(), OnboardError> {
    let challenges = block_on(client.fetch_onboarding_challenges(token))?;
    if challenges.is_empty() {
        return Err(OnboardError::NoChallenges);
    }
    println!("DIDs in the trust onboarding submission:");
    print_challenges(&challenges);

    let pending = pending_with_keys(store, &challenges)?;
    if pending.is_empty() {
        println!("Every DID already has a valid proof of possession; nothing to submit.");
        return Ok(());
    }

    let mut proofs_of_possession = Vec::new();
    for (challenge, entry) in &pending {
        let jwt = create_proof(entry, &challenge.nonce).map_err(|source| OnboardError::Pop {
            did: Box::new(entry.did().clone()),
            source: Box::new(source),
        })?;
        proofs_of_possession.push(jwt);
    }

    if dry_run {
        println!(
            "Dry run: created {} proof(s) of possession; nothing was submitted.",
            proofs_of_possession.len()
        );
        return Ok(());
    }

    let submission = block_on(client.submit_proofs_of_possession(token, &proofs_of_possession))?;
    println!(
        "Submitted {} proof(s) of possession:",
        proofs_of_possession.len()
    );
    print_challenges(&submission.proof_of_possessions);
    print_submission_status(&submission);

    let mut rejected = Vec::new();
    for (_, entry) in &pending {
        if !submission.accepted_proof_for(entry.did()) {
            rejected.push(entry.did().to_string());
        }
    }
    if rejected.is_empty() {
        Ok(())
    } else {
        Err(OnboardError::Rejected(rejected.join(", ")))
    }
}

// Fails if any pending challenge has an unusable DID or no key store entry, before a single proof
// is created.
fn pending_with_keys<'a>(
    store: &KeyStore,
    challenges: &'a [ProofOfPossessionChallenge],
) -> Result<Vec<(&'a ProofOfPossessionChallenge, KeyStoreEntry)>, OnboardError> {
    let mut pending = Vec::new();
    let mut missing = Vec::new();
    for challenge in challenges {
        if challenge.is_valid() {
            continue;
        }
        let did = DID::from_str(&challenge.did).map_err(|source| OnboardError::Did {
            did: challenge.did.clone(),
            source,
        })?;
        match store.lookup(&did)? {
            Some(entry) => pending.push((challenge, entry)),
            None => missing.push(challenge.did.clone()),
        }
    }
    if !missing.is_empty() {
        return Err(OnboardError::KeysMissing(missing.join(", ")));
    }
    Ok(pending)
}

fn print_challenges(challenges: &[ProofOfPossessionChallenge]) {
    for challenge in challenges {
        match &challenge.verified_at {
            Some(verified_at) => terminal::print_line(&format!(
                "  {:<13} {} (verified {verified_at})",
                challenge.status, challenge.did
            )),
            None => {
                terminal::print_line(&format!("  {:<13} {}", challenge.status, challenge.did));
            }
        }
    }
}

fn print_submission_status(submission: &TrustOnboardingSubmission) {
    terminal::print_line(&format!(
        "Submission {}: {}",
        submission.id, submission.status
    ));
    if submission.is_unsubmitted() {
        println!(
            "Next step: submit the application in the SWIYU Service Portal. Accepting the \
             proofs of possession does not submit it."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::did::test_support::{create_did, deactivate_did};
    use crate::keystore::StagedKeys;
    use reqwest::Client;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::{Path, PathBuf};
    use swiyu_core::jws::CompactJws;
    use tempfile::TempDir;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn challenge(did: &str, status: &str) -> ProofOfPossessionChallenge {
        ProofOfPossessionChallenge {
            did: did.to_string(),
            nonce: format!("nonce-for-{did}"),
            status: status.to_string(),
            verified_at: None,
        }
    }

    fn store_with(did: &str) -> (tempfile::TempDir, KeyStore) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        store
            .commit(StagedKeys::generate(), &DID::from_str(did).unwrap())
            .unwrap();
        (directory, store)
    }

    const KNOWN: &str = "did:webvh:QmKnownxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com";
    const ALREADY_VALID: &str =
        "did:webvh:QmVaLidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com";
    const UNKNOWN: &str = "did:webvh:QmUnknownxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com";
    const OTHER_METHOD: &str = "did:tdw:QmOther:example.com";

    #[test]
    fn valid_challenges_are_skipped_and_pending_ones_get_their_keys() {
        let (_directory, store) = store_with(KNOWN);
        let challenges = vec![
            challenge(ALREADY_VALID, "VALID"),
            challenge(KNOWN, "NOT_SUPPLIED"),
        ];
        let pending = pending_with_keys(&store, &challenges).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0.did, KNOWN);
        assert_eq!(pending[0].1.did().to_string(), KNOWN);
    }

    #[test]
    fn a_did_of_another_method_only_matters_while_its_proof_is_pending() {
        let (_directory, store) = store_with(KNOWN);
        let already_valid = [
            challenge(OTHER_METHOD, "VALID"),
            challenge(KNOWN, "NOT_SUPPLIED"),
        ];
        assert_eq!(pending_with_keys(&store, &already_valid).unwrap().len(), 1);

        let still_pending = [challenge(OTHER_METHOD, "NOT_SUPPLIED")];
        match pending_with_keys(&store, &still_pending) {
            Err(OnboardError::Did { did, .. }) => assert_eq!(did, OTHER_METHOD),
            _ => panic!("expected Did"),
        }
    }

    #[test]
    fn a_missing_key_fails_before_any_proof_is_created() {
        let (_directory, store) = store_with(KNOWN);
        let challenges = vec![
            challenge(KNOWN, "NOT_SUPPLIED"),
            challenge(UNKNOWN, "NOT_SUPPLIED"),
        ];
        match pending_with_keys(&store, &challenges) {
            Err(OnboardError::KeysMissing(missing)) => assert_eq!(missing, UNKNOWN),
            _ => panic!("expected KeysMissing"),
        }
    }

    // Creates a DID with its keys in `store` and its log in `<directory>/<key store hash>.jsonl`,
    // where `run_onboard` looks for it.
    fn create_did_with_log(directory: &Path, store: &KeyStore) -> String {
        let known = hashes(store);
        let log_path = directory.join("new.jsonl");
        create_did(store, &log_path);
        let created = store
            .list()
            .unwrap()
            .into_iter()
            .find(|entry| !known.contains(&entry.hash))
            .unwrap();
        fs::rename(log_path, log_path_of(directory, &created.hash)).unwrap();
        created.did
    }

    fn hashes(store: &KeyStore) -> Vec<String> {
        let entries = store.list().unwrap();
        entries.into_iter().map(|entry| entry.hash).collect()
    }

    fn log_path_of(directory: &Path, hash: &str) -> PathBuf {
        directory.join(format!("{hash}.jsonl"))
    }

    fn empty_store() -> (TempDir, KeyStore) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        (directory, store)
    }

    fn challenge_json(did: &str, status: &str) -> Value {
        json!({ "did": did, "nonce": format!("nonce-for-{did}"), "status": status })
    }

    fn submission(results: &[Value]) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "id": "submission",
            "status": "UNSUBMITTED",
            "submittedAt": null,
            "proofOfPossessions": results
        }))
    }

    // A trust registry with these challenges. The test fails if proofs are submitted although
    // `submission` is `None`, or if they are not submitted in exactly one request otherwise.
    fn registry(challenges: &[Value], submission: Option<ResponseTemplate>) -> MockServer {
        let expected_submissions = if submission.is_some() { 1 } else { 0 };
        block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(challenges))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(submission.unwrap_or(ResponseTemplate::new(500)))
                .expect(expected_submissions)
                .mount(&server)
                .await;
            server
        })
    }

    fn run_onboard(
        directory: &Path,
        store: &KeyStore,
        server: &MockServer,
        dry_run: bool,
    ) -> Result<(), OnboardError> {
        let client = TrustRegistryClient::with_http(server.uri(), Client::new());
        let token = AccessToken::new("test-token".to_string());
        let ttl = NonZeroU64::new(3600).unwrap();
        onboard(store, &client, &token, dry_run, |entry, nonce| {
            let log_path = log_path_of(directory, entry.hash());
            create_pop_jwt(entry, KeyRole::Assertion, None, Some(&log_path), nonce, ttl)
        })
    }

    // The (issuer, nonce) pairs of the proofs of possession the registry received.
    fn submitted_proofs(server: &MockServer) -> Vec<(String, String)> {
        let requests = block_on(server.received_requests()).unwrap();
        let submission = requests.last().unwrap();
        let body: Value = serde_json::from_slice(&submission.body).unwrap();
        let mut proofs = Vec::new();
        for jwt in body["proofOfPossessions"].as_array().unwrap() {
            let payload = CompactJws::from_str(jwt.as_str().unwrap()).unwrap().payload;
            let claim = |name: &str| payload.get(name).unwrap().as_str().unwrap().to_string();
            proofs.push((claim("iss"), claim("nonce")));
        }
        proofs
    }

    #[test]
    fn only_pending_challenges_are_answered_each_with_its_own_nonce() {
        let (directory, store) = empty_store();
        let first = create_did_with_log(directory.path(), &store);
        let second = create_did_with_log(directory.path(), &store);
        let server = registry(
            &[
                challenge_json(&first, "NOT_SUPPLIED"),
                challenge_json(ALREADY_VALID, "VALID"),
                challenge_json(&second, "NOT_SUPPLIED"),
            ],
            Some(submission(&[
                challenge_json(&first, "VALID"),
                challenge_json(&second, "VALID"),
            ])),
        );

        run_onboard(directory.path(), &store, &server, false).unwrap();

        assert_eq!(
            submitted_proofs(&server),
            [
                (first.clone(), format!("nonce-for-{first}")),
                (second.clone(), format!("nonce-for-{second}")),
            ]
        );
    }

    #[test]
    fn rejected_proof_is_an_error_naming_the_did() {
        let (directory, store) = empty_store();
        let accepted = create_did_with_log(directory.path(), &store);
        let rejected = create_did_with_log(directory.path(), &store);
        let server = registry(
            &[
                challenge_json(&accepted, "NOT_SUPPLIED"),
                challenge_json(&rejected, "NOT_SUPPLIED"),
            ],
            Some(submission(&[
                challenge_json(&accepted, "VALID"),
                challenge_json(&rejected, "NOT_SUPPLIED"),
            ])),
        );

        match run_onboard(directory.path(), &store, &server, false) {
            Err(OnboardError::Rejected(dids)) => assert_eq!(dids, rejected),
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    #[test]
    fn failed_submission_is_an_error() {
        let (directory, store) = empty_store();
        let did = create_did_with_log(directory.path(), &store);
        let server = registry(
            &[challenge_json(&did, "NOT_SUPPLIED")],
            Some(ResponseTemplate::new(400).set_body_string("invalid proof")),
        );
        assert!(matches!(
            run_onboard(directory.path(), &store, &server, false),
            Err(OnboardError::Registry(RegistryError::HttpStatus {
                status: 400,
                ..
            }))
        ));
    }

    #[test]
    fn dry_run_submits_nothing() {
        let (directory, store) = empty_store();
        let did = create_did_with_log(directory.path(), &store);
        let server = registry(&[challenge_json(&did, "NOT_SUPPLIED")], None);
        run_onboard(directory.path(), &store, &server, true).unwrap();
    }

    #[test]
    fn nothing_is_submitted_if_one_did_has_no_keys() {
        let (directory, store) = empty_store();
        let did = create_did_with_log(directory.path(), &store);
        let server = registry(
            &[
                challenge_json(&did, "NOT_SUPPLIED"),
                challenge_json(UNKNOWN, "NOT_SUPPLIED"),
            ],
            None,
        );
        assert!(matches!(
            run_onboard(directory.path(), &store, &server, false),
            Err(OnboardError::KeysMissing(_))
        ));
    }

    #[test]
    fn nothing_is_submitted_if_one_proof_cannot_be_created() {
        let (directory, store) = empty_store();
        let complete = create_did_with_log(directory.path(), &store);
        let without_log = DID::from_str(KNOWN).unwrap();
        store.commit(StagedKeys::generate(), &without_log).unwrap();
        let server = registry(
            &[
                challenge_json(&complete, "NOT_SUPPLIED"),
                challenge_json(KNOWN, "NOT_SUPPLIED"),
            ],
            None,
        );
        match run_onboard(directory.path(), &store, &server, false) {
            Err(OnboardError::Pop { did, .. }) => assert_eq!(*did, without_log),
            other => panic!("expected Pop, got {other:?}"),
        }
    }

    #[test]
    fn nothing_is_submitted_if_one_did_is_deactivated() {
        let (directory, store) = empty_store();
        let active = create_did_with_log(directory.path(), &store);
        let deactivated = create_did_with_log(directory.path(), &store);
        let entry = store.lookup(&DID::from_str(&deactivated).unwrap());
        let hash = entry.unwrap().unwrap().hash().to_string();
        deactivate_did(&store, &log_path_of(directory.path(), &hash));
        let server = registry(
            &[
                challenge_json(&active, "NOT_SUPPLIED"),
                challenge_json(&deactivated, "NOT_SUPPLIED"),
            ],
            None,
        );

        let error = run_onboard(directory.path(), &store, &server, false).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "cannot create the proof of possession for {deactivated}: \
                 DID '{deactivated}' is deactivated; its keys are no longer valid"
            )
        );
    }

    #[test]
    fn nothing_is_submitted_if_every_proof_is_already_valid() {
        let (directory, store) = empty_store();
        let server = registry(&[challenge_json(ALREADY_VALID, "VALID")], None);
        run_onboard(directory.path(), &store, &server, false).unwrap();
    }

    #[test]
    fn submission_without_dids_is_an_error() {
        let (directory, store) = empty_store();
        let server = registry(&[], None);
        assert!(matches!(
            run_onboard(directory.path(), &store, &server, false),
            Err(OnboardError::NoChallenges)
        ));
    }

    #[test]
    fn missing_api_url_is_refused() {
        let (_directory, store) = empty_store();
        let args = OnboardArgs {
            trust_registry_api_url: None,
            ttl: NonZeroU64::new(3600).unwrap(),
            dry_run: false,
        };
        assert!(matches!(
            cmd_onboard(&store, args),
            Err(OnboardError::ApiUrlMissing)
        ));
    }
}
