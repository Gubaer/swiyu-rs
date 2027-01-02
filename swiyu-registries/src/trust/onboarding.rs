use serde::Deserialize;
use swiyu_core::did::DID;
use tracing::Instrument;
use tracing::field;

use crate::common::{AccessToken, RegistryError, ensure_success, read_json};
use crate::trust::TrustRegistryApiClient;

const PROOF_OF_POSSESSIONS_PATH: &str =
    "/api/v1/trust/trust-onboarding-submission/proof-of-possessions";

const STATUS_VALID: &str = "VALID";
const STATUS_UNSUBMITTED: &str = "UNSUBMITTED";

/// A DID for which the trust onboarding needs a proof of possession. The DIDs are selected in the
/// SWIYU Service Portal.
///
/// See the [module][crate::trust#trust-onboarding] for an example.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ProofOfPossessionChallenge {
    /// The DID. A string, because it may use a DID method that [`DID`] does not support.
    pub did: String,
    /// The nonce that the proof must contain.
    pub nonce: String,
    /// The status, as sent by the registry. Known values: `NOT_SUPPLIED`, and `VALID` once the
    /// registry accepted a proof.
    pub status: String,
    /// When the registry accepted the proof, as ISO 8601 timestamp. `None` before that.
    pub verified_at: Option<String>,
}

impl ProofOfPossessionChallenge {
    /// Whether the registry has accepted a proof of possession for this DID.
    pub fn is_valid(&self) -> bool {
        self.status == STATUS_VALID
    }
}

/// The application of a business partner for the trust onboarding.
///
/// The registry also sends the names and contact data of persons. They are left out on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct TrustOnboardingSubmission {
    /// The id of the application.
    pub id: String,
    /// The status, as sent by the registry. It is `UNSUBMITTED` until the application is submitted
    /// in the SWIYU Service Portal. Sending the proofs of possession does not submit it.
    pub status: String,
    /// When the application was submitted, as ISO 8601 timestamp. `None` before that.
    pub submitted_at: Option<String>,
    /// The DIDs of the application, and whether their proofs were accepted.
    pub proof_of_possessions: Vec<ProofOfPossessionChallenge>,
}

impl TrustOnboardingSubmission {
    /// Whether the application still has to be submitted in the SWIYU Service Portal.
    pub fn is_unsubmitted(&self) -> bool {
        self.status == STATUS_UNSUBMITTED
    }

    /// Whether the registry accepted a proof of possession for `did`.
    pub fn has_accepted_proof_for(&self, did: &DID) -> bool {
        let did = did.to_string();
        self.proof_of_possessions
            .iter()
            .any(|result| result.did == did && result.is_valid())
    }
}

impl TrustRegistryApiClient {
    /// Fetches the DIDs of the open trust onboarding application, with the nonces for their proofs
    /// of possession. Idempotent: the nonces stay the same.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if the response exceeds 1 MiB.
    /// - [`RegistryError::Json`] if the response is not a list of challenges.
    pub async fn fetch_onboarding_challenges(
        &self,
        token: &AccessToken,
    ) -> Result<Vec<ProofOfPossessionChallenge>, RegistryError> {
        let span = tracing::debug_span!("fetch_onboarding_challenges", status = field::Empty);
        async move {
            let response = self
                .http
                .get(self.proof_of_possessions_url())
                .bearer_auth(token.as_str())
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            let response = ensure_success(response).await?;
            read_json(response, "proof-of-possession challenge list").await
        }
        .instrument(span)
        .await
    }

    /// Submits the proofs of possession, as signed JWTs, for the open trust onboarding application.
    ///
    /// The registry expects the proofs for all DIDs in one call. An `Ok` does not mean that it
    /// accepted them: check each DID with
    /// [`has_accepted_proof_for`][TrustOnboardingSubmission::has_accepted_proof_for].
    ///
    /// If the response is lost, [`fetch_onboarding_challenges`][Self::fetch_onboarding_challenges]
    /// tells which proofs were accepted.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if the response exceeds 1 MiB.
    /// - [`RegistryError::Json`] if the response is not an application.
    pub async fn submit_proofs_of_possession(
        &self,
        token: &AccessToken,
        proofs_of_possession: &[String],
    ) -> Result<TrustOnboardingSubmission, RegistryError> {
        let span = tracing::debug_span!(
            "submit_proofs_of_possession",
            count = proofs_of_possession.len(),
            status = field::Empty,
        );
        async move {
            let body = serde_json::json!({ "proofOfPossessions": proofs_of_possession });
            let response = self
                .http
                .post(self.proof_of_possessions_url())
                .bearer_auth(token.as_str())
                .header("Accept", "application/json")
                .json(&body)
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            let response = ensure_success(response).await?;
            read_json(response, "trust onboarding submission").await
        }
        .instrument(span)
        .await
    }

    fn proof_of_possessions_url(&self) -> String {
        format!("{}{PROOF_OF_POSSESSIONS_PATH}", self.base_url())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(server: &MockServer) -> TrustRegistryApiClient {
        TrustRegistryApiClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
    }

    #[tokio::test]
    async fn challenges_are_parsed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(PROOF_OF_POSSESSIONS_PATH))
            .and(header("Authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "did": "did:webvh:Qm1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                    "nonce": "d8ba9ec9-0e23-44d4-be3f-87016198b102",
                    "status": "NOT_SUPPLIED",
                    "verifiedAt": null
                },
                {
                    "did": "did:webvh:Qm2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                    "nonce": "11111111-0e23-44d4-be3f-87016198b102",
                    "status": "VALID",
                    "verifiedAt": "2026-11-01T13:07:32.587856Z"
                }
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let challenges = client(&server)
            .fetch_onboarding_challenges(&token())
            .await
            .unwrap();

        assert_eq!(challenges.len(), 2);
        assert_eq!(challenges[0].nonce, "d8ba9ec9-0e23-44d4-be3f-87016198b102");
        assert!(!challenges[0].is_valid());
        assert!(challenges[1].is_valid());
        assert_eq!(
            challenges[1].verified_at.as_deref(),
            Some("2026-11-01T13:07:32.587856Z")
        );
    }

    #[tokio::test]
    async fn proofs_are_submitted_in_one_request_and_personal_data_is_ignored() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(PROOF_OF_POSSESSIONS_PATH))
            .and(header("Authorization", "Bearer test-token"))
            .and(body_json(
                serde_json::json!({ "proofOfPossessions": ["jwt-1", "jwt-2"] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "debe957b-96e8-4ca6-80bc-bfac92412653",
                "partnerId": "partner",
                "name": { "default": "Example AG" },
                "contactPerson": { "firstName": "A", "lastName": "B" },
                "type": "REGISTRATION",
                "status": "UNSUBMITTED",
                "submittedAt": null,
                "proofOfPossessions": [
                    {
                        "did": "did:webvh:Qm1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                        "nonce": "n1",
                        "status": "VALID",
                        "verifiedAt": "2026-11-01T13:07:32Z"
                    }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let submission = client(&server)
            .submit_proofs_of_possession(&token(), &["jwt-1".into(), "jwt-2".into()])
            .await
            .unwrap();

        assert_eq!(submission.status, "UNSUBMITTED");
        assert_eq!(submission.submitted_at, None);
        assert!(submission.proof_of_possessions[0].is_valid());
    }

    #[tokio::test]
    async fn rejection_is_http_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(PROOF_OF_POSSESSIONS_PATH))
            .respond_with(ResponseTemplate::new(400).set_body_string("invalid proof"))
            .mount(&server)
            .await;

        let error = client(&server)
            .submit_proofs_of_possession(&token(), &["jwt".into()])
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 400, .. }
        ));
    }

    #[tokio::test]
    async fn unexpected_challenge_body_is_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(PROOF_OF_POSSESSIONS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_onboarding_challenges(&token())
            .await
            .unwrap_err();
        assert!(matches!(error, RegistryError::Json { .. }));
    }

    fn challenge(did: &str, status: &str) -> ProofOfPossessionChallenge {
        ProofOfPossessionChallenge {
            did: did.into(),
            nonce: "nonce".into(),
            status: status.into(),
            verified_at: None,
        }
    }

    #[test]
    fn only_a_valid_result_accepts_the_proof() {
        let submission = TrustOnboardingSubmission {
            id: "submission".into(),
            status: "UNSUBMITTED".into(),
            submitted_at: None,
            proof_of_possessions: vec![
                challenge(
                    "did:webvh:Qm1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                    "VALID",
                ),
                challenge(
                    "did:webvh:Qm2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
                    "NOT_SUPPLIED",
                ),
            ],
        };
        assert!(submission.is_unsubmitted());
        assert!(
            submission.has_accepted_proof_for(
                &"did:webvh:Qm1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
                    .parse()
                    .unwrap()
            )
        );
        assert!(
            !submission.has_accepted_proof_for(
                &"did:webvh:Qm2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
                    .parse()
                    .unwrap()
            )
        );
        assert!(
            !submission.has_accepted_proof_for(
                &"did:webvh:Qm3xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
                    .parse()
                    .unwrap()
            )
        );
    }

    #[tokio::test]
    async fn a_did_of_another_method_does_not_break_the_list() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(PROOF_OF_POSSESSIONS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "did": "did:tdw:Qm1:example.com", "nonce": "n1", "status": "VALID" },
                { "did": "did:webvh:Qm2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com", "nonce": "n2", "status": "NOT_SUPPLIED" }
            ])))
            .mount(&server)
            .await;

        let challenges = client(&server)
            .fetch_onboarding_challenges(&token())
            .await
            .unwrap();
        assert_eq!(challenges[0].did, "did:tdw:Qm1:example.com");
        assert_eq!(
            challenges[1].did,
            "did:webvh:Qm2xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"
        );
    }
}
