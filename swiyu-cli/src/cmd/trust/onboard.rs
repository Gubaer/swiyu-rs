use swiyu_core::did::DID;
use swiyu_registries::trust::{ProofOfPossessionChallenge, TrustOnboardingSubmission};

use crate::cmd::pop::create::{CreatePopError, create_pop_jwt};
use crate::keystore::{KeyRole, KeyStore, KeyStoreEntry, KeyStoreError};
use crate::swiyu::{self, SwiyuError};

pub struct OnboardArgs {
    pub trust_registry_api_url: Option<String>,
    pub ttl: u64,
    pub dry_run: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum OnboardError {
    #[error("--trust-registry-api-url or SWIYU_TRUST_REGISTRY_API_URL is required")]
    ApiUrlMissing,
    #[error("--ttl must be a positive integer")]
    InvalidTtl,
    #[error(
        "the trust onboarding submission lists no DIDs; select the DIDs in the SWIYU Service Portal first"
    )]
    NoChallenges,
    #[error(
        "no key store entry for {0}; the proofs of possession must be submitted together, so none were sent"
    )]
    KeysMissing(String),
    #[error("cannot create the proof of possession for {did}: {source}")]
    Pop {
        did: Box<DID>,
        #[source]
        source: Box<CreatePopError>,
    },
    #[error("the trust registry did not accept the proof of possession for {0}")]
    Rejected(String),
    #[error(transparent)]
    Swiyu(#[from] SwiyuError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

/// Runs the API part of the SWIYU trust onboarding: fetches a challenge for
/// every DID selected in the Service Portal, signs a proof of possession for
/// each DID that has none yet with its assertion key, and submits all of
/// them in one request. Submitting the application itself stays a step in
/// the Service Portal.
pub fn cmd_onboard(store: &KeyStore, args: OnboardArgs) -> Result<(), OnboardError> {
    if args.ttl == 0 {
        return Err(OnboardError::InvalidTtl);
    }
    let api_url = args
        .trust_registry_api_url
        .ok_or(OnboardError::ApiUrlMissing)?;

    let challenges = swiyu::fetch_onboarding_challenges(&api_url)?;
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
        let jwt = create_pop_jwt(
            entry,
            KeyRole::Assertion,
            None,
            None,
            &challenge.nonce,
            args.ttl,
        )
        .map_err(|source| OnboardError::Pop {
            did: Box::new(challenge.did.clone()),
            source: Box::new(source),
        })?;
        proofs_of_possession.push(jwt);
    }

    if args.dry_run {
        println!(
            "Dry run: created {} proof(s) of possession; nothing was submitted.",
            proofs_of_possession.len()
        );
        return Ok(());
    }

    let submission = swiyu::submit_proofs_of_possession(&api_url, &proofs_of_possession)?;
    println!(
        "Submitted {} proof(s) of possession:",
        proofs_of_possession.len()
    );
    print_challenges(&submission.proof_of_possessions);
    print_submission_status(&submission);

    let mut rejected = Vec::new();
    for (challenge, _) in &pending {
        if !submission.accepted_proof_for(&challenge.did) {
            rejected.push(challenge.did.to_string());
        }
    }
    if rejected.is_empty() {
        Ok(())
    } else {
        Err(OnboardError::Rejected(rejected.join(", ")))
    }
}

/// The challenges without a valid proof of possession, each with its key
/// store entry. Fails if any of them has no key store entry, before a single
/// proof is created.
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
        match store.lookup(&challenge.did)? {
            Some(entry) => pending.push((challenge, entry)),
            None => missing.push(challenge.did.to_string()),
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
            Some(verified_at) => println!(
                "  {:<13} {} (verified {verified_at})",
                challenge.status, challenge.did
            ),
            None => println!("  {:<13} {}", challenge.status, challenge.did),
        }
    }
}

fn print_submission_status(submission: &TrustOnboardingSubmission) {
    println!("Submission {}: {}", submission.id, submission.status);
    if submission.is_unsubmitted() {
        println!(
            "Next step: submit the application in the SWIYU Service Portal. Accepting the \
             proofs of possession does not submit it."
        );
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    fn challenge(did: &str, status: &str) -> ProofOfPossessionChallenge {
        ProofOfPossessionChallenge {
            did: DID::from_str(did).unwrap(),
            nonce: format!("nonce-for-{did}"),
            status: status.to_string(),
            verified_at: None,
        }
    }

    fn store_with(did: &str) -> (tempfile::TempDir, KeyStore) {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        store
            .commit(KeyStore::generate().unwrap(), &DID::from_str(did).unwrap())
            .unwrap();
        (directory, store)
    }

    const KNOWN: &str = "did:webvh:QmKnown:example.com";
    const ALREADY_VALID: &str = "did:webvh:QmValid:example.com";
    const UNKNOWN: &str = "did:webvh:QmUnknown:example.com";

    #[test]
    fn valid_challenges_are_skipped_and_pending_ones_get_their_keys() {
        let (_directory, store) = store_with(KNOWN);
        let challenges = vec![
            challenge(ALREADY_VALID, "VALID"),
            challenge(KNOWN, "NOT_SUPPLIED"),
        ];
        let pending = pending_with_keys(&store, &challenges).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0.did.to_string(), KNOWN);
        assert_eq!(pending[0].1.did().to_string(), KNOWN);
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
}
