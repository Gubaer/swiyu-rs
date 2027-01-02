// Creates DID logs and appends entries to them.

use std::str::FromStr;

use ed25519_dalek::{SigningKey, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::VerifyingKey as EcdsaVerifyingKey;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};

use super::entry_edits::{finish_genesis_entry, finish_update_entry};
use super::scid::derive_key_hash;
use super::verify::DIDLogVerifyError;
use super::{DIDLog, DIDLogEntry, VerifiedDIDLog};
use crate::did::{DID, DIDError};
use crate::diddoc::{
    DIDDoc, DIDDocError, DocumentKey, PublicKeyMultibase, VerificationRelationship,
};
use crate::jws::{JwsVerifyError, VerifyingKey};
use crate::key_id::{KeyIdError, VerificationMethodId};

/// What the first entry of a DID log contains, see [`VerifiedDIDLog::create`].
#[derive(Debug, Clone)]
pub struct Genesis {
    /// The DID without SCID, from [`DID::from_log_url`].
    pub did: DID,
    /// The key for the relationship `authentication`.
    pub authentication_key: EcdsaVerifyingKey,
    /// The key for the relationship `assertionMethod`. It signs credentials and statements.
    pub assertion_key: EcdsaVerifyingKey,
    /// The keys of which one has to sign the next entry. Not empty switches on key pre-rotation:
    /// whoever steals the current update key can't change the DID with it.
    pub next_update_keys: Vec<Ed25519VerifyingKey>,
}

/// Which keys of a DID to replace, see [`VerifiedDIDLog::rotate_keys`]. `None` keeps a key.
#[derive(Debug, Clone, Default)]
pub struct KeyRotation {
    /// The new key for the relationship `authentication`.
    pub authentication_key: Option<EcdsaVerifyingKey>,
    /// The new key for the relationship `assertionMethod`.
    pub assertion_key: Option<EcdsaVerifyingKey>,
    /// The key that signs the entries after this one.
    ///
    /// Leave it out if key pre-rotation is active: the key that signs this entry is then the new
    /// update key.
    pub update_key: Option<Ed25519VerifyingKey>,
    /// The keys of which one has to sign the next entry (key pre-rotation). An empty list ends key
    /// pre-rotation. Required if key pre-rotation is active.
    pub next_update_keys: Option<Vec<Ed25519VerifyingKey>>,
}

/// The reason why a DID log cannot be created or changed. An existing log stays as it was.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub enum DIDLogUpdateError {
    /// The DID of a new log, given as value, already has an SCID.
    #[error("DID '{0}' already has an SCID; a new DID gets it from its first log entry")]
    DidWithScid(String),
    /// The authentication key and the assertion key are the same key.
    #[error("the authentication key and the assertion key must be different keys")]
    IdenticalKeys,
    /// The SCID of the new log is not valid.
    #[error("{0}")]
    Did(#[from] DIDError),
    /// The DID is deactivated, which is final.
    #[error("the DID is deactivated and cannot be changed")]
    Deactivated,
    /// Key pre-rotation is active, but [`KeyRotation::next_update_keys`] is not set.
    #[error("the DID uses key pre-rotation: state the next update keys, or none to end it")]
    MissingNextUpdateKeys,
    /// Key pre-rotation is active, and [`KeyRotation::update_key`] is not the key that signs.
    #[error("the DID uses key pre-rotation: the new update key has to sign the entry itself")]
    UpdateKeyDoesNotSign,
    /// The newest entry does not contain a valid DID document.
    #[error("the previous DID document is malformed: {0}")]
    PreviousDocument(#[source] DIDDocError),
    /// The newest DID document has no key for the relationship given as value.
    #[error("the previous DID document has no {0} key")]
    PreviousKeyMissing(&'static str),
    /// The id of a key in the newest DID document is not valid.
    #[error("invalid verification method id in the previous DID document: {0}")]
    PreviousKeyId(#[source] KeyIdError),
    /// A key to be kept is not valid.
    #[error("cannot read the {relationship} key of the previous DID document: {source}")]
    PreviousKey {
        /// The relationship of the key.
        relationship: &'static str,
        /// The underlying error.
        #[source]
        source: JwsVerifyError,
    },
    /// A key to be kept, for the relationship given as value, is not a P-256 key.
    #[error("the {0} key of the previous DID document is not a P-256 key")]
    PreviousKeyNotP256(&'static str),
    /// The log would not be valid with the new entry. The usual reason is that it was signed with a
    /// key that may not sign it.
    #[error("the DID log would not be valid: {0}")]
    InvalidLog(#[from] DIDLogVerifyError),
}

impl VerifiedDIDLog {
    /// Creates a DID and its log, with a DID document in the Swiss profile.
    ///
    /// `update_key` signs the first entry and, without key pre-rotation, the next one. Save it
    /// before you publish the log: nobody can change the DID without it. The [`did`][Self::did] of
    /// the returned log has the SCID.
    ///
    /// See the [module][super] for an example.
    ///
    /// # Errors
    ///
    /// Returns [`DIDLogUpdateError::DidWithScid`] if the DID already has an SCID, and
    /// [`DIDLogUpdateError::IdenticalKeys`] if the authentication key is also the assertion key.
    pub fn create(genesis: Genesis, update_key: &SigningKey) -> Result<Self, DIDLogUpdateError> {
        if genesis.did.scid().is_some() {
            return Err(DIDLogUpdateError::DidWithScid(genesis.did.to_string()));
        }
        if genesis.authentication_key == genesis.assertion_key {
            return Err(DIDLogUpdateError::IdenticalKeys);
        }
        let entry = DIDLogEntry::new_genesis(
            &PublicKeyMultibase::from(&update_key.verifying_key()).to_string(),
            &key_hashes(&genesis.next_update_keys),
            &genesis.did,
            &genesis.authentication_key,
            &genesis.assertion_key,
            &version_time(None),
        );
        let (entry, scid) = finish_genesis_entry(entry, update_key);
        let did = genesis.did.with_scid(scid)?;
        Ok(DIDLog::new(vec![finished_entry(&entry)]).verify(&did)?)
    }

    /// Appends an entry that replaces keys of the DID, and starts, continues or ends key
    /// pre-rotation.
    ///
    /// `signing_key` is
    ///
    /// - without key pre-rotation, one of the current [`update_keys`][Self::update_keys],
    /// - with key pre-rotation, one of the keys the previous entry announced as next update keys.
    ///
    /// A new authentication or assertion key gets a new key id: `assert-key-02` follows
    /// `assert-key-01`. The new DID document contains one key for each of the two relationships and
    /// nothing else. If the previous one has further keys or services, they are dropped.
    ///
    /// # Errors
    ///
    /// Returns a [`DIDLogUpdateError`] if the DID is deactivated, if `signing_key` may not sign the
    /// entry, if the rotation does not fit key pre-rotation, if a new key makes the authentication
    /// key and the assertion key the same, or if a key of the previous DID document cannot be read.
    /// The log is not changed then.
    pub fn rotate_keys(
        &mut self,
        rotation: KeyRotation,
        signing_key: &SigningKey,
    ) -> Result<(), DIDLogUpdateError> {
        if self.is_deactivated() {
            return Err(DIDLogUpdateError::Deactivated);
        }
        let signing_public_key = signing_key.verifying_key();
        let is_pre_rotation_active = !self.next_key_hashes().is_empty();
        let new_update_key = if is_pre_rotation_active {
            if rotation.next_update_keys.is_none() {
                return Err(DIDLogUpdateError::MissingNextUpdateKeys);
            }
            if rotation
                .update_key
                .is_some_and(|key| key != signing_public_key)
            {
                return Err(DIDLogUpdateError::UpdateKeyDoesNotSign);
            }
            Some(signing_public_key)
        } else {
            rotation.update_key
        };
        let next_key_hashes = match rotation.next_update_keys {
            Some(keys) if is_pre_rotation_active || !keys.is_empty() => Some(key_hashes(&keys)),
            Some(_) | None => None,
        };

        // A DID that already has one key for both can still change its update key.
        let sets_document_key =
            rotation.authentication_key.is_some() || rotation.assertion_key.is_some();

        let latest = self.latest_entry();
        let previous_document =
            DIDDoc::try_from(latest.state()).map_err(DIDLogUpdateError::PreviousDocument)?;
        let authentication = document_key(
            &previous_document,
            VerificationRelationship::Authentication,
            rotation.authentication_key,
        )?;
        let assertion = document_key(
            &previous_document,
            VerificationRelationship::AssertionMethod,
            rotation.assertion_key,
        )?;
        if sets_document_key && authentication.public_key == assertion.public_key {
            return Err(DIDLogUpdateError::IdenticalKeys);
        }

        let entry = DIDLogEntry::new_rotation(
            latest.version_id(),
            DIDDoc::new_with_key_ids(self.did(), authentication, assertion),
            new_update_key
                .map(|key| PublicKeyMultibase::from(&key).to_string())
                .as_deref(),
            next_key_hashes.as_deref(),
            &version_time(Some(latest.version_time())),
        );
        *self = self.with_entry(entry, signing_key)?;
        Ok(())
    }

    /// Deactivates the DID for good. Its last DID document no longer contains any keys.
    ///
    /// `signing_key` is the same as in [`rotate_keys`][Self::rotate_keys]. If key pre-rotation is
    /// active, two entries are appended, because it has to end first.
    ///
    /// # Errors
    ///
    /// Returns [`DIDLogUpdateError::Deactivated`] if the DID is already deactivated, and
    /// [`DIDLogUpdateError::InvalidLog`] if `signing_key` may not sign the entry. The log is not
    /// changed then.
    pub fn deactivate(&mut self, signing_key: &SigningKey) -> Result<(), DIDLogUpdateError> {
        if self.is_deactivated() {
            return Err(DIDLogUpdateError::Deactivated);
        }
        let mut log = self.clone();
        if !log.next_key_hashes().is_empty() {
            let latest = log.latest_entry();
            let entry = DIDLogEntry::new_pre_rotation_end(
                latest.version_id(),
                latest.state().clone(),
                &PublicKeyMultibase::from(&signing_key.verifying_key()).to_string(),
                &version_time(Some(latest.version_time())),
            );
            log = log.with_entry(entry, signing_key)?;
        }
        let latest = log.latest_entry();
        let entry = DIDLogEntry::new_deactivation(
            latest.version_id(),
            latest.state().clone(),
            &version_time(Some(latest.version_time())),
        );
        *self = log.with_entry(entry, signing_key)?;
        Ok(())
    }

    // The log is verified again, so that a mistake cannot make the DID unusable.
    fn with_entry(
        &self,
        entry: DIDLogEntry,
        signing_key: &SigningKey,
    ) -> Result<Self, DIDLogUpdateError> {
        let sequence_number = self.entries().len() as u32 + 1;
        let (entry, _version_id) = finish_update_entry(entry, sequence_number, signing_key);
        let mut entries = self.entries().to_vec();
        entries.push(finished_entry(&entry));
        Ok(DIDLog::new(entries).verify(self.did())?)
    }
}

fn finished_entry(entry: &Value) -> DIDLogEntry {
    DIDLogEntry::try_from(entry).expect("it was written from a DIDLogEntry")
}

fn key_hashes(keys: &[Ed25519VerifyingKey]) -> Vec<String> {
    keys.iter()
        .map(|key| derive_key_hash(&PublicKeyMultibase::from(key).to_string()))
        .collect()
}

// The key for `relationship` in the new DID document. A new key gets the previous key id with the
// number counted up, so that a key id never names two different keys over the DID's history.
fn document_key(
    previous_document: &DIDDoc,
    relationship: VerificationRelationship,
    new_key: Option<EcdsaVerifyingKey>,
) -> Result<DocumentKey, DIDLogUpdateError> {
    let methods = previous_document.methods_for(relationship);
    let method = methods
        .first()
        .ok_or(DIDLogUpdateError::PreviousKeyMissing(relationship.name()))?;
    let key_id = VerificationMethodId::from_str(method.id())
        .map_err(DIDLogUpdateError::PreviousKeyId)?
        .fragment;
    if let Some(public_key) = new_key {
        return Ok(DocumentKey {
            key_id: next_key_id(&key_id),
            public_key,
        });
    }
    match VerifyingKey::try_from(*method) {
        Ok(VerifyingKey::EcdsaP256(key)) => Ok(DocumentKey {
            key_id,
            public_key: key,
        }),
        Ok(VerifyingKey::Ed25519(_)) => {
            Err(DIDLogUpdateError::PreviousKeyNotP256(relationship.name()))
        }
        Err(source) => Err(DIDLogUpdateError::PreviousKey {
            relationship: relationship.name(),
            source,
        }),
    }
}

// Counts up the number at the end of a key id, keeping its zero padding:
// `assert-key-01` → `assert-key-02`, `key-9` → `key-10`. An id without a
// trailing number gets `-02`, since it was the first key of its role.
fn next_key_id(key_id: &str) -> String {
    if let Some((stem, number)) = key_id.rsplit_once('-')
        && !number.is_empty()
        && number.chars().all(|character| character.is_ascii_digit())
        && let Ok(value) = number.parse::<u64>()
        && let Some(next) = value.checked_add(1)
    {
        let width = number.len();
        return format!("{stem}-{next:0width$}");
    }
    format!("{key_id}-02")
}

// The `versionTime` of a new entry. Backdated by 5 s so a small client/server
// clock skew doesn't push it past the registry's "now" (the SWIYU registry
// rejects entries whose versionTime is not strictly in the past), but never
// earlier than one second after the previous entry's versionTime.
fn version_time(previous: Option<&str>) -> String {
    let now = OffsetDateTime::now_utc() - Duration::seconds(5);
    let previous = previous
        .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
        .map(|time| time.to_offset(UtcOffset::UTC));
    let candidate = match previous {
        Some(previous) => {
            let bumped = previous.saturating_add(Duration::seconds(1));
            if bumped > now { bumped } else { now }
        }
        None => now,
    };
    candidate
        .truncate_to_second()
        .format(&Rfc3339)
        // Formatting fails only for years outside 0 to 9999 and for offsets with seconds.
        .expect("candidate is a UTC time between now and the year 9999")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::test_support::{ed25519_key, genesis, issuer, p256_public_key};

    // A DID with the update key `ed25519_key(7)` and key pre-rotation to `ed25519_key(8)`.
    fn log_with_pre_rotation() -> VerifiedDIDLog {
        let genesis = Genesis {
            next_update_keys: vec![ed25519_key(8).verifying_key()],
            ..genesis()
        };
        VerifiedDIDLog::create(genesis, &ed25519_key(7)).unwrap()
    }

    fn key_ids(log: &VerifiedDIDLog) -> Vec<String> {
        let prefix = format!("{}#", log.did());
        let document = log.did_doc().unwrap();
        let methods = document.verification_method().iter();
        methods
            .map(|method| method.id().strip_prefix(&prefix).unwrap().to_string())
            .collect()
    }

    fn public_key(log: &VerifiedDIDLog, relationship: VerificationRelationship) -> VerifyingKey {
        let document = log.did_doc().unwrap();
        VerifyingKey::try_from(document.methods_for(relationship)[0]).unwrap()
    }

    #[test]
    fn created_did_has_an_scid_and_the_given_keys() {
        let log = issuer();
        assert!(log.did().scid().is_some());
        assert_eq!(log.did().domain(), "issuer.example.com");
        assert_eq!(
            log.update_keys(),
            [PublicKeyMultibase::from(&ed25519_key(7).verifying_key()).to_string()]
        );
        assert!(log.next_key_hashes().is_empty());
        assert_eq!(key_ids(&log), ["auth-key-01", "assert-key-01"]);
    }

    #[test]
    fn did_that_already_has_an_scid_cannot_be_created() {
        let genesis = Genesis {
            did: issuer().did().clone(),
            ..genesis()
        };
        assert!(matches!(
            VerifiedDIDLog::create(genesis, &ed25519_key(7)),
            Err(DIDLogUpdateError::DidWithScid(_))
        ));
    }

    #[test]
    fn did_with_one_key_for_both_relationships_cannot_be_created() {
        let genesis = Genesis {
            assertion_key: p256_public_key(1),
            ..genesis()
        };
        assert!(matches!(
            VerifiedDIDLog::create(genesis, &ed25519_key(7)),
            Err(DIDLogUpdateError::IdenticalKeys)
        ));
    }

    #[test]
    fn rotation_replaces_only_the_given_keys() {
        let mut log = issuer();
        let authentication = public_key(&log, VerificationRelationship::Authentication);
        let assertion = public_key(&log, VerificationRelationship::AssertionMethod);

        let rotation = KeyRotation {
            assertion_key: Some(p256_public_key(3)),
            ..KeyRotation::default()
        };
        log.rotate_keys(rotation, &ed25519_key(7)).unwrap();

        assert_eq!(key_ids(&log), ["auth-key-01", "assert-key-02"]);
        assert_eq!(
            public_key(&log, VerificationRelationship::Authentication),
            authentication
        );
        assert_ne!(
            public_key(&log, VerificationRelationship::AssertionMethod),
            assertion
        );
        assert_eq!(
            Value::from(log.latest_entry().parameters().clone()),
            json!({})
        );
    }

    #[test]
    fn rotation_to_one_key_for_both_relationships_is_rejected() {
        let mut log = issuer();
        let kept_authentication_key = KeyRotation {
            assertion_key: Some(p256_public_key(1)),
            ..KeyRotation::default()
        };
        let two_new_keys = KeyRotation {
            authentication_key: Some(p256_public_key(3)),
            assertion_key: Some(p256_public_key(3)),
            ..KeyRotation::default()
        };
        for rotation in [kept_authentication_key, two_new_keys] {
            assert!(matches!(
                log.rotate_keys(rotation, &ed25519_key(7)),
                Err(DIDLogUpdateError::IdenticalKeys)
            ));
        }
        assert_eq!(log.entries().len(), 1, "the log is not changed");
    }

    #[test]
    fn did_with_one_key_for_both_relationships_can_change_its_update_key() {
        let signing_key = ed25519_key(7);
        let genesis = genesis();
        // `create` rejects such a DID, but other tools may have created it.
        let entry = DIDLogEntry::new_genesis(
            &PublicKeyMultibase::from(&signing_key.verifying_key()).to_string(),
            &[],
            &genesis.did,
            &p256_public_key(1),
            &p256_public_key(1),
            &version_time(None),
        );
        let (entry, scid) = finish_genesis_entry(entry, &signing_key);
        let did = genesis.did.with_scid(scid).unwrap();
        let log = DIDLog::new(vec![finished_entry(&entry)]);
        let mut log = log.verify(&did).unwrap();

        let rotation = KeyRotation {
            update_key: Some(ed25519_key(9).verifying_key()),
            ..KeyRotation::default()
        };
        log.rotate_keys(rotation, &signing_key).unwrap();
        assert_eq!(log.entries().len(), 2);
    }

    #[test]
    fn new_update_key_signs_from_the_next_entry_on() {
        let mut log = issuer();
        let rotation = KeyRotation {
            update_key: Some(ed25519_key(9).verifying_key()),
            ..KeyRotation::default()
        };
        log.rotate_keys(rotation, &ed25519_key(7)).unwrap();

        let error = log
            .rotate_keys(KeyRotation::default(), &ed25519_key(7))
            .unwrap_err();
        assert!(matches!(
            error,
            DIDLogUpdateError::InvalidLog(DIDLogVerifyError::ProofKeyNotAuthorized { .. })
        ));
        assert_eq!(log.entries().len(), 2, "the log is not changed");

        log.rotate_keys(KeyRotation::default(), &ed25519_key(9))
            .unwrap();
        assert_eq!(log.entries().len(), 3);
    }

    #[test]
    fn pre_rotation_is_continued_and_ended_by_the_announced_keys() {
        let mut log = log_with_pre_rotation();

        let without_next_keys = KeyRotation::default();
        assert!(matches!(
            log.rotate_keys(without_next_keys, &ed25519_key(8)),
            Err(DIDLogUpdateError::MissingNextUpdateKeys)
        ));
        let with_next_keys = |keys| KeyRotation {
            next_update_keys: Some(keys),
            ..KeyRotation::default()
        };
        assert!(matches!(
            log.rotate_keys(with_next_keys(vec![]), &ed25519_key(7)),
            Err(DIDLogUpdateError::InvalidLog(
                DIDLogVerifyError::UpdateKeyNotCommitted { .. }
            ))
        ));
        let with_another_update_key = KeyRotation {
            update_key: Some(ed25519_key(9).verifying_key()),
            ..with_next_keys(vec![])
        };
        assert!(matches!(
            log.rotate_keys(with_another_update_key, &ed25519_key(8)),
            Err(DIDLogUpdateError::UpdateKeyDoesNotSign)
        ));

        let next_keys = vec![ed25519_key(9).verifying_key()];
        log.rotate_keys(with_next_keys(next_keys), &ed25519_key(8))
            .unwrap();
        assert_eq!(log.next_key_hashes().len(), 1);
        log.rotate_keys(with_next_keys(vec![]), &ed25519_key(9))
            .unwrap();
        assert!(log.next_key_hashes().is_empty());
        assert_eq!(
            log.update_keys(),
            [PublicKeyMultibase::from(&ed25519_key(9).verifying_key()).to_string()]
        );
    }

    #[test]
    fn deactivation_is_final() {
        let mut log = issuer();
        assert!(log.deactivate(&ed25519_key(8)).is_err());
        assert!(!log.is_deactivated());

        log.deactivate(&ed25519_key(7)).unwrap();
        assert!(log.is_deactivated());
        assert!(log.update_keys().is_empty());
        assert!(matches!(
            log.deactivate(&ed25519_key(7)),
            Err(DIDLogUpdateError::Deactivated)
        ));
        assert!(matches!(
            log.rotate_keys(KeyRotation::default(), &ed25519_key(7)),
            Err(DIDLogUpdateError::Deactivated)
        ));
    }

    #[test]
    fn deactivation_ends_pre_rotation_first() {
        let mut log = log_with_pre_rotation();
        log.deactivate(&ed25519_key(8)).unwrap();
        assert_eq!(log.entries().len(), 3);
        assert!(log.is_deactivated());
    }

    #[test]
    fn key_id_is_counted_up() {
        for (key_id, expected) in [
            ("assert-key-01", "assert-key-02"),
            ("auth-key-09", "auth-key-10"),
            ("key-9", "key-10"),
            ("key-99", "key-100"),
            ("my-key", "my-key-02"),
            ("key-18446744073709551615", "key-18446744073709551615-02"),
        ] {
            assert_eq!(next_key_id(key_id), expected);
        }
    }

    #[test]
    fn version_time_without_previous_is_in_the_past_in_whole_seconds() {
        let text = version_time(None);
        let time = OffsetDateTime::parse(&text, &Rfc3339).unwrap();
        assert!(time < OffsetDateTime::now_utc());
        assert!(text.ends_with('Z'));
        assert!(!text.contains('.'), "no fractional seconds: {text}");
    }

    #[test]
    fn version_time_is_after_the_previous_entry() {
        // Comfortably in the future, so the clamp must take effect.
        let previous = "2099-01-01T00:00:00Z";
        let text = version_time(Some(previous));
        assert_eq!(text, "2099-01-01T00:00:01Z");
    }

    #[test]
    fn version_time_after_the_last_supported_time_does_not_panic() {
        let last = "9999-12-31T23:59:59Z";
        assert_eq!(version_time(Some(last)), last);
    }
}
