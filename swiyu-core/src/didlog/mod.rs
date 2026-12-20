pub mod entry_edits;
pub mod scid;
pub mod verify;

use serde_json::{Map, Value, json};
use std::str::FromStr;

use crate::did::{DID, DIDError, METHOD_VERSION, SCID_PLACEHOLDER};
use crate::diddoc::public_keys::P256PublicKey;
use crate::diddoc::{DIDDoc, DIDDocError};

pub type DIDLogResult<T> = Result<T, DIDLogError>;

#[derive(Debug, thiserror::Error)]
pub enum DIDLogError {
    #[error("invalid format: {0}")]
    InvalidFormat(String),
    #[error("missing required field: {0}")]
    MissingField(String),
    #[error("invalid field type: {0}")]
    InvalidFieldType(String),
    /// A field that did:webvh 1.0 does not define.
    #[error("unknown field: {0}")]
    UnknownField(String),
    /// A line of the JSON Lines log is not JSON.
    #[error("line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    /// A line of the log is JSON but not a valid log entry.
    #[error("line {line}: {source}")]
    Entry {
        line: usize,
        #[source]
        source: Box<DIDLogError>,
    },
}

const ENTRY_FIELDS: [&str; 5] = ["versionId", "versionTime", "parameters", "state", "proof"];

const PARAMETER_FIELDS: [&str; 10] = [
    "method",
    "scid",
    "updateKeys",
    "prerotation",
    "nextKeyHashes",
    "portable",
    "deactivated",
    "ttl",
    "witness",
    "watchers",
];

/// The parameters field of a log entry, controlling DID generation and verification.
#[derive(Debug, Clone)]
pub struct LogParameters {
    // The DID method version string (`did:webvh:1.0`). Present only in the first log entry.
    method: Option<String>,
    // The self-certifying identifier hash. Present only in the first log entry.
    scid: Option<String>,
    update_keys: Option<Vec<String>>,
    // When `true`, the next-key-hashes commitment is active and key rotation takes effect
    // immediately upon publishing the current entry.
    prerotation: Option<bool>,
    next_key_hashes: Option<Vec<String>>,
    portable: Option<bool>,
    deactivated: Option<bool>,
    // How long resolvers may cache the DID document, in seconds. Defaults to 3600 s when
    // absent.
    ttl: Option<u64>,
    witness: Option<Value>,
    watchers: Option<Vec<String>>,
}

impl LogParameters {
    // The parameters object in the DID log spec has this many fields by design.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        method: Option<String>,
        scid: Option<String>,
        update_keys: Option<Vec<String>>,
        prerotation: Option<bool>,
        next_key_hashes: Option<Vec<String>>,
        portable: Option<bool>,
        deactivated: Option<bool>,
        ttl: Option<u64>,
        witness: Option<Value>,
        watchers: Option<Vec<String>>,
    ) -> Self {
        Self {
            method,
            scid,
            update_keys,
            prerotation,
            next_key_hashes,
            portable,
            deactivated,
            ttl,
            witness,
            watchers,
        }
    }

    /// Parameters with every field unset.
    fn empty() -> Self {
        Self::new(None, None, None, None, None, None, None, None, None, None)
    }

    pub fn method(&self) -> Option<&str> {
        self.method.as_deref()
    }

    pub fn scid(&self) -> Option<&str> {
        self.scid.as_deref()
    }

    pub fn update_keys(&self) -> Option<&[String]> {
        self.update_keys.as_deref()
    }

    pub fn prerotation(&self) -> Option<bool> {
        self.prerotation
    }

    pub fn next_key_hashes(&self) -> Option<&[String]> {
        self.next_key_hashes.as_deref()
    }

    pub fn portable(&self) -> Option<bool> {
        self.portable
    }

    pub fn deactivated(&self) -> Option<bool> {
        self.deactivated
    }

    pub fn ttl(&self) -> Option<u64> {
        self.ttl
    }

    pub fn witness(&self) -> Option<&Value> {
        self.witness.as_ref()
    }

    pub fn watchers(&self) -> Option<&[String]> {
        self.watchers.as_deref()
    }
}

/// A single entry in the DID log.
#[derive(Debug, Clone)]
pub struct DIDLogEntry {
    // Unique identifier for this version of the DID document, composed of the sequence number
    // and a hash of the entry (e.g. `1-QmHash…`).
    version_id: String,
    version_time: String,
    parameters: LogParameters,
    // The DID document of this version (the entry's `state`).
    did_doc: Value,
    data_integrity_proofs: Vec<Value>,
}

impl DIDLogEntry {
    pub fn new(
        version_id: String,
        version_time: String,
        parameters: LogParameters,
        did_doc: Value,
        data_integrity_proofs: Vec<Value>,
    ) -> Self {
        Self {
            version_id,
            version_time,
            parameters,
            did_doc,
            data_integrity_proofs,
        }
    }

    /// Constructs the genesis DID-log entry, with `{SCID}` placeholders
    /// in `versionId` and the embedded DID strings. Callers compute the
    /// SCID over this preliminary entry, substitute the placeholders,
    /// then compute the entryHash and append the proof.
    ///
    /// Takes the `authentication` and `assertion` P-256 public keys
    /// (which appear in the DID document) and the `authorized`
    /// public key as its multikey string (which goes into
    /// `parameters.updateKeys`); the caller is responsible for
    /// converting from whatever keystore shape they use.
    ///
    /// `next_key_hashes` are the hashes ([`scid::derive_key_hash`]) of the keys
    /// the next entry may announce. If there are any, the DID uses key
    /// pre-rotation.
    pub fn new_genesis(
        authorized_multikey: &str,
        next_key_hashes: &[String],
        did_placeholder: &DID,
        authentication: &P256PublicKey,
        assertion: &P256PublicKey,
        now: &str,
    ) -> Self {
        let parameters = LogParameters {
            method: Some(METHOD_VERSION.into()),
            scid: Some(SCID_PLACEHOLDER.into()),
            update_keys: Some(vec![authorized_multikey.into()]),
            // The default value, stated explicitly as the DID Toolbox does.
            portable: Some(false),
            next_key_hashes: match next_key_hashes {
                [] => None,
                hashes => Some(hashes.to_vec()),
            },
            ..LogParameters::empty()
        };
        let genesis_doc = DIDDoc::new_genesis(did_placeholder, authentication, assertion);
        Self::new(
            SCID_PLACEHOLDER.into(),
            now.into(),
            parameters,
            Value::from(genesis_doc),
            vec![],
        )
    }

    /// Constructs a key-rotation DID-log entry with `version_id` set to the
    /// predecessor's value, to be finished with
    /// [`entry_edits::finish_update_entry`].
    ///
    /// `new_did_doc` is the complete new DID document: an update entry's
    /// `state` always carries the full document. `new_update_key` is the
    /// multikey of a new authorized key and goes into `parameters.updateKeys`.
    /// `None` keeps the current update key and leaves `parameters` empty,
    /// since update entries carry only changed parameters.
    ///
    /// The entry is signed with the update key active *before* it, so a new
    /// update key only signs the next entry.
    ///
    /// `next_key_hashes` goes into `parameters.nextKeyHashes`: `Some` hashes
    /// commit to the next update key, `Some(&[])` ends key pre-rotation. While
    /// the previous entry commits to its next keys, `new_update_key` and
    /// `next_key_hashes` are both required and `new_update_key` signs the entry.
    pub fn new_rotation(
        prev_version_id: &str,
        new_did_doc: DIDDoc,
        new_update_key: Option<&str>,
        next_key_hashes: Option<&[String]>,
        new_version_time: &str,
    ) -> Self {
        let mut parameters = LogParameters::empty();
        parameters.update_keys = new_update_key.map(|key| vec![key.to_string()]);
        parameters.next_key_hashes = next_key_hashes.map(<[String]>::to_vec);
        Self::new(
            prev_version_id.to_string(),
            new_version_time.to_string(),
            parameters,
            Value::from(new_did_doc),
            vec![],
        )
    }

    /// Constructs a DID-log entry that ends key pre-rotation and changes nothing
    /// else, with `version_id` set to the predecessor's value, to be finished
    /// with [`entry_edits::finish_update_entry`].
    ///
    /// A deactivation needs it as its predecessor: an entry after a commitment
    /// has to announce a committed key, but a deactivation announces none.
    /// `committed_update_key` is the multikey of that key, which signs the entry.
    pub fn new_pre_rotation_end(
        prev_version_id: &str,
        previous_did_doc: Value,
        committed_update_key: &str,
        new_version_time: &str,
    ) -> Self {
        let mut parameters = LogParameters::empty();
        parameters.update_keys = Some(vec![committed_update_key.to_string()]);
        parameters.next_key_hashes = Some(vec![]);
        Self::new(
            prev_version_id.to_string(),
            new_version_time.to_string(),
            parameters,
            previous_did_doc,
            vec![],
        )
    }

    /// Constructs a deactivation DID-log entry with `version_id` set to the
    /// predecessor's value, to be finished with
    /// [`entry_edits::finish_update_entry`].
    ///
    /// `parameters` is `{"deactivated": true, "updateKeys": []}`, so no
    /// further entry can be signed. `previous_did_doc` is the DID document of
    /// the latest entry; it is reduced to `id` and, if present,
    /// `profile_version`, as the DID Toolbox does: a deactivated DID no longer
    /// lists any keys.
    pub fn new_deactivation(
        prev_version_id: &str,
        previous_did_doc: Value,
        new_version_time: &str,
    ) -> Self {
        let mut parameters = LogParameters::empty();
        parameters.update_keys = Some(vec![]);
        parameters.deactivated = Some(true);
        Self::new(
            prev_version_id.to_string(),
            new_version_time.to_string(),
            parameters,
            deactivated_did_doc(&previous_did_doc),
            vec![],
        )
    }

    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    /// Whether this entry deactivates the DID (`parameters.deactivated` is `true`).
    pub fn is_deactivation(&self) -> bool {
        self.parameters.deactivated() == Some(true)
    }

    pub fn version_time(&self) -> &str {
        &self.version_time
    }

    pub fn parameters(&self) -> &LogParameters {
        &self.parameters
    }

    /// The DID document of this version (the entry's `state`).
    pub fn did_doc(&self) -> &Value {
        &self.did_doc
    }

    pub fn data_integrity_proofs(&self) -> &[Value] {
        &self.data_integrity_proofs
    }
}

impl TryFrom<&Value> for LogParameters {
    type Error = DIDLogError;

    fn try_from(v: &Value) -> DIDLogResult<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DIDLogError::InvalidFieldType("parameters must be a JSON object".into())
        })?;
        reject_unknown_fields(obj, &PARAMETER_FIELDS)?;

        Ok(Self {
            method: string_field(obj, "method")?,
            scid: string_field(obj, "scid")?,
            update_keys: string_array_field(obj, "updateKeys")?,
            prerotation: bool_field(obj, "prerotation")?,
            next_key_hashes: string_array_field(obj, "nextKeyHashes")?,
            portable: bool_field(obj, "portable")?,
            deactivated: bool_field(obj, "deactivated")?,
            ttl: u64_field(obj, "ttl")?,
            witness: obj.get("witness").cloned(),
            watchers: string_array_field(obj, "watchers")?,
        })
    }
}

// Writes only the parameters that are set. Adding a default value would change the bytes that the
// SCID, the entry hash and the proof of a received entry are computed over.
impl From<LogParameters> for Value {
    fn from(parameters: LogParameters) -> Self {
        let mut map = Map::new();
        if let Some(v) = &parameters.method {
            map.insert("method".into(), json!(v));
        }
        if let Some(v) = &parameters.scid {
            map.insert("scid".into(), json!(v));
        }
        if let Some(v) = &parameters.update_keys {
            map.insert("updateKeys".into(), json!(v));
        }
        if let Some(v) = parameters.prerotation {
            map.insert("prerotation".into(), json!(v));
        }
        if let Some(v) = &parameters.next_key_hashes {
            map.insert("nextKeyHashes".into(), json!(v));
        }
        if let Some(v) = parameters.portable {
            map.insert("portable".into(), json!(v));
        }
        if let Some(v) = parameters.deactivated {
            map.insert("deactivated".into(), json!(v));
        }
        if let Some(v) = parameters.ttl {
            map.insert("ttl".into(), json!(v));
        }
        if let Some(v) = &parameters.witness {
            map.insert("witness".into(), v.clone());
        }
        if let Some(v) = &parameters.watchers {
            map.insert("watchers".into(), json!(v));
        }
        Value::Object(map)
    }
}

impl From<DIDLogEntry> for Value {
    fn from(entry: DIDLogEntry) -> Self {
        let mut map = Map::new();
        map.insert("versionId".into(), Value::String(entry.version_id));
        map.insert("versionTime".into(), Value::String(entry.version_time));
        map.insert("parameters".into(), Value::from(entry.parameters));
        map.insert("state".into(), entry.did_doc);
        map.insert("proof".into(), Value::Array(entry.data_integrity_proofs));
        Value::Object(map)
    }
}

impl TryFrom<&Value> for DIDLogEntry {
    type Error = DIDLogError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v
            .as_object()
            .ok_or_else(|| DIDLogError::InvalidFormat("log entry must be a JSON object".into()))?;
        reject_unknown_fields(obj, &ENTRY_FIELDS)?;

        let version_id = string_field(obj, "versionId")?
            .ok_or_else(|| DIDLogError::MissingField("versionId".into()))?;

        let version_time = string_field(obj, "versionTime")?
            .ok_or_else(|| DIDLogError::MissingField("versionTime".into()))?;

        let parameters = LogParameters::try_from(
            obj.get("parameters")
                .ok_or_else(|| DIDLogError::MissingField("parameters".into()))?,
        )?;

        let did_doc = obj
            .get("state")
            .ok_or_else(|| DIDLogError::MissingField("state".into()))?;
        if !did_doc.is_object() {
            return Err(DIDLogError::InvalidFieldType(
                "state must be a JSON object (the DID document)".into(),
            ));
        }

        let data_integrity_proofs = obj
            .get("proof")
            .ok_or_else(|| DIDLogError::MissingField("proof".into()))?
            .as_array()
            .ok_or_else(|| DIDLogError::InvalidFieldType("proof must be a JSON array".into()))?
            .clone();

        Ok(Self {
            version_id,
            version_time,
            parameters,
            did_doc: did_doc.clone(),
            data_integrity_proofs,
        })
    }
}

fn deactivated_did_doc(previous_did_doc: &Value) -> Value {
    let mut reduced = Map::new();
    for field in ["id", "profile_version"] {
        if let Some(value) = previous_did_doc.get(field) {
            reduced.insert(field.to_string(), value.clone());
        }
    }
    Value::Object(reduced)
}

/// The full DID log: a sequential list of log entries stored as JSON Lines (did.jsonl).
#[derive(Debug)]
pub struct DIDLog {
    entries: Vec<DIDLogEntry>,
}

impl DIDLog {
    pub fn new(entries: Vec<DIDLogEntry>) -> Self {
        Self { entries }
    }

    pub fn entries(&self) -> &[DIDLogEntry] {
        &self.entries
    }

    /// Returns the DID: the `id` of the newest entry's DID document, or
    /// `None` for an empty log or a document without a string `id`.
    pub fn did(&self) -> Result<Option<DID>, DIDError> {
        let Some(last) = self.entries.last() else {
            return Ok(None);
        };
        match last.did_doc().get("id").and_then(Value::as_str) {
            Some(id) => Ok(Some(DID::from_str(id)?)),
            None => Ok(None),
        }
    }

    /// Returns the current DID document: the newest entry's state, or `None`
    /// for an empty log.
    pub fn did_doc(&self) -> Result<Option<DIDDoc>, DIDDocError> {
        match self.entries.last() {
            Some(last) => Ok(Some(DIDDoc::try_from(last.did_doc())?)),
            None => Ok(None),
        }
    }

    /// Whether the newest entry deactivates the DID. `false` for an empty log.
    ///
    /// The DID document of a deactivated DID may still list keys. They must no
    /// longer be trusted.
    pub fn is_deactivated(&self) -> bool {
        self.entries
            .last()
            .is_some_and(DIDLogEntry::is_deactivation)
    }

    /// Returns the update keys in force after the newest entry. An entry
    /// without `updateKeys` keeps the previous entry's keys, so this is the
    /// value of the newest entry that sets them; empty if none does.
    pub fn update_keys(&self) -> Vec<String> {
        for entry in self.entries.iter().rev() {
            if let Some(keys) = entry.parameters().update_keys() {
                return keys.to_vec();
            }
        }
        Vec::new()
    }

    /// The key hashes the next entry's update keys must match: the
    /// `parameters.nextKeyHashes` of the latest entry that sets them. Not empty
    /// means that key pre-rotation is active.
    pub fn next_key_hashes(&self) -> &[String] {
        for entry in self.entries.iter().rev() {
            if let Some(hashes) = entry.parameters().next_key_hashes() {
                return hashes;
            }
        }
        &[]
    }

    /// Consumes the log and returns its owned entries. Mirrors
    /// `String::into_bytes` / `Vec::into_boxed_slice`. Useful when a
    /// caller needs `Vec<DIDLogEntry>` rather than the borrow that
    /// [`Self::entries`] hands out — for example, an HTTP-client
    /// adapter that parses the JSONL body and surfaces a typed
    /// entry list to its own callers.
    pub fn into_entries(self) -> Vec<DIDLogEntry> {
        self.entries
    }
}

/// Parses a DID log from JSONL text.
///
/// Blank lines are skipped. Each line must be a single JSON value that parses via
/// the `TryFrom<&Value> for DIDLogEntry` impl; on failure, the 1-based line number
/// is included in the error message.
impl FromStr for DIDLog {
    type Err = DIDLogError;

    fn from_str(text: &str) -> DIDLogResult<Self> {
        let mut entries = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_number = i + 1;
            let v: Value = serde_json::from_str(trimmed).map_err(|source| DIDLogError::Json {
                line: line_number,
                source,
            })?;
            let entry = DIDLogEntry::try_from(&v).map_err(|source| DIDLogError::Entry {
                line: line_number,
                source: Box::new(source),
            })?;
            entries.push(entry);
        }
        Ok(DIDLog { entries })
    }
}

// The entry hash and the proof are checked against the typed entry, which has no place for an
// unknown field. If it were ignored, anyone could add one to a signed entry unnoticed.
fn reject_unknown_fields(obj: &Map<String, Value>, known: &[&str]) -> DIDLogResult<()> {
    for name in obj.keys() {
        if !known.contains(&name.as_str()) {
            return Err(DIDLogError::UnknownField(name.clone()));
        }
    }
    Ok(())
}

// --- helpers for parsing optional typed fields from a JSON object ---

fn string_field(obj: &Map<String, Value>, key: &str) -> DIDLogResult<Option<String>> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| DIDLogError::InvalidFieldType(format!("'{key}' must be a string"))),
    }
}

fn bool_field(obj: &Map<String, Value>, key: &str) -> DIDLogResult<Option<bool>> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| DIDLogError::InvalidFieldType(format!("'{key}' must be a boolean"))),
    }
}

fn u64_field(obj: &Map<String, Value>, key: &str) -> DIDLogResult<Option<u64>> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| DIDLogError::InvalidFieldType(format!("'{key}' must be a number"))),
    }
}

fn string_array_field(obj: &Map<String, Value>, key: &str) -> DIDLogResult<Option<Vec<String>>> {
    let arr = match obj.get(key) {
        None => return Ok(None),
        Some(v) => v
            .as_array()
            .ok_or_else(|| DIDLogError::InvalidFieldType(format!("'{key}' must be an array")))?,
    };
    let strings = arr
        .iter()
        .map(|v| {
            v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                DIDLogError::InvalidFieldType(format!("'{key}' elements must be strings"))
            })
        })
        .collect::<DIDLogResult<Vec<_>>>()?;
    Ok(Some(strings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn log_line(version: u32, parameters: Value) -> String {
        json!({
            "versionId": format!("{version}-QmHash"),
            "versionTime": "2026-01-01T00:00:00Z",
            "parameters": parameters,
            "state": {"id": format!("did:webvh:Qm:example.com:v{version}")},
            "proof": []
        })
        .to_string()
    }

    #[test]
    fn did_is_the_id_of_the_newest_document() {
        let text = [log_line(1, json!({})), log_line(2, json!({}))].join("\n");
        let log = DIDLog::from_str(&text).unwrap();
        let did = log.did().unwrap().unwrap();
        assert_eq!(did.to_string(), "did:webvh:Qm:example.com:v2");
    }

    #[test]
    fn did_of_an_empty_log_is_none() {
        assert_eq!(DIDLog::new(Vec::new()).did(), Ok(None));
    }

    #[test]
    fn did_that_is_not_a_webvh_did_is_an_error() {
        let line = json!({
            "versionId": "1-QmHash",
            "versionTime": "2026-01-01T00:00:00Z",
            "parameters": {},
            "state": {"id": "did:example:123"},
            "proof": []
        });
        let log = DIDLog::from_str(&line.to_string()).unwrap();
        assert_eq!(log.did(), Err(DIDError::MissingPrefix));
    }

    #[test]
    fn did_doc_is_the_newest_document() {
        let text = [log_line(1, json!({})), log_line(2, json!({}))].join("\n");
        let log = DIDLog::from_str(&text).unwrap();
        let document = log.did_doc().unwrap().unwrap();
        assert_eq!(document.id(), "did:webvh:Qm:example.com:v2");
    }

    #[test]
    fn did_doc_of_an_empty_log_is_none() {
        assert_eq!(DIDLog::new(Vec::new()).did_doc(), Ok(None));
    }

    #[test]
    fn update_keys_carry_forward_from_the_last_entry_that_sets_them() {
        let text = [
            log_line(1, json!({"updateKeys": ["z1"]})),
            log_line(2, json!({"updateKeys": ["z2"]})),
            log_line(3, json!({})),
        ]
        .join("\n");
        let log = DIDLog::from_str(&text).unwrap();
        assert_eq!(log.update_keys(), ["z2"]);
    }

    #[test]
    fn update_keys_of_an_empty_log_are_empty() {
        assert!(DIDLog::new(Vec::new()).update_keys().is_empty());
    }

    #[test]
    fn next_key_hashes_carry_forward_until_an_entry_replaces_them() {
        let mut lines = vec![
            log_line(1, json!({"nextKeyHashes": ["QmHash"]})),
            log_line(2, json!({})),
        ];
        let log = DIDLog::from_str(&lines.join("\n")).unwrap();
        assert_eq!(log.next_key_hashes(), ["QmHash"]);

        lines.push(log_line(3, json!({"nextKeyHashes": []})));
        let log = DIDLog::from_str(&lines.join("\n")).unwrap();
        assert!(log.next_key_hashes().is_empty());
    }

    fn fixture_p256() -> P256PublicKey {
        P256PublicKey {
            x: [1u8; 32],
            y: [2u8; 32],
        }
    }

    #[test]
    fn new_genesis_carries_scid_placeholder() {
        let entry = DIDLogEntry::new_genesis(
            "z6Mk-authorized",
            &[],
            &DID::from_str("did:webvh:{SCID}:example.com").unwrap(),
            &fixture_p256(),
            &fixture_p256(),
            "2026-05-03T12:00:00Z",
        );
        let value = Value::from(entry);
        assert_eq!(value["versionId"], "{SCID}");
        assert_eq!(value["versionTime"], "2026-05-03T12:00:00Z");
        assert_eq!(value["parameters"]["method"], "did:webvh:1.0");
        assert_eq!(value["parameters"]["portable"], json!(false));
        assert_eq!(value["parameters"].get("nextKeyHashes"), None);
    }

    #[test]
    fn new_genesis_commits_to_the_next_keys() {
        let entry = DIDLogEntry::new_genesis(
            "z6Mk-authorized",
            &["QmNext".to_string(), "QmSpare".to_string()],
            &DID::from_str("did:webvh:{SCID}:example.com").unwrap(),
            &fixture_p256(),
            &fixture_p256(),
            "2026-05-03T12:00:00Z",
        );
        let value = Value::from(entry);
        assert_eq!(
            value["parameters"]["nextKeyHashes"],
            json!(["QmNext", "QmSpare"])
        );
    }

    #[test]
    fn new_rotation_commits_to_the_next_keys_or_ends_pre_rotation() {
        for hashes in [vec!["QmNext".to_string()], vec![]] {
            let entry = DIDLogEntry::new_rotation(
                "2-QmPrevHash",
                fixture_did_doc(),
                Some("z6Mk-prepared"),
                Some(&hashes),
                "2026-05-04T09:00:00Z",
            );
            let value = Value::from(entry);
            assert_eq!(
                value["parameters"],
                json!({ "updateKeys": ["z6Mk-prepared"], "nextKeyHashes": hashes })
            );
        }
    }

    fn fixture_did_doc() -> DIDDoc {
        DIDDoc::new_genesis(
            &DID::from_str("did:webvh:abc:example.com").unwrap(),
            &fixture_p256(),
            &fixture_p256(),
        )
    }

    #[test]
    fn new_deactivation_reduces_the_document_to_id_and_profile_version() {
        let entry = DIDLogEntry::new_deactivation(
            "1-QmPrevHash",
            Value::from(fixture_did_doc()),
            "2026-05-04T09:00:00Z",
        );
        assert!(entry.is_deactivation());
        let value = Value::from(entry);
        assert_eq!(value["versionId"], "1-QmPrevHash");
        assert_eq!(
            value["parameters"],
            json!({ "deactivated": true, "updateKeys": [] })
        );
        assert_eq!(
            value["state"],
            json!({
                "id": "did:webvh:abc:example.com",
                "profile_version": "swiss-profile-anchor:1.0.0",
            })
        );
        assert_eq!(value["proof"], json!([]));
    }

    #[test]
    fn new_rotation_without_new_update_key_has_empty_parameters() {
        let entry = DIDLogEntry::new_rotation(
            "2-QmPrevHash",
            fixture_did_doc(),
            None,
            None,
            "2026-05-04T09:00:00Z",
        );
        assert!(!entry.is_deactivation());
        let value = Value::from(entry);
        assert_eq!(value["parameters"], json!({}));
    }

    #[test]
    fn new_rotation_puts_the_document_directly_into_state() {
        let entry = DIDLogEntry::new_rotation(
            "2-QmPrevHash",
            fixture_did_doc(),
            Some("z6Mk-new-authorized"),
            None,
            "2026-05-04T09:00:00Z",
        );
        let value = Value::from(entry);
        assert_eq!(value["versionId"], "2-QmPrevHash");
        assert_eq!(
            value["parameters"],
            json!({ "updateKeys": ["z6Mk-new-authorized"] })
        );
        assert_eq!(value["state"], Value::from(fixture_did_doc()));
        assert_eq!(value["proof"], json!([]));
    }

    #[test]
    fn parameters_that_are_not_set_are_not_added() {
        let genesis_parameters = json!({
            "method": "did:webvh:1.0",
            "scid": "QmScid",
            "updateKeys": ["z6Mk-auth"]
        });
        for original in [genesis_parameters, json!({})] {
            let parameters = LogParameters::try_from(&original).unwrap();
            assert_eq!(Value::from(parameters), original);
        }
    }

    fn entry_json() -> Value {
        json!({
            "versionId": "1-QmdwvukAYUU6VYwqM4jQbSiKk1ctg12j5hMTY6EfbbkyEJ",
            "versionTime": "2024-07-29T17:00:27Z",
            "parameters": {
                "method": "did:webvh:1.0",
                "scid": "QmZz",
                "updateKeys": ["z6Mk..."],
                "prerotation": false,
                "nextKeyHashes": ["QmNextKeyHash"],
                "portable": true,
                "ttl": 3600,
                "witness": { "threshold": 1 },
                "watchers": ["https://watcher.example.com/"]
            },
            "state": {
                "id": "did:webvh:QmZz:example.com",
                "@context": ["https://www.w3.org/ns/did/v1"]
            },
            "proof": [
                { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "proofPurpose": "assertionMethod" }
            ]
        })
    }

    #[test]
    fn parse_entry() {
        let entry = DIDLogEntry::try_from(&entry_json()).unwrap();
        assert_eq!(
            entry.version_id(),
            "1-QmdwvukAYUU6VYwqM4jQbSiKk1ctg12j5hMTY6EfbbkyEJ"
        );
        assert_eq!(entry.version_time(), "2024-07-29T17:00:27Z");
        assert_eq!(entry.parameters().method(), Some("did:webvh:1.0"));
        assert_eq!(entry.parameters().scid(), Some("QmZz"));
        assert_eq!(entry.parameters().prerotation(), Some(false));
        assert_eq!(
            entry.parameters().next_key_hashes(),
            Some(&[String::from("QmNextKeyHash")][..])
        );
        assert_eq!(entry.parameters().portable(), Some(true));
        assert_eq!(entry.parameters().deactivated(), None);
        assert_eq!(entry.parameters().ttl(), Some(3600));
        assert_eq!(
            entry.parameters().witness(),
            Some(&json!({ "threshold": 1 }))
        );
        assert_eq!(
            entry.parameters().watchers(),
            Some(&[String::from("https://watcher.example.com/")][..])
        );
        assert_eq!(entry.did_doc()["id"], "did:webvh:QmZz:example.com");
        assert_eq!(entry.data_integrity_proofs().len(), 1);
    }

    #[test]
    fn boolean_parameters_keep_their_value() {
        for expected in [true, false] {
            let parameters = LogParameters::try_from(&json!({
                "prerotation": expected,
                "portable": expected,
                "deactivated": expected
            }))
            .unwrap();
            assert_eq!(parameters.prerotation(), Some(expected));
            assert_eq!(parameters.portable(), Some(expected));
            assert_eq!(parameters.deactivated(), Some(expected));
        }
    }

    #[test]
    fn roundtrip() {
        let original = entry_json();
        let entry = DIDLogEntry::try_from(&original).unwrap();
        assert_eq!(Value::from(entry), original);
    }

    // A did:tdw 0.3 entry is a five-element JSON array; did:tdw is no longer
    // supported.
    #[test]
    fn did_tdw_array_entry_is_rejected() {
        let v = json!([
            "1-Qm",
            "2024-07-29T17:00:27Z",
            { "method": "did:tdw:0.3" },
            { "value": { "id": "did:tdw:QmZz:example.com" } },
            []
        ]);
        assert!(matches!(
            DIDLogEntry::try_from(&v).unwrap_err(),
            DIDLogError::InvalidFormat(_)
        ));
    }

    #[test]
    fn parse_not_an_object() {
        let v = json!("a string");
        assert!(matches!(
            DIDLogEntry::try_from(&v).unwrap_err(),
            DIDLogError::InvalidFormat(_)
        ));
    }

    #[test]
    fn parse_missing_field() {
        let v = json!({
            "versionId": "1-Qm",
            "versionTime": "2024-07-29T17:00:27Z",
            "parameters": {}
            // "state" and "proof" missing
        });
        assert!(matches!(
            DIDLogEntry::try_from(&v).unwrap_err(),
            DIDLogError::MissingField(_)
        ));
    }

    #[test]
    fn parse_state_that_is_not_an_object() {
        let mut v = entry_json();
        v["state"] = json!([]);
        assert!(matches!(
            DIDLogEntry::try_from(&v).unwrap_err(),
            DIDLogError::InvalidFieldType(_)
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let mut extra_entry_field = entry_json();
        extra_entry_field["note"] = json!("not signed");
        let mut extra_parameter = entry_json();
        extra_parameter["parameters"]["note"] = json!("not signed");

        for value in [extra_entry_field, extra_parameter] {
            match DIDLogEntry::try_from(&value) {
                Err(DIDLogError::UnknownField(name)) => assert_eq!(name, "note"),
                other => panic!("expected UnknownField, got {other:?}"),
            }
        }
    }

    #[test]
    fn log_entries_getter() {
        let entry = DIDLogEntry::try_from(&entry_json()).unwrap();
        let log = DIDLog::new(vec![entry]);
        assert_eq!(log.entries().len(), 1);
        assert_eq!(
            log.entries()[0].version_id(),
            "1-QmdwvukAYUU6VYwqM4jQbSiKk1ctg12j5hMTY6EfbbkyEJ"
        );
    }

    #[test]
    fn from_str_parses_entries() {
        let line = serde_json::to_string(&entry_json()).unwrap();
        let text = format!("{line}\n{line}\n");
        let log = DIDLog::from_str(&text).unwrap();
        assert_eq!(log.entries().len(), 2);
    }

    #[test]
    fn from_str_skips_blank_lines() {
        let line = serde_json::to_string(&entry_json()).unwrap();
        let text = format!("\n{line}\n\n{line}\n  \n");
        let log = DIDLog::from_str(&text).unwrap();
        assert_eq!(log.entries().len(), 2);
    }

    #[test]
    fn from_str_reports_line_number_on_invalid_json() {
        let line = serde_json::to_string(&entry_json()).unwrap();
        let text = format!("{line}\nthis is not json\n");
        let err = DIDLog::from_str(&text).unwrap_err();
        assert!(matches!(err, DIDLogError::Json { line: 2, .. }), "{err:?}");
    }

    #[test]
    fn from_str_reports_line_number_on_invalid_entry() {
        let text = "[\"1-x\", \"2024-01-01T00:00:00Z\"]\n";
        let err = DIDLog::from_str(text).unwrap_err();
        assert!(matches!(err, DIDLogError::Entry { line: 1, .. }), "{err:?}");
    }

    #[test]
    fn into_entries_returns_owned_vec() {
        let line = serde_json::to_string(&entry_json()).unwrap();
        let text = format!("{line}\n{line}\n");
        let log = DIDLog::from_str(&text).unwrap();
        let entries = log.into_entries();
        assert_eq!(entries.len(), 2);
    }
}
