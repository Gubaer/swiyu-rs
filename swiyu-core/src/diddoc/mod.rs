pub mod public_keys;
pub use public_keys::{KeyUse, PublicKey, PublicKeyJWK, PublicKeyMultibase};

use public_keys::{ECKey, P256PublicKey};
use serde_json::{Map, Value, json};
use std::str::FromStr;

use crate::did::DID;
use crate::key_role::{ASSERTION_KEY_ID_STEM, AUTHENTICATION_KEY_ID_STEM};
use crate::multibase::MultibaseError;

pub type DIDDocResult<T> = Result<T, DIDDocError>;

/// `profile_version` of DID documents in the Swiss profile for `did:webvh`.
pub const SWISS_PROFILE_ANCHOR: &str = "swiss-profile-anchor:1.0.0";

/// Verification method `type` of a key given as `publicKeyJwk`.
pub const JSON_WEB_KEY_2020: &str = "JsonWebKey2020";

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DIDDocError {
    #[error("missing required field: {0}")]
    MissingField(String),
    #[error("invalid field type: {0}")]
    InvalidFieldType(String),
    #[error("invalid format: {0}")]
    InvalidFormat(String),
    #[error("invalid multibase key: {0}")]
    Multibase(#[source] MultibaseError),
}

/// A cryptographic key or other mechanism used to authenticate or prove control of a DID subject.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationMethod {
    id: String,
    type_: String,
    controller: String,
    // The public key material. Required here because did:webvh always embeds key material
    // directly in the verification method rather than referencing it externally.
    public_key: PublicKey,
}

impl VerificationMethod {
    pub fn new(id: String, type_: String, controller: String, public_key: PublicKey) -> Self {
        Self {
            id,
            type_,
            controller,
            public_key,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn type_(&self) -> &str {
        &self.type_
    }

    pub fn controller(&self) -> &str {
        &self.controller
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

/// A verification method that is either embedded inline or referenced by DID URL.
#[derive(Debug, Clone, PartialEq)]
pub enum VerificationMethodOrRef {
    Embedded(Box<VerificationMethod>),
    /// A DID URL pointing to a verification method declared elsewhere in the document.
    Reference(String),
}

/// A verification relationship of a DID document: the purpose for which its
/// verification methods may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRelationship {
    Authentication,
    AssertionMethod,
}

impl VerificationRelationship {
    /// The property name in the DID document (`authentication`, `assertionMethod`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::AssertionMethod => "assertionMethod",
        }
    }
}

/// A network endpoint through which the DID subject can be reached or interacted with.
#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    id: String,
    type_: Vec<String>,
    service_endpoint: Value,
}

impl Service {
    pub fn new(id: String, type_: Vec<String>, service_endpoint: Value) -> Self {
        Self {
            id,
            type_,
            service_endpoint,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn type_(&self) -> &[String] {
        &self.type_
    }

    pub fn service_endpoint(&self) -> &Value {
        &self.service_endpoint
    }
}

/// A DID Document as defined by the W3C DID 1.0 data model.
#[derive(Debug, Clone, PartialEq)]
pub struct DIDDoc {
    // The JSON-LD context(s). `None` omits `@context`, as the Swiss
    // profile for `did:webvh` does.
    context: Option<Value>,
    id: String,
    // The Swiss profile marker (e.g. `swiss-profile-anchor:1.0.0`).
    profile_version: Option<String>,
    also_known_as: Vec<String>,
    controller: Vec<String>,
    verification_method: Vec<VerificationMethod>,
    authentication: Vec<VerificationMethodOrRef>,
    assertion_method: Vec<VerificationMethodOrRef>,
    key_agreement: Vec<VerificationMethodOrRef>,
    capability_invocation: Vec<VerificationMethodOrRef>,
    capability_delegation: Vec<VerificationMethodOrRef>,
    service: Vec<Service>,
}

impl DIDDoc {
    /// Creates a minimal DIDDoc with the given `id` and all optional fields empty.
    pub fn new(id: String) -> Self {
        Self {
            context: Some(json!(["https://www.w3.org/ns/did/v1"])),
            id,
            profile_version: None,
            also_known_as: Vec::new(),
            controller: Vec::new(),
            verification_method: Vec::new(),
            authentication: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            service: Vec::new(),
        }
    }

    /// Constructs the genesis DID document of a `did:webvh` DID in the
    /// Swiss profile: the document of [`Self::new_with_key_ids`] with the
    /// verification methods `#auth-key-01` and `#assert-key-01`.
    pub fn new_genesis(
        did: &DID,
        authentication: &P256PublicKey,
        assertion: &P256PublicKey,
    ) -> Self {
        Self::new_with_key_ids(
            did,
            authentication,
            assertion,
            &format!("{AUTHENTICATION_KEY_ID_STEM}-01"),
            &format!("{ASSERTION_KEY_ID_STEM}-01"),
        )
    }

    /// Constructs a `did:webvh` DID document in the Swiss profile: no
    /// `@context`, `profile_version` set to [`SWISS_PROFILE_ANCHOR`], and two
    /// `JsonWebKey2020` P-256 verification methods named by the given key ids
    /// (used as both the fragment of the verification method id and the JWK
    /// `kid`), referenced from `authentication` and `assertionMethod`.
    ///
    /// The authorized (update) key is not part of the document; it lives in
    /// `parameters.updateKeys` of the DID log entry.
    pub fn new_with_key_ids(
        did: &DID,
        authentication: &P256PublicKey,
        assertion: &P256PublicKey,
        authentication_key_id: &str,
        assertion_key_id: &str,
    ) -> Self {
        let auth_vm_id = format!("{did}#{authentication_key_id}");
        let assert_vm_id = format!("{did}#{assertion_key_id}");

        let auth_key = PublicKey::Jwk(Box::new(PublicKeyJWK::EC(
            ECKey::from_p256_coordinates(&authentication.x, &authentication.y)
                .with_kid(authentication_key_id.into()),
        )));
        let assert_key = PublicKey::Jwk(Box::new(PublicKeyJWK::EC(
            ECKey::from_p256_coordinates(&assertion.x, &assertion.y)
                .with_kid(assertion_key_id.into()),
        )));

        let mut doc = DIDDoc::new(did.to_string())
            .add_verification_method(VerificationMethod::new(
                auth_vm_id.clone(),
                JSON_WEB_KEY_2020.into(),
                did.to_string(),
                auth_key,
            ))
            .add_verification_method(VerificationMethod::new(
                assert_vm_id.clone(),
                JSON_WEB_KEY_2020.into(),
                did.to_string(),
                assert_key,
            ))
            .add_authentication(VerificationMethodOrRef::Reference(auth_vm_id))
            .add_assertion_method(VerificationMethodOrRef::Reference(assert_vm_id));
        doc.context = None;
        doc.profile_version = Some(SWISS_PROFILE_ANCHOR.into());
        doc
    }

    /// Appends a verification method to the `verificationMethod` array.
    pub fn add_verification_method(mut self, vm: VerificationMethod) -> Self {
        self.verification_method.push(vm);
        self
    }

    /// Appends an entry to the `authentication` array.
    pub fn add_authentication(mut self, r: VerificationMethodOrRef) -> Self {
        self.authentication.push(r);
        self
    }

    /// Appends an entry to the `assertionMethod` array.
    pub fn add_assertion_method(mut self, r: VerificationMethodOrRef) -> Self {
        self.assertion_method.push(r);
        self
    }

    /// Appends an entry to the `capabilityInvocation` array.
    pub fn add_capability_invocation(mut self, r: VerificationMethodOrRef) -> Self {
        self.capability_invocation.push(r);
        self
    }

    /// Appends an entry to the `capabilityDelegation` array.
    pub fn add_capability_delegation(mut self, r: VerificationMethodOrRef) -> Self {
        self.capability_delegation.push(r);
        self
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn profile_version(&self) -> Option<&str> {
        self.profile_version.as_deref()
    }

    pub fn also_known_as(&self) -> &[String] {
        &self.also_known_as
    }

    pub fn controller(&self) -> &[String] {
        &self.controller
    }

    pub fn verification_method(&self) -> &[VerificationMethod] {
        &self.verification_method
    }

    pub fn authentication(&self) -> &[VerificationMethodOrRef] {
        &self.authentication
    }

    pub fn assertion_method(&self) -> &[VerificationMethodOrRef] {
        &self.assertion_method
    }

    pub fn key_agreement(&self) -> &[VerificationMethodOrRef] {
        &self.key_agreement
    }

    pub fn capability_invocation(&self) -> &[VerificationMethodOrRef] {
        &self.capability_invocation
    }

    pub fn capability_delegation(&self) -> &[VerificationMethodOrRef] {
        &self.capability_delegation
    }

    /// The verification method declared in `verificationMethod` with the
    /// given `id`.
    pub fn verification_method_by_id(&self, id: &str) -> Option<&VerificationMethod> {
        self.verification_method
            .iter()
            .find(|method| method.id() == id)
    }

    /// The verification methods in `relationship`, with references resolved
    /// against `verificationMethod`. A reference to a method the document
    /// does not declare is skipped.
    pub fn methods_for(&self, relationship: VerificationRelationship) -> Vec<&VerificationMethod> {
        let entries = match relationship {
            VerificationRelationship::Authentication => &self.authentication,
            VerificationRelationship::AssertionMethod => &self.assertion_method,
        };
        let mut methods = Vec::new();
        for entry in entries {
            match entry {
                VerificationMethodOrRef::Embedded(method) => methods.push(method.as_ref()),
                VerificationMethodOrRef::Reference(id) => {
                    if let Some(method) = self.verification_method_by_id(id) {
                        methods.push(method);
                    }
                }
            }
        }
        methods
    }

    /// The verification method with the given `id`, if the document allows its
    /// key for `relationship`.
    pub fn method_for(
        &self,
        relationship: VerificationRelationship,
        id: &str,
    ) -> Option<&VerificationMethod> {
        self.methods_for(relationship)
            .into_iter()
            .find(|method| method.id() == id)
    }

    pub fn service(&self) -> &[Service] {
        &self.service
    }
}

/// Serialises a `DIDDoc` to JSON as described in
/// <https://www.w3.org/TR/did-1.0/#production-0>.
impl From<DIDDoc> for Value {
    fn from(doc: DIDDoc) -> Self {
        let mut map = Map::new();

        if let Some(context) = doc.context {
            map.insert("@context".into(), context);
        }
        map.insert("id".into(), Value::String(doc.id));
        if let Some(profile_version) = doc.profile_version {
            map.insert("profile_version".into(), Value::String(profile_version));
        }

        if !doc.also_known_as.is_empty() {
            map.insert("alsoKnownAs".into(), json!(doc.also_known_as));
        }
        if !doc.controller.is_empty() {
            map.insert("controller".into(), string_or_array_value(&doc.controller));
        }
        if !doc.verification_method.is_empty() {
            let vms: Vec<Value> = doc.verification_method.iter().map(Value::from).collect();
            map.insert("verificationMethod".into(), Value::Array(vms));
        }
        if !doc.authentication.is_empty() {
            let arr: Vec<Value> = doc.authentication.iter().map(Value::from).collect();
            map.insert("authentication".into(), Value::Array(arr));
        }
        if !doc.assertion_method.is_empty() {
            let arr: Vec<Value> = doc.assertion_method.iter().map(Value::from).collect();
            map.insert("assertionMethod".into(), Value::Array(arr));
        }
        if !doc.key_agreement.is_empty() {
            let arr: Vec<Value> = doc.key_agreement.iter().map(Value::from).collect();
            map.insert("keyAgreement".into(), Value::Array(arr));
        }
        if !doc.capability_invocation.is_empty() {
            let arr: Vec<Value> = doc.capability_invocation.iter().map(Value::from).collect();
            map.insert("capabilityInvocation".into(), Value::Array(arr));
        }
        if !doc.capability_delegation.is_empty() {
            let arr: Vec<Value> = doc.capability_delegation.iter().map(Value::from).collect();
            map.insert("capabilityDelegation".into(), Value::Array(arr));
        }
        if !doc.service.is_empty() {
            let services: Vec<Value> = doc.service.iter().map(Value::from).collect();
            map.insert("service".into(), Value::Array(services));
        }

        Value::Object(map)
    }
}

/// Parses a `DIDDoc` from an already-parsed JSON-LD value.
///
/// Expects the JSON-LD representation described in
/// <https://www.w3.org/TR/did-1.0/#consumption-0>.
impl TryFrom<&Value> for DIDDoc {
    type Error = DIDDocError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let obj = v.as_object().ok_or_else(|| {
            DIDDocError::InvalidFormat("DID document must be a JSON object".into())
        })?;

        let context = obj.get("@context").cloned();
        let id = required_string(obj, "id")?;
        let profile_version = optional_string(obj, "profile_version")?;
        let also_known_as = string_or_array(obj, "alsoKnownAs")?;
        let controller = string_or_array(obj, "controller")?;
        let verification_method = parse_vm_array(obj, "verificationMethod")?;
        let authentication = parse_vm_or_ref_array(obj, "authentication")?;
        let assertion_method = parse_vm_or_ref_array(obj, "assertionMethod")?;
        let key_agreement = parse_vm_or_ref_array(obj, "keyAgreement")?;
        let capability_invocation = parse_vm_or_ref_array(obj, "capabilityInvocation")?;
        let capability_delegation = parse_vm_or_ref_array(obj, "capabilityDelegation")?;
        let service = parse_service_array(obj, "service")?;

        Ok(Self {
            context,
            id,
            profile_version,
            also_known_as,
            controller,
            verification_method,
            authentication,
            assertion_method,
            key_agreement,
            capability_invocation,
            capability_delegation,
            service,
        })
    }
}

// --- serialization helpers ---

impl From<&VerificationMethod> for Value {
    fn from(vm: &VerificationMethod) -> Self {
        let mut map = Map::new();
        map.insert("id".into(), json!(vm.id));
        map.insert("type".into(), json!(vm.type_));
        map.insert("controller".into(), json!(vm.controller));
        match &vm.public_key {
            PublicKey::Jwk(jwk) => {
                map.insert("publicKeyJwk".into(), Value::from(jwk.as_ref().clone()));
            }
            PublicKey::Multibase(mb) => {
                map.insert("publicKeyMultibase".into(), json!(mb.to_string()));
            }
        }
        Value::Object(map)
    }
}

impl From<&VerificationMethodOrRef> for Value {
    fn from(v: &VerificationMethodOrRef) -> Self {
        match v {
            VerificationMethodOrRef::Embedded(vm) => Value::from(vm.as_ref()),
            VerificationMethodOrRef::Reference(s) => json!(s),
        }
    }
}

impl From<&Service> for Value {
    fn from(s: &Service) -> Self {
        let type_value = if s.type_.len() == 1 {
            json!(s.type_[0])
        } else {
            json!(s.type_)
        };
        json!({
            "id": s.id,
            "type": type_value,
            "serviceEndpoint": s.service_endpoint,
        })
    }
}

// Serialize a list as a bare string when it has one element, array otherwise.
// Used for `controller` which the spec allows as string or set.
fn string_or_array_value(values: &[String]) -> Value {
    if values.len() == 1 {
        json!(values[0])
    } else {
        json!(values)
    }
}

// --- parsing helpers ---
// pub(super) so that public_keys.rs can call them without duplicating the logic.

pub(super) fn required_string(obj: &Map<String, Value>, key: &str) -> DIDDocResult<String> {
    obj.get(key)
        .ok_or_else(|| DIDDocError::MissingField(key.into()))?
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be a string")))
}

pub(super) fn optional_string(obj: &Map<String, Value>, key: &str) -> DIDDocResult<Option<String>> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be a string"))),
    }
}

pub(super) fn optional_string_array(
    obj: &Map<String, Value>,
    key: &str,
) -> DIDDocResult<Option<Vec<String>>> {
    let arr = match obj.get(key) {
        None => return Ok(None),
        Some(v) => v
            .as_array()
            .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be an array")))?,
    };
    let strings = arr
        .iter()
        .map(|v| {
            v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                DIDDocError::InvalidFieldType(format!("'{key}' elements must be strings"))
            })
        })
        .collect::<DIDDocResult<Vec<_>>>()?;
    Ok(Some(strings))
}

// Accepts a string or an array of strings; always returns Vec.
fn string_or_array(obj: &Map<String, Value>, key: &str) -> DIDDocResult<Vec<String>> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| {
                v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                    DIDDocError::InvalidFieldType(format!("'{key}' elements must be strings"))
                })
            })
            .collect(),
        Some(_) => Err(DIDDocError::InvalidFieldType(format!(
            "'{key}' must be a string or array of strings"
        ))),
    }
}

fn parse_vm_array(obj: &Map<String, Value>, key: &str) -> DIDDocResult<Vec<VerificationMethod>> {
    let arr = match obj.get(key) {
        None => return Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be an array")))?,
    };
    arr.iter().map(VerificationMethod::try_from).collect()
}

fn parse_vm_or_ref_array(
    obj: &Map<String, Value>,
    key: &str,
) -> DIDDocResult<Vec<VerificationMethodOrRef>> {
    let arr = match obj.get(key) {
        None => return Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be an array")))?,
    };
    arr.iter().map(VerificationMethodOrRef::try_from).collect()
}

fn parse_service_array(obj: &Map<String, Value>, key: &str) -> DIDDocResult<Vec<Service>> {
    let arr = match obj.get(key) {
        None => return Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(|| DIDDocError::InvalidFieldType(format!("'{key}' must be an array")))?,
    };
    arr.iter().map(Service::try_from).collect()
}

impl TryFrom<&Value> for VerificationMethod {
    type Error = DIDDocError;

    fn try_from(v: &Value) -> DIDDocResult<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DIDDocError::InvalidFieldType("verification method must be an object".into())
        })?;
        let id = required_string(obj, "id")?;
        let type_ = required_string(obj, "type")?;
        let controller = required_string(obj, "controller")?;
        let public_key = if let Some(jwk) = obj.get("publicKeyJwk") {
            PublicKey::Jwk(Box::new(PublicKeyJWK::try_from(jwk)?))
        } else if let Some(mb) = obj.get("publicKeyMultibase").and_then(|v| v.as_str()) {
            PublicKey::Multibase(PublicKeyMultibase::from_str(mb)?)
        } else {
            return Err(DIDDocError::MissingField(
                "verification method must have 'publicKeyJwk' or 'publicKeyMultibase'".into(),
            ));
        };
        Ok(VerificationMethod {
            id,
            type_,
            controller,
            public_key,
        })
    }
}

impl TryFrom<&Value> for VerificationMethodOrRef {
    type Error = DIDDocError;

    fn try_from(v: &Value) -> DIDDocResult<Self> {
        if let Some(s) = v.as_str() {
            Ok(VerificationMethodOrRef::Reference(s.to_string()))
        } else {
            Ok(VerificationMethodOrRef::Embedded(Box::new(
                VerificationMethod::try_from(v)?,
            )))
        }
    }
}

impl TryFrom<&Value> for Service {
    type Error = DIDDocError;

    fn try_from(v: &Value) -> DIDDocResult<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| DIDDocError::InvalidFieldType("service must be an object".into()))?;
        let id = required_string(obj, "id")?;
        let type_ = match obj.get("type") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                        DIDDocError::InvalidFieldType(
                            "service 'type' elements must be strings".into(),
                        )
                    })
                })
                .collect::<DIDDocResult<Vec<_>>>()?,
            Some(_) => {
                return Err(DIDDocError::InvalidFieldType(
                    "service 'type' must be a string or array of strings".into(),
                ));
            }
            None => return Err(DIDDocError::MissingField("service 'type'".into())),
        };
        let service_endpoint = obj
            .get("serviceEndpoint")
            .cloned()
            .ok_or_else(|| DIDDocError::MissingField("serviceEndpoint".into()))?;
        Ok(Service {
            id,
            type_,
            service_endpoint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_doc_json() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:abc123:example.com",
            "alsoKnownAs": ["https://example.com/user/alice"],
            "controller": "did:webvh:abc123:example.com",
            "verificationMethod": [{
                "id": "did:webvh:abc123:example.com#key-1",
                "type": "JsonWebKey2020",
                "controller": "did:webvh:abc123:example.com",
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
                }
            }],
            "authentication": [
                "did:webvh:abc123:example.com#key-1",
                {
                    "id": "did:webvh:abc123:example.com#key-2",
                    "type": "Ed25519VerificationKey2020",
                    "controller": "did:webvh:abc123:example.com",
                    "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                }
            ],
            "service": [{
                "id": "did:webvh:abc123:example.com#linked-domain",
                "type": "LinkedDomains",
                "serviceEndpoint": "https://example.com"
            }]
        })
    }

    #[test]
    fn parse_full_doc() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        assert_eq!(doc.id(), "did:webvh:abc123:example.com");
        assert_eq!(doc.also_known_as(), &["https://example.com/user/alice"]);
        assert_eq!(doc.controller(), &["did:webvh:abc123:example.com"]);
        assert_eq!(doc.verification_method().len(), 1);
        assert_eq!(doc.authentication().len(), 2);
        assert_eq!(doc.service().len(), 1);
    }

    #[test]
    fn parse_verification_method_jwk() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        let vm = &doc.verification_method()[0];
        assert_eq!(vm.id(), "did:webvh:abc123:example.com#key-1");
        assert_eq!(vm.type_(), "JsonWebKey2020");
        assert_eq!(vm.controller(), "did:webvh:abc123:example.com");
        let PublicKey::Jwk(jwk) = vm.public_key() else {
            panic!("expected Jwk");
        };
        assert_eq!(jwk.kty(), "OKP");
        assert_eq!(jwk.crv(), Some("Ed25519"));
        assert!(jwk.x().is_some());
    }

    #[test]
    fn parse_verification_method_multibase() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        let VerificationMethodOrRef::Embedded(vm) = &doc.authentication()[1] else {
            panic!("expected embedded");
        };
        let PublicKey::Multibase(mb) = vm.public_key() else {
            panic!("expected Multibase");
        };
        assert!(!mb.raw_key().is_empty());
        assert!(mb.to_string().starts_with('z'));
    }

    #[test]
    fn parse_authentication_ref_and_embedded() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        assert!(matches!(
            &doc.authentication()[0],
            VerificationMethodOrRef::Reference(s) if s == "did:webvh:abc123:example.com#key-1"
        ));
        assert!(matches!(
            &doc.authentication()[1],
            VerificationMethodOrRef::Embedded(_)
        ));
    }

    #[test]
    fn methods_for_resolves_references_and_keeps_embedded_methods() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        let ids: Vec<&str> = doc
            .methods_for(VerificationRelationship::Authentication)
            .iter()
            .map(|method| method.id())
            .collect();
        assert_eq!(
            ids,
            [
                "did:webvh:abc123:example.com#key-1",
                "did:webvh:abc123:example.com#key-2"
            ]
        );
        assert!(
            doc.methods_for(VerificationRelationship::AssertionMethod)
                .is_empty()
        );
    }

    #[test]
    fn verification_method_by_id_finds_declared_methods_only() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        let method = doc
            .verification_method_by_id("did:webvh:abc123:example.com#key-1")
            .unwrap();
        assert_eq!(method.id(), "did:webvh:abc123:example.com#key-1");
        // key-2 is embedded in `authentication`, not declared in `verificationMethod`.
        assert!(
            doc.verification_method_by_id("did:webvh:abc123:example.com#key-2")
                .is_none()
        );
    }

    #[test]
    fn method_for_finds_only_methods_of_the_relationship() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        for id in [
            "did:webvh:abc123:example.com#key-1",
            "did:webvh:abc123:example.com#key-2",
        ] {
            let method = doc.method_for(VerificationRelationship::Authentication, id);
            assert_eq!(method.unwrap().id(), id);
            assert!(
                doc.method_for(VerificationRelationship::AssertionMethod, id)
                    .is_none()
            );
        }
    }

    #[test]
    fn methods_for_skips_dangling_references() {
        let doc = DIDDoc::new("did:webvh:abc123:example.com".into()).add_authentication(
            VerificationMethodOrRef::Reference("did:webvh:abc123:example.com#missing".into()),
        );
        assert!(
            doc.methods_for(VerificationRelationship::Authentication)
                .is_empty()
        );
    }

    #[test]
    fn parse_service() {
        let doc = DIDDoc::try_from(&sample_doc_json()).unwrap();
        let svc = &doc.service()[0];
        assert_eq!(svc.id(), "did:webvh:abc123:example.com#linked-domain");
        assert_eq!(svc.type_(), &["LinkedDomains"]);
        assert_eq!(svc.service_endpoint(), "https://example.com");
    }

    #[test]
    fn document_without_context_round_trips_without_context() {
        let v = json!({
            "id": "did:webvh:abc:example.com",
            "profile_version": "swiss-profile-anchor:1.0.0",
        });
        let doc = DIDDoc::try_from(&v).unwrap();
        assert_eq!(doc.profile_version(), Some("swiss-profile-anchor:1.0.0"));
        assert_eq!(Value::from(doc), v);
    }

    #[test]
    fn new_genesis_follows_the_swiss_profile() {
        let did = &DID::from_str("did:webvh:QmScid:example.com").unwrap();
        let doc = DIDDoc::new_genesis(did, &fixture_p256(), &fixture_p256());
        let value = Value::from(doc);

        assert!(value.get("@context").is_none());
        assert_eq!(value["profile_version"], SWISS_PROFILE_ANCHOR);
        assert_eq!(
            value["authentication"],
            json!([format!("{did}#auth-key-01")])
        );
        assert_eq!(
            value["assertionMethod"],
            json!([format!("{did}#assert-key-01")])
        );
        let kids: Vec<&str> = value["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vm| vm["publicKeyJwk"]["kid"].as_str().unwrap())
            .collect();
        assert_eq!(kids, ["auth-key-01", "assert-key-01"]);
    }

    #[test]
    fn missing_id() {
        let v = json!({ "@context": ["https://www.w3.org/ns/did/v1"] });
        assert!(matches!(
            DIDDoc::try_from(&v).unwrap_err(),
            DIDDocError::MissingField(_)
        ));
    }

    #[test]
    fn roundtrip_to_jsonld() {
        let original = sample_doc_json();
        let doc = DIDDoc::try_from(&original).unwrap();
        let produced = Value::from(doc.clone());
        // Round-trip: re-parse the produced JSON-LD and compare the data model.
        let doc2 = DIDDoc::try_from(&produced).unwrap();
        assert_eq!(doc, doc2);
    }

    #[test]
    fn new_constructor() {
        let doc = DIDDoc::new("did:webvh:abc:example.com".into());
        assert_eq!(doc.id(), "did:webvh:abc:example.com");
        assert!(doc.service().is_empty());
        let v = Value::from(doc);
        assert_eq!(v["id"], "did:webvh:abc:example.com");
        assert!(v.get("service").is_none());
    }

    fn fixture_p256() -> P256PublicKey {
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        for i in 0..32 {
            x[i] = i as u8;
            y[i] = (i + 100) as u8;
        }
        P256PublicKey { x, y }
    }

    #[test]
    fn new_genesis_embeds_did_and_two_verification_methods() {
        let did = &DID::from_str("did:webvh:abc:example.com").unwrap();
        let auth = fixture_p256();
        let assertion = fixture_p256();

        let doc = DIDDoc::new_genesis(did, &auth, &assertion);

        assert_eq!(doc.id(), did.to_string());
        assert_eq!(doc.verification_method().len(), 2);
        let ids: Vec<&str> = doc.verification_method().iter().map(|vm| vm.id()).collect();
        assert!(ids.contains(&format!("{did}#auth-key-01").as_str()));
        assert!(ids.contains(&format!("{did}#assert-key-01").as_str()));
    }

    #[test]
    fn new_genesis_does_not_embed_authorized_key() {
        let did = &DID::from_str("did:webvh:abc:example.com").unwrap();
        let auth = fixture_p256();
        let assertion = fixture_p256();

        let doc = DIDDoc::new_genesis(did, &auth, &assertion);

        assert!(
            !doc.verification_method()
                .iter()
                .any(|vm| vm.id() == format!("{did}#authorized-key-01"))
        );
    }

    #[test]
    fn new_genesis_uses_p256_jwk_for_both_keys() {
        let did = &DID::from_str("did:webvh:abc:example.com").unwrap();
        let auth = fixture_p256();
        let assertion = fixture_p256();

        let doc = DIDDoc::new_genesis(did, &auth, &assertion);

        for vm in doc.verification_method() {
            assert_eq!(vm.type_(), "JsonWebKey2020");
            let PublicKey::Jwk(jwk) = vm.public_key() else {
                panic!("expected Jwk");
            };
            assert_eq!(jwk.kty(), "EC");
            assert_eq!(jwk.crv(), Some("P-256"));
        }
    }

    #[test]
    fn fields_of_a_wrong_type_are_rejected() {
        let wrong_fields = [
            ("id", json!(1)),
            ("profile_version", json!(1)),
            ("alsoKnownAs", json!([1])),
            ("controller", json!({})),
            ("verificationMethod", json!("not an array")),
            ("verificationMethod", json!(["not an object"])),
            ("authentication", json!("not an array")),
            ("assertionMethod", json!([1])),
            ("service", json!("not an array")),
            ("service", json!(["not an object"])),
            (
                "service",
                json!([{ "id": "#s", "type": 1, "serviceEndpoint": "https://a" }]),
            ),
            (
                "service",
                json!([{ "id": "#s", "type": [1], "serviceEndpoint": "https://a" }]),
            ),
        ];
        for (field, value) in wrong_fields {
            let mut document = sample_doc_json();
            document[field] = value.clone();
            assert!(
                matches!(
                    DIDDoc::try_from(&document),
                    Err(DIDDocError::InvalidFieldType(_))
                ),
                "{field} = {value}"
            );
        }
    }

    #[test]
    fn missing_fields_are_rejected() {
        let incomplete_fields = [
            (
                "verificationMethod",
                json!([{ "id": "#k", "type": "JsonWebKey2020", "controller": "did:example:a" }]),
            ),
            (
                "service",
                json!([{ "id": "#s", "serviceEndpoint": "https://a" }]),
            ),
            ("service", json!([{ "id": "#s", "type": "LinkedDomains" }])),
        ];
        for (field, value) in incomplete_fields {
            let mut document = sample_doc_json();
            document[field] = value.clone();
            assert!(
                matches!(
                    DIDDoc::try_from(&document),
                    Err(DIDDocError::MissingField(_))
                ),
                "{field} = {value}"
            );
        }
    }

    #[test]
    fn relationship_names_are_the_property_names_of_the_document() {
        assert_eq!(
            VerificationRelationship::Authentication.name(),
            "authentication"
        );
        assert_eq!(
            VerificationRelationship::AssertionMethod.name(),
            "assertionMethod"
        );
    }

    #[test]
    fn every_verification_relationship_round_trips() {
        let mut document = sample_doc_json();
        for relationship in [
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            document[relationship] =
                json!([format!("did:webvh:abc123:example.com#{relationship}")]);
        }
        document["controller"] = json!(["did:webvh:abc123:a.com", "did:webvh:abc123:b.com"]);

        let parsed = DIDDoc::try_from(&document).unwrap();

        let reference = |relationship: &str| {
            VerificationMethodOrRef::Reference(format!(
                "did:webvh:abc123:example.com#{relationship}"
            ))
        };
        assert_eq!(parsed.assertion_method(), [reference("assertionMethod")]);
        assert_eq!(parsed.key_agreement(), [reference("keyAgreement")]);
        assert_eq!(
            parsed.capability_invocation(),
            [reference("capabilityInvocation")]
        );
        assert_eq!(
            parsed.capability_delegation(),
            [reference("capabilityDelegation")]
        );
        assert_eq!(Value::from(parsed), document);
    }
}
