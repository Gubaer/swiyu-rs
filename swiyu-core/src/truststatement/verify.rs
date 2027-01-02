use super::{
    StatementContentError, StatementEnvelope, TrustList, TrustStatement, ValidityError,
    ValidityPeriod, check_validity,
};
use crate::didlog::{IssuerSignatureError, VerifiedDIDLog};
use crate::statuslist::{StatusListJwtError, StatusListPointer, StatusValue, VerifiedStatusList};

/// The reason why a statement or a trust list must not be trusted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatementVerifyError {
    /// The statement was not signed by the expected issuer.
    #[error("{0}")]
    Signature(#[from] IssuerSignatureError),
    /// The statement is not yet valid or has expired.
    #[error("{0}")]
    Validity(#[from] ValidityError),
    /// The statement can be revoked, but no status list was given.
    #[error("the status list is needed to tell whether the statement has been revoked")]
    MissingStatusList,
    /// The status list was signed by another issuer than the statement.
    #[error("the status list was issued by '{actual}', not by '{expected}'")]
    StatusListIssuerMismatch {
        /// The DID of the issuer of the statement.
        expected: String,
        /// The DID of the issuer of the status list.
        actual: String,
    },
    /// The status list does not tell the status of the statement.
    #[error("{0}")]
    StatusList(#[from] StatusListJwtError),
    /// The statement was revoked or suspended.
    #[error("the status of the statement is {0:?}")]
    NotValid(StatusValue),
    /// The content breaks a rule of the Trust Protocol.
    #[error("{0}")]
    Content(#[from] StatementContentError),
}

/// A trust statement that passed all checks of [`TrustStatement::verify`], the only way to get one.
///
/// Take this type instead of a [`TrustStatement`] in a function that relies on the content: the
/// compiler then makes sure that the statement was verified.
///
/// "Verified" means at the time `now` that was passed to `verify`. The statement can expire or be
/// revoked later, so verify it again instead of keeping the result for long.
///
/// Some things are not checked, for example whether the statement is about the DID you are
/// interested in. See [`TrustStatement::verify`] for the list, and the [module][super] for an
/// example.
#[derive(Debug, Clone)]
pub struct VerifiedTrustStatement {
    statement: TrustStatement,
}

impl VerifiedTrustStatement {
    /// The statement that was verified.
    pub fn statement(&self) -> &TrustStatement {
        &self.statement
    }
}

/// A trust list that passed all checks of [`TrustList::verify`], the only way to get one.
///
/// Take this type instead of a [`TrustList`] in a function that relies on the content: the
/// compiler then makes sure that the list was verified.
///
/// "Verified" means at the time `now` that was passed to `verify`. The list can expire, be revoked
/// or be replaced by a newer one later, so fetch and verify it again instead of keeping the result
/// for long. See [`TrustList::verify`] for what is not checked.
///
/// ```
/// use swiyu_core::DID;
/// use swiyu_core::truststatement::{TrustList, VerifiedTrustList};
///
/// /// `None` if `list` is not the list of bad actors.
/// fn is_bad_actor(list: &VerifiedTrustList, did: &DID) -> Option<bool> {
///     match list.list() {
///         TrustList::NonCompliance(list) => Some(list.entry_of(did).is_some()),
///         TrustList::ProtectedIssuance(_) => None,
///     }
/// }
/// ```
#[derive(Debug, Clone)]
pub struct VerifiedTrustList {
    list: TrustList,
}

impl VerifiedTrustList {
    /// The list that was verified.
    pub fn list(&self) -> &TrustList {
        &self.list
    }
}

impl StatementEnvelope {
    /// Verifies that `issuer` signed the statement.
    ///
    /// Checks nothing else. Prefer [`TrustStatement::verify`] or [`TrustList::verify`]; this method
    /// is for those who want to report the result of every check.
    ///
    /// # Errors
    ///
    /// Returns an [`IssuerSignatureError`] if the statement names another issuer, if the issuer is
    /// deactivated or does not declare the key in `assertionMethod`, or if the signature is wrong.
    pub fn verify_signature(&self, issuer: &VerifiedDIDLog) -> Result<(), IssuerSignatureError> {
        issuer.verify_signature(&self.kid, &self.signing_input, &self.signature)
    }
}

impl ValidityPeriod {
    /// Checks that `now`, in Unix seconds, is within the period.
    ///
    /// # Errors
    ///
    /// Returns a [`ValidityError`] if `now` is before [`nbf`][Self::nbf], or not before
    /// [`exp`][Self::exp].
    pub fn check(&self, now: u64) -> Result<(), ValidityError> {
        check_validity(self.nbf, self.exp, now)
    }
}

impl TrustStatement {
    /// Verifies that the statement can be trusted: its issuer and signature, its validity period,
    /// its status, and the rules for its content.
    ///
    /// Consumes the statement. To show a statement that fails a check, clone it before.
    ///
    /// - `issuer` is the verified log of the DID **you** trust to issue such statements. Do not
    ///   load the log of the DID that the statement names as its issuer: anyone can create a DID
    ///   and sign statements with it.
    /// - `status_list` is the list that [`status`][Self::status] points to. It may only be left out
    ///   for a statement without status.
    /// - `now` is the current time in Unix seconds.
    ///
    /// Not checked: whether [`subject`][Self::subject] is the DID you are interested in, whether
    /// that DID is still active, and whether it is on the
    /// [`NonComplianceTrustList`][super::NonComplianceTrustList].
    ///
    /// See the [module][super] for an example.
    ///
    /// # Errors
    ///
    /// Returns a [`StatementVerifyError`] for the first check that fails.
    pub fn verify(
        self,
        issuer: &VerifiedDIDLog,
        status_list: Option<&VerifiedStatusList>,
        now: u64,
    ) -> Result<VerifiedTrustStatement, StatementVerifyError> {
        verify_statement(self.envelope(), self.status(), issuer, status_list, now)?;
        match &self {
            Self::Identity(_) => {}
            Self::VerificationQuery(statement) => statement.check_content_rules()?,
            Self::VerificationAuthorization(statement) => statement.check_content_rules()?,
            Self::IssuanceAuthorization(statement) => statement.check_content_rules()?,
        }
        Ok(VerifiedTrustStatement { statement: self })
    }
}

impl TrustList {
    /// Verifies that the list can be trusted: its issuer and signature, its validity period and its
    /// status.
    ///
    /// The parameters are the same as for [`TrustStatement::verify`], except that a trust list
    /// always has a status. Like that method, it consumes its input.
    ///
    /// Not checked: whether the list is the newest one, and whether it is of the type you
    /// expect.
    ///
    /// # Errors
    ///
    /// Returns a [`StatementVerifyError`] for the first check that fails.
    pub fn verify(
        self,
        issuer: &VerifiedDIDLog,
        status_list: &VerifiedStatusList,
        now: u64,
    ) -> Result<VerifiedTrustList, StatementVerifyError> {
        verify_statement(
            self.envelope(),
            Some(self.status()),
            issuer,
            Some(status_list),
            now,
        )?;
        Ok(VerifiedTrustList { list: self })
    }
}

fn verify_statement(
    envelope: &StatementEnvelope,
    status: Option<&StatusListPointer>,
    issuer: &VerifiedDIDLog,
    status_list: Option<&VerifiedStatusList>,
    now: u64,
) -> Result<(), StatementVerifyError> {
    envelope.verify_signature(issuer)?;
    envelope.validity.check(now)?;
    let Some(pointer) = status else {
        return Ok(());
    };
    let status_list = status_list.ok_or(StatementVerifyError::MissingStatusList)?;
    if status_list.issuer() != issuer.did() {
        return Err(StatementVerifyError::StatusListIssuerMismatch {
            expected: issuer.did().to_string(),
            actual: status_list.issuer().to_string(),
        });
    }
    match status_list.status_of(pointer, now)? {
        StatusValue::Valid => Ok(()),
        status => Err(StatementVerifyError::NotValid(status)),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::didlog::VerifiedDIDLog;
    use crate::statuslist::StatusList;
    use crate::test_support::{NOW, ed25519_key, genesis, issuer, p256_key, signed_jwt};
    use crate::truststatement::{
        IDENTITY_TRUST_STATEMENT_TYP, NON_COMPLIANCE_TRUST_LIST_TYP,
        PROTECTED_VERIFICATION_AUTHORIZATION_TYP,
    };

    const LIST_URL: &str = "https://status.example.com/list.jwt";

    fn signed_by(issuer: &VerifiedDIDLog, typ: &str, claims: Value) -> String {
        let header = json!({
            "typ": typ,
            "alg": "ES256",
            "kid": format!("{}#assert-key-01", issuer.did()),
            "profile_version": "swiss-profile-trust:1.0.0",
        });
        let mut payload = json!({
            "sub": "did:webvh:QmSubjectxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com",
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "iat": NOW - 60,
            "exp": NOW + 60,
            "status": { "status_list": { "idx": 3, "uri": LIST_URL } },
        });
        for (claim, value) in claims.as_object().unwrap() {
            payload[claim] = value.clone();
        }
        signed_jwt(&header, &payload, &p256_key(2))
    }

    fn identity_statement(issuer: &VerifiedDIDLog) -> TrustStatement {
        let claims = json!({ "entity_name": "Example AG", "is_state_actor": false });
        signed_by(issuer, IDENTITY_TRUST_STATEMENT_TYP, claims)
            .parse()
            .unwrap()
    }

    fn status_list(issuer: &VerifiedDIDLog, status: StatusValue) -> VerifiedStatusList {
        let mut list = StatusList::new(2, 16).unwrap();
        list.set_at(3, status).unwrap();
        let claims = json!({ "sub": LIST_URL, "status_list": Value::from(&list) });
        let jwt = signed_by(issuer, "statuslist+jwt", claims);
        VerifiedStatusList::from_jwt(&jwt, LIST_URL, issuer, NOW).unwrap()
    }

    #[test]
    fn valid_statement_passes() {
        let issuer = issuer();
        let list = status_list(&issuer, StatusValue::Valid);
        let verified = identity_statement(&issuer)
            .verify(&issuer, Some(&list), NOW)
            .unwrap();
        let TrustStatement::Identity(identity) = verified.statement() else {
            panic!("expected an identity trust statement");
        };
        assert_eq!(identity.entity_name().default, "Example AG");
    }

    #[test]
    fn statement_of_another_issuer_is_rejected() {
        let trusted = issuer();
        // Same keys, but another DID.
        let other = VerifiedDIDLog::create(genesis(), &ed25519_key(8)).unwrap();
        let list = status_list(&trusted, StatusValue::Valid);
        assert!(matches!(
            identity_statement(&other).verify(&trusted, Some(&list), NOW),
            Err(StatementVerifyError::Signature(
                IssuerSignatureError::IssuerMismatch { .. }
            ))
        ));
        let foreign_list = status_list(&other, StatusValue::Valid);
        assert!(matches!(
            identity_statement(&trusted).verify(&trusted, Some(&foreign_list), NOW),
            Err(StatementVerifyError::StatusListIssuerMismatch { .. })
        ));
    }

    #[test]
    fn changed_statement_is_rejected() {
        let issuer = issuer();
        let list = status_list(&issuer, StatusValue::Valid);
        let signed = |entity_name: &str| {
            let claims = json!({ "entity_name": entity_name, "is_state_actor": false });
            signed_by(&issuer, IDENTITY_TRUST_STATEMENT_TYP, claims)
        };
        let original = signed("Example AG");
        let other = signed("Another AG");
        let (_, signature) = original.rsplit_once('.').unwrap();
        let (changed_content, _) = other.rsplit_once('.').unwrap();
        let statement: TrustStatement = format!("{changed_content}.{signature}").parse().unwrap();
        assert!(matches!(
            statement.verify(&issuer, Some(&list), NOW),
            Err(StatementVerifyError::Signature(
                IssuerSignatureError::SignatureMismatch
            ))
        ));
    }

    #[test]
    fn expired_statement_is_rejected() {
        let issuer = issuer();
        let list = status_list(&issuer, StatusValue::Valid);
        assert!(matches!(
            identity_statement(&issuer).verify(&issuer, Some(&list), NOW + 60),
            Err(StatementVerifyError::Validity(ValidityError::Expired(_)))
        ));
    }

    #[test]
    fn status_is_required_and_must_be_valid() {
        let issuer = issuer();
        let statement = identity_statement(&issuer);
        assert!(matches!(
            statement.clone().verify(&issuer, None, NOW),
            Err(StatementVerifyError::MissingStatusList)
        ));
        for status in [StatusValue::Revoked, StatusValue::Suspended] {
            let list = status_list(&issuer, status);
            assert!(matches!(
                statement.clone().verify(&issuer, Some(&list), NOW),
                Err(StatementVerifyError::NotValid(actual)) if actual == status
            ));
        }
    }

    #[test]
    fn content_that_breaks_a_rule_is_rejected() {
        let issuer = issuer();
        let list = status_list(&issuer, StatusValue::Valid);
        let claims = json!({ "authorized_fields": [] });
        let statement: TrustStatement =
            signed_by(&issuer, PROTECTED_VERIFICATION_AUTHORIZATION_TYP, claims)
                .parse()
                .unwrap();
        assert!(matches!(
            statement.verify(&issuer, Some(&list), NOW),
            Err(StatementVerifyError::Content(
                StatementContentError::NoAuthorizedField
            ))
        ));
    }

    #[test]
    fn trust_list_is_verified_like_a_statement() {
        let issuer = issuer();
        let claims = json!({ "non_compliant_actors": [] });
        let trust_list: TrustList = signed_by(&issuer, NON_COMPLIANCE_TRUST_LIST_TYP, claims)
            .parse()
            .unwrap();
        let verified = trust_list
            .clone()
            .verify(&issuer, &status_list(&issuer, StatusValue::Valid), NOW)
            .unwrap();
        assert!(matches!(verified.list(), TrustList::NonCompliance(_)));
        assert!(matches!(
            trust_list.verify(&issuer, &status_list(&issuer, StatusValue::Revoked), NOW),
            Err(StatementVerifyError::NotValid(StatusValue::Revoked))
        ));
    }

    #[test]
    fn validity_period_includes_nbf_and_excludes_exp() {
        let period = |nbf| ValidityPeriod {
            iat: 0,
            nbf,
            exp: 2000,
        };
        assert_eq!(period(Some(1000)).check(1000), Ok(()));
        assert_eq!(period(None).check(1999), Ok(()));
        assert_eq!(
            period(Some(1000)).check(999),
            Err(ValidityError::NotYetValid(1000))
        );
        assert_eq!(
            period(Some(1000)).check(2000),
            Err(ValidityError::Expired(2000))
        );
    }
}
