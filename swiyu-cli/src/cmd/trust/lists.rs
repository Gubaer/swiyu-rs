use serde_json::json;
use swiyu_core::did::DID;
use swiyu_core::truststatement::TrustList;
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::{block_on, http};
use crate::terminal;
use crate::unix_time;

use super::TrustError;
use super::checks::VerifyContext;
use super::trust_list::{
    check_list, fetch_non_compliance_list, fetch_protected_issuance_list, print_list,
};

pub struct ListsArgs {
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
        let lists = json!({
            "protected-issuance": block_on(client.fetch_protected_issuance_trust_list())?,
            "non-compliance": block_on(client.fetch_non_compliance_trust_list())?,
        });
        println!("{}", terminal::escape_lines(&format!("{lists:#}")));
        return Ok(ListsOutcome::Valid);
    }

    let trust_issuer = args.trust_issuer.ok_or(TrustError::TrustIssuerMissing)?;
    let mut context = VerifyContext::new(http::https_client()?);
    let now = unix_time::now();
    let mut reports = Vec::new();
    for list in [
        TrustList::ProtectedIssuance(fetch_protected_issuance_list(&client)?),
        TrustList::NonCompliance(fetch_non_compliance_list(&client)?),
    ] {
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
