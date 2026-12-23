use std::path::{Path, PathBuf};
use std::time::Duration;

use swiyu_registries::common::AccessToken;
use swiyu_registries::trust::{TrustRegistryClient, VqpsSubmission};

use crate::cmd::{block_on, file};
use crate::swiyu;
use crate::terminal;

use super::{
    POLL_INTERVAL, VqpsError, print_field, print_outcome, publication_result, wait_for_publication,
};

pub struct StatusArgs {
    pub id: String,
    // `None`: show the current status without waiting.
    pub wait_timeout: Option<Duration>,
    pub out: Option<PathBuf>,
    pub force: bool,
    pub trust_registry_api_url: Option<String>,
}

pub fn cmd_status(args: StatusArgs) -> Result<(), VqpsError> {
    let api_url = args
        .trust_registry_api_url
        .ok_or(VqpsError::ApiUrlMissing)?;
    if let Some(path) = &args.out {
        file::check_output(path, args.force)?;
    }
    let (client, token) = swiyu::connect_trust_registry(&api_url)?;
    show_submission(
        &client,
        &token,
        &args.id,
        args.wait_timeout,
        args.out.as_deref(),
        args.force,
    )
}

fn show_submission(
    client: &TrustRegistryClient,
    token: &AccessToken,
    id: &str,
    wait_timeout: Option<Duration>,
    out: Option<&Path>,
    force: bool,
) -> Result<(), VqpsError> {
    let mut submission = block_on(client.fetch_vqps_submission(token, id))?;
    if let Some(timeout) = wait_timeout {
        submission = wait_for_publication(client, token, submission, timeout, POLL_INTERVAL)?;
    }

    terminal::print_line(&format!("Submission {}", submission.id));
    print_field("version:", &submission.version.to_string());
    print_field("created:", &submission.created_at);
    print_field("updated:", &submission.updated_at);
    print_outcome(&submission);

    // Without --wait and --out, showing a submission succeeds whatever its status.
    if wait_timeout.is_some() || out.is_some() {
        let result = publication_result(&submission)?;
        if let Some(path) = out {
            file::write_output(&format!("{}\n", result.jwt), Some(path), force)?;
            println!("JWT written to {}", path.display());
        }
    }
    Ok(())
}

pub fn cmd_submissions(trust_registry_api_url: Option<String>) -> Result<(), VqpsError> {
    let api_url = trust_registry_api_url.ok_or(VqpsError::ApiUrlMissing)?;
    let (client, token) = swiyu::connect_trust_registry(&api_url)?;
    let submissions = block_on(client.fetch_vqps_submissions(&token))?;
    if submissions.is_empty() {
        println!("no vqPS submissions found");
        return Ok(());
    }
    for line in submission_table(&submissions) {
        terminal::print_line(&line);
    }
    Ok(())
}

fn submission_table(submissions: &[VqpsSubmission]) -> Vec<String> {
    let row = |updated: &str, status: &str, version: &str, id: &str, jti: &str| {
        format!("{updated:<27}  {status:<21}  {version:<7}  {id:<36}  {jti}")
    };
    let mut lines = vec![row("UPDATED", "STATUS", "VERSION", "SUBMISSION", "JTI")];
    for submission in submissions {
        let jti = match &submission.publication_result {
            Some(result) => &result.jti,
            None => "—",
        };
        lines.push(row(
            &submission.updated_at,
            &submission.status,
            &submission.version.to_string(),
            &submission.id,
            jti,
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ID, client, published_json, registry, submission_json, token,
    };
    use super::*;
    use serde_json::json;
    use std::fs;
    use wiremock::ResponseTemplate;

    fn show(
        status: &str,
        wait_timeout: Option<Duration>,
        out: Option<&Path>,
    ) -> Result<(), VqpsError> {
        let answer = match status {
            "PUBLICATION_SUCCEEDED" => published_json("header.payload.signature"),
            _ => submission_json(status),
        };
        let server = registry(vec![ResponseTemplate::new(200).set_body_json(answer)]);
        show_submission(&client(&server), &token(), ID, wait_timeout, out, false)
    }

    #[test]
    fn a_submission_is_shown_whatever_its_status() {
        for status in ["ACCEPTED", "PUBLICATION_SUCCEEDED", "PUBLICATION_FAILED"] {
            show(status, None, None).unwrap();
        }
    }

    #[test]
    fn with_wait_only_a_published_submission_is_a_success() {
        let wait = Some(Duration::ZERO);
        show("PUBLICATION_SUCCEEDED", wait, None).unwrap();
        assert!(matches!(
            show("PUBLICATION_FAILED", wait, None),
            Err(VqpsError::PublicationFailed { .. })
        ));
        assert!(matches!(
            show("ACCEPTED", wait, None),
            Err(VqpsError::WaitTimeout { .. })
        ));
    }

    #[test]
    fn the_jwt_of_a_published_submission_is_written() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vqps.jwt");

        assert!(matches!(
            show("ACCEPTED", None, Some(&path)),
            Err(VqpsError::NotPublished { .. })
        ));
        assert!(!path.exists());

        show("PUBLICATION_SUCCEEDED", None, Some(&path)).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "header.payload.signature\n"
        );
    }

    #[test]
    fn the_table_has_a_line_per_submission() {
        let submissions: Vec<VqpsSubmission> = serde_json::from_value(json!([
            published_json("jwt"),
            submission_json("PUBLICATION_FAILED")
        ]))
        .unwrap();

        let lines = submission_table(&submissions);

        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("PUBLICATION_SUCCEEDED"));
        assert!(lines[1].ends_with("07f289d5-8b1f-4604-bf72-53bdcb71ee05"));
        assert!(lines[2].ends_with(&format!("{ID}  —")));
    }
}
