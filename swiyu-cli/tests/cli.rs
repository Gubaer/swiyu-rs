//! Exit codes and output streams of the `swiyu-cli` binary, which scripts rely on.
//!
//! Each test runs the real binary without `SWIYU_*` variables and with an empty key store in a
//! temporary directory. Nothing is mocked and nothing contacts a server: the cases end before the
//! first request. Verdicts that need a registry are covered by the unit tests of the commands.

use std::process::{Command, Output};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;

const FIXTURE_LOG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/trusted_issuer_did.jsonl"
);
const FIXTURE_DID: &str =
    "did:webvh:QmUDAWNjsG9ZPLYqcqScPJR3q6jcFXcw7pAEi9yFefRKB4:trust.example.com";
const OTHER_DID: &str =
    "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:trust.example.com";

fn run(arguments: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_swiyu-cli"))
        .env_clear()
        .current_dir(directory.path())
        .arg("--keystore")
        .arg(directory.path().join("keys"))
        .args(arguments)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn assert_error(arguments: &[&str], exit_code: i32, message: &str) {
    let output = run(arguments);
    let stderr = stderr(&output);
    assert_eq!(
        output.status.code(),
        Some(exit_code),
        "{arguments:?}: {stderr}"
    );
    assert_eq!(stdout(&output), "", "{arguments:?}");
    assert!(stderr.starts_with("error: "), "{arguments:?}: {stderr}");
    assert!(stderr.contains(message), "{arguments:?}: {stderr}");
}

#[test]
fn success_exits_with_0_and_prints_to_stdout_only() {
    let output = run(&["didlog", "show", "--input", FIXTURE_LOG]);

    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains(FIXTURE_DID));
    assert_eq!(stderr(&output), "");
}

#[test]
fn a_failed_command_exits_with_1_and_prints_to_stderr_only() {
    assert_error(&["key", "show", "--did", FIXTURE_DID], 1, FIXTURE_DID);
}

// Exit code 1 of these commands is a verdict, so an error must have another one.
#[test]
fn an_error_of_a_trust_command_with_a_verdict_exits_with_2() {
    let url_missing = "--trust-registry-url or SWIYU_TRUST_REGISTRY_URL is required";
    for (arguments, message) in [
        (
            &["trust", "verify"][..],
            "provide one of --did, --jwt or --jwt-file",
        ),
        (&["trust", "verify", "--did", FIXTURE_DID], url_missing),
        (
            &["trust", "verify", "--jwt", "not-a-jwt"],
            "cannot verify the JWT",
        ),
        (&["trust", "lookup", "--did", FIXTURE_DID], url_missing),
        (&["trust", "non-compliance"], url_missing),
        (&["trust", "protected-issuance"], url_missing),
    ] {
        assert_error(arguments, 2, message);
    }
}

#[test]
fn an_untrusted_statement_exits_with_1_and_prints_the_verdict_to_stdout() {
    let header = json!({
        "typ": "swiyu-identity-trust-statement+jwt",
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": format!("{OTHER_DID}#assert-key-01"),
    });
    let payload = json!({
        "sub": FIXTURE_DID,
        "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
        "iat": 1_790_000_000,
        "exp": 4_102_444_800u64,
        "status": { "status_list": { "idx": 7, "uri": "https://status.invalid/1.jwt" } },
        "entity_name": "Example AG",
        "is_state_actor": false,
    });
    let jwt = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([1; 64])
    );

    // The issuer is not the expected one, so its DID log and the status list are not fetched.
    let output = run(&[
        "trust",
        "verify",
        "--jwt",
        &jwt,
        "--trust-issuer",
        FIXTURE_DID,
    ]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("Verdict: the statement is not valid."),
        "{}",
        stdout(&output)
    );
    assert_eq!(stderr(&output), "");
}
