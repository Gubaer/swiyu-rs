//! Checks `swiyu-core` against the did:webvh test suite, a collection of
//! valid and invalid DID logs and DIDs written by other implementations. See
//! `fixtures/didwebvh-test-suite/README.md` for its origin.
//!
//! `swiyu-core` follows the Swiss profile, which excludes some features of
//! did:webvh. Logs that use them must be rejected.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use swiyu_core::did::DID;
use swiyu_core::didlog::verify::DIDLogVerifyError;
use swiyu_core::didlog::{DIDLog, VerifiedDIDLog};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/didwebvh-test-suite/vectors"
);

// Valid logs that use features the Swiss profile excludes, so they must be rejected.
const UNSUPPORTED_SCENARIOS: [&str; 4] = [
    "portable",
    "portable-move",
    "witness-threshold",
    "witness-update",
];

fn sorted_directories(parent: &Path) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    for entry in fs::read_dir(parent).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            directories.push(path);
        }
    }
    directories.sort();
    directories
}

fn name(path: &Path) -> &str {
    path.file_name().unwrap().to_str().unwrap()
}

fn is_accepted(log: &str) -> bool {
    let Ok(log) = DIDLog::from_str(log) else {
        return false;
    };
    let Ok(Some(did)) = log.did() else {
        return false;
    };
    log.verify(&did).is_ok()
}

#[test]
fn logs_are_accepted_or_rejected_as_expected() {
    let mut log_count = 0;
    let mut deviations = Vec::new();
    for scenario in sorted_directories(Path::new(VECTORS)) {
        let scenario_name = name(&scenario);
        let is_supported = !scenario_name.starts_with("negative-")
            && !UNSUPPORTED_SCENARIOS.contains(&scenario_name);
        for implementation in sorted_directories(&scenario) {
            let log = fs::read_to_string(implementation.join("did.jsonl")).unwrap();
            // Scenarios about the DID itself have an empty log; see the test below.
            if log.trim().is_empty() {
                continue;
            }
            log_count += 1;
            if is_accepted(&log) != is_supported {
                deviations.push(format!("{scenario_name}/{}", name(&implementation)));
            }
        }
    }
    assert!(deviations.is_empty(), "{deviations:?}");
    assert_eq!(log_count, 94);
}

fn verify_vector(path: &str) -> Result<VerifiedDIDLog, DIDLogVerifyError> {
    let text = fs::read_to_string(Path::new(VECTORS).join(path)).unwrap();
    let log = DIDLog::from_str(&text).unwrap();
    let did = log.did().unwrap().unwrap();
    log.verify(&did)
}

#[test]
fn pre_rotation_log_is_accepted() {
    let log = verify_vector("pre-rotation-consume/ts/did.jsonl").unwrap();
    assert_eq!(log.entries().len(), 3);
}

#[test]
fn pre_rotation_log_without_update_keys_is_rejected_for_that_reason() {
    assert!(matches!(
        verify_vector("negative-pre-rotation-omit-updatekeys/ts/did.jsonl"),
        Err(DIDLogVerifyError::MissingPreRotationParameter {
            entry: 1,
            parameter: "updateKeys",
            ..
        })
    ));
}

#[test]
fn log_whose_genesis_entry_leaves_out_portable_is_accepted() {
    // The hash covers the entry as received, without a default for `portable`.
    let log = verify_vector("key-rotation/rust/did.jsonl").unwrap();
    assert_eq!(log.entries()[0].parameters().portable(), None);
}

#[test]
fn log_with_decreasing_times_is_rejected_for_that_reason() {
    assert!(matches!(
        verify_vector("negative-versiontime-non-monotonic/ts/did.jsonl"),
        Err(DIDLogVerifyError::VersionTimeNotIncreasing { entry: 1, .. })
    ));
}

// The value of a line such as `did: "did:webvh:…"` in a scenario script.
fn quoted_value<'line>(line: &'line str, key: &str) -> Option<&'line str> {
    line.trim().strip_prefix(key)?.split('"').nth(1)
}

// The steps of a scenario script that resolve a DID without a log: the DID and the URL its log is
// fetched from, or `None` if the DID is invalid.
fn did_steps(script: &str) -> Vec<(&str, Option<&str>)> {
    let mut steps = Vec::new();
    for step in script.split("- op: ") {
        if !step.starts_with("resolve-did") {
            continue;
        }
        let did = step.lines().find_map(|line| quoted_value(line, "did:"));
        let url = step
            .lines()
            .find_map(|line| quoted_value(line, "expectFetchUrl:"));
        assert!(url.is_some() || step.contains("expectError:"), "{step}");
        steps.push((did.unwrap(), url));
    }
    steps
}

#[test]
fn dids_are_rejected_or_mapped_to_a_url_as_expected() {
    let mut did_count = 0;
    let mut deviations = Vec::new();
    for scenario in sorted_directories(Path::new(VECTORS)) {
        let script = fs::read_to_string(scenario.join("script.yaml")).unwrap();
        // Probes record behaviour the specification leaves open.
        if script.contains("probe: true") {
            continue;
        }
        for (did, expected_url) in did_steps(&script) {
            did_count += 1;
            let url = DID::from_str(did).ok().map(|did| did.log_url());
            if url.as_deref() != expected_url {
                deviations.push(did.to_string());
            }
        }
    }
    assert!(deviations.is_empty(), "{deviations:?}");
    assert_eq!(did_count, 17);
}
