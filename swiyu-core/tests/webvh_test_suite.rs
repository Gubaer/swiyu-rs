//! Checks `swiyu-core` against the did:webvh test suite, a collection of
//! valid and invalid DID logs and DIDs written by other implementations. See
//! `fixtures/didwebvh-test-suite/README.md` for its origin.
//!
//! The known deviations are listed here. A test also fails if a listed
//! deviation disappears, so that the lists stay correct.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use swiyu_core::did::DID;
use swiyu_core::didlog::DIDLog;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/didwebvh-test-suite/vectors"
);

const LOG_DEVIATIONS: [&str; 8] = [
    // Accepted: the witness rules are not checked.
    "negative-cross-did-witness-replay/ts",
    "negative-duplicate-witness-ids/ts",
    "negative-witness-update-threshold-not-met/ts",
    "negative-zero-witness-threshold/ts",
    // Rejected: every entry must have the same DID, so a moved DID does not verify.
    "portable-move/dart",
    "portable-move/java",
    "portable-move/java-eecc",
    "portable-move/ts",
];

// Without the prefix `did:webvh:<scid>:`.
const DID_DEVIATIONS: [&str; 13] = [
    // Valid, but the URL keeps the lowercase percent-encoding.
    "xn--jp-cd2fp15c.xn--fsq.jp:%e7%94%a8%e6%88%b7",
    // Accepted: `DID` checks domain and path only for empty segments.
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com",
    "127.0.0.1#x",
    "127.0.0.1%3a8080",
    "example.com:..:..:admin",
    "127%2E0%2E0%2E1",
    "127%2e0%2e0%2e1",
    "169%2E254%2E169%2E254",
    "example.com:%2E%2E:admin",
    "example.com:%2e%2e:admin",
    "example.com:a%2Fb",
    "jp納豆.例.jp",
    "bücher.example.com",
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
        let is_valid = !name(&scenario).starts_with("negative-");
        for implementation in sorted_directories(&scenario) {
            let log = fs::read_to_string(implementation.join("did.jsonl")).unwrap();
            // Scenarios about the DID itself have an empty log; see the test below.
            if log.trim().is_empty() {
                continue;
            }
            log_count += 1;
            if is_accepted(&log) != is_valid {
                deviations.push(format!("{}/{}", name(&scenario), name(&implementation)));
            }
        }
    }
    assert_eq!(deviations, LOG_DEVIATIONS);
    assert_eq!(log_count, 94);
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
                deviations.push(did.splitn(4, ':').nth(3).unwrap().to_string());
            }
        }
    }
    assert_eq!(deviations, DID_DEVIATIONS);
    assert_eq!(did_count, 17);
}
