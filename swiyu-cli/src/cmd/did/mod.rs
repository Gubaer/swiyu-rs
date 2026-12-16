pub mod create;
pub mod deactivate;
pub mod rotate;

pub use create::{CreateArgs, cmd_create};
pub use deactivate::{DeactivateArgs, cmd_deactivate};
pub use rotate::{RotateArgs, RotateRole, cmd_rotate};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use swiyu_core::did::DID;

use crate::cmd::didlog::LoadedLog;

// versionTime for a new log entry. Backdated by 5 s so a small client/server
// clock skew doesn't push it past the registry's "now" (the SWIYU registry
// rejects entries whose versionTime is not strictly in the past), but never
// earlier than one second after the previous entry's versionTime.
fn version_time(previous: Option<&str>) -> String {
    let now = Utc::now() - Duration::seconds(5);
    let previous = previous
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc));
    let candidate = match previous {
        Some(previous) => {
            let bumped = previous + Duration::seconds(1);
            if bumped > now { bumped } else { now }
        }
        None => now,
    };
    candidate.to_rfc3339_opts(SecondsFormat::Secs, true)
}

// The trailing path segment of a DID, which is the SWIYU registry's `<uuid>`.
fn extract_registry_identifier(did: &DID) -> Option<String> {
    did.path()
        .and_then(|path| path.rsplit(':').next())
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
}

fn build_updated_log(loaded: &LoadedLog, new_line: &str) -> String {
    let mut updated = String::new();
    for line in &loaded.raw_lines {
        updated.push_str(line);
        updated.push('\n');
    }
    updated.push_str(new_line);
    if !new_line.ends_with('\n') {
        updated.push('\n');
    }
    updated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_time_without_previous_is_in_the_past_in_whole_seconds() {
        let text = version_time(None);
        let time = DateTime::parse_from_rfc3339(&text).unwrap();
        assert!(time < Utc::now());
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
}
