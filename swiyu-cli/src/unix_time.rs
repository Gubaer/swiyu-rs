use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat};

// The current time in Unix seconds. A clock before 1970 is a broken
// environment; treating it as the epoch makes every token and proof look
// expired, which fails safe.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// Formats a Unix timestamp as a UTC ISO-8601 string with `Z` suffix
// (e.g. `2026-04-29T18:23:00Z`). Falls back to the raw integer rendered as a
// string if the timestamp is out of range.
pub(crate) fn iso8601(unix_secs: u64) -> String {
    DateTime::from_timestamp(unix_secs as i64, 0)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| unix_secs.to_string())
}
