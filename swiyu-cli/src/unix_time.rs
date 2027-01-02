use std::time::{SystemTime, UNIX_EPOCH};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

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
    i64::try_from(unix_secs)
        .ok()
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .and_then(|time| time.format(&Rfc3339).ok())
        .unwrap_or_else(|| unix_secs.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_formats_whole_seconds_in_utc() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_777_486_980), "2026-04-29T18:23:00Z");
    }

    #[test]
    fn iso8601_falls_back_to_the_number_when_out_of_range() {
        // One second after the year 9999.
        assert_eq!(iso8601(253_402_300_800), "253402300800");
        assert_eq!(iso8601(u64::MAX), u64::MAX.to_string());
    }
}
