//! `DateTime` column values as instants.
//!
//! A database `timestamp` column compares and sorts by instant, whatever text a client sent,
//! and binds a filter string by casting it. The in-memory store keeps `DateTime` values as JSON
//! strings, so the query engine parses them here instead of comparing text (where
//! `.12345Z` would sort after `.123451Z` and `17:00:00+07:00` after `10:30:00Z`).
//!
//! Accepted forms (what PostgreSQL's timestamp input reads, minus the special words):
//! - RFC 3339 / ISO 8601 with an offset: `2026-12-03T17:00:00+07:00`, `...Z`, `...+0700`;
//! - no offset (`2026-12-03T10:30:00`, `2026-12-03 10:30:00`): read as UTC, the Laravel default
//!   application/database time zone;
//! - date only (`2026-12-03`): midnight UTC.
//!
//! The canonical text (stamps, normalized binds) is fixed-precision UTC,
//! `YYYY-MM-DDTHH:MM:SS.ffffffZ`: Laravel's date serialization, microseconds as the database
//! keeps them.

use laravel::time::civil::{Date, DateTime};
use laravel::time::tz::TimeZone;
use laravel::time::{RoundMode, Timestamp, TimestampRound, Unit};

/// Parse a `DateTime` value to an instant; `None` when it is not a date-time.
pub fn parse_instant(raw: &str) -> Option<Timestamp> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ts) = s.parse::<Timestamp>() {
        return Some(ts);
    }
    // Without an offset: UTC. A string with an offset that jiff's `Timestamp` refused is not
    // reinterpreted as civil time here (a civil parse would drop the offset).
    if has_offset(s) {
        return None;
    }
    let civil = s
        .parse::<DateTime>()
        .ok()
        .or_else(|| s.parse::<Date>().ok().map(DateTime::from))?;
    TimeZone::UTC.to_timestamp(civil).ok()
}

/// Whether the text after the date part carries a UTC offset (`Z`, `+hh`, `-hh`).
fn has_offset(s: &str) -> bool {
    s.get(10..)
        .is_some_and(|time| time.contains(['Z', 'z', '+']) || time.contains('-'))
}

/// Canonical text of an instant: UTC, microseconds (rounded half away from zero, as
/// PostgreSQL rounds input), `Z`.
pub fn format_instant(ts: Timestamp) -> String {
    let rounded = ts
        .round(
            TimestampRound::new()
                .smallest(Unit::Microsecond)
                .mode(RoundMode::HalfExpand),
        )
        .unwrap_or(ts);
    format!("{rounded:.6}")
}

/// Canonical text of a `DateTime` value, or `None` when it does not parse.
pub fn normalize(raw: &str) -> Option<String> {
    parse_instant(raw).map(format_instant)
}

/// The current time as canonical text (the in-memory store's `created_at` / `updated_at` /
/// `deleted_at` stamps).
pub fn now_utc() -> String {
    format_instant(Timestamp::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(s: &str) -> Option<String> {
        normalize(s)
    }

    #[test]
    fn canonical_text_is_fixed_precision_utc() {
        assert_eq!(
            norm("2026-12-03T10:00:00.12345Z").as_deref(),
            Some("2026-12-03T10:00:00.123450Z")
        );
        assert_eq!(
            norm("2026-12-03T10:00:00Z").as_deref(),
            Some("2026-12-03T10:00:00.000000Z")
        );
        assert_eq!(
            norm("2026-12-03T10:00:00.1234565Z").as_deref(),
            Some("2026-12-03T10:00:00.123457Z")
        );
        assert_eq!(now_utc().len(), 27);
        assert!(now_utc().ends_with('Z'));
    }

    #[test]
    fn offsets_convert_to_utc() {
        for s in [
            "2026-12-03T17:00:00+07:00",
            "2026-12-03T17:00:00+0700",
            "2026-12-03 17:00:00+07:00",
            "2026-12-03t17:00:00+07:00",
            "2026-12-03T05:00:00-05:00",
            "2026-12-03T10:00:00z",
            " 2026-12-03T10:00:00Z ",
        ] {
            assert_eq!(
                norm(s).as_deref(),
                Some("2026-12-03T10:00:00.000000Z"),
                "{s}"
            );
        }
    }

    #[test]
    fn no_offset_and_date_only_are_utc() {
        assert_eq!(
            norm("2026-12-03 10:30:00").as_deref(),
            Some("2026-12-03T10:30:00.000000Z")
        );
        assert_eq!(
            norm("2026-12-03T10:30:00.5").as_deref(),
            Some("2026-12-03T10:30:00.500000Z")
        );
        assert_eq!(
            norm("2026-12-03").as_deref(),
            Some("2026-12-03T00:00:00.000000Z")
        );
    }

    #[test]
    fn invalid_values_do_not_parse() {
        for s in [
            "",
            "soon",
            "now",
            "2026-13-01T00:00:00Z",
            "2026-12-03T25:00:00Z",
            "2026-12-32",
            "2026-12-03T10:00:00+26:00",
            "12/03/2026",
        ] {
            assert_eq!(norm(s), None, "{s}");
        }
    }
}
