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
//! `YYYY-MM-DDTHH:MM:SS.ffffffZ` (Laravel's date serialization), rounded to microseconds.
//!
//! SQL binds use each database's form ([`format_for_dialect`]), always in UTC:
//! - PostgreSQL: the canonical text. A `timestamptz` column applies the `Z`; a `timestamp`
//!   column ignores it, and the value is already UTC.
//! - MySQL / MariaDB: `YYYY-MM-DD HH:MM:SS.ffffff`, their documented literal (no offset). The
//!   connection's session time zone must be UTC for a `TIMESTAMP` column.
//! - SQLite: stores date-times as text and compares text, so the bind is the text Laravel stores,
//!   `YYYY-MM-DD HH:MM:SS`, with the fraction only when there is one (`.fff` when it is whole
//!   milliseconds, else `.ffffff`, as laravel-rust writes a civil date-time). A SQLite store must
//!   write `DateTime` columns in this UTC form for comparisons, sorting and paging to hold. It
//!   compares text, so these writers break it unless normalized on write: PHP's `Y-m-d H:i:s.u`
//!   (`.250000` is not the bound `.250`; zero fraction and millisecond shortening differ), and
//!   laravel-rust's SQLite `Timestamp` writer (`...T...+00:00`: `T` sorts after the space).
//!   Use [`format_for_dialect`] for every `DateTime` value a SQLite store writes.

use laravel::time::civil::{Date, DateTime};
use laravel::time::tz::TimeZone;
use laravel::time::{RoundMode, Timestamp, TimestampRound, Unit};

use crate::query::catalog::DbDialect;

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

fn round_to_micros(ts: Timestamp) -> Timestamp {
    ts.round(
        TimestampRound::new()
            .smallest(Unit::Microsecond)
            .mode(RoundMode::HalfExpand),
    )
    .unwrap_or(ts)
}

/// Canonical text of an instant: UTC, rounded to microseconds, `Z`.
pub fn format_instant(ts: Timestamp) -> String {
    format!("{:.6}", round_to_micros(ts))
}

/// Canonical text of a `DateTime` value, or `None` when it does not parse.
pub fn normalize(raw: &str) -> Option<String> {
    parse_instant(raw).map(format_instant)
}

/// Text of an instant as `dialect` binds it for a `DateTime` column (see the module docs): UTC,
/// rounded to microseconds.
pub fn format_for_dialect(ts: Timestamp, dialect: DbDialect) -> String {
    let rounded = round_to_micros(ts);
    let civil = TimeZone::UTC.to_datetime(rounded);
    let micros = civil.subsec_nanosecond().unsigned_abs() / 1_000;
    let seconds = || {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            civil.year(),
            civil.month(),
            civil.day(),
            civil.hour(),
            civil.minute(),
            civil.second()
        )
    };
    match dialect {
        DbDialect::Postgres => format!("{rounded:.6}"),
        DbDialect::Mysql => format!("{}.{micros:06}", seconds()),
        DbDialect::Sqlite if micros == 0 => seconds(),
        DbDialect::Sqlite if micros.is_multiple_of(1_000) => {
            format!("{}.{:03}", seconds(), micros / 1_000)
        }
        DbDialect::Sqlite => format!("{}.{micros:06}", seconds()),
    }
}

/// [`normalize`] in `dialect`'s bind form, or `None` when the value does not parse.
pub fn normalize_for(raw: &str, dialect: DbDialect) -> Option<String> {
    parse_instant(raw).map(|ts| format_for_dialect(ts, dialect))
}

/// The `YYYY-MM-DD` date a `date_*` filter value names: its first ten characters, which must be
/// a real calendar date followed by nothing, or by `T` / a space and a valid time and offset
/// (`DATE('...')` of a string ignores the time and offset, but junk after the date is rejected
/// rather than silently dropped). `None` otherwise.
pub fn date_prefix(raw: &str) -> Option<&str> {
    let date = raw.get(..10)?;
    let b = date.as_bytes();
    let shape_ok = b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        _ => c.is_ascii_digit(),
    });
    let rest_ok = raw.len() == 10 || matches!(raw.as_bytes()[10], b'T' | b't' | b' ');
    let rest_parses = raw.len() == 10 || parse_instant(raw).is_some();
    (shape_ok && rest_ok && rest_parses && date.parse::<Date>().is_ok()).then_some(date)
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
    fn date_prefix_shape_and_calendar() {
        assert_eq!(date_prefix("2026-01-02"), Some("2026-01-02"));
        assert_eq!(date_prefix("2026-01-02T03:04:05Z"), Some("2026-01-02"));
        assert_eq!(date_prefix("2026-01-02 03:04:05"), Some("2026-01-02"));
        for legit in [
            "2026-01-02T10:00:00Z",
            "2026-01-02T10:00:00+0530",
            "2026-01-02T10:00:00+05:30",
            "2026-01-02T10:00:00-05:00",
            "2026-01-02T10:00",
            "2026-01-02T10:00Z",
            "2026-01-02T10:00:00.123456Z",
            "2026-01-02T10:00:00.5",
            "2026-01-02 10:00:00.123456",
            "2026-01-02 10:00",
        ] {
            assert_eq!(date_prefix(legit), Some("2026-01-02"), "{legit}");
        }
        assert_eq!(date_prefix("2024-02-29"), Some("2024-02-29"));
        for bad in [
            "2026-1-02",
            "2026-01-023",
            "soon",
            "2026-13-01",
            "2026-02-30",
            "2026-00-10",
            "12/03/2026",
            // Anything after the date must itself be a date-time: junk is not ignored.
            "2026-01-02Tgarbage",
            "2026-01-02T",
            "2026-01-02 soon",
            "2026-01-02T25:61:00Z",
        ] {
            assert_eq!(date_prefix(bad), None, "{bad}");
        }
    }

    #[test]
    fn dialect_bind_forms() {
        let ts = parse_instant("2026-12-03T17:00:00.1234565+07:00").unwrap();
        assert_eq!(
            format_for_dialect(ts, DbDialect::Postgres),
            "2026-12-03T10:00:00.123457Z"
        );
        assert_eq!(
            format_for_dialect(ts, DbDialect::Mysql),
            "2026-12-03 10:00:00.123457"
        );
        assert_eq!(
            format_for_dialect(ts, DbDialect::Sqlite),
            "2026-12-03 10:00:00.123457"
        );
        // Rounding up into the next second carries.
        let ts = parse_instant("2026-12-31T23:59:59.9999996Z").unwrap();
        assert_eq!(
            format_for_dialect(ts, DbDialect::Sqlite),
            "2027-01-01 00:00:00"
        );
        assert_eq!(
            format_for_dialect(ts, DbDialect::Mysql),
            "2027-01-01 00:00:00.000000"
        );
        let ts = parse_instant("2026-12-03T10:00:00.250Z").unwrap();
        assert_eq!(
            format_for_dialect(ts, DbDialect::Sqlite),
            "2026-12-03 10:00:00.250"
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
