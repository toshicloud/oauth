//! The system clock and the RFC 3339 UTC times a record carries.

use std::time::{SystemTime, UNIX_EPOCH};

/// The system's wall clock in Unix seconds; a clock set before the epoch reads as the epoch.
pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Howard Hinnant's days-to-civil algorithm: converts a day count since `1970-01-01` to `(year,
/// month, day)`.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

/// Howard Hinnant's days-from-civil algorithm, the inverse of [`civil_from_days`]: converts a
/// proleptic Gregorian `(year, month, day)` to a day count since `1970-01-01`. `month` is `1..=12`
/// and `day` is `1..=31`; neither is checked against the month's length.
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    let month_position = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_position + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Format whole Unix seconds as an RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rest / 3_600;
    let minute = (rest % 3_600) / 60;
    let second = rest % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parse an RFC-3339 timestamp (`YYYY-MM-DDTHH:MM:SS`, optional fractional seconds, then `Z`/`z` or
/// `±HH:MM`) into whole Unix seconds, rounded down. `None` on malformed input, a day its month doesn't
/// have, or an offset past `23:59`.
pub(crate) fn parse_rfc3339(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (
        digits(text, 0..4)?,
        digits(text, 5..7)?,
        digits(text, 8..10)?,
    );
    let (hour, minute, second) = (
        digits(text, 11..13)?,
        digits(text, 14..16)?,
        digits(text, 17..19)?,
    );
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let (month, day) = (u32::try_from(month).ok()?, u32::try_from(day).ok()?);
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    // A day past its month's end lands in the next month.
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let mut rest = text.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        let count = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if count == 0 {
            return None;
        }
        rest = &fraction[count..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && rest.as_bytes()[3] == b':' => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (hours, minutes) = (digits(rest, 1..3)?, digits(rest, 4..6)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * (hours * 3_600 + minutes * 60)
        }
        _ => return None,
    };
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

/// The number `text[range]` spells in ASCII digits alone: a sign is no digit.
fn digits(text: &str, range: std::ops::Range<usize>) -> Option<i64> {
    let part = text.get(range)?;
    part.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| part.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::{civil_from_days, days_from_civil, now_secs, parse_rfc3339, rfc3339};

    #[test]
    fn known_instants() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        for seconds in [0, 951_782_400, 1_782_302_400, 4_102_444_799] {
            assert_eq!(parse_rfc3339(&rfc3339(seconds)), Some(seconds));
        }
        assert!(now_secs() > 1_700_000_000);
    }

    #[test]
    fn days_from_civil_inverts_civil_from_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        for (year, month, day) in [
            (1970, 1, 1),
            (1970, 12, 31),
            (2000, 2, 28),
            (2000, 2, 29),
            (2000, 3, 1),
            (2024, 2, 29),
            (2024, 12, 31),
            (2100, 2, 28),
            (2100, 3, 1),
        ] {
            assert_eq!(
                civil_from_days(days_from_civil(year, month, day)),
                (year, month, day)
            );
        }
        // Every day across the 1970, 2000, 2024 and 2100 boundaries round-trips.
        for year in [1970, 2000, 2024, 2100] {
            let start = days_from_civil(year, 1, 1);
            let end = days_from_civil(year + 1, 1, 1);
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            assert_eq!(end - start, if leap { 366 } else { 365 });
            for days in start..end {
                let (y, m, d) = civil_from_days(days);
                assert_eq!(days_from_civil(y, m, d), days);
            }
        }
    }

    #[test]
    fn offsets_and_fractions_read_and_junk_does_not() {
        assert_eq!(
            parse_rfc3339("2026-06-24T14:00:00.123+02:00"),
            Some(1_782_302_400)
        );
        assert_eq!(
            parse_rfc3339("2026-06-24T07:00:00-05:00"),
            Some(1_782_302_400)
        );
        assert_eq!(parse_rfc3339("2026-06-24 12:00:00Z"), None);
        assert_eq!(parse_rfc3339("2026-13-24T12:00:00Z"), None);
        assert_eq!(parse_rfc3339("2026-06-24T12:00:00"), None);
        assert_eq!(parse_rfc3339("2026-06-24T12:00:00.Z"), None);
        assert_eq!(parse_rfc3339("soon"), None);
    }

    #[test]
    fn impossible_dates_and_offsets_are_refused() {
        for bad in [
            "2025-02-31T00:00:00Z",
            "2025-04-31T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2025-01-00T00:00:00Z",
            "2025-01-32T00:00:00Z",
            "2025-00-01T00:00:00Z",
            "2025-01-01T00:00:00+25:00",
            "2025-01-01T00:00:00-24:00",
            "2025-01-01T00:00:00+00:60",
            "2025-01-01T00:00:00++1:00",
            "2025-01-01T00:00:00+01:-1",
            "+025-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
        assert_eq!(parse_rfc3339("2024-02-29t00:00:00z"), Some(1_709_164_800));
        assert_eq!(
            parse_rfc3339("2000-02-29T23:59:00+23:59"),
            Some(951_782_400)
        );
        assert_eq!(
            parse_rfc3339("0000-02-29T00:00:00Z")
                .map(rfc3339)
                .as_deref(),
            Some("0000-02-29T00:00:00Z")
        );
    }
}
