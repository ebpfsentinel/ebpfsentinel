//! Day and time windows a firewall rule is active in, as written in the
//! configuration: day names and `HH:MM-HH:MM` ranges.

/// Day of week (0=Monday, 6=Sunday) matching `POSIX` `tm_wday` convention adjusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DayOfWeek {
    Mon = 0,
    Tue = 1,
    Wed = 2,
    Thu = 3,
    Fri = 4,
    Sat = 5,
    Sun = 6,
}

/// Parse a day-of-week string to `DayOfWeek`.
pub fn parse_day(s: &str) -> Option<DayOfWeek> {
    match s.to_lowercase().as_str() {
        "mon" | "monday" => Some(DayOfWeek::Mon),
        "tue" | "tuesday" => Some(DayOfWeek::Tue),
        "wed" | "wednesday" => Some(DayOfWeek::Wed),
        "thu" | "thursday" => Some(DayOfWeek::Thu),
        "fri" | "friday" => Some(DayOfWeek::Fri),
        "sat" | "saturday" => Some(DayOfWeek::Sat),
        "sun" | "sunday" => Some(DayOfWeek::Sun),
        _ => None,
    }
}

/// Parse a time range string `"HH:MM-HH:MM"` into `(start_minutes, end_minutes)`.
pub fn parse_time_range(s: &str) -> Option<(u16, u16)> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 2 {
        return None;
    }
    let start = parse_hhmm(parts[0].trim())?;
    let end = parse_hhmm(parts[1].trim())?;
    Some((start, end))
}

/// Parse `"HH:MM"` to minutes since midnight.
fn parse_hhmm(s: &str) -> Option<u16> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    let h: u16 = parts[0].parse().ok()?;
    let m: u16 = parts[1].parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_day_valid() {
        assert_eq!(parse_day("mon"), Some(DayOfWeek::Mon));
        assert_eq!(parse_day("friday"), Some(DayOfWeek::Fri));
        assert_eq!(parse_day("SUN"), Some(DayOfWeek::Sun));
    }

    #[test]
    fn parse_day_invalid() {
        assert_eq!(parse_day("funday"), None);
    }

    #[test]
    fn parse_time_range_valid() {
        let (start, end) = parse_time_range("08:00-18:00").unwrap();
        assert_eq!(start, 480); // 8*60
        assert_eq!(end, 1080); // 18*60
    }

    #[test]
    fn parse_time_range_invalid() {
        assert!(parse_time_range("invalid").is_none());
        assert!(parse_time_range("08:00").is_none());
    }

    #[test]
    fn parse_hhmm_valid() {
        assert_eq!(parse_hhmm("00:00"), Some(0));
        assert_eq!(parse_hhmm("23:59"), Some(1439));
        assert_eq!(parse_hhmm("12:30"), Some(750));
    }

    #[test]
    fn parse_hhmm_invalid() {
        assert_eq!(parse_hhmm("25:00"), None);
        assert_eq!(parse_hhmm("12:60"), None);
        assert_eq!(parse_hhmm("abc"), None);
    }
}
