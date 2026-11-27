use crate::ports::UnixTime;

const LEN: usize = 20;

#[derive(Clone, Copy)]
pub struct Rfc3339([u8; LEN]);

impl Rfc3339 {
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

pub fn rfc3339(time: UnixTime) -> Rfc3339 {
    let secs = time.0;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let mut out = *b"0000-00-00T00:00:00Z";
    put(&mut out, 0, y, 4);
    put(&mut out, 5, m, 2);
    put(&mut out, 8, d, 2);
    put(&mut out, 11, rem / 3600, 2);
    put(&mut out, 14, rem % 3600 / 60, 2);
    put(&mut out, 17, rem % 60, 2);
    Rfc3339(out)
}

fn put(out: &mut [u8; LEN], at: usize, mut value: u64, width: usize) {
    for i in (at..at + width).rev() {
        if let Some(slot) = out.get_mut(i) {
            *slot = b'0' + u8::try_from(value % 10).unwrap_or(0);
        }
        value /= 10;
    }
}

const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_times() {
        assert_eq!(rfc3339(UnixTime(0)).as_str(), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(UnixTime(951_782_400)).as_str(), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(UnixTime(1_795_464_840)).as_str(), "2026-11-23T20:14:00Z");
        assert_eq!(rfc3339(UnixTime(4_107_542_399)).as_str(), "2100-02-28T23:59:59Z");
        assert_eq!(rfc3339(UnixTime(253_402_300_799)).as_str(), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn every_day_for_four_centuries_increments() {
        let mut prev = civil_from_days(0);
        for day in 1..146_097 {
            let next = civil_from_days(day);
            let same_month = next.0 == prev.0 && next.1 == prev.1 && next.2 == prev.2 + 1;
            let new_month = next.2 == 1
                && ((next.0 == prev.0 && next.1 == prev.1 + 1)
                    || (next.0 == prev.0 + 1 && next.1 == 1 && prev.1 == 12));
            assert!(same_month || new_month, "{prev:?} -> {next:?}");
            prev = next;
        }
    }
}
