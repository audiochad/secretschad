use std::collections::HashMap;
use std::sync::Mutex;

use secrets_core::ports::UnixTime;

use crate::ports::ReplayGuard;

const PRUNE_AT: usize = 4096;

#[derive(Default)]
pub struct MemoryReplayGuard {
    seen: Mutex<HashMap<Box<str>, UnixTime>>,
}

impl ReplayGuard for MemoryReplayGuard {
    fn first_use(&self, jti: &str, now: UnixTime, until: UnixTime) -> bool {
        let Ok(mut seen) = self.seen.lock() else { return false };
        if seen.len() >= PRUNE_AT {
            seen.retain(|_, expires| *expires > now);
        }
        match seen.get(jti) {
            Some(expires) if *expires > now => false,
            _ => {
                seen.insert(jti.into(), until);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_reuse_until_expiry() {
        let g = MemoryReplayGuard::default();
        assert!(g.first_use("a", UnixTime(10), UnixTime(20)));
        assert!(!g.first_use("a", UnixTime(19), UnixTime(29)));
        assert!(g.first_use("b", UnixTime(19), UnixTime(29)));
        assert!(g.first_use("a", UnixTime(20), UnixTime(30)));
    }

    #[test]
    fn prunes_expired_entries() {
        let g = MemoryReplayGuard::default();
        for i in 0..PRUNE_AT {
            assert!(g.first_use(&i.to_string(), UnixTime(0), UnixTime(1)));
        }
        assert!(g.first_use("new", UnixTime(5), UnixTime(6)));
        assert_eq!(g.seen.lock().map_or_default(|s| s.len()), 1);
    }
}
