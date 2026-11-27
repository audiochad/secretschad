#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UnixTime(pub u64);

pub trait Clock {
    fn now(&self) -> UnixTime;
}

impl<C: Clock + ?Sized> Clock for &C {
    #[inline]
    fn now(&self) -> UnixTime {
        (**self).now()
    }
}

impl<C: Clock + ?Sized> Clock for alloc::sync::Arc<C> {
    #[inline]
    fn now(&self) -> UnixTime {
        (**self).now()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FixedClock(pub UnixTime);

impl Clock for FixedClock {
    #[inline]
    fn now(&self) -> UnixTime {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read<C: Clock>(clock: C) -> UnixTime {
        clock.now()
    }

    #[test]
    fn fixed_clock_returns_its_time() {
        let clock = FixedClock(UnixTime(1_700_000_000));
        assert_eq!(read(clock), UnixTime(1_700_000_000));
        assert_eq!(read::<&FixedClock>(&clock), UnixTime(1_700_000_000));
    }
}
