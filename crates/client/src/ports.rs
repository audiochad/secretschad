use core::convert::Infallible;

pub use auth_chad_client::{Http, Request, Response};
pub use auth_chad_core::{Clock, Draws};

/// A random source as the cryptography of this application takes it.
pub struct Rng<D>(pub D);

impl<D: Draws> rand_core::TryRng for Rng<D> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.0.fill("u32", &mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.0.fill("u64", &mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill("bytes", dst);
        Ok(())
    }
}

impl<D: Draws> rand_core::TryCryptoRng for Rng<D> {}

impl<D: Draws> Draws for Rng<D> {
    fn fill(&mut self, label: &'static str, out: &mut [u8]) {
        self.0.fill(label, out);
    }
}

/// A clock as the cryptography of this application takes it.
pub struct Tick<'a, C>(pub &'a C);

impl<C: Clock> secrets_core::ports::Clock for Tick<'_, C> {
    fn now(&self) -> secrets_core::ports::UnixTime {
        secrets_core::ports::UnixTime(self.0.now().0)
    }
}
