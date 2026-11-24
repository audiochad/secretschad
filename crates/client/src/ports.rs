use core::convert::Infallible;
use core::future::Future;

use crate::Error;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Response {
    pub status: u16,
    pub dpop_nonce: Option<String>,
    pub body: Vec<u8>,
}

pub trait Http {
    fn send(&self, request: Request) -> impl Future<Output = Result<Response, Error>>;
}

pub trait Entropy {
    fn fill(&self, buf: &mut [u8]);
}

pub struct EntropyRng<'a, E>(pub &'a E);

impl<E: Entropy> rand_core::TryRng for EntropyRng<'_, E> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.0.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.0.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl<E: Entropy> rand_core::TryCryptoRng for EntropyRng<'_, E> {}

impl<E: Entropy> auth_chad_core::Draws for EntropyRng<'_, E> {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0.fill(out);
    }
}
