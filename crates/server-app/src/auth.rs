use std::net::IpAddr;

use auth_chad_core::{Authenticated, Code, Ctx, DeviceId, Draws, Fresh, Subject, Tenant, UserId};
use auth_chad_dpop::{Proof, Target};
use auth_chad_session as session;
use secrets_core::id::{Device, Id, User};
use secrets_core::ports::Clock as _;

use crate::app::App;
use crate::error::AppError;
use crate::ports::{AuthStore, Ports, Principal, Random};

/// How old a login may be for a change of the account, in seconds.
pub const SENSITIVE_SECS: u64 = 900;

#[derive(Clone, Copy, Debug)]
pub struct AuthRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub authorization: Option<&'a str>,
    pub dpop: Option<&'a str>,
    pub ip: Option<IpAddr>,
}

pub(crate) const fn user_id(id: &Id<User>) -> UserId {
    UserId(*id.as_bytes())
}

pub(crate) const fn from_user(id: UserId) -> Id<User> {
    Id::from_bytes(id.0)
}

pub(crate) const fn device_id(id: &Id<Device>) -> DeviceId {
    DeviceId(*id.as_bytes())
}

pub(crate) const fn from_device(id: DeviceId) -> Id<Device> {
    Id::from_bytes(id.0)
}

#[derive(Clone, Debug)]
pub struct Caller {
    pub who: Authenticated,
    pub ip: Option<IpAddr>,
}

impl Caller {
    pub const fn principal(&self) -> Principal {
        match self.who.subject() {
            Subject::User(u) => Principal::User(from_user(u)),
            Subject::Machine(d) => Principal::Device(from_device(d)),
        }
    }

    pub fn device(&self) -> Option<Id<Device>> {
        self.who.device().map(from_device)
    }

    pub(crate) fn address(&self) -> Option<String> {
        self.ip.map(|i| i.to_string())
    }

    pub fn user(&self) -> Result<Id<User>, AppError> {
        self.who.user().map(from_user).map_err(Into::into)
    }
}

/// The random source of the application, for the flows.
pub struct Dice<'a, R>(pub(crate) &'a R);

impl<R: Random> Draws for Dice<'_, R> {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0.fill(out);
    }
}

impl<P: Ports> App<P> {
    pub(crate) fn ctx<'a>(&'a self, ip: Option<&'a str>) -> Ctx<'a> {
        Ctx {
            now: auth_chad_core::UnixTime(self.clock.now().0),
            millis: self.tick(),
            tenant: Tenant::ROOT,
            config: &self.config,
            keys: &self.keys,
            ip,
            device: None,
        }
    }

    /// For a change by a caller: its address and device go into the event.
    pub(crate) fn ctx_of<'a>(&'a self, caller: &Caller, ip: Option<&'a str>) -> Ctx<'a> {
        Ctx { device: caller.who.device(), ..self.ctx(ip) }
    }

    pub(crate) const fn dice(&self) -> Dice<'_, P::Random> {
        Dice(&self.random)
    }

    pub fn nonce(&self) -> String {
        auth_chad_dpop::nonce(&self.keys, self.ctx(None).now).unwrap_or_default()
    }

    pub async fn verify_proof(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        proof: &str,
    ) -> Result<Proof, AppError> {
        let target = Target { method, path, token };
        Ok(auth_chad_dpop::verify(&self.ctx(None), proof, target)?.first_use(&AuthStore(&self.store)).await?)
    }

    pub async fn authenticate(&self, req: AuthRequest<'_>) -> Result<Caller, AppError> {
        let missing = AppError::Auth(Code::Unauthenticated);
        let token = req.authorization.and_then(|a| a.strip_prefix("DPoP ")).ok_or(missing)?;
        let proof = self.verify_proof(req.method, req.path, Some(token), req.dpop.ok_or(missing)?).await?;
        let who = session::authenticate_key(&self.ctx(None), &self.store, token, &proof).await?;
        Ok(Caller { who, ip: req.ip })
    }

    /// A passkey was used a short time ago. Otherwise the answer is `step_up_required`.
    pub(crate) fn fresh(&self, caller: &Caller) -> Result<Fresh<SENSITIVE_SECS>, AppError> {
        Ok(caller.who.fresh(self.ctx(None).now)?)
    }
}
