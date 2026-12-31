use std::net::IpAddr;

use auth_chad_core::{Authenticated, Ctx, DeviceId, Draws, Subject, Tenant, UserId};
use secrets_core::id::{Device, Id, User};
use secrets_core::ports::Clock as _;

use crate::app::App;
use crate::error::AppError;
use crate::ports::{Ports, Principal, Random};

pub(crate) const fn user_id(id: &Id<User>) -> UserId {
    UserId(*id.as_bytes())
}

pub(crate) const fn from_user(id: UserId) -> Id<User> {
    Id::from_bytes(id.0)
}

pub(crate) const fn from_device(id: DeviceId) -> Id<Device> {
    Id::from_bytes(id.0)
}

/// Who calls, as the account API authenticated it, and from where. Always a user or a device.
#[derive(Clone, Debug)]
pub struct Caller {
    who: Authenticated,
    principal: Principal,
    pub ip: Option<IpAddr>,
}

impl Caller {
    /// Refuses a key of a tenant: this application turns tenants off, and a project has only users and devices.
    pub fn new(who: Authenticated, ip: Option<IpAddr>) -> Result<Self, AppError> {
        let principal = match who.subject() {
            Subject::User(u) => Principal::User(from_user(u)),
            Subject::Machine(d) => Principal::Device(from_device(d)),
            Subject::Tenant(_) => return Err(AppError::Forbidden),
        };
        Ok(Self { who, principal, ip })
    }

    pub const fn who(&self) -> &Authenticated {
        &self.who
    }

    pub const fn principal(&self) -> Principal {
        self.principal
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
        Ctx { device: caller.who().device(), ..self.ctx(ip) }
    }

    pub(crate) const fn dice(&self) -> Dice<'_, P::Random> {
        Dice(&self.random)
    }

    pub fn nonce(&self) -> String {
        auth_chad_dpop::nonce(&self.keys, self.ctx(None).now).unwrap_or_default()
    }
}
