use std::cell::RefCell;
use std::rc::Rc;

use futures_channel::oneshot;
use futures_util::lock::Mutex;
use leptos::prelude::*;
use leptos::task::spawn_local;
use secrets_client::Error;

use crate::browser;
use crate::login::Login;
use crate::route::Route;

#[derive(Clone, PartialEq, Eq)]
pub struct Who {
    /// `None` for an account from before addresses: the account page asks for one.
    pub email: Option<String>,
    pub name: String,
    pub fingerprint: String,
}

impl Who {
    pub fn of(login: &Login) -> Self {
        Self { email: login.email.clone(), name: login.name.clone(), fingerprint: login.fingerprint() }
    }

    /// The address, or the display name while there is none.
    pub fn label(&self) -> String {
        self.email.clone().unwrap_or_else(|| self.name.clone())
    }
}

type Shared = Rc<Mutex<Option<Login>>>;

/// Where a refusal of the server's limits shows, next to its action, and what `limit_reached` means there. Other
/// failures, and every failure with the default place, show in the message of the page.
#[derive(Clone, Copy, Default)]
pub struct Place {
    pub out: Option<RwSignal<String>>,
    pub full: RwSignal<String>,
}

impl Place {
    pub fn new(full: &str) -> Self {
        Self { out: Some(RwSignal::new(String::new())), full: RwSignal::new(full.into()) }
    }

    /// What `limit_reached` means for the next action.
    pub fn meaning(self, full: String) -> Self {
        self.full.set(full);
        self
    }

    pub fn text(self) -> String {
        self.out.map_or_else(String::new, |o| o.get())
    }
}

/// An account from before the recovery keys of the account API has none.
const NO_RECOVERY_KEY: &str = "Your account has no recovery key. Make a new one under Account, Recovery key, and keep it safe: it is your way back in.";
/// A recovery key whose verifier is Ed25519 only: a future quantum computer could forge a recovery with it.
const OLD_RECOVERY_KEY: &str =
    "Your recovery key needs post-quantum protection. Under Account, Recovery key, type it once to add it.";
type Answer = Rc<RefCell<Option<oneshot::Sender<bool>>>>;

#[derive(Clone, Copy)]
pub struct Ctx {
    pub who: RwSignal<Option<Who>>,
    pub ready: RwSignal<bool>,
    pub message: RwSignal<String>,
    pub notices: RwSignal<Vec<String>>,
    pub busy: RwSignal<u32>,
    pub route: RwSignal<Route>,
    pub tapping: RwSignal<Option<&'static str>>,
    login: StoredValue<Shared, LocalStorage>,
    answer: StoredValue<Answer, LocalStorage>,
}

pub fn explain(e: &Error) -> String {
    match e {
        Error::Status { message: Some(told), .. } => told.clone(),
        Error::LoggedOut => "Your session ended. Log in again.".into(),
        Error::Status { code, .. } if code == "on_hold" => {
            "Not possible for 72 hours after a recovery of the account.".into()
        }
        Error::Status { code, .. } if code == "last_passkey" => "Your account keeps one passkey.".into(),
        Error::Status { code, .. } if code == "projects_admins_only" => {
            "Only admins of this server can create projects.".into()
        }
        Error::Status { code, .. } if code == "too_many_codes" => {
            "Too many codes for this address or account today. Try again tomorrow.".into()
        }
        Error::Status { code, .. } if code == "wrong_code" => {
            "That code is wrong, and it is used up. Send a new code.".into()
        }
        Error::Status { code, .. } if code == "mail_off" => "This server sends no mail. Ask an admin.".into(),
        Error::Status { code, .. } if code == "invalid_request" => {
            "That is not valid. An email address is ASCII only; write an internationalized domain in its xn-- form.".into()
        }
        Error::Status { code, .. } if code == "limit_reached" => "This server allows no more of these.".into(),
        Error::Network => "Cannot reach the server.".into(),
        Error::Status { status: 429, code, .. } if code == "rate_limited" => {
            "Too many requests. Wait a minute and try again.".into()
        }
        Error::Status { status: 409 | 412, .. } => {
            "Someone else changed this at the same time. Reload and try again.".into()
        }
        Error::Status { status: 403, code, .. } if code == "forbidden" => "You are not allowed to do this.".into(),
        Error::Status { status: 402 | 403 | 429, code, .. } => format!("This server refused the change: {code}."),
        Error::Core(secrets_core::Error::InvalidName) => {
            "This name is not valid. Projects and environments: lower-case letters, digits, - and _. Secrets: letters, digits and _, and no digit first.".into()
        }
        Error::RotationRequired => "An owner must rotate this environment before anyone can write to it.".into(),
        Error::Passkey(why) => format!("The passkey was not used: {why}."),
        e => e.to_string(),
    }
}

impl Ctx {
    pub fn new(route: Route) -> Self {
        Self {
            who: RwSignal::new(None),
            ready: RwSignal::new(false),
            message: RwSignal::new(String::new()),
            notices: RwSignal::new(Vec::new()),
            busy: RwSignal::new(0),
            route: RwSignal::new(route),
            tapping: RwSignal::new(None),
            login: StoredValue::new_local(Shared::default()),
            answer: StoredValue::new_local(Answer::default()),
        }
    }

    pub fn is_busy(self) -> bool {
        self.busy.get() > 0
    }

    pub async fn enter(self, mut login: Login) {
        let who = Who::of(&login);
        login.keep().await;
        if let Ok(status) = login.api.recovery_status().await {
            if !status.has_key {
                self.notices.update(|n| n.push(NO_RECOVERY_KEY.into()));
            } else if !status.key_composite {
                self.notices.update(|n| n.push(OLD_RECOVERY_KEY.into()));
            }
            if let Some(until) = status.hold_until {
                let when = browser::local_time(until.0);
                self.notices.update(|n| n.push(format!("Your account was recovered. Until {when}, an older passkey can undo the recovery. If that was not you, log in with your old passkey and undo it.")));
            }
        }
        let shared = self.login.get_value();
        *shared.lock().await = Some(login);
        self.message.set(String::new());
        self.who.set(Some(who));
    }

    pub fn start(self) {
        spawn_local(async move {
            if let Some(login) = Login::resume().await {
                self.enter(login).await;
            }
            self.ready.set(true);
        });
    }

    async fn leave(self) {
        browser::clear().await;
        let shared = self.login.get_value();
        *shared.lock().await = None;
        self.who.set(None);
    }

    /// The account is gone: the page forgets the session.
    pub fn gone(self) {
        spawn_local(self.leave());
    }

    pub fn log_out(self) {
        self.run(
            async |login: &mut Login| {
                login.api.logout().await.ok();
                Ok(())
            },
            move |()| spawn_local(self.leave()),
        );
    }

    pub fn task(self, work: impl Future<Output = Result<(), Error>> + 'static) {
        self.task_at(Place::default(), work);
    }

    fn task_at(self, place: Place, work: impl Future<Output = Result<(), Error>> + 'static) {
        self.message.set(String::new());
        if let Some(out) = place.out {
            out.set(String::new());
        }
        self.busy.update(|n| *n += 1);
        spawn_local(async move {
            if let Err(e) = work.await {
                let (code, told) = match &e {
                    Error::Status { code, message, .. } => (code.as_str(), message.is_some()),
                    _ => ("", false),
                };
                let limited = told || ["limit_reached", "projects_admins_only"].contains(&code);
                match place.out.filter(|_| limited) {
                    Some(out) if code == "limit_reached" && !told => out.try_set(place.full.get_untracked()),
                    Some(out) => out.try_set(explain(&e)),
                    None => self.message.try_set(explain(&e)),
                };
            }
            self.busy.update(|n| *n = n.saturating_sub(1));
        });
    }

    pub fn run<T: 'static>(
        self,
        op: impl AsyncFnOnce(&mut Login) -> Result<T, Error> + 'static,
        done: impl FnOnce(T) + 'static,
    ) {
        self.run_at(Place::default(), op, done);
    }

    /// Like [`Ctx::run`], with the refusal shown at `place`.
    pub fn run_at<T: 'static>(
        self,
        place: Place,
        op: impl AsyncFnOnce(&mut Login) -> Result<T, Error> + 'static,
        done: impl FnOnce(T) + 'static,
    ) {
        self.task_at(place, async move {
            let shared = self.login.get_value();
            let mut guard = shared.lock().await;
            let result = match guard.as_mut() {
                Some(login) => {
                    let result = op(login).await;
                    login.keep().await;
                    result
                }
                None => Err(Error::LoggedOut),
            };
            drop(guard);
            if matches!(result, Err(Error::LoggedOut)) {
                self.leave().await;
            }
            done(result?);
            Ok(())
        });
    }

    pub fn refresh_who(self) {
        self.run(
            async |login: &mut Login| {
                login.reload_me().await?;
                Ok(Who::of(login))
            },
            move |who| self.who.set(Some(who)),
        );
    }

    pub async fn tap(self, why: &'static str) -> Result<(), Error> {
        let (send, wait) = oneshot::channel();
        self.answer.with_value(|a| *a.borrow_mut() = Some(send));
        self.tapping.set(Some(why));
        if wait.await == Ok(true) { Ok(()) } else { Err(Error::Invalid("Cancelled.")) }
    }

    pub fn answer(self, yes: bool) {
        let send = self.answer.with_value(|a| a.borrow_mut().take());
        if let Some(send) = send {
            send.send(yes).ok();
        }
        self.tapping.set(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(status: u16, code: &str, message: Option<&str>) -> Error {
        Error::status(status, code.into(), message.map(String::from))
    }

    #[test]
    fn a_server_message_is_shown() {
        assert_eq!(explain(&status(403, "frozen", Some("Changes resume at noon."))), "Changes resume at noon.");
        assert_eq!(explain(&status(429, "rate_limited", Some("Slow down."))), "Slow down.");
    }

    #[test]
    fn a_refusal_without_a_message_is_neutral() {
        for code in [402, 403, 429] {
            assert_eq!(explain(&status(code, "new_account", None)), "This server refused the change: new_account.");
        }
        assert_eq!(explain(&status(403, "forbidden", None)), "You are not allowed to do this.");
        assert_eq!(explain(&status(429, "rate_limited", None)), "Too many requests. Wait a minute and try again.");
        assert_eq!(explain(&status(403, "frozen", Some("<b>\u{7}</b>"))), "This server refused the change: frozen.");
    }
}
