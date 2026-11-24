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
    pub handle: String,
    pub fingerprint: String,
}

type Shared = Rc<Mutex<Option<Login>>>;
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

fn explain(e: &Error) -> String {
    match e {
        Error::LoggedOut => "Your session ended. Log in again.".into(),
        Error::Network => "Cannot reach the server.".into(),
        Error::Status { status: 429, .. } => "Too many requests. Wait a minute and try again.".into(),
        Error::Status { status: 409 | 412, .. } => {
            "Someone else changed this at the same time. Reload and try again.".into()
        }
        Error::Status { status: 403, .. } => "You are not allowed to do this.".into(),
        Error::Core(secrets_core::Error::InvalidName) => {
            "This name is not valid. Projects and environments: lower-case letters, digits, - and _. Secrets: letters, digits and _, and no digit first.".into()
        }
        Error::RotationRequired => "An owner must rotate this environment before anyone can write to it.".into(),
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
        let who = Who { handle: login.handle.clone(), fingerprint: login.fingerprint() };
        login.keep().await;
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
        self.message.set(String::new());
        self.busy.update(|n| *n += 1);
        spawn_local(async move {
            if let Err(e) = work.await {
                self.message.set(explain(&e));
            }
            self.busy.update(|n| *n = n.saturating_sub(1));
        });
    }

    pub fn run<T: 'static>(
        self,
        op: impl AsyncFnOnce(&mut Login) -> Result<T, Error> + 'static,
        done: impl FnOnce(T) + 'static,
    ) {
        self.task(async move {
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
            async |login: &mut Login| Ok(Who { handle: login.handle.clone(), fingerprint: login.fingerprint() }),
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
