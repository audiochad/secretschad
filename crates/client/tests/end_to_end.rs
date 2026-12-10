#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::semicolon_if_nothing_returned,
    clippy::unused_async_trait_impl
)]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use auth_chad_client::{Assertion, Created, CreationOptions, NewCredential, Passkeys, Prf, RequestOptions, Used};
use axum::Router;
use axum::body::Body;
use http_body_util::BodyExt;
use secrets_api::{AppendLogRequest, ScopeDto};
use secrets_client::accounts::{RecoveryKey, prf_input};
use secrets_client::api::Call;
use secrets_client::plan::{self, Opened, Owner, Trigger};
use secrets_client::{
    Api, DeviceCredential, DeviceParams, DeviceSuite, EnvKeys, Error, Http, Identity, Pins, Poll, Request, Response,
    Secret,
};
use secrets_core::envelope::{EnvKey, EnvKeyRef, wrap_env_key};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind};
use secrets_core::keys::{PublicKeys, SigningKey};
use secrets_core::log::{Access, EntryBody, EnvStatus, Role};
use secrets_core::ports::UnixTime;
use secrets_core::testing::ManualClock;
use secrets_core::value::{SecretType, TypedValue};
use secrets_server_app::App;
use secrets_server_http::{HttpOptions, NoLog, RateLimits, accounts, router_with};
use secrets_store_tests::fixtures::{ISSUER, MASTER, MemPorts, Person, mem_app, seed_session, seed_user};
use serde_json::{Value, json};

type Edit = Box<dyn Fn(&mut Value)>;

/// The address that the proxy in front of the server sets in `x-real-ip`, as Cloudflare sets `CF-Connecting-IP`.
const PROXIED: &str = "198.51.100.200";
const AUTH: &str = "/v1/auth";
type Tamper = Rc<RefCell<Option<Box<dyn Fn(&str, &mut Value)>>>>;

#[derive(Clone)]
struct Wire {
    router: Router,
    tamper: Tamper,
    outgoing: Tamper,
    ip: Rc<RefCell<Option<&'static str>>>,
}

impl Http for Wire {
    async fn send(&self, r: Request) -> Result<Response, auth_chad_client::Error> {
        let path = r.url.strip_prefix(ISSUER).unwrap().to_owned();
        let mut req = axum::http::Request::builder().method(r.method).uri(&path);
        for (k, v) in &r.headers {
            req = req.header(*k, v);
        }
        if let Some(ip) = *self.ip.borrow() {
            req = req.header("x-real-ip", ip);
        }
        req = req.header("origin", WEB);
        let mut sent = r.body;
        if let (Some(f), Ok(mut json)) = (&*self.outgoing.borrow(), serde_json::from_slice::<Value>(&sent)) {
            f(&path, &mut json);
            sent = serde_json::to_vec(&json).unwrap();
        }
        let res = tower::ServiceExt::oneshot(self.router.clone(), req.body(Body::from(sent)).unwrap()).await.unwrap();
        let mut status = res.status().as_u16();
        let dpop_nonce = res.headers().get("dpop-nonce").and_then(|v| v.to_str().ok()).map(String::from);
        let mut body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        if let (Some(f), Ok(mut json)) = (&*self.tamper.borrow(), serde_json::from_slice::<Value>(&body)) {
            let honest = json.clone();
            f(&path, &mut json);
            if json != honest {
                status = 200;
            }
            body = serde_json::to_vec(&json).unwrap();
        }
        Ok(Response { status, dpop_nonce, body })
    }
}

#[derive(Clone)]
struct Random(Rc<RefCell<u64>>);

impl auth_chad_core::Draws for Random {
    fn fill(&mut self, _: &'static str, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let mut s = self.0.borrow_mut();
            *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes()[..chunk.len()]);
        }
    }
}

/// The test's clock, for the account API's client.
#[derive(Clone)]
struct Clocked(Arc<ManualClock>);

impl auth_chad_core::Clock for Clocked {
    fn now(&self) -> auth_chad_core::UnixTime {
        auth_chad_core::UnixTime(secrets_core::ports::Clock::now(&*self.0).0)
    }
}

type TestApi = Api<Wire, Clocked, Random>;

struct World {
    app: Arc<App<MemPorts>>,
    clock: Arc<ManualClock>,
    wire: Wire,
    random: Random,
}

struct User {
    api: TestApi,
    identity: Identity,
    pins: Pins,
}

fn identity(p: &Person) -> Identity {
    Identity::User { id: p.id, keys: secrets_core::keys::KeyPair::from_secret_bytes(&p.keys.secret_bytes()).unwrap() }
}

fn world() -> World {
    world_with(false, 10_000)
}

fn world_with(hide_ips: bool, auth_per_minute: u32) -> World {
    world_on(mem_app(), hide_ips, auth_per_minute)
}

fn world_on(m: secrets_store_tests::fixtures::MemApp, hide_ips: bool, auth_per_minute: u32) -> World {
    let app = Arc::new(m.app);
    let options = HttpOptions {
        rate_limits: RateLimits { auth_per_minute, writes_per_minute: 10_000 },
        client_ip_header: Some(axum::http::HeaderName::from_static("x-real-ip")),
        hide_ips,
        ..HttpOptions::default()
    };
    let accounts = accounts(&app, &MASTER, &options).unwrap();
    let wire = Wire {
        router: router_with(Arc::clone(&app), &accounts, options, NoLog),
        tamper: Rc::default(),
        outgoing: Rc::default(),
        ip: Rc::new(RefCell::new(Some(PROXIED))),
    };
    World { app, clock: m.clock, wire, random: Random(Rc::new(RefCell::new(1))) }
}

impl World {
    async fn user(&self, p: &Person) -> User {
        let store = self.app.store();
        let seed = [p.id.as_bytes()[0].wrapping_add(100); 32];
        let value = format!("sat_{}", p.id);
        seed_user(store, p, &p.id.to_string(), false).await;
        seed_session(store, p, &value, &seed).await;
        let key = SigningKey::from_seed(&seed);
        let mut api = Api::new(self.wire.clone(), self.clocked(), self.random.clone(), ISSUER.into(), &key);
        api.resume(value, UnixTime(u64::MAX));
        User { api, identity: identity(p), pins: Pins::default() }
    }

    async fn user_before_xwing(&self, p: &Person) -> User {
        let store = self.app.store();
        let seed = [p.id.as_bytes()[0].wrapping_add(100); 32];
        let value = format!("sat_{}", p.id);
        secrets_store_tests::fixtures::seed_user_before_xwing(store, p, &p.id.to_string()).await;
        seed_session(store, p, &value, &seed).await;
        let key = SigningKey::from_seed(&seed);
        let mut api = Api::new(self.wire.clone(), self.clocked(), self.random.clone(), ISSUER.into(), &key);
        api.resume(value, UnixTime(u64::MAX));
        User { api, identity: identity(p), pins: Pins::default() }
    }

    async fn device(&self, scope: &str) -> (TestApi, secrets_client::PendingLogin) {
        let params = DeviceParams { scope, name: "laptop", client_info: "test" };
        Api::begin_login(self.wire.clone(), self.clocked(), self.random.clone(), ISSUER.into(), params).await.unwrap()
    }

    fn clocked(&self) -> Clocked {
        Clocked(Arc::clone(&self.clock))
    }

    fn tamper(&self, f: impl Fn(&str, &mut Value) + 'static) {
        *self.wire.tamper.borrow_mut() = Some(Box::new(f));
    }

    fn honest(&self) {
        *self.wire.tamper.borrow_mut() = None;
    }
}

impl User {
    async fn open(&mut self, id: &Id<ProjectKind>) -> Result<(secrets_client::Project, EnvKeys), Error> {
        let project = self.api.project(id, &mut self.pins).await?;
        let keys = self.api.env_keys(&project, &self.identity).await?;
        Ok((project, keys))
    }

    async fn read(&mut self, id: &Id<ProjectKind>, env: &Id<Env>) -> Result<Vec<Secret>, Error> {
        let (project, keys) = self.open(id).await?;
        self.api.secrets(&project, env, &keys, &mut self.pins).await
    }

    async fn pairs(&mut self, id: &Id<ProjectKind>, env: &Id<Env>) -> Result<Vec<(String, Option<String>)>, Error> {
        let list = self.read(id, env).await?;
        Ok(list.iter().map(|s| (s.name.to_string(), s.value.as_ref().map(|v| v.to_string()))).collect())
    }

    async fn set(
        &mut self,
        id: &Id<ProjectKind>,
        env: &Id<Env>,
        changes: &[(&str, Option<&str>)],
    ) -> Result<(), Error> {
        let typed: Vec<_> = changes.iter().map(|(n, v)| (*n, v.map(TypedValue::string))).collect();
        self.set_typed(id, env, &typed).await
    }

    async fn set_typed(
        &mut self,
        id: &Id<ProjectKind>,
        env: &Id<Env>,
        changes: &[(&str, Option<TypedValue<'_>>)],
    ) -> Result<(), Error> {
        let (project, env_keys) = self.open(id).await?;
        let existing = self.api.secrets(&project, env, &env_keys, &mut self.pins).await?;
        let opened = Opened { project: &project, env_keys: &env_keys };
        let clock = self.api.clock();
        let req = plan::write(&mut self.api.rng(), &clock, &self.identity, opened, env, &existing, changes)?;
        self.api.write(&project, env, &req).await
    }

    async fn share(&mut self, id: &Id<ProjectKind>, who: &Person, role: Role) -> Result<(), Error> {
        let (project, env_keys) = self.open(id).await?;
        let opened = Opened { project: &project, env_keys: &env_keys };
        let clock = self.api.clock();
        let owner = Owner::of(&self.identity)?;
        let req = plan::add_member(&mut self.api.rng(), &clock, owner, opened, &who.id, &who.public(), role)?;
        self.api.append(&project, &req).await
    }

    async fn rotate(&mut self, id: &Id<ProjectKind>, trigger: Trigger<'_>) -> Result<(), Error> {
        let (project, env_keys) = self.open(id).await?;
        let mut latest = Vec::new();
        for env in plan::affected(&project, trigger) {
            latest.extend(self.api.secrets(&project, &env, &env_keys, &mut self.pins).await?);
        }
        let clock = self.api.clock();
        let req = plan::rotate(&mut self.api.rng(), &clock, Owner::of(&self.identity)?, &project, trigger, &latest)?;
        self.api.append(&project, &req).await
    }

    async fn new_project(&mut self) -> (Id<ProjectKind>, Id<Env>) {
        let new = self.api.create_project(&self.identity, "shop", "production").await.unwrap();
        (new.id, new.env)
    }
}

fn pair(n: &str, v: &str) -> (String, Option<String>) {
    (n.into(), Some(v.into()))
}

fn run(f: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f);
}

#[test]
fn two_users_share_and_remove_with_rotation() {
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, mut b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        assert_eq!(a.api.project_ids().await.unwrap(), vec![id]);
        a.set(&id, &env, &[("DB", Some("one")), ("API", Some("two"))]).await.unwrap();
        assert!(matches!(b.open(&id).await, Err(Error::Status { status: 404, .. })));
        a.share(&id, &pb, Role::Writer).await.unwrap();
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![pair("API", "two"), pair("DB", "one")]);
        b.set(&id, &env, &[("API", Some("three")), ("DB", None)]).await.unwrap();
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("API", "three"), ("DB".into(), None)]);
        a.set(&id, &env, &[("DB", Some("back"))]).await.unwrap();

        let (before, old_keys) = b.open(&id).await.unwrap();
        a.rotate(&id, Trigger::RemoveMember(&pb.id, &[])).await.unwrap();
        assert!(matches!(b.open(&id).await, Err(Error::Status { status: 404, .. })));
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("API", "three"), pair("DB", "back")]);
        let after = a.read(&id, &env).await.unwrap();
        assert!(after.iter().all(|s| s.record.body.epoch == 2));
        assert!(after.iter().all(|s| before.open(&old_keys, &s.record).is_err()));
    });
}

#[test]
fn a_key_from_before_xwing_gets_x25519_and_a_rotation_moves_it_to_xwing() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, mut b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("DB", Some("one"))]).await.unwrap();
        let (project, env_keys) = a.open(&id).await.unwrap();
        let opened = Opened { project: &project, env_keys: &env_keys };
        let old = PublicKeys { xwing: None, ..pb.public() };
        let owner = Owner::of(&a.identity).unwrap();
        let req =
            plan::add_member(&mut a.api.rng(), &a.api.clock(), owner, opened, &pb.id, &old, Role::Reader).unwrap();
        a.api.append(&project, &req).await.unwrap();
        let pid: Id<ProjectKind> = id;
        let suites = |who: Principal| {
            let store = w.app.store();
            async move {
                let wraps = store.wraps(&pid, &who, None).await.unwrap();
                wraps.iter().map(|w| (w.epoch, w.sealed.suite())).collect::<Vec<_>>()
            }
        };
        assert_eq!(suites(Principal::User(pa.id)).await, vec![(1, Suite::XWing)]);
        assert_eq!(suites(Principal::User(pb.id)).await, vec![(1, Suite::X25519)]);
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![pair("DB", "one")], "an x25519 wrap opens");
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        assert_eq!(suites(Principal::User(pb.id)).await, vec![(1, Suite::X25519), (2, Suite::XWing)]);
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![pair("DB", "one")], "an xwing wrap opens");
    });
}

fn strip_xwing(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.remove("xwing");
            map.values_mut().for_each(strip_xwing);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_xwing),
        _ => {}
    }
}

#[test]
fn a_server_cannot_leave_out_a_pinned_xwing_key() {
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, _b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        a.share(&id, &pb, Role::Writer).await.unwrap();
        a.open(&id).await.unwrap();
        assert!(a.pins.xwing_pinned(&pb.public().fingerprint()));
        w.tamper(|p, v| {
            if p.ends_with("/keys") || p.contains("/v1/users/") {
                strip_xwing(v);
            }
        });
        let refused = |r: Result<(), Error>| matches!(r, Err(Error::Integrity(m)) if m.contains("X-Wing"));
        assert!(refused(a.open(&id).await.map(|_| ())), "the project's keys");
        assert!(refused(a.rotate(&id, Trigger::Manual(&env)).await), "no x25519 wrap to a pinned member");
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        assert!(refused(a.api.user(&email, &mut a.pins).await.map(|_| ())), "a user lookup");

        w.honest();
        let (_device, pending) = w.device("machine").await;
        w.tamper(|_, v| {
            if let Some(data) = v.get("data").and_then(Value::as_str).map(str::to_owned) {
                let mut inner: Value = serde_json::from_str(&data).unwrap();
                strip_xwing(&mut inner);
                v["data"] = Value::String(inner.to_string());
            }
        });
        let request = a.api.device_request(&pending.authorization.user_code).await;
        assert!(refused(request.map(|_| ())), "a new machine without its X-Wing key");

        let pc = Person::new(3);
        let mut c = w.user(&pc).await;
        w.honest();
        let new = c.api.create_project(&c.identity, "other", "production").await.unwrap();
        w.tamper(|p, v| {
            if p.ends_with("/keys") {
                strip_xwing(v);
            }
        });
        let ws = c.api.open(&new.id, &c.identity, &mut Pins::default()).await.unwrap();
        let own = ws.project.keys.iter().find(|k| k.fingerprint() == pc.public().fingerprint()).unwrap();
        assert!(own.xwing.is_some(), "the caller's own key comes from its key pair");
        c.api.rotate(&ws, &c.identity, Trigger::Manual(&new.env), &mut Pins::default()).await.unwrap();
        w.honest();
        let wraps = secrets_server_app::ProjectStore::wraps(
            w.app.store(),
            &new.id,
            &secrets_server_app::Principal::User(pc.id),
            None,
        )
        .await
        .unwrap();
        let suites: Vec<_> = wraps.iter().map(|w| w.sealed.suite()).collect();
        assert_eq!(suites, vec![secrets_core::wrap::Suite::XWing; 2]);
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
    });
}

#[test]
fn a_key_from_before_xwing_publishes_its_xwing_key() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::{KeyStore, Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let mut a = w.user(&pa).await;
        let mut b = w.user_before_xwing(&pb).await;
        let fpr = pb.public().fingerprint();
        let old = PublicKeys { xwing: None, ..pb.public() };
        assert_eq!(w.app.store().keys(&[fpr]).await.unwrap(), vec![old.clone()]);
        let (id, env) = a.new_project().await;
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        let (_, found) = a.api.user(&email, &mut a.pins).await.unwrap();
        assert_eq!(found, old, "the server sends the key set it has");
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.share(&ws, &a.identity, &pb.id, &found, Role::Reader).await.unwrap();
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        let suites = || async {
            let wraps = w.app.store().wraps(&id, &Principal::User(pb.id), None).await.unwrap();
            wraps.iter().map(|w| w.sealed.suite()).collect::<Vec<_>>()
        };
        assert_eq!(suites().await, vec![Suite::X25519, Suite::X25519], "the server has no X-Wing key of B");

        let other = Person::new(3);
        for (keys, status) in [
            (PublicKeys { xwing: other.public().xwing, ..pb.public() }, 400),
            (other.public(), 403),
            (old.clone(), 400),
        ] {
            let call = b.api.submit(Call::put("/v1/me/keys"), &secrets_api::PublicKeysDto::from(&keys)).await;
            assert!(matches!(call, Err(Error::Status { status: s, .. }) if s == status), "{status}");
        }
        assert_eq!(w.app.store().keys(&[fpr]).await.unwrap(), vec![old]);

        b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        assert_eq!(w.app.store().keys(&[fpr]).await.unwrap(), vec![pb.public()], "opening a project publishes it");
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        assert_eq!(suites().await, vec![Suite::X25519, Suite::X25519, Suite::XWing]);

        let (_, mut m) = machine(&w, &mut a, &id, &env).await;
        m.api.publish_xwing(&m.identity).await.unwrap();
        let call = m.api.submit(Call::put("/v1/me/keys"), &secrets_api::PublicKeysDto::from(&pb.public())).await;
        assert!(matches!(call, Err(Error::Status { status: 403, .. })), "a machine sends another key set");
    });
}

#[test]
fn an_owner_moves_x25519_wraps_of_earlier_epochs_to_xwing() {
    use secrets_api::{RewrapRequest, WrapSlotDto};
    use secrets_core::record::Writer;
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb, pc) = (Person::new(1), Person::new(2), Person::new(3));
        let (mut a, mut c) = (w.user(&pa).await, w.user(&pc).await);
        let mut b = w.user_before_xwing(&pb).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("DB", Some("one"))]).await.unwrap();
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        let (_, old) = a.api.user(&email, &mut a.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.share(&ws, &a.identity, &pb.id, &old, Role::Writer).await.unwrap();
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        a.share(&id, &pc, Role::Reader).await.unwrap();
        let suites = |who: Principal| {
            let store = w.app.store();
            async move {
                let wraps = store.wraps(&id, &who, None).await.unwrap();
                wraps.iter().map(|w| (w.epoch, w.sealed.suite())).collect::<Vec<_>>()
            }
        };
        let both_x25519 = vec![(1, Suite::X25519), (2, Suite::X25519)];
        assert_eq!(suites(Principal::User(pb.id)).await, both_x25519);

        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let plan = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!((plan.request.wraps.len(), plan.left), (0, 2), "B has no X-Wing key yet");

        b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let plan = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!((plan.request.wraps.len(), plan.left), (2, 0));
        assert!(plan.request.wraps.iter().all(|w| w.sealed.suite() == Suite::XWing));

        let refused =
            |r: Result<(), Error>, status: u16| matches!(r, Err(Error::Status { status: s, .. }) if s == status);
        let wb = b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        let path = format!("/v1/projects/{id}/rewraps");
        let listing = b.api.fetch::<Value>(Call::get(&path)).await.map(|_| ());
        assert!(refused(listing, 403), "only owners list");
        assert!(refused(b.api.rewrap(&wb.project, &plan.request).await, 403), "only owners replace");
        let empty = RewrapRequest { wraps: vec![] };
        let call = Call { if_match: Some(ws.project.state.head().seq), ..Call::post(&path) };
        assert!(refused(a.api.submit(call, &empty).await, 400), "an empty request");
        let mut twice = plan.request.clone();
        twice.wraps.push(plan.request.wraps[0].clone());
        assert!(refused(a.api.rewrap(&ws.project, &twice).await, 400), "a slot twice");

        let early = WrapSlotDto { env_id: env, epoch: 1, recipient: Writer::User(pc.id) };
        let slot = serde_json::to_value(early).unwrap();
        w.tamper(move |p, v| {
            if p.ends_with("/rewraps") {
                v["slots"].as_array_mut().unwrap().push(slot.clone());
            }
        });
        let planned = a.api.plan_rewrap(&ws, &a.identity).await.map(|_| ());
        assert!(matches!(planned, Err(Error::Integrity(_))), "no key from before C joined");
        w.honest();

        let first = RewrapRequest { wraps: vec![plan.request.wraps[0].clone()] };
        a.api.rewrap(&ws.project, &first).await.unwrap();
        assert!(refused(a.api.rewrap(&ws.project, &plan.request).await, 400), "a stale plan after a partial one");
        let rest = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!((rest.request.wraps.len(), rest.left), (1, 0), "the server lists only what is left");
        a.api.rewrap_in_chunks(&ws.project, &rest.request, 1).await.unwrap();
        assert_eq!(suites(Principal::User(pb.id)).await, vec![(1, Suite::XWing), (2, Suite::XWing)]);
        assert_eq!(suites(Principal::User(pc.id)).await, vec![(2, Suite::XWing)], "C gets no earlier epoch");
        assert!(refused(a.api.rewrap(&ws.project, &plan.request).await, 400), "the slots are xwing now");
        let again = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!((again.request.wraps.len(), again.left), (0, 0));
        let (_, keys) = b.open(&id).await.unwrap();
        assert!(keys.get(&env, 1).is_some() && keys.get(&env, 2).is_some(), "B opens both epochs");
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![pair("DB", "one")]);
        let rows = a.api.audit(&id, None).await.unwrap();
        let rewrapped: Vec<_> = rows.events.iter().filter(|e| e.action == "rewrap").collect();
        assert!(rewrapped.iter().all(|e| e.env_id == Some(env)));
        assert_eq!(rewrapped.iter().filter_map(|e| e.number).sum::<u64>(), 2, "one row per request and environment");
        c.open(&id).await.unwrap();
    });
}

#[test]
fn a_rewrap_goes_in_chunks_and_ends_after_a_partial_one() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let mut a = w.user(&pa).await;
        let mut b = w.user_before_xwing(&pb).await;
        let (id, env) = a.new_project().await;
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        let (_, old) = a.api.user(&email, &mut a.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.share(&ws, &a.identity, &pb.id, &old, Role::Reader).await.unwrap();
        for _ in 0..4 {
            a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        }
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let listed = a.api.rewraps(&ws.project).await.unwrap();
        let entries = a.api.log(&ws.project).await.unwrap();
        assert_eq!(
            (listed.len(), secrets_client::plan::rewrap_ready(ws.parts(), &entries, &listed)),
            (5, 0),
            "no X-Wing key yet"
        );
        b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        assert_eq!(secrets_client::plan::rewrap_ready(ws.parts(), &entries, &listed), 5);
        assert_eq!(a.api.rewrap_ready(&ws).await.unwrap(), 5);
        let plan = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!(plan.request.wraps.len(), 5);
        let one = serde_json::to_vec(&plan.request.wraps[0]).unwrap().len() + 1;
        let partial = secrets_api::RewrapRequest { wraps: plan.request.wraps[..2].to_vec() };
        a.api.rewrap_in_chunks(&ws.project, &partial, one).await.unwrap();
        let rest = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!(rest.request.wraps.len(), 3, "a retry plans what is left");
        assert_eq!(a.api.rewraps(&ws.project).await.unwrap().len(), 3, "the list has the slots that are left");
        let mut sent = Vec::new();
        a.api.rewrap_reporting(&ws.project, &rest.request, 2 * one, |n| sent.push(n)).await.unwrap();
        assert_eq!(sent, vec![2, 1], "one report for each request that the server stored");
        assert_eq!(a.api.rewraps(&ws.project).await.unwrap(), vec![]);
        let wraps = w.app.store().wraps(&id, &Principal::User(pb.id), None).await.unwrap();
        assert_eq!(wraps.iter().map(|w| w.sealed.suite()).collect::<Vec<_>>(), vec![Suite::XWing; 5]);
        let audit = a.api.audit(&id, None).await.unwrap();
        assert_eq!(audit.events.iter().filter(|e| e.action == "rewrap").count(), 4, "2 + 2 requests (2 + 1 wraps)");
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![]);
    });
}

#[test]
fn a_rewrap_plans_again_after_another_owner_rewrapped() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb, pc) = (Person::new(1), Person::new(2), Person::new(3));
        let mut a = w.user(&pa).await;
        let mut b = w.user_before_xwing(&pb).await;
        let mut c = w.user(&pc).await;
        let (id, env) = a.new_project().await;
        a.share(&id, &pc, Role::Owner).await.unwrap();
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        let (_, old) = a.api.user(&email, &mut a.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.share(&ws, &a.identity, &pb.id, &old, Role::Reader).await.unwrap();
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        let ws_a = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let plan_a = a.api.plan_rewrap(&ws_a, &a.identity).await.unwrap();
        let ws_c = c.api.open(&id, &c.identity, &mut c.pins).await.unwrap();
        let plan_c = c.api.plan_rewrap(&ws_c, &c.identity).await.unwrap();
        assert_eq!((plan_a.request.wraps.len(), plan_c.request.wraps.len()), (2, 2));
        let first = secrets_api::RewrapRequest { wraps: plan_c.request.wraps[..1].to_vec() };
        c.api.rewrap(&ws_c.project, &first).await.unwrap();
        let refused = a.api.rewrap(&ws_a.project, &plan_a.request).await;
        assert!(
            matches!(&refused, Err(Error::Status { status: 400, code, .. }) if code == "wraps_mismatch"),
            "{refused:?}"
        );
        let done = a.api.rewrap_retrying(&ws_a, &a.identity, &mut a.pins, plan_a, |_, _| ()).await.unwrap();
        assert_eq!(done, secrets_client::Rewrapped { sent: 1, left: 0 }, "it plans again and sends what is left");
        let wraps = w.app.store().wraps(&id, &Principal::User(pb.id), None).await.unwrap();
        assert_eq!(wraps.iter().map(|w| w.sealed.suite()).collect::<Vec<_>>(), vec![Suite::XWing; 2]);
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![]);
    });
}

#[test]
fn a_rewrap_plans_again_after_the_log_moved() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Principal, ProjectStore};
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let mut a = w.user(&pa).await;
        let mut b = w.user_before_xwing(&pb).await;
        let (id, env) = a.new_project().await;
        let email = secrets_store_tests::fixtures::email_of(&pb.id.to_string());
        let (_, old) = a.api.user(&email, &mut a.pins).await.unwrap();
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.share(&ws, &a.identity, &pb.id, &old, Role::Reader).await.unwrap();
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        b.api.open(&id, &b.identity, &mut b.pins).await.unwrap();
        let stale = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let plan = a.api.plan_rewrap(&stale, &a.identity).await.unwrap();
        assert_eq!(plan.request.wraps.len(), 2);
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        let mut reports = Vec::new();
        let done = a
            .api
            .rewrap_retrying(&stale, &a.identity, &mut a.pins, plan, |sent, total| reports.push((sent, total)))
            .await
            .unwrap();
        assert_eq!(done, secrets_client::Rewrapped { sent: 2, left: 0 }, "412: it opens the project and plans again");
        assert_eq!(reports, vec![(0, 2), (0, 2), (2, 2)]);
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let none = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        let again = a.api.rewrap_retrying(&ws, &a.identity, &mut a.pins, none, |_, _| ()).await.unwrap();
        assert_eq!(again, secrets_client::Rewrapped { sent: 0, left: 0 }, "nothing left sends nothing");
        let wraps = w.app.store().wraps(&id, &Principal::User(pb.id), None).await.unwrap();
        assert!(wraps.iter().all(|w| w.sealed.suite() == Suite::XWing));
        assert_eq!(b.pairs(&id, &env).await.unwrap(), vec![]);
    });
}

#[test]
fn a_removed_member_added_again_gets_no_key_of_its_first_membership() {
    use secrets_api::WrapSlotDto;
    use secrets_core::record::Writer;
    run(async {
        let w = world();
        let (pa, pc) = (Person::new(1), Person::new(3));
        let mut a = w.user(&pa).await;
        let _c = w.user(&pc).await;
        let (id, env) = a.new_project().await;
        a.share(&id, &pc, Role::Reader).await.unwrap();
        a.rotate(&id, Trigger::RemoveMember(&pc.id, &[])).await.unwrap();
        a.share(&id, &pc, Role::Reader).await.unwrap();
        let slot = |epoch| serde_json::to_value(WrapSlotDto { env_id: env, epoch, recipient: Writer::User(pc.id) });
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        let entries = a.api.log(&ws.project).await.unwrap();
        let entitled = plan::entitled_slots(&entries);
        let of_c: Vec<u32> = entitled.iter().filter(|s| s.recipient == Writer::User(pc.id)).map(|s| s.epoch).collect();
        assert_eq!(of_c, vec![2], "only the epoch of the new membership");
        let first = slot(1).unwrap();
        w.tamper(move |p, v| {
            if p.ends_with("/rewraps") {
                v["slots"].as_array_mut().unwrap().push(first.clone());
            }
        });
        let planned = a.api.plan_rewrap(&ws, &a.identity).await.map(|_| ());
        assert!(matches!(planned, Err(Error::Integrity(_))), "a slot of the first membership is refused");
        w.honest();
        let current = slot(2).unwrap();
        w.tamper(move |p, v| {
            if p.ends_with("/rewraps") {
                v["slots"].as_array_mut().unwrap().push(current.clone());
            }
        });
        let planned = a.api.plan_rewrap(&ws, &a.identity).await.unwrap();
        assert_eq!((planned.request.wraps.len(), planned.left), (1, 0), "the new membership's epoch is given");
    });
}

#[test]
fn types_survive_a_rotation_and_invalid_values_are_refused() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let mut a = w.user(&pa).await;
        let (id, env) = a.new_project().await;
        let list = TypedValue::new(SecretType::List, "[ \"a\", 1 ]");
        let json = TypedValue::new(SecretType::Json, "{\"k\": true}");
        a.set_typed(
            &id,
            &env,
            &[("HOSTS", Some(list)), ("CONF", Some(json)), ("PLAIN", Some(TypedValue::string("x")))],
        )
        .await
        .unwrap();
        let bad = TypedValue::new(SecretType::List, "[{}]");
        assert!(matches!(a.set_typed(&id, &env, &[("BAD", Some(bad))]).await, Err(Error::Core(_))));
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        let read = a.read(&id, &env).await.unwrap();
        let got: Vec<(&str, SecretType, Option<&str>)> =
            read.iter().map(|s| (s.name.as_str(), s.kind, s.value.as_ref().map(|v| v.as_str()))).collect();
        assert_eq!(
            got,
            vec![
                ("CONF", SecretType::Json, Some("{\"k\": true}")),
                ("HOSTS", SecretType::List, Some("[\"a\",1]")),
                ("PLAIN", SecretType::String, Some("x")),
            ]
        );
        assert!(read.iter().all(|s| s.record.body.epoch == 2));
    });
}

#[test]
fn leaving_blocks_writes_until_rotation() {
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, mut b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();
        a.share(&id, &pb, Role::Reader).await.unwrap();
        assert!(matches!(b.set(&id, &env, &[("A", Some("2"))]).await, Err(Error::Status { status: 403, .. })));
        let (project, _) = b.open(&id).await.unwrap();
        let leave = EntryBody::MemberRemove { user_id: pb.id, devices: vec![], rotations: vec![] };
        let req = plan::change(&w.clock, Owner::of(&b.identity).unwrap(), &project, leave).unwrap();
        b.api.append(&project, &req).await.unwrap();
        assert_eq!(a.set(&id, &env, &[("A", Some("2"))]).await, Err(Error::RotationRequired));
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "1")]);
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        a.set(&id, &env, &[("A", Some("2"))]).await.unwrap();
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "2")]);
    });
}

#[test]
fn a_rate_limit_while_polling_means_wait() {
    run(async {
        let w = world_with(false, 2);
        let (mut api, pending) = w.device("user").await;
        for _ in 0..6 {
            w.clock.advance(pending.authorization.interval.max(1));
            assert!(matches!(api.poll_login(&pending).await, Ok(Poll::Wait { .. })));
        }
    });
}

#[test]
fn devices_log_in_work_and_lose_access() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let mut a = w.user(&pa).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();

        let (mut api, pending) = w.device("user").await;
        assert!(matches!(api.poll_login(&pending).await, Ok(Poll::Wait { slow_down: false })));
        assert!(matches!(api.poll_login(&pending).await, Ok(Poll::Wait { slow_down: true })));
        let code = pending.authorization.user_code.clone();
        let (view, keys) = a.api.device_request(&code).await.unwrap();
        assert_eq!(keys.fingerprint().to_string(), pending.fingerprint());
        a.api.approve_user_device(&code, &a.identity, &view).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        let text = api.credential(pending, device).encode().unwrap();
        let credential = DeviceCredential::decode(&text).unwrap();
        assert!(DeviceCredential::decode(&text[1..]).is_err() && DeviceCredential::decode("sdc1_AAAA").is_err());

        let mut fresh =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
        let session = fresh.open_session(&credential).await.unwrap();
        assert_eq!(session.identity.keys().public(), pa.public());
        assert_eq!(session.envelope, Some(DeviceSuite::XWing), "a new device gets an X-Wing envelope");
        let mut laptop = User { api: fresh, identity: session.identity, pins: Pins::default() };
        laptop.set(&id, &env, &[("B", Some("2"))]).await.unwrap();

        let (mut api, pending) = w.device(&format!("env:{id}/{env}:read")).await;
        let code = pending.authorization.user_code.clone();
        let (view, keys) = laptop.api.device_request(&code).await.unwrap();
        let (project, env_keys) = laptop.open(&id).await.unwrap();
        let opened = Opened { project: &project, env_keys: &env_keys };
        let owner = Owner::of(&laptop.identity).unwrap();
        let req = plan::grant_device(
            &mut laptop.api.rng(),
            &w.clock,
            owner,
            opened,
            &view.device_id,
            &keys,
            &[(env, Access::Read)],
        )
        .unwrap();
        let refused = laptop.api.approve_machine_device(&code, req.clone()).await;
        assert!(matches!(refused, Err(Error::StepUp)), "a device has no passkey");
        a.api.approve_machine_device(&code, req).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        w.clock.advance(901);
        assert_eq!(laptop.pairs(&id, &env).await.unwrap(), vec![pair("A", "1"), pair("B", "2")], "a new token");
        let credential = api.credential(pending, device);
        let session = api.open_session(&credential).await.unwrap();
        let mut server = User { api, identity: session.identity, pins: Pins::default() };
        assert!(matches!(server.api.people(&id).await, Err(Error::Status { status: 403, .. })));
        assert_eq!(server.pairs(&id, &env).await.unwrap(), vec![pair("A", "1"), pair("B", "2")]);
        assert!(matches!(server.set(&id, &env, &[("A", Some("x"))]).await, Err(Error::Status { status: 403, .. })));

        a.rotate(&id, Trigger::RevokeGrant(&device, &env)).await.unwrap();
        assert!(server.pairs(&id, &env).await.is_err());
        assert_eq!(a.pairs(&id, &env).await.unwrap().len(), 2);
    });
}

#[test]
fn the_approver_chooses_for_a_machine_without_a_project() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let mut b = w.user(&Person::new(2)).await;
        let (id, env) = a.new_project().await;
        let (other, other_env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();

        let (mut api, pending) = w.device("machine").await;
        let code = pending.authorization.user_code.clone();
        let (view, keys) = a.api.device_request(&code).await.unwrap();
        assert_eq!(view.scope, ScopeDto::Unassigned);
        let (project, env_keys) = a.open(&id).await.unwrap();
        let (second, second_keys) = a.open(&other).await.unwrap();
        let grant = |a: &mut User, device: &Id<Device>, keys: &PublicKeys, envs: &[(Id<Env>, Access)]| {
            let opened = Opened { project: &project, env_keys: &env_keys };
            plan::grant_device(&mut a.api.rng(), &w.clock, Owner::of(&a.identity).unwrap(), opened, device, keys, envs)
        };
        let good = grant(&mut a, &view.device_id, &keys, &[(env, Access::Read)]).unwrap();
        let elsewhere = plan::grant_device(
            &mut a.api.rng(),
            &w.clock,
            Owner::of(&a.identity).unwrap(),
            Opened { project: &second, env_keys: &second_keys },
            &view.device_id,
            &keys,
            &[(other_env, Access::Read)],
        )
        .unwrap();
        let stranger: Id<Device> = Id::from_bytes([77; 16]);
        let another_device = grant(&mut a, &stranger, &keys, &[(env, Access::Read)]).unwrap();
        let person = Person::new(9);
        let another_key = grant(&mut a, &view.device_id, &person.public(), &[(env, Access::Read)]).unwrap();
        let mut two_projects = good.clone();
        two_projects.entries.extend(elsewhere.entries);
        two_projects.wraps.extend(elsewhere.wraps);
        let none = AppendLogRequest { entries: Vec::new(), wraps: Vec::new(), records: Vec::new() };
        let no_keys = AppendLogRequest { wraps: Vec::new(), ..good.clone() };
        for (what, req) in [
            ("nothing", none),
            ("another device", another_device),
            ("another key", another_key),
            ("two projects", two_projects),
            ("no keys", no_keys),
        ] {
            let got = a.api.approve_machine_device(&code, req).await;
            assert!(
                matches!(got, Err(Error::Status { status: 400..=422, .. } | Error::NotFound(_))),
                "{what}: {got:?}"
            );
        }
        assert!(b.api.approve_machine_device(&code, good.clone()).await.is_err(), "not an owner");
        assert!(matches!(api.poll_login(&pending).await, Ok(Poll::Wait { .. })), "nothing happened");

        a.api.approve_machine_device(&code, good.clone()).await.unwrap();
        assert!(a.api.approve_machine_device(&code, good).await.is_err(), "once");
        w.clock.advance(6);
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        let credential = api.credential(pending, device);
        let session = api.open_session(&credential).await.unwrap();
        assert_eq!(api.project_ids().await.unwrap(), [id]);
        let mut server = User { api, identity: session.identity, pins: Pins::default() };
        assert_eq!(server.pairs(&id, &env).await.unwrap(), vec![pair("A", "1")]);
        assert!(server.open(&other).await.is_err());
    });
}

#[test]
fn an_approver_chooses_twenty_environments_at_most() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, env) = a.new_project().await;
        let mut envs = vec![(env, Access::Read)];
        for n in 0..20 {
            let (project, _) = a.open(&id).await.unwrap();
            let owner = Owner::of(&a.identity).unwrap();
            let made = plan::create_env(&mut a.api.rng(), &w.clock, owner, &project, &format!("e{n}")).unwrap();
            a.api.append(&project, &made.1).await.unwrap();
            envs.push((made.0, Access::Read));
        }
        let (_, pending) = w.device("machine").await;
        let code = pending.authorization.user_code.clone();
        let (view, keys) = a.api.device_request(&code).await.unwrap();
        let (project, env_keys) = a.open(&id).await.unwrap();
        for (count, works) in [(21, false), (20, true)] {
            let opened = Opened { project: &project, env_keys: &env_keys };
            let (owner, some) = (Owner::of(&a.identity).unwrap(), &envs[..count]);
            let req =
                plan::grant_device(&mut a.api.rng(), &w.clock, owner, opened, &view.device_id, &keys, some).unwrap();
            assert_eq!(a.api.approve_machine_device(&code, req).await.is_ok(), works, "{count}");
        }
    });
}

async fn machine(w: &World, owner: &mut User, id: &Id<ProjectKind>, env: &Id<Env>) -> (Id<Device>, User) {
    let (mut api, pending) = w.device("machine").await;
    let code = pending.authorization.user_code.clone();
    let (view, keys) = owner.api.device_request(&code).await.unwrap();
    let (project, env_keys) = owner.open(id).await.unwrap();
    let opened = Opened { project: &project, env_keys: &env_keys };
    let signer = Owner::of(&owner.identity).unwrap();
    let envs = [(*env, Access::Read)];
    let req =
        plan::grant_device(&mut owner.api.rng(), &w.clock, signer, opened, &view.device_id, &keys, &envs).unwrap();
    owner.api.approve_machine_device(&code, req).await.unwrap();
    let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
    let session = api.open_session(&api.credential(pending, device)).await.unwrap();
    (device, User { api, identity: session.identity, pins: Pins::default() })
}

#[test]
fn every_owner_renames_a_machine_of_the_project() {
    run(async {
        let w = world();
        let (pa, pb, pc) = (Person::new(1), Person::new(2), Person::new(3));
        let (mut a, mut b, mut c) = (w.user(&pa).await, w.user(&pb).await, w.user(&pc).await);
        let (id, env) = a.new_project().await;
        a.share(&id, &pb, Role::Owner).await.unwrap();
        a.share(&id, &pc, Role::Writer).await.unwrap();
        let (ci, mut runner) = machine(&w, &mut b, &id, &env).await;
        a.api.rename_machine(&id, &ci, "deploy").await.unwrap();
        let named = b.api.machines(&id).await.unwrap();
        assert_eq!(named.iter().map(|d| (d.device_id, d.device_name.as_str())).collect::<Vec<_>>(), [(ci, "deploy")]);
        let writer = c.api.rename_machine(&id, &ci, "mine").await;
        assert!(matches!(writer, Err(Error::Status { status: 403, .. })), "owners only: {writer:?}");
        let itself = runner.api.rename_machine(&id, &ci, "me").await;
        assert!(matches!(itself, Err(Error::Status { status: 403, .. })), "{itself:?}");
        let bad = a.api.rename_machine(&id, &ci, "two\nlines").await;
        assert!(matches!(bad, Err(Error::Status { status: 400, .. })), "{bad:?}");
        let stranger: Id<Device> = Id::from_bytes([78; 16]);
        assert!(matches!(a.api.rename_machine(&id, &stranger, "x").await, Err(Error::Status { status: 404, .. })));
        let own = b.api.rename_my_device(&ci, "x").await;
        assert!(matches!(own, Err(Error::Status { status: 403, .. })), "not on the account API: {own:?}");

        let (theirs, their_env) = c.new_project().await;
        let (project, env_keys) = c.open(&theirs).await.unwrap();
        let opened = Opened { project: &project, env_keys: &env_keys };
        let (signer, keys) = (Owner::of(&c.identity).unwrap(), runner.identity.keys().public());
        let envs = [(their_env, Access::Read)];
        let forged = plan::grant_device(&mut c.api.rng(), &w.clock, signer, opened, &ci, &keys, &envs).unwrap();
        c.api.append(&project, &forged).await.unwrap();
        let elsewhere = c.api.rename_machine(&theirs, &ci, "mine").await;
        assert!(
            matches!(elsewhere, Err(Error::Status { status: 404, .. })),
            "a grant of another project: {elsewhere:?}"
        );
        let named = a.api.machines(&id).await.unwrap();
        assert_eq!(named[0].device_name, "deploy", "unchanged");
    });
}

#[test]
fn an_owner_removes_a_member_and_the_machines_they_choose() {
    run(async {
        let w = world();
        let (pa, pb, pc) = (Person::new(1), Person::new(2), Person::new(3));
        let (mut a, mut b, mut c) = (w.user(&pa).await, w.user(&pb).await, w.user(&pc).await);
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();
        a.share(&id, &pb, Role::Owner).await.unwrap();
        a.share(&id, &pc, Role::Writer).await.unwrap();
        let (first, mut ended) = machine(&w, &mut b, &id, &env).await;
        let (second, mut kept) = machine(&w, &mut b, &id, &env).await;
        let (third, mut own) = machine(&w, &mut a, &id, &env).await;

        let named = a.api.machines(&id).await.unwrap();
        assert!(named.iter().all(|d| d.device_name == "laptop") && named.len() == 3);
        for other in [&mut c, &mut own] {
            assert!(matches!(other.api.machines(&id).await, Err(Error::Status { status: 403, .. })));
        }
        let (project, _) = a.open(&id).await.unwrap();
        let made = plan::create_env(&mut a.api.rng(), &w.clock, Owner::of(&a.identity).unwrap(), &project, "staging");
        let (staging, req) = made.unwrap();
        a.api.append(&project, &req).await.unwrap();
        for (owner, device, machine) in [(&mut a, third, &own), (&mut b, second, &kept)] {
            let (project, env_keys) = owner.open(&id).await.unwrap();
            let opened = Opened { project: &project, env_keys: &env_keys };
            let (signer, keys) = (Owner::of(&owner.identity).unwrap(), machine.identity.keys().public());
            let envs = [(staging, Access::ReadWrite)];
            let req =
                plan::grant_device(&mut owner.api.rng(), &w.clock, signer, opened, &device, &keys, &envs).unwrap();
            owner.api.append(&project, &req).await.unwrap();
        }
        let (project, _) = a.open(&id).await.unwrap();
        let list = secrets_client::machines(&project.state, &named);
        let found: Vec<_> = list.iter().map(|m| (m.device, m.by.clone(), m.grants.clone())).collect();
        let grants = vec![(env, Access::Read)];
        let both = vec![(env, Access::Read), (staging, Access::ReadWrite)];
        assert_eq!(
            found,
            [(first, vec![pb.id], grants), (second, vec![pb.id], both.clone()), (third, vec![pa.id], both)]
        );
        assert!(list[0].approved_by(&pb.id) && !list[2].approved_by(&pb.id));
        assert_eq!(secrets_client::machines(&project.state, &[])[0].name, first.to_string());

        let stranger: Id<Device> = Id::from_bytes([77; 16]);
        assert!(a.rotate(&id, Trigger::RemoveMember(&pb.id, &[stranger])).await.is_err());
        a.rotate(&id, Trigger::RemoveMember(&pb.id, &[first])).await.unwrap();
        a.set(&id, &env, &[("A", Some("2"))]).await.unwrap();
        assert!(matches!(b.open(&id).await, Err(Error::Status { status: 404, .. })));
        assert!(matches!(ended.open(&id).await, Err(Error::Status { status: 404, .. })));
        assert_eq!(ended.api.project_ids().await.unwrap(), []);
        for reader in [&mut kept, &mut own, &mut c] {
            assert_eq!(reader.pairs(&id, &env).await.unwrap(), vec![pair("A", "2")]);
        }
        let left: Vec<_> = a.api.machines(&id).await.unwrap().iter().map(|d| d.device_id).collect();
        assert!(left.len() == 2 && !left.contains(&first));
        a.rotate(&id, Trigger::RevokeGrant(&second, &env)).await.unwrap();
        assert!(kept.read(&id, &env).await.is_err() && kept.read(&id, &staging).await.is_ok());
        a.rotate(&id, Trigger::RevokeGrant(&second, &staging)).await.unwrap();
        assert!(kept.open(&id).await.is_err());
    });
}

#[test]
fn a_request_with_a_project_takes_no_other() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, env) = a.new_project().await;
        let (other, other_env) = a.new_project().await;
        let (_, pending) = w.device(&format!("env:{id}/{env}:read")).await;
        let code = pending.authorization.user_code.clone();
        let (view, keys) = a.api.device_request(&code).await.unwrap();
        let (first, second) = (a.open(&id).await.unwrap(), a.open(&other).await.unwrap());
        for ((project, env_keys), env, access) in [(&second, other_env, Access::Read), (&first, env, Access::ReadWrite)]
        {
            let opened = Opened { project, env_keys };
            let owner = Owner::of(&a.identity).unwrap();
            let req =
                plan::grant_device(&mut a.api.rng(), &w.clock, owner, opened, &view.device_id, &keys, &[(env, access)])
                    .unwrap();
            assert!(a.api.approve_machine_device(&code, req).await.is_err());
        }
    });
}

#[test]
fn user_input_cannot_change_the_path() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        for bad in ["", "../me", "a/b", "a?b", "a%2fb", "a b"] {
            assert!(matches!(a.api.device_request(bad).await, Err(Error::Invalid(_))), "{bad}");
            let found = a.api.user(bad, &mut a.pins).await;
            assert!(matches!(found, Err(Error::Invalid(_) | Error::Status { status: 404, .. })), "{bad}");
        }
    });
}

#[test]
fn environments() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, _) = a.new_project().await;
        let (project, _) = a.open(&id).await.unwrap();
        let (env2, req) =
            plan::create_env(&mut a.api.rng(), &w.clock, Owner::of(&a.identity).unwrap(), &project, "staging").unwrap();
        a.api.append(&project, &req).await.unwrap();
        assert!(matches!(a.api.append(&project, &req).await, Err(Error::Status { status: 412, .. })));
        a.set(&id, &env2, &[("A", Some("s"))]).await.unwrap();
        let (project, _) = a.open(&id).await.unwrap();
        assert_eq!(project.env_by_name("staging"), Some(env2));
        assert_eq!(project.env_by_name(&env2.to_string()), Some(env2));
        let req =
            plan::change(&w.clock, Owner::of(&a.identity).unwrap(), &project, EntryBody::EnvDelete { env_id: env2 })
                .unwrap();
        a.api.append(&project, &req).await.unwrap();
        let (project, _) = a.open(&id).await.unwrap();
        assert_eq!(project.env_by_name("staging"), None);
        assert!(project.state.envs().iter().any(|e| e.status == EnvStatus::Deleted));
    });
}

fn integrity(e: &Result<Vec<(String, Option<String>)>, Error>) -> bool {
    matches!(e, Err(Error::Integrity(_)))
}

#[test]
fn a_malicious_server_is_caught() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1")), ("B", Some("2"))]).await.unwrap();
        let path = format!("/v1/projects/{id}/envs/{env}/secrets");
        let snapshot: Value = a.api.fetch(Call::get(&path)).await.unwrap();
        let log: Value = a.api.fetch(Call::get(&format!("/v1/projects/{id}/log"))).await.unwrap();
        a.set(&id, &env, &[("A", Some("new"))]).await.unwrap();
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "new"), pair("B", "2")]);

        let old = snapshot.clone();
        w.tamper(move |p, v| {
            if p.ends_with("/secrets") {
                *v = old.clone();
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "old secrets");
        let old = log.clone();
        w.tamper(move |p, v| {
            if p.ends_with("/log") {
                *v = old.clone();
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "truncated log");
        let mut new_device =
            User { api: w.user(&Person::new(1)).await.api, identity: identity(&Person::new(1)), pins: Pins::default() };
        let old = snapshot.clone();
        w.tamper(move |p, v| {
            if p.ends_with("/secrets") {
                *v = old.clone();
            }
        });
        assert!(integrity(&new_device.pairs(&id, &env).await), "old epoch without pins");

        w.tamper(|p, v| {
            if p.ends_with("/secrets") {
                let r = &mut v["records"];
                let (x, y) = (r[0]["ciphertext"].clone(), r[1]["ciphertext"].clone());
                r[0]["ciphertext"] = y;
                r[1]["ciphertext"] = x;
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "swapped ciphertexts");
        w.tamper(|p, v| {
            if p.ends_with("/secrets") {
                let r = v["records"][0].clone();
                v["records"][1] = r
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "duplicated secret");
        w.tamper(|p, v| {
            if p.ends_with("/log") {
                v["entries"][0]["body"]["project_name"] = json!("evil")
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "edited log");
        w.tamper(|p, v| {
            if p.ends_with("/keys") {
                v["keys"] = json!([])
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "missing keys");

        let mine = a.identity.keys().public();
        let Identity::User { id: me, .. } = &a.identity else { unreachable!() };
        let mut rng = secrets_core::testing::SeqRng(9);
        let at = EnvKeyRef { project: &id, env: &env, epoch: 2 };
        let evil = json!(wrap_env_key(&mut rng, &EnvKey::from_bytes([0x66; 32]), at, me, &mine).unwrap());
        w.tamper(move |p, v| {
            if p.ends_with("/wraps") {
                for wrap in v["wraps"].as_array_mut().unwrap() {
                    if wrap["epoch"] == 2 {
                        wrap["suite"] = evil["suite"].clone();
                        wrap["sealed"] = evil["sealed"].clone();
                    }
                }
            }
        });
        assert_eq!(
            a.set(&id, &env, &[("NEW", Some("secret"))]).await,
            Err(Error::Integrity("an environment key does not match the signed log")),
            "server-chosen key"
        );

        let mut other = w.user(&Person::new(1)).await;
        w.honest();
        let (id2, _) = other.new_project().await;
        let foreign: Value = other.api.fetch(Call::get(&format!("/v1/projects/{id2}/log"))).await.unwrap();
        w.tamper(move |p, v| {
            if p.ends_with("/log") {
                *v = foreign.clone();
            }
        });
        assert!(integrity(&a.pairs(&id, &env).await), "another project's log");
        w.honest();
        assert_eq!(a.pairs(&id, &env).await.unwrap().len(), 2);
    });
}

/// Software passkeys. The PRF output is a hash of the credential and the input, as an authenticator's secret would be.
struct Soft {
    made: RefCell<Vec<(u8, Vec<u8>)>>,
    next: std::cell::Cell<u8>,
    using: std::cell::Cell<u8>,
}

fn authenticator(seed: u8) -> auth_chad_testing::SoftAuthenticator {
    auth_chad_testing::SoftAuthenticator::new(seed, "secrets.example.com", WEB).unwrap()
}

fn prf(credential: &[u8], input: &[u8]) -> Prf {
    zeroize::Zeroizing::new(auth_chad_core::crypto::sha256(&[credential, input].concat()))
}

impl Soft {
    fn new(first: u8) -> Self {
        Self { made: RefCell::default(), next: std::cell::Cell::new(first), using: std::cell::Cell::new(first) }
    }

    /// An answer of this passkey to these options, for a test that changes it.
    fn answer(&self, o: &RequestOptions, seed: u8) -> Used {
        let user = self.made.borrow().iter().find(|(s, _)| *s == seed).map_or_default(|m| m.1.clone());
        let a = authenticator(seed);
        let got = a.get(&o.challenge, 0);
        let credential = Assertion {
            id: a.credential_id.clone(),
            user_handle: user,
            client_data_json: got.client_data_json,
            authenticator_data: got.authenticator_data,
            signature: got.signature,
        };
        Used { credential, prf: Some(prf(&a.credential_id, &prf_input())) }
    }
}

impl Passkeys for Soft {
    async fn create(&self, o: &CreationOptions, input: Option<&[u8]>) -> Result<Created, auth_chad_client::Error> {
        let seed = self.next.get();
        self.next.set(seed + 1);
        let a = authenticator(seed);
        let made = a.create(&o.challenge);
        self.made.borrow_mut().push((seed, o.user_id.0.to_vec()));
        let credential = NewCredential {
            id: a.credential_id.clone(),
            client_data_json: made.client_data_json,
            attestation_object: made.attestation_object,
        };
        Ok(Created { credential, prf: input.map(|i| prf(&a.credential_id, i)) })
    }

    async fn get(&self, o: &RequestOptions, input: Option<&[u8]>) -> Result<Used, auth_chad_client::Error> {
        let mut used = self.answer(o, self.using.get());
        if input.is_none() {
            used.prf = None;
        }
        Ok(used)
    }

    async fn prf(&self, credential: &[u8], input: &[u8]) -> Result<Prf, auth_chad_client::Error> {
        Ok(prf(credential, input))
    }
}

#[test]
fn signup_and_login_with_a_passkey() {
    run(async {
        let w = world();
        let keys = Soft::new(5);
        let api = |n: u8| {
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[n; 32]))
        };
        let invite = token(&w.app.host_invite("Jane@example.com", false).await.unwrap());
        let mut browser = api(70);
        let (me, _) = browser.signup(&keys, &invite, "Jane Doe").await.unwrap();
        assert_eq!(browser.me().await.unwrap().user.email.as_deref(), Some("Jane@example.com"), "the invite's address");
        assert!(!browser.me().await.unwrap().admin);
        let new = browser.create_project(&me, "shop", "production").await.unwrap();
        let again = api(72).signup(&keys, &invite, "Joe").await;
        assert!(
            matches!(again, Err(Error::Status { status: 403 | 404, .. })),
            "one account per invite: {:?}",
            again.err()
        );

        let mut later = api(71);
        let identity = later.login(&keys).await.unwrap();
        assert_eq!(identity.keys().public(), me.keys().public(), "the passkey opens the identity key");
        let mut user = User { api: later, identity, pins: Pins::default() };
        user.set(&new.id, &new.env, &[("A", Some("1"))]).await.unwrap();
        assert_eq!(user.pairs(&new.id, &new.env).await.unwrap(), vec![pair("A", "1")]);
        let status = user.api.recovery_status().await.unwrap();
        assert!(status.has_key && status.hold_until.is_none());
    });
}

#[test]
fn a_new_client_rejects_a_project_the_server_invented() {
    use secrets_core::log::{Head, RotateReason, SignedEntry, project_id, sign_entry};
    run(async {
        let w = world();
        let (victim, fake) = (Person::new(1), Person::new(9));
        let mut a = w.user(&victim).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("real"))]).await.unwrap();

        let forge = |id: &Id<ProjectKind>| {
            let ek = EnvKey::from_bytes([0x66; 32]);
            let at = EnvKeyRef { project: id, env: &env, epoch: 1 };
            let fpr = fake.public().fingerprint();
            let bodies = vec![
                EntryBody::Genesis { project_name: "shop".into(), user_id: fake.id, identity_fpr: fpr, nonce: [5; 32] },
                EntryBody::EnvCreate { env_id: env, env_name: "production".into() },
                EntryBody::Rotate {
                    env_id: env,
                    epoch: 1,
                    reason: RotateReason::Create,
                    key_commitment: ek.commitment(at).unwrap(),
                },
                EntryBody::MemberAdd {
                    user_id: victim.id,
                    identity_fpr: victim.public().fingerprint(),
                    role: Role::Owner,
                },
            ];
            let mut head: Option<Head> = None;
            let entries: Vec<SignedEntry> = bodies
                .into_iter()
                .map(|b| {
                    let e = sign_entry(&w.clock, &fake.keys.sig, &fake.id, id, head, b).unwrap();
                    head = Some(e.head().unwrap());
                    e
                })
                .collect();
            let mut rng = secrets_core::testing::SeqRng(3);
            let sealed = json!(wrap_env_key(&mut rng, &ek, at, &victim.id, &victim.public()).unwrap());
            let keys = [&victim, &fake].map(|p| json!(secrets_api::PublicKeysDto::from(&p.public())));
            let wrap = json!({ "env_id": env, "epoch": 1, "recipient": { "kind": "user", "id": victim.id },
                "suite": sealed["suite"], "sealed": sealed["sealed"] });
            (json!({ "entries": entries }), json!({ "keys": keys }), json!({ "wraps": [wrap] }))
        };
        let serve = |log: Value, keys: Value, wraps: Value| {
            w.tamper(move |p, v| {
                if p.ends_with("/log") {
                    *v = log.clone();
                } else if p.ends_with("/keys") {
                    *v = keys.clone();
                } else if p.ends_with("/wraps") {
                    *v = wraps.clone();
                } else if p.ends_with("/secrets") {
                    *v = json!({ "records": [] });
                }
            });
        };
        a.pins = Pins::default();
        let (log, keys, wraps) = forge(&id);
        serve(log, keys, wraps);
        assert!(integrity(&a.pairs(&id, &env).await), "read");
        assert!(matches!(a.set(&id, &env, &[("NEW", Some("secret"))]).await, Err(Error::Integrity(_))), "write");

        let honest_id = project_id(&fake.id, &fake.public().fingerprint(), &[5; 32]).unwrap();
        let (log, keys, wraps) = forge(&honest_id);
        serve(log, keys, wraps);
        a.pins = Pins::default();
        assert!(a.pairs(&honest_id, &env).await.is_ok(), "the forgery is otherwise well formed");
        a.pins = Pins::default();
        assert!(integrity(&a.pairs(&id, &env).await), "and is still refused under the real ID");
    });
}

#[test]
fn a_revoked_device_loses_access_and_blocks_writes_until_rotation() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let mut b = w.user(&Person::new(2)).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();
        let (mut api, pending) = w.device("user").await;
        let code = pending.authorization.user_code.clone();
        let (view, _) = a.api.device_request(&code).await.unwrap();
        a.api.approve_user_device(&code, &a.identity, &view).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        let credential = api.credential(pending, device);
        let session = api.open_session(&credential).await.unwrap();
        let mut laptop = User { api, identity: session.identity, pins: Pins::default() };
        assert_eq!(laptop.pairs(&id, &env).await.unwrap().len(), 1);

        assert!(matches!(b.api.rename_my_device(&device, "mine").await, Err(Error::Status { status: 404, .. })));
        let blank = a.api.rename_my_device(&device, "   ").await;
        assert!(matches!(blank, Err(Error::Status { status: 400, .. })), "{blank:?}");
        a.api.rename_my_device(&device, "  work laptop ").await.unwrap();
        let list = a.api.my_devices().await.unwrap();
        assert_eq!(list.iter().map(|d| d.device_name.as_str()).collect::<Vec<_>>(), ["work laptop"], "trimmed");
        assert_eq!(laptop.pairs(&id, &env).await.unwrap().len(), 1, "a rename keeps the device's access");
        assert!(a.api.pending_rotations(&id).await.unwrap().is_empty(), "and needs no rotation");
        assert!(matches!(b.api.revoke_my_device(&device).await, Err(Error::Status { status: 404, .. })));
        assert!(matches!(b.api.pending_rotations(&id).await, Err(Error::Status { status: 404, .. })));
        let flagged = a.api.revoke_my_device(&device).await.unwrap();
        assert_eq!(flagged.iter().map(|f| (f.project_id, f.env_id)).collect::<Vec<_>>(), vec![(id, env)]);
        assert!(matches!(a.api.revoke_my_device(&device).await, Err(Error::Status { status: 404, .. })));
        let list = a.api.my_devices().await.unwrap();
        assert_eq!(list.iter().map(|d| (d.device_id, d.revoked)).collect::<Vec<_>>(), vec![(device, true)]);
        assert_eq!(laptop.pairs(&id, &env).await, Err(Error::LoggedOut), "the token ended with the device");
        w.clock.advance(1000);
        assert_eq!(laptop.pairs(&id, &env).await, Err(Error::LoggedOut), "and the key gets no new one");

        assert_eq!(a.api.pending_rotations(&id).await.unwrap(), vec![env]);
        assert_eq!(a.set(&id, &env, &[("A", Some("2"))]).await, Err(Error::RotationRequired));
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "1")]);
        a.rotate(&id, Trigger::Manual(&env)).await.unwrap();
        assert_eq!(a.api.pending_rotations(&id).await.unwrap(), vec![]);
        a.set(&id, &env, &[("A", Some("2"))]).await.unwrap();
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "2")]);
    });
}

/// A device of the test server from before authchad 0.5.0: its identity key is in an `x25519` envelope.
async fn old_device(w: &World, p: &Person) -> (TestApi, DeviceCredential) {
    let keys = secrets_store_tests::fixtures::device_keys();
    let device = secrets_store_tests::fixtures::DEVICE;
    secrets_store_tests::fixtures::seed_device(w.app.store(), p, &device, &keys).await;
    let credential = DeviceCredential { issuer: ISSUER.into(), device, keys, identity: Some(p.public().fingerprint()) };
    let api = Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
    (api, credential)
}

#[test]
fn an_old_device_keeps_working_and_moves_to_an_xwing_envelope() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let mut a = w.user(&pa).await;
        let (mut api, credential) = old_device(&w, &pa).await;
        let session = api.open_session(&credential).await.unwrap();
        assert_eq!(session.envelope, Some(DeviceSuite::X25519), "it opens its old envelope");
        assert_eq!(session.identity.keys().public(), pa.public());

        let pending = api.begin_move(&credential, &session.device_name, "test").await.unwrap();
        assert!(pending.moves());
        let code = pending.authorization.user_code.clone();
        let other = auth_chad_core::encoding::b64(&[7; 1216]);
        w.tamper(move |path, v| {
            if path.contains("/device/") && v.get("enc_key").is_some() {
                v["enc_key"] = json!(other);
            }
        });
        let (swapped, _) = a.api.device_request(&code).await.unwrap();
        assert_ne!(swapped.fingerprint, pending.fingerprint(), "the fingerprint covers the X-Wing key");
        w.honest();
        let (view, _) = a.api.device_request(&code).await.unwrap();
        assert!(view.again);
        assert_eq!(view.device_id, credential.device);
        assert_eq!(view.fingerprint, pending.fingerprint());
        a.api.approve_user_device(&code, &a.identity, &view).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        assert_eq!(device, credential.device, "the device keeps its ID and its credential");

        let mut fresh =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
        let session = fresh.open_session(&credential).await.unwrap();
        assert_eq!(session.envelope, Some(DeviceSuite::XWing));
        assert_eq!(session.identity.keys().public(), pa.public());
        let user = auth_chad_core::UserId(*pa.id.as_bytes());
        let stored = auth_chad_e2ee::device_envelope(w.app.store(), user, auth_chad_core::DeviceId(*device.as_bytes()));
        assert_eq!(stored.await.unwrap().unwrap().suite, DeviceSuite::XWing, "the X25519 envelope is gone");
    });
}

/// What a malicious server puts in the token answer of a user device: an envelope that it sealed itself.
fn forged_envelope(p: &Person, device: Id<Device>, suite: DeviceSuite, key: &[u8], secret: &[u8; 64]) -> Value {
    let label = p.id.encode();
    let to = auth_chad_e2ee::DeviceContext {
        namespace: "secrets/v1",
        user: label.as_str(),
        device: auth_chad_core::DeviceId(*device.as_bytes()),
    };
    let mut draws = auth_chad_testing::SeqDraws::default();
    json!(auth_chad_e2ee::seal_to_device(&mut draws, suite, key, to, secret).unwrap())
}

fn replace_envelope(w: &World, envelope: Value) {
    w.tamper(move |path, v| {
        if path.starts_with("/oauth/token") && v.get("envelope").is_some() {
            v["envelope"] = envelope.clone();
        }
    });
}

#[test]
fn a_device_refuses_an_identity_key_other_than_the_one_checked_at_login() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let _a = w.user(&pa).await;
        let (mut api, credential) = old_device(&w, &pa).await;
        let other = Person::new(9);
        let enc = credential.keys.public().enc.0;
        replace_envelope(
            &w,
            forged_envelope(&pa, credential.device, DeviceSuite::X25519, &enc, &other.keys.secret_bytes()),
        );
        let refused = api.open_session(&credential).await;
        assert!(
            matches!(refused, Err(Error::Integrity(m)) if m.contains("another identity")),
            "a server sealed an identity of its own"
        );
        w.honest();
        let mut fresh =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
        assert_eq!(fresh.open_session(&credential).await.unwrap().identity.keys().public(), pa.public());
    });
}

#[test]
fn a_new_device_refuses_a_downgrade_to_x25519() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let mut a = w.user(&pa).await;
        let (mut api, pending) = w.device("user").await;
        let code = pending.authorization.user_code.clone();
        let (_, keys) = a.api.device_request(&code).await.unwrap();
        let x25519 = auth_chad_core::encoding::b64(&keys.enc.0);
        w.tamper(move |path, v| {
            if path.contains("/device/") && v.get("enc_key").is_some() {
                v["enc_key"] = json!(x25519);
                v["enc_suite"] = json!("x25519");
            }
        });
        let refused = a.api.device_request(&code).await;
        assert!(
            matches!(refused, Err(Error::Integrity(m)) if m.contains("asks for X25519")),
            "the approver refuses X25519 for an X-Wing device"
        );
        w.honest();
        let (view, _) = a.api.device_request(&code).await.unwrap();
        a.api.approve_user_device(&code, &a.identity, &view).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        let credential = api.credential(pending, device);
        let forged = forged_envelope(&pa, device, DeviceSuite::X25519, &keys.enc.0, &pa.keys.secret_bytes());
        replace_envelope(&w, forged);
        let mut fresh =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
        let refused = fresh.first_user_session(&credential).await;
        assert!(
            matches!(refused, Err(Error::Integrity(m)) if m.contains("X25519 envelope")),
            "a login refuses an X25519 envelope"
        );
        w.honest();
        let mut fresh =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &credential.copy_signing_key());
        let session = fresh.first_user_session(&credential).await.unwrap();
        assert_eq!(session.envelope, Some(DeviceSuite::XWing));

        let pending = fresh.begin_move(&credential, &session.device_name, "test").await.unwrap();
        let code = pending.authorization.user_code.clone();
        let other = auth_chad_core::encoding::b64(&[7; 1216]);
        w.tamper(move |path, v| {
            if path.contains("/device/") && v.get("enc_key").is_some() {
                v["enc_key"] = json!(other);
            }
        });
        let refused = a.api.device_request(&code).await;
        assert!(
            matches!(refused, Err(Error::Integrity(m)) if m.contains("two encryption keys")),
            "a device with an X-Wing key asks again only with that key"
        );
        w.honest();
        assert!(a.api.device_request(&code).await.unwrap().0.again);
    });
}

#[test]
fn a_new_device_request_with_another_xwing_key_is_refused() {
    run(async {
        let w = world();
        let pa = Person::new(1);
        let mut a = w.user(&pa).await;
        let (_api, pending) = w.device("user").await;
        let code = pending.authorization.user_code.clone();
        let other = auth_chad_core::encoding::b64(&[7; 1216]);
        w.tamper(move |path, v| {
            if path.contains("/device/") && v.get("enc_key").is_some() {
                v["enc_key"] = json!(other);
            }
        });
        let refused = a.api.device_request(&code).await;
        assert!(matches!(refused, Err(Error::Integrity(_))), "{refused:?}");
    });
}

#[test]
fn recovery_keys_get_the_composite_verifier_and_an_old_one_is_upgraded() {
    use auth_chad_core::Reader;
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::RecoveryKey as Row;
    use secrets_server_app::{Batch, ProjectStore};
    run(async {
        let w = world();
        let jane = Account::new(&w, 5, "jane").await;
        let user = auth_chad_core::UserId(*jane.person().id.as_bytes());
        let store = w.app.store();
        let row = || async { store.get::<Row>(&[user.store()]).await.unwrap().unwrap() };
        assert!(row().await.row.mldsa.is_some(), "a signup sends the composite");
        let mut u = jane.user;
        assert!(u.api.recovery_status().await.unwrap().key_composite);

        let old = row().await;
        store.commit(Batch::auth(vec![old.replace(Row { mldsa: None, ..old.row.clone() })])).await.unwrap();
        assert!(!u.api.recovery_status().await.unwrap().key_composite, "a key from before");
        let other = RecoveryKey::from_bytes([1; 32]).display().as_str().to_owned();
        let refused = u.api.upgrade_recovery_key(&other).await;
        assert!(matches!(refused, Err(Error::Invalid(_))), "another key: {refused:?}");
        assert!(matches!(u.api.upgrade_recovery_key("nonsense").await, Err(Error::Invalid(_))));
        u.api.upgrade_recovery_key(&jane.recovery).await.unwrap();
        assert!(u.api.recovery_status().await.unwrap().key_composite, "the person typed the key once");
        assert_eq!(row().await.row.verifier, old.row.verifier, "the same key");

        let key = u.api.new_recovery_key();
        u.api.set_recovery_key(&u.identity, &key).await.unwrap();
        assert!(row().await.row.mldsa.is_some(), "a new recovery key sends the composite");
        let old = row().await;
        store.commit(Batch::auth(vec![old.replace(Row { mldsa: None, ..old.row.clone() })])).await.unwrap();
        let mut later =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[71; 32]));
        let identity = later.recover(&Soft::new(6), "jane@example.com", "Jane", key.display().as_str()).await.unwrap();
        assert_eq!(identity.keys().public(), u.identity.keys().public());
        assert!(
            row().await.row.mldsa.is_some(),
            "a recovery sends the ML-DSA part, and the verifier becomes the composite"
        );
    });
}

#[test]
fn recovery_with_the_recovery_key() {
    run(async {
        let w = world();
        let jane = Account::new(&w, 5, "jane").await;
        let mut first = jane.user;
        let new = first.api.create_project(&first.identity, "shop", "production").await.unwrap();

        let keys = Soft::new(6);
        let mut later =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[71; 32]));
        let other = RecoveryKey::from_bytes([1; 32]).display().as_str().to_owned();
        assert!(
            matches!(
                later.recover(&keys, "nobody@example.com", "Nobody", &jane.recovery).await,
                Err(Error::Invalid(_))
            ),
            "a decoy"
        );
        assert!(matches!(later.recover(&keys, "jane@example.com", "Jane", &other).await, Err(Error::Invalid(_))));
        assert!(matches!(later.recover(&keys, "jane@example.com", "Jane", "nonsense").await, Err(Error::Invalid(_))));
        let identity = later.recover(&keys, "jane@example.com", "Jane", &jane.recovery.to_lowercase()).await.unwrap();
        assert_eq!(identity.keys().public(), first.identity.keys().public());
        assert!(
            matches!(first.api.project_ids().await, Err(Error::LoggedOut)),
            "the recovery ended the other sessions"
        );
        let mut user = User { api: later, identity, pins: Pins::default() };
        user.set(&new.id, &new.env, &[("A", Some("1"))]).await.unwrap();
        assert_eq!(user.pairs(&new.id, &new.env).await.unwrap(), vec![pair("A", "1")]);
        let status = user.api.recovery_status().await.unwrap();
        assert!(status.hold_until.is_some(), "the account is on hold, to show");
        let key = user.api.new_recovery_key();
        let refused = user.api.set_recovery_key(&user.identity, &key).await;
        assert!(matches!(refused, Err(Error::StepUp | Error::Status { status: 403, .. })), "{refused:?}");
    });
}

struct Account {
    user: User,
    keys: Soft,
    recovery: String,
}

/// The token of an invite link.
fn token(made: &secrets_server_app::NewInvite) -> String {
    made.link.rsplit('=').next().unwrap().to_owned()
}

impl Account {
    async fn new(w: &World, n: u8, handle: &str) -> Self {
        let keys = Soft::new(n);
        let key = SigningKey::from_seed(&[n; 32]);
        let mut api = Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &key);
        let invite = token(&w.app.host_invite(&format!("{handle}@example.com"), false).await.unwrap());
        let (identity, recovery) = api.signup(&keys, &invite, "Jane Doe").await.unwrap();
        let recovery = recovery.display().as_str().to_owned();
        Self { user: User { api, identity, pins: Pins::default() }, keys, recovery }
    }

    fn person(&self) -> Person {
        let Identity::User { id, keys } = &self.user.identity else { unreachable!() };
        Person { id: *id, keys: secrets_core::keys::KeyPair::from_secret_bytes(&keys.secret_bytes()).unwrap() }
    }

    async fn log_in(&self, w: &World, n: u8) -> Result<User, Error> {
        let key = SigningKey::from_seed(&[n; 32]);
        let mut api = Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &key);
        let identity = api.login(&self.keys).await?;
        Ok(User { api, identity, pins: Pins::default() })
    }

    async fn replace(
        &mut self,
        edit: impl FnOnce(&mut Vec<secrets_api::ProjectRekeyDto>),
    ) -> Result<secrets_client::accounts::NewIdentity, Error> {
        let new = secrets_client::accounts::NewIdentity::generate(self.user.api.client.draws.clone())?;
        let u = &mut self.user;
        let mut projects = u.api.rekey_projects(&u.identity, &new, &mut u.pins).await?;
        edit(&mut projects);
        let options = u.api.replace_identity_start().await?;
        let used = self.keys.answer(&options, self.keys.using.get());
        let u = &mut self.user;
        u.api.replace_identity(&u.identity, &new, &options, used, projects).await?;
        Ok(new)
    }
}

const WEB: &str = "https://secrets.example.com";

#[test]
fn replacing_the_identity_key_keeps_the_secrets_and_locks_out_the_old_key() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let person = jane.person();
        let mut bob = w.user(&Person::new(2)).await;
        let (shop, env) = jane.user.new_project().await;
        jane.user.set(&shop, &env, &[("A", Some("1"))]).await.unwrap();
        jane.user.rotate(&shop, Trigger::Manual(&env)).await.unwrap();
        jane.user.set(&shop, &env, &[("A", Some("2")), ("GONE", Some("x"))]).await.unwrap();
        jane.user.set(&shop, &env, &[("GONE", None)]).await.unwrap();
        jane.user.share(&shop, &Person::new(2), Role::Reader).await.unwrap();
        let (lab, lab_env) = bob.new_project().await;
        bob.share(&lab, &person, Role::Writer).await.unwrap();
        jane.user.set(&lab, &lab_env, &[("B", Some("1"))]).await.unwrap();

        let (mut api, pending) = w.device("user").await;
        let code = pending.authorization.user_code.clone();
        let (view, _) = jane.user.api.device_request(&code).await.unwrap();
        jane.user.api.approve_user_device(&code, &jane.user.identity, &view).await.unwrap();
        let Ok(Poll::Done(device)) = api.poll_login(&pending).await else { unreachable!() };
        let credential = api.credential(pending, device);
        let session = api.open_session(&credential).await.unwrap();
        let mut laptop = User { api, identity: session.identity, pins: Pins::default() };
        assert!(laptop.pairs(&shop, &env).await.is_ok());
        let mut other = jane.log_in(&w, 71).await.unwrap();

        let new = jane.replace(|_| ()).await.unwrap();
        let fpr = new.fingerprint();
        let recovery = new.recovery.display().as_str().to_owned();
        assert_ne!(fpr, person.keys.public().fingerprint());
        assert!(matches!(jane.user.pairs(&shop, &env).await, Err(Error::Integrity(_))), "old key");
        assert_eq!(laptop.pairs(&shop, &env).await, Err(Error::LoggedOut));
        assert!(matches!(other.api.project_ids().await, Err(Error::LoggedOut)));
        let old_key = identity(&person);
        jane.user.identity = new.into_identity(person.id);

        let want = vec![pair("A", "2"), ("GONE".into(), None)];
        assert_eq!(jane.user.pairs(&shop, &env).await.unwrap(), want);
        assert_eq!(bob.pairs(&shop, &env).await.unwrap(), want);
        jane.user.set(&shop, &env, &[("A", Some("3"))]).await.unwrap();
        assert_eq!(bob.pairs(&shop, &env).await.unwrap()[0], pair("A", "3"));
        assert_eq!(jane.user.pairs(&lab, &lab_env).await.unwrap(), vec![pair("B", "1")], "reads go on");
        assert_eq!(jane.user.set(&lab, &lab_env, &[("B", Some("2"))]).await, Err(Error::RotationRequired));
        bob.rotate(&lab, Trigger::Manual(&lab_env)).await.unwrap();
        jane.user.set(&lab, &lab_env, &[("B", Some("2"))]).await.unwrap();
        assert_eq!(bob.pairs(&lab, &lab_env).await.unwrap(), vec![pair("B", "2")]);

        let (project, _) = bob.open(&shop).await.unwrap();
        assert_eq!(project.state.member(&person.id).map(|m| (m.fpr, m.role)), Some((fpr, Role::Owner)));
        assert!(project.check_self(&old_key).is_err());
        let back = jane.log_in(&w, 72).await.unwrap();
        assert_eq!(back.identity.keys().public().fingerprint(), fpr);
        let lost = Soft::new(90);
        let mut api =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[73; 32]));
        assert!(
            api.recover(&lost, "jane@example.com", "Jane", &jane.recovery).await.is_err(),
            "the old recovery key is dead"
        );
        let recovered = api.recover(&lost, "jane@example.com", "Jane", &recovery).await.unwrap();
        assert_eq!(recovered.keys().public().fingerprint(), fpr, "the new one opens the new key");
        w.clock.advance(73 * 3600);
        jane.user = jane.log_in(&w, 74).await.unwrap();
        let again = jane.replace(|_| ()).await.unwrap();
        jane.user.identity = again.into_identity(person.id);
        assert_eq!(jane.user.pairs(&shop, &env).await.unwrap()[0], pair("A", "3"));
    });
}

/// Each request has the writes of authchad's flows. One commits between the read and the commit of the replacement; the
/// others read the account before the replacement and commit after it.
#[test]
fn a_credential_added_at_the_same_moment_does_not_survive_an_identity_replacement() {
    use auth_chad_core::rows::{Passkey, Session, User as Owner};
    use auth_chad_core::{Reader, UserId, Write, row::Field};
    use secrets_server_app::{Batch, ProjectStore, StoreError};
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let id = UserId(*jane.person().id.as_bytes());
        let store = w.app.store();
        let read = async || store.get::<Owner>(&[id.store()]).await.unwrap().unwrap();
        store.race(read().await.touch());
        assert!(matches!(jane.replace(|_| ()).await, Err(Error::Status { status: 409, .. })));

        let owner = read().await;
        let passkey = store.find_by::<Passkey>("user", id.store()).await.unwrap().remove(0).row;
        let session = store.find_by::<Session>("user", id.store()).await.unwrap().remove(0).row;
        jane.replace(|_| ()).await.unwrap();

        let added = Write::insert(Passkey { id: vec![9; 32], ..passkey });
        let login = Write::insert(Session { id: auth_chad_core::SessionId([9; 16]), ..session });
        for (guard, credential) in [(owner.touch(), added), (owner.require(), login)] {
            let late = store.commit(Batch::auth(vec![guard, credential])).await;
            assert!(matches!(late, Err(StoreError::Conflict(_))), "{late:?}");
        }
        assert_eq!(store.find_by::<Passkey>("user", id.store()).await.unwrap().len(), 1);
        assert_eq!(store.find_by::<Session>("user", id.store()).await.unwrap().len(), 1);
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_incomplete_identity_replacement_changes_nothing() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 73, "jane").await;
        let person = jane.person();
        let (shop, env) = jane.user.new_project().await;
        jane.user.new_project().await;
        jane.user.set(&shop, &env, &[("A", Some("1"))]).await.unwrap();
        let status = |r: Result<_, Error>| match r {
            Err(Error::Status { status, code, .. }) => (status, code),
            other => (0, format!("{:?}", other.map(|_: secrets_client::accounts::NewIdentity| ()))),
        };
        let at =
            move |list: &mut Vec<secrets_api::ProjectRekeyDto>| list.iter().position(|p| p.project_id == shop).unwrap();
        let missing = status(jane.replace(|l| drop(l.pop())).await);
        assert_eq!(missing, (409, "projects_changed".into()));
        let twice = status(jane.replace(|l| l.push(l[0].clone())).await);
        assert_eq!(twice, (409, "projects_changed".into()));
        let no_rewrap = status(jane.replace(|l| l[0].change.wraps.truncate(1)).await);
        assert_eq!(no_rewrap, (400, "wraps_mismatch".into()));
        let double = status(
            jane.replace(|l| {
                let last = l[0].change.wraps.last().unwrap().clone();
                l[0].change.wraps.push(last);
            })
            .await,
        );
        assert_eq!(double, (400, "wraps_mismatch".into()));
        let no_record = status(
            jane.replace(move |l| {
                let i = at(l);
                l[i].change.records.clear();
            })
            .await,
        );
        assert_eq!(no_record, (400, "records_mismatch".into()));
        for keep in [0, 1] {
            let cut = status(jane.replace(|l| l[0].change.entries.truncate(keep)).await);
            assert_eq!(cut, (400, "integrity_error".into()));
        }
        let no_rekey = status(jane.replace(|l| drop(l[0].change.entries.remove(0))).await);
        assert_eq!(no_rekey, (400, "integrity_error".into()));

        let old_public = json!(secrets_api::PublicKeysDto::from(&person.keys.public()));
        let edits: [(&str, Edit); 3] = [
            ("no proof of the new key", Box::new(|v| v["signature"] = json!("A".repeat(86)))),
            ("a key the caller does not hold", {
                let other = json!(secrets_api::PublicKeysDto::from(&Person::new(9).public()));
                Box::new(move |v| v["identity"] = other.clone())
            }),
            ("the old key again", Box::new(move |v| v["identity"] = old_public.clone())),
        ];
        for (what, edit) in edits {
            *w.wire.outgoing.borrow_mut() = Some(Box::new(move |path, v| {
                if path == "/v1/me/identity" {
                    edit(v);
                }
            }));
            let got = status(jane.replace(|_| ()).await);
            assert_eq!(got, (400, "integrity_error".into()), "{what}");
        }
        *w.wire.outgoing.borrow_mut() = None;

        let new = secrets_client::accounts::NewIdentity::generate(jane.user.api.client.draws.clone()).unwrap();
        let u = &mut jane.user;
        let projects = u.api.rekey_projects(&u.identity, &new, &mut u.pins).await.unwrap();
        let (project, _) = u.open(&shop).await.unwrap();
        let direct = projects.iter().find(|p| p.project_id == shop).unwrap().change.clone();
        assert!(matches!(u.api.append(&project, &direct).await, Err(Error::Status { status: 403, .. })));
        let login: RequestOptions = u.api.answer(Call::post("/v1/auth/login/start"), &json!({})).await.unwrap();
        let passkey = jane.keys.answer(&login, 73);
        let u = &mut jane.user;
        let wrong = u.api.replace_identity(&u.identity, &new, &login, passkey, projects.clone()).await;
        assert!(matches!(wrong, Err(Error::Status { status: 400, .. })), "a login ceremony is not enough");
        let options = jane.user.api.replace_identity_start().await.unwrap();
        let mut passkey = jane.keys.answer(&options, 73);
        passkey.credential.signature = authenticator(99).get(&options.challenge, 0).signature;
        let u = &mut jane.user;
        let wrong = u.api.replace_identity(&u.identity, &new, &options, passkey, projects).await;
        assert!(matches!(&wrong, Err(Error::Status { code, .. }) if code == "passkey_refused"), "{wrong:?}");

        let bob = Account::new(&w, 74, "bob").await;
        let mut bob_user = bob.user;
        let options = bob_user.api.replace_identity_start().await.unwrap();
        let theirs = bob.keys.answer(&options, 74);
        let u = &mut jane.user;
        let wrong = u.api.replace_identity(&u.identity, &new, &options, theirs, vec![]).await;
        assert!(matches!(wrong, Err(Error::Status { status: 400, .. })), "another user's ceremony");
        let options = jane.user.api.replace_identity_start().await.unwrap();
        let theirs = bob.keys.answer(&options, 74);
        let u = &mut jane.user;
        let wrong = u.api.replace_identity(&u.identity, &new, &options, theirs, vec![]).await;
        assert!(matches!(wrong, Err(Error::Status { status: 400 | 403, .. })), "another user's passkey");

        let (mut device, pending) = w.device("user").await;
        let code = pending.authorization.user_code.clone();
        let (view, _) = jane.user.api.device_request(&code).await.unwrap();
        jane.user.api.approve_user_device(&code, &jane.user.identity, &view).await.unwrap();
        assert!(matches!(device.poll_login(&pending).await, Ok(Poll::Done(_))));
        let no_session = device.replace_identity_start().await;
        assert!(matches!(no_session, Err(Error::Status { status: 403, .. })), "a device cannot: {no_session:?}");
        assert_eq!(jane.user.pairs(&shop, &env).await.unwrap(), vec![pair("A", "1")]);
        let back = jane.log_in(&w, 75).await.unwrap();
        assert_eq!(back.identity.keys().public(), person.keys.public());
    });
}

impl User {
    async fn audit(&mut self, id: &Id<ProjectKind>) -> Vec<secrets_api::AuditEventDto> {
        self.api.audit(id, None).await.unwrap().events
    }
}

fn actions(events: &[secrets_api::AuditEventDto]) -> Vec<&str> {
    events.iter().map(|e| e.action.as_str()).collect()
}

#[test]
fn the_audit_log_shows_reads_and_changes_to_owners_only() {
    use secrets_core::record::Writer;
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, mut b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        assert_eq!(actions(&a.audit(&id).await), ["rotate", "env_create", "genesis"]);
        a.set(&id, &env, &[("A", Some("1")), ("B", Some("2"))]).await.unwrap();
        let written = a.audit(&id).await;
        assert_eq!(actions(&written)[..2], ["secret_write", "secret_write"], "in the same transaction");
        assert!(written[0].secret_id.is_some() && written[0].secret_id != written[1].secret_id);
        assert_eq!((written[0].number, written[0].env_id), (Some(1), Some(env)));
        assert_eq!(written[0].actor, Some(Writer::User(pa.id)));
        assert!(written.iter().all(|e| e.action != "secret_read"), "reads wait for the flush");
        w.app.flush_audit().await.unwrap();
        let reads = a.audit(&id).await;
        assert_eq!(actions(&reads)[0], "secret_read");
        assert_eq!((reads[0].secret_id, reads[0].number), (None, None), "one row per fetch");

        a.share(&id, &pb, Role::Writer).await.unwrap();
        let before = a.audit(&id).await.len();
        b.pairs(&id, &env).await.unwrap();
        w.clock.advance(5);
        b.pairs(&id, &env).await.unwrap();
        w.app.flush_audit().await.unwrap();
        w.app.flush_audit().await.unwrap();
        let rows = a.audit(&id).await;
        assert_eq!(rows.len(), before + 2);
        assert!(rows[..2].iter().all(|e| e.action == "secret_read" && e.actor == Some(Writer::User(pb.id))));
        assert_eq!(rows[0].time, rows[1].time + 5);
        assert!(matches!(b.api.audit(&id, None).await, Err(Error::Status { status: 403, .. })));
        let mut c = w.user(&Person::new(3)).await;
        assert!(matches!(c.api.audit(&id, None).await, Err(Error::Status { status: 404, .. })));

        a.rotate(&id, Trigger::RemoveMember(&pb.id, &[])).await.unwrap();
        let rows = a.audit(&id).await;
        assert_eq!(actions(&rows)[..2], ["rotate", "member_remove"], "no row per re-encrypted secret");
        let shown = serde_json::to_string(&rows).unwrap();
        assert!(!shown.contains("ciphertext") && !shown.contains("hmac"));
    });
}

#[test]
fn audit_pages_cover_every_row_once() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, env) = a.new_project().await;
        for _ in 0..120 {
            a.pairs(&id, &env).await.unwrap();
        }
        w.app.flush_audit().await.unwrap();
        let (mut seen, mut cursor) = (Vec::new(), None);
        loop {
            let page = a.api.audit(&id, cursor).await.unwrap();
            seen.extend(page.events);
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen.len(), 123);
        assert_eq!(seen.last().unwrap().action, "genesis");
    });
}

#[test]
fn reads_stop_when_they_cannot_be_recorded() {
    use secrets_server_app::{AuditAction, AuditBuffer, AuditEvent};
    use std::sync::atomic::Ordering;
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, env) = a.new_project().await;
        a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();
        let filler = AuditEvent {
            time: UnixTime(1),
            actor: None,
            device: None,
            ip: None,
            action: AuditAction::SecretRead,
            project: None,
            env: None,
            secret: None,
            number: None,
        };
        w.app.store().audit_down.store(true, Ordering::Relaxed);
        a.pairs(&id, &env).await.unwrap();
        assert!(w.app.flush_audit().await.is_err());
        while w.app.audit_buffer().push(filler).is_ok() {}
        assert!(matches!(a.pairs(&id, &env).await, Err(Error::Status { status: 503, .. })));
        assert!(w.app.flush_audit().await.is_err());
        assert!(matches!(a.pairs(&id, &env).await, Err(Error::Status { status: 503, .. })));
        w.app.store().audit_down.store(false, Ordering::Relaxed);
        w.app.flush_audit().await.unwrap();
        assert_eq!(a.pairs(&id, &env).await.unwrap(), vec![pair("A", "1")]);
        let reads = a.audit(&id).await.iter().filter(|e| e.action == "secret_read").count();
        assert_eq!(reads, 2, "the rows of the failed flush are there");
    });
}

#[test]
fn the_account_log_shows_logins_devices_and_the_key_replacement() {
    run(async {
        for hidden in [false, true] {
            let w = world_with(hidden, 10_000);
            *w.wire.ip.borrow_mut() = Some("203.0.113.7");
            let mut jane = Account::new(&w, 70, "jane").await;
            let mut bob = Account::new(&w, 80, "bob").await;
            *w.wire.ip.borrow_mut() = Some("198.51.100.9");
            w.clock.advance(1);
            jane.log_in(&w, 71).await.unwrap();
            w.clock.advance(1);
            let (mut api, pending) = w.device("user").await;
            let code = pending.authorization.user_code.clone();
            let (view, _) = jane.user.api.device_request(&code).await.unwrap();
            jane.user.api.approve_user_device(&code, &jane.user.identity, &view).await.unwrap();
            *w.wire.ip.borrow_mut() = Some("192.0.2.1");
            w.clock.advance(1);
            assert!(matches!(api.poll_login(&pending).await, Ok(Poll::Done(_))));
            w.clock.advance(1);
            jane.user.api.revoke_my_device(&view.device_id).await.unwrap();
            w.clock.advance(1);
            jane.replace(|_| ()).await.unwrap();

            let page = jane.user.api.account_events(None).await.unwrap();
            assert_eq!(page.next, None);
            let rows: Vec<_> = page
                .events
                .iter()
                .rev()
                .map(|e| {
                    (
                        e.action.as_str(),
                        e.ip.as_deref(),
                        e.device.map(|d| Id::<Device>::from_bytes(d.0)),
                        e.target.clone(),
                    )
                })
                .collect();
            let ip = |text| (!hidden).then_some(text);
            let id = Some(view.device_id);
            let first = Some(auth_chad_core::DeviceId(*view.device_id.as_bytes()).to_string());
            let want = [
                ("signup", ip("203.0.113.7"), None, None),
                ("login", ip("198.51.100.9"), None, None),
                ("device_approve", ip("198.51.100.9"), None, first.clone()),
                ("device_login", ip("192.0.2.1"), id, None),
                ("device_revoke", ip("192.0.2.1"), None, first),
                ("step_up", ip("192.0.2.1"), None, None),
                ("identity_replace", ip("192.0.2.1"), None, None),
            ];
            assert_eq!(rows, want);
            let theirs = bob.user.api.account_events(None).await.unwrap().events;
            assert_eq!(theirs.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(), ["signup"]);
        }
    });
}

#[test]
fn audit_rows_carry_the_address_unless_it_is_hidden() {
    run(async {
        for hidden in [false, true] {
            let w = world_with(hidden, 10_000);
            *w.wire.ip.borrow_mut() = None;
            let mut a = w.user(&Person::new(1)).await;
            let (id, env) = a.new_project().await;
            *w.wire.ip.borrow_mut() = Some("203.0.113.7");
            a.set(&id, &env, &[("A", Some("1"))]).await.unwrap();
            *w.wire.ip.borrow_mut() = Some("::ffff:198.51.100.9");
            a.pairs(&id, &env).await.unwrap();
            w.app.flush_audit().await.unwrap();
            let rows = a.audit(&id).await;
            let want = |text: &str| (!hidden).then(|| text.to_owned());
            assert_eq!((rows[0].action.as_str(), rows[0].ip.clone()), ("secret_read", want("198.51.100.9")));
            let write = rows.iter().find(|e| e.action == "secret_write").unwrap();
            assert_eq!(write.ip, want("203.0.113.7"));
            assert_eq!(rows.last().unwrap().ip, None);
        }
    });
}

#[test]
fn old_audit_rows_and_addresses_go_away() {
    run(async {
        let w = world();
        let mut a = w.user(&Person::new(1)).await;
        let (id, _) = a.new_project().await;
        w.clock.advance(10 * 86_400);
        w.app.prune_audit(10, 1).await.unwrap();
        assert_eq!(a.audit(&id).await.len(), 3, "exactly at the limit");
        w.clock.advance(1);
        w.app.prune_audit(10, 1).await.unwrap();
        assert_eq!(a.audit(&id).await, vec![]);
    });
}

#[test]
fn a_browser_session_renews_and_ends() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        for _ in 0..13 {
            w.clock.advance(50 * 60);
            jane.user.api.project_ids().await.unwrap();
        }
        let (token, expires) = jane.user.api.session_token().map(|(t, e)| (t.to_owned(), e)).unwrap();
        let key = SigningKey::from_seed(&jane.user.api.session_key());
        let mut resumed =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &key).with_mount("/v1/auth");
        resumed.resume(token.clone(), expires);
        resumed.project_ids().await.unwrap();
        let other = SigningKey::from_seed(&[99; 32]);
        let mut thief =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &other).with_mount("/v1/auth");
        thief.resume(token, expires);
        assert_eq!(thief.project_ids().await, Err(Error::LoggedOut));
        w.clock.advance(80 * 60);
        assert_eq!(resumed.project_ids().await, Err(Error::LoggedOut));
        assert!(resumed.session_token().is_none());

        let mut idle = jane.log_in(&w, 71).await.unwrap();
        w.clock.advance(61 * 60);
        assert_eq!(idle.api.project_ids().await, Err(Error::LoggedOut));

        let mut out = jane.log_in(&w, 72).await.unwrap();
        out.api.logout().await.unwrap();
        assert_eq!(out.api.project_ids().await, Err(Error::LoggedOut));
    });
}

#[test]
fn passkeys_sessions_and_the_recovery_key_change() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let u = &mut jane.user;
        let refused = u.api.add_passkey(&jane.keys, &u.identity, "jane@example.com", "").await;
        assert!(matches!(refused, Err(Error::Status { status: 400, .. })), "a display name: {refused:?}");
        u.api.add_passkey(&jane.keys, &u.identity, "jane@example.com", "Jane Doe").await.unwrap();
        let passkeys = u.api.passkeys().await.unwrap();
        assert_eq!(passkeys.len(), 2);
        jane.keys.using.set(71);
        let mut second = jane.log_in(&w, 76).await.unwrap();
        assert_eq!(second.identity.keys().public(), jane.person().public(), "the new passkey has its envelope");
        let first = &passkeys
            .iter()
            .find(|p| p.id == auth_chad_core::encoding::b64(&authenticator(70).credential_id))
            .unwrap()
            .id;
        second.api.remove_passkey(first).await.unwrap();
        let left = second.api.passkeys().await.unwrap();
        assert_eq!(left.len(), 1);
        assert!(second.api.remove_passkey(&left[0].id).await.is_err(), "the last passkey stays");
        assert!(matches!(second.api.remove_passkey("a/b").await, Err(Error::Invalid(_))));

        assert!(
            matches!(jane.user.api.project_ids().await, Err(Error::LoggedOut)),
            "the removed passkey's session ended"
        );
        let mut third = jane.log_in(&w, 78).await.unwrap();
        let sessions = second.api.sessions().await.unwrap();
        assert_eq!(sessions.len(), 2);
        let other = sessions.iter().find(|s| !s.current).unwrap().id;
        second.api.end_session(&other).await.unwrap();
        assert!(matches!(third.api.project_ids().await, Err(Error::LoggedOut)), "that session ended");

        let recovery = second.api.new_recovery_key();
        second.api.set_recovery_key(&second.identity, &recovery).await.unwrap();
        let lost = Soft::new(90);
        let mut api =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[77; 32]));
        assert!(api.recover(&lost, "jane@example.com", "Jane", &jane.recovery).await.is_err(), "the old key stopped");
        assert!(api.recover(&lost, "jane@example.com", "Jane", recovery.display().as_str()).await.is_ok());
    });
}

#[test]
fn only_admins_invite_and_only_the_host_makes_admins() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let refused = jane.user.api.create_invite("x@example.com").await;
        assert!(matches!(refused, Err(Error::Status { status: 403, .. })));
        let invite = token(&w.app.host_invite("root@example.com", true).await.unwrap());
        let keys = Soft::new(80);
        let mut api =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[80; 32]));
        api.signup(&keys, &invite, "Root").await.unwrap();
        assert!(api.me().await.unwrap().admin);
        let made = api.create_invite(" Late@Example.com ").await.unwrap();
        assert_eq!((made.email.as_str(), made.mailed), ("Late@example.com", true));
        let taken = api.create_invite("root@example.com").await;
        assert!(matches!(taken, Err(Error::Status { status: 409, .. })), "an address with an account");
        let kept = api.create_invite("Kept.Case@Example.COM").await.unwrap();
        let mut kept_api =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[82; 32]));
        kept_api.signup(&Soft::new(82), kept.link.rsplit('=').next().unwrap(), "Kept").await.unwrap();
        let me = kept_api.me().await.unwrap().user;
        assert_eq!(me.email.as_deref(), Some("Kept.Case@example.com"), "a web invite keeps the local part as written");
        let (found, _) = api.user("kept.case@example.com", &mut Pins::default()).await.unwrap();
        assert_eq!(found.user.email.as_deref(), Some("Kept.Case@example.com"), "found by the lower-case key");
        let list = api.invites().await.unwrap();
        assert_eq!((list.len(), list[0].identifier.as_deref()), (1, Some("late@example.com")));
        assert!(!secrets_server_app::makes_admin(&list[0].data), "an invite from the web makes no admin");
        assert!(matches!(jane.user.api.invites().await, Err(Error::Status { status: 403, .. })));
        for body in [json!({ "data": "admin" }), json!({ "identifier": "x@example.com" })] {
            let asked = api.submit(Call::post("/v1/auth/invites"), &body).await;
            assert!(matches!(asked, Err(Error::Status { status: 403, .. })), "invites come from /v1/invites");
        }
        api.cancel_invite(&list[0].id).await.unwrap();
        let used =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[81; 32]))
                .signup(&Soft::new(81), made.link.rsplit('=').next().unwrap(), "Late")
                .await;
        assert!(used.is_err(), "a cancelled invite");
        let _ = &mut jane;
    });
}

#[test]
fn a_new_address_needs_the_mailed_code() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let api = &mut jane.user.api;
        assert!(api.me().await.unwrap().mail);
        let started = api.email_start("Jane.Doe@example.com").await.unwrap();
        assert_eq!(started.minutes, 10);
        let mailed = secrets_store_tests::fixtures::queued(w.app.store())
            .into_iter()
            .any(|(to, m)| matches!(m, secrets_server_app::Mail::Code { .. }) && to == "Jane.Doe@example.com");
        assert!(mailed, "the code goes to the new address");
        let wrong = api.email_finish(&started.state, "abcdef").await;
        assert!(matches!(wrong, Err(Error::Status { status: 400, .. })), "{wrong:?}");
        let before = mails(&w);
        let started = api.email_start("Jane.Doe@example.com").await.unwrap();
        let code = new_code(&w, &before);
        api.email_finish(&started.state, &code).await.unwrap();
        assert_eq!(api.me().await.unwrap().user.email.as_deref(), Some("Jane.Doe@example.com"));
        let bob = Account::new(&w, 80, "bob").await;
        let mut bob_api = bob.user.api;
        assert!(bob_api.user("jane.doe@example.com", &mut Pins::default()).await.is_ok());
        assert!(matches!(
            bob_api.user("jane@example.com", &mut Pins::default()).await,
            Err(Error::Status { status: 404, .. })
        ));
    });
}

async fn values(u: &mut User, id: &Id<ProjectKind>, env: &Id<Env>) -> Result<Vec<Option<String>>, Error> {
    let ws = u.api.open(id, &u.identity, &mut u.pins).await?;
    let latest = u.api.secrets(&ws.project, env, &ws.keys, &mut u.pins).await?;
    let record = &latest[0].record;
    let list = u.api.history(&ws, env, &record.body.secret_id, record).await?;
    assert!(list.iter().all(|v| v.readable || v.value.is_none()));
    Ok(list.into_iter().map(|v| v.value.map(|t| t.to_string())).collect())
}

#[test]
fn history_shows_every_version_and_detects_a_gap() {
    run(async {
        let w = world();
        let (pa, pb) = (Person::new(1), Person::new(2));
        let (mut a, mut b) = (w.user(&pa).await, w.user(&pb).await);
        let (id, env) = a.new_project().await;
        for value in [Some("one"), None, Some("two")] {
            a.set(&id, &env, &[("DB", value)]).await.unwrap();
        }
        let ws = a.api.open(&id, &a.identity, &mut a.pins).await.unwrap();
        a.api.rotate(&ws, &a.identity, Trigger::Manual(&env), &mut a.pins).await.unwrap();
        a.share(&id, &pb, Role::Reader).await.unwrap();
        let some = |t: &str| Some(t.to_owned());
        assert_eq!(values(&mut a, &id, &env).await.unwrap(), [some("one"), None, some("two"), some("two")]);
        assert_eq!(values(&mut b, &id, &env).await.unwrap(), [None, None, None, some("two")], "no old keys");
        let drop: [fn(&mut Vec<Value>); 4] =
            [|r| drop(r.remove(0)), |r| drop(r.remove(1)), |r| drop(r.pop()), |r| r.swap(0, 1)];
        for edit in drop {
            w.tamper(move |path, v| {
                if path.ends_with("/versions") {
                    edit(v["records"].as_array_mut().unwrap());
                }
            });
            assert!(matches!(values(&mut a, &id, &env).await, Err(Error::Integrity(_))));
        }
    });
}

#[test]
fn members_see_the_people_of_a_project() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let mut bob = Account::new(&w, 80, "bob").await;
        let (id, env) = jane.user.new_project().await;
        assert!(matches!(bob.user.api.people(&id).await, Err(Error::Status { status: 404, .. })));
        let u = &mut jane.user;
        let ws = u.api.open(&id, &u.identity, &mut u.pins).await.unwrap();
        let (found, keys) = u.api.user("BOB@example.com", &mut u.pins).await.unwrap();
        u.api.share(&ws, &u.identity, &found.user.user_id, &keys, Role::Writer).await.unwrap();
        let handles = |list: Vec<secrets_api::UserDto>| {
            let mut names: Vec<_> = list.into_iter().filter_map(|p| p.email).collect();
            names.sort();
            names
        };
        assert_eq!(handles(bob.user.api.people(&id).await.unwrap()), ["bob@example.com", "jane@example.com"]);
        let ws = u.api.open(&id, &u.identity, &mut u.pins).await.unwrap();
        let role = EntryBody::MemberRole { user_id: found.user.user_id, role: Role::Reader };
        u.api.change(&ws, &u.identity, role).await.unwrap();
        let ws = u.api.open(&id, &u.identity, &mut u.pins).await.unwrap();
        assert_eq!(ws.project.state.member(&found.user.user_id).unwrap().role, Role::Reader);
        let stage = u.api.create_env(&ws, &u.identity, "stage").await.unwrap();
        let ws = u.api.open(&id, &u.identity, &mut u.pins).await.unwrap();
        u.api.set(&ws, &u.identity, &stage, &[], &[("A", Some(TypedValue::string("1")))]).await.unwrap();
        assert_eq!(u.api.log(&ws.project).await.unwrap().len() as u64, ws.project.state.head().seq);
        u.api.rotate(&ws, &u.identity, Trigger::RemoveMember(&found.user.user_id, &[]), &mut u.pins).await.unwrap();
        assert_eq!(u.pairs(&id, &stage).await.unwrap(), vec![pair("A", "1")]);
        assert_eq!(
            handles(u.api.people(&id).await.unwrap()),
            ["bob@example.com", "jane@example.com"],
            "the log still names bob"
        );
        assert!(matches!(bob.user.api.people(&id).await, Err(Error::Status { status: 404, .. })));
        assert_eq!(u.pairs(&id, &env).await.unwrap(), vec![]);
    });
}

#[test]
fn a_denied_device_gets_nothing() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let (mut api, pending) = w.device("user").await;
        jane.user.api.deny_device(&pending.authorization.user_code).await.unwrap();
        assert!(matches!(api.poll_login(&pending).await, Err(Error::OAuth(c)) if c == "access_denied"));
    });
}

fn open_world() -> World {
    let w =
        world_on(secrets_store_tests::fixtures::open_app(secrets_server_app::SignupSettings::default()), false, 10_000);
    *w.wire.ip.borrow_mut() = Some("192.0.2.1");
    w
}

fn mails(w: &World) -> Vec<(String, secrets_server_app::Mail)> {
    secrets_store_tests::fixtures::queued(w.app.store())
}

/// The code of the code mail that is not in `before`. Outbox rows sort by time only to the millisecond.
fn new_code(w: &World, before: &[(String, secrets_server_app::Mail)]) -> String {
    mails(w)
        .into_iter()
        .filter(|m| !before.contains(m))
        .find_map(|(_, m)| match m {
            secrets_server_app::Mail::SignupCode { code, .. } | secrets_server_app::Mail::Code { code, .. } => {
                Some(code)
            }
            _ => None,
        })
        .unwrap()
}

#[test]
fn open_signup_proves_the_address_then_creates_a_passkey() {
    use secrets_client::signup::{signup_code as start, signup_info, signup_invite};
    run(async {
        let w = open_world();
        assert!(signup_info(&w.wire, ISSUER).await.unwrap().open);
        let started = start(&w.wire, ISSUER, AUTH, " Jane@Example.com ").await.unwrap();
        assert_eq!(started.minutes, 10);
        assert_eq!(mails(&w).last().unwrap().0, "Jane@example.com");
        let code = new_code(&w, &[]);
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let refused = signup_invite(&w.wire, ISSUER, AUTH, &started.state, wrong).await;
        assert_eq!(refused, Err(Error::Status { status: 400, code: "wrong_code".into(), message: None }));
        let used_up = signup_invite(&w.wire, ISSUER, AUTH, &started.state, &code).await;
        assert!(matches!(used_up, Err(Error::Status { status: 400, .. })), "{used_up:?}");

        let before = mails(&w);
        let started = start(&w.wire, ISSUER, AUTH, "Jane@example.com").await.unwrap();
        let invite = signup_invite(&w.wire, ISSUER, AUTH, &started.state, &new_code(&w, &before)).await.unwrap();
        assert_eq!(invite.minutes, 30);
        let keys = Soft::new(5);
        let mut api =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[70; 32]));
        let (me, _) = api.signup(&keys, &invite.invite, "Jane Doe").await.unwrap();
        let shown = api.me().await.unwrap();
        assert_eq!(shown.user.email.as_deref(), Some("Jane@example.com"));
        assert!(!shown.admin && shown.created > 0);
        api.create_project(&me, "shop", "production").await.unwrap();

        w.clock.advance(60);
        let before = mails(&w);
        let again = start(&w.wire, ISSUER, AUTH, "JANE@example.com").await.unwrap();
        assert_eq!(again.minutes, started.minutes, "the same answer for an address with an account");
        let new: Vec<_> = mails(&w).into_iter().filter(|m| !before.contains(m)).collect();
        let [(to, mail)] = new.as_slice() else { panic!("one new mail: {new:?}") };
        assert_eq!(
            (to.as_str(), mail),
            ("JANE@example.com", &secrets_server_app::Mail::AccountExists { address: "JANE@example.com".into() })
        );
        let refused = signup_invite(&w.wire, ISSUER, AUTH, &again.state, &code).await;
        assert_eq!(refused, Err(Error::Status { status: 400, code: "wrong_code".into(), message: None }));

        let invited = token(&w.app.host_invite("bob@example.com", false).await.unwrap());
        let mut bob =
            Api::new(w.wire.clone(), w.clocked(), w.random.clone(), ISSUER.into(), &SigningKey::from_seed(&[71; 32]));
        bob.signup(&Soft::new(9), &invited, "Bob").await.unwrap();
        assert_eq!(bob.me().await.unwrap().user.email.as_deref(), Some("bob@example.com"), "invites work in open mode");
    });
}

#[test]
fn signup_is_closed_by_default_and_limited_per_client_address() {
    use secrets_client::signup::{signup_code as start, signup_info};
    run(async {
        let w = world();
        *w.wire.ip.borrow_mut() = Some("192.0.2.1");
        assert!(!signup_info(&w.wire, ISSUER).await.unwrap().open);
        let closed = start(&w.wire, ISSUER, AUTH, "jane@example.com").await;
        assert!(matches!(&closed, Err(Error::Status { code, .. }) if code == "signup_closed"), "{closed:?}");

        let w = open_world();
        *w.wire.ip.borrow_mut() = Some("192.0.2.7");
        for n in 0..5 {
            start(&w.wire, ISSUER, AUTH, &format!("p{n}@example.com")).await.unwrap();
        }
        let over = start(&w.wire, ISSUER, AUTH, "p9@example.com").await;
        assert_eq!(over, Err(Error::Status { status: 429, code: "rate_limited".into(), message: None }));
        *w.wire.ip.borrow_mut() = Some("192.0.2.8");
        start(&w.wire, ISSUER, AUTH, "p9@example.com").await.unwrap();
        *w.wire.ip.borrow_mut() = None;
        let unknown = start(&w.wire, ISSUER, AUTH, "p8@example.com").await;
        assert_eq!(
            unknown,
            Err(Error::Status { status: 400, code: "client_ip_missing".into(), message: None }),
            "the proxy sets no IP"
        );
        let url = format!("{ISSUER}/v1/auth/login/start");
        let headers = vec![("content-type", "application/json".to_owned())];
        let login = w.wire.send(Request { method: "POST", url, headers, body: b"{}".to_vec() }).await.unwrap();
        let body: Value = serde_json::from_slice(&login.body).unwrap();
        assert_eq!((login.status, body), (400, json!({ "error": "client_ip_missing" })), "every public route");
        *w.wire.ip.borrow_mut() = Some("192.0.2.8");
        let invalid = start(&w.wire, ISSUER, AUTH, "not an address").await;
        assert!(matches!(&invalid, Err(Error::Status { status: 400, .. })), "{invalid:?}");
    });
}

#[test]
fn open_signup_follows_the_domain_lists() {
    use secrets_client::signup::signup_code as start;
    run(async {
        let blocked = secrets_server_app::SignupSettings {
            blocked_domains: vec!["example.org".into()],
            ..secrets_server_app::SignupSettings::default()
        };
        let w = world_on(secrets_store_tests::fixtures::open_app(blocked), false, 10_000);
        let refused = start(&w.wire, ISSUER, AUTH, "jane@Example.ORG").await;
        assert_eq!(refused, Err(Error::Status { status: 403, code: "domain_refused".into(), message: None }));
        start(&w.wire, ISSUER, AUTH, "jane@example.com").await.unwrap();
    });
}

#[test]
fn the_account_features_are_routes_of_the_account_api() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let api = &mut jane.user.api;
        for path in ["/v1/me/email/start", "/v1/me/email", "/v1/signup/code/start", "/v1/signup/code", "/v1/me/delete"]
        {
            let gone = api.submit(Call::post(path), &json!({})).await;
            assert!(matches!(gone, Err(Error::Status { status: 404 | 405, .. })), "{path}: {gone:?}");
        }
        let silent = world_on(
            secrets_store_tests::fixtures::mem_app_with(secrets_server_app::Limits::default(), None),
            false,
            10_000,
        );
        let mut bob = Account::new(&silent, 80, "bob").await;
        let off = bob.user.api.email_start("bob.new@example.com").await;
        assert!(matches!(off, Err(Error::Status { status: 404, .. })), "no address change without mail: {off:?}");
    });
}

#[test]
fn a_person_deletes_their_account_after_the_projects_have_another_owner() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let bob = Account::new(&w, 80, "bob").await;
        let new = jane.user.new_project().await;
        jane.user.share(&new.0, &bob.person(), Role::Writer).await.unwrap();
        let plan = jane.user.api.delete_plan().await.unwrap();
        assert_eq!(plan.sole_owner.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["shop"]);
        assert_eq!(plan.projects, vec![new.0]);
        let u = &mut jane.user;
        let refused = u.api.delete_account(&u.identity, "jane@example.com", &mut u.pins).await;
        assert_eq!(refused, Err(Error::Status { status: 409, code: "sole_owner".into(), message: None }));

        let (project, _) = u.open(&new.0).await.unwrap();
        let body = EntryBody::MemberRole { user_id: bob.person().id, role: Role::Owner };
        let change = plan::change(&u.api.clock(), Owner::of(&u.identity).unwrap(), &project, body).unwrap();
        u.api.append(&project, &change).await.unwrap();
        let wrong = u.api.delete_account(&u.identity, "bob@example.com", &mut u.pins).await;
        assert_eq!(wrong, Err(Error::Status { status: 400, code: "unconfirmed".into(), message: None }));
        w.clock.advance(901);
        let stale = u.api.delete_account(&u.identity, "jane@example.com", &mut u.pins).await;
        assert_eq!(stale, Err(Error::StepUp));
        u.api.step_up(&jane.keys, "delete account").await.unwrap();
        u.api.delete_account(&u.identity, "Jane@Example.com", &mut u.pins).await.unwrap();
        assert!(u.api.me().await.is_err(), "the session ended with the account");

        let mut bob = bob.user;
        let (project, _) = bob.open(&new.0).await.unwrap();
        assert!(project.state.member(&jane.person().id).is_none());
        assert!(project.state.envs().iter().all(|e| e.status == EnvStatus::RotationRequired));
        bob.rotate(&new.0, Trigger::Manual(&new.1)).await.unwrap();
        let again = Account::new(&w, 90, "jane").await;
        assert_ne!(again.person().id, jane.person().id, "the address is free for a new account");
    });
}

#[test]
fn an_export_has_the_account_and_no_keys_or_values() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let new = jane.user.new_project().await;
        jane.user.set(&new.0, &new.1, &[("DB_PASSWORD", Some("hunter2-value"))]).await.unwrap();
        let u = &mut jane.user;
        let export = u.api.account_export(&u.identity, &mut u.pins).await.unwrap();
        assert_eq!(export.profile.email.as_deref(), Some("jane@example.com"));
        assert_eq!(export.profile.display_name, "Jane Doe");
        assert!(export.profile.created > 0);
        assert_eq!(export.passkeys.len(), 1);
        assert_eq!(export.projects.len(), 1);
        assert_eq!((export.projects[0].name.as_str(), export.projects[0].role), ("shop", "owner"));
        assert!(export.events.iter().any(|e| e.action == "signup"));
        let json = serde_json::to_string(&export).unwrap();
        for absent in ["DB_PASSWORD", "hunter2-value", "public_key", "sealed", "envelope", "fingerprint", "enc_key"] {
            assert!(!json.contains(absent), "{absent} in {json}");
        }
        assert!(json.contains("secretschad-account-export/2") && json.contains("no secret names or values"));
    });
}

#[test]
fn an_owner_deletes_a_project_and_the_members_lose_it() {
    run(async {
        let w = world();
        let mut jane = Account::new(&w, 70, "jane").await;
        let bob = Account::new(&w, 80, "bob").await;
        let new = jane.user.new_project().await;
        jane.user.share(&new.0, &bob.person(), Role::Writer).await.unwrap();
        let mut bob = bob.user;
        let refused = bob.api.delete_project(&new.0, "shop").await;
        assert_eq!(refused, Err(Error::Status { status: 403, code: "forbidden".into(), message: None }), "a writer");
        let u = &mut jane.user;
        let wrong = u.api.delete_project(&new.0, "shoe").await;
        assert_eq!(wrong, Err(Error::Status { status: 400, code: "unconfirmed".into(), message: None }));
        w.clock.advance(901);
        assert_eq!(u.api.delete_project(&new.0, "shop").await, Err(Error::StepUp));
        u.api.step_up(&jane.keys, "delete project").await.unwrap();
        u.api.delete_project(&new.0, "shop").await.unwrap();
        assert_eq!(bob.api.project_ids().await.unwrap(), vec![]);
        assert!(matches!(bob.open(&new.0).await, Err(Error::Status { status: 404, .. })));
        let u = &mut jane.user;
        assert_eq!(u.api.delete_plan().await.unwrap().projects, vec![]);
        u.api.delete_account(&u.identity, "jane@example.com", &mut u.pins).await.unwrap();
    });
}
