#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use secrets_api::{CreateProjectRequest, WrapDto};
use secrets_core::keys::KeyPair;
use secrets_core::keys::SigningKey;
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::record::{Record, Writer};
use secrets_core::testing::SeqRng;
use secrets_server_app::{App, CreateProjects, KeyStore as _, Limits, Principal, ProjectStore as _, Wrap};
use secrets_server_http::router;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, ISSUER, MASTER, MemPorts, NOW, PROJECT, Person, RecordSpec, chain, device_keys, limited_app,
    new_project, nth_project, record, secret, seed_session, seed_user, wrap,
};
use serde_json::{Value, json};

struct Client {
    token: String,
    key: SigningKey,
}

struct World {
    router: Router,
    app: Arc<App<MemPorts>>,
    owner: Person,
    as_owner: Client,
    as_outsider: Client,
    seed: AtomicU8,
}

fn dpop(seed: u8, key: &SigningKey, method: &str, path: &str, token: Option<&str>, nonce: Option<&str>) -> String {
    struct Dice(SeqRng);
    impl auth_chad_core::Draws for Dice {
        fn fill(&mut self, _: &'static str, out: &mut [u8]) {
            rand_core::Rng::fill_bytes(&mut self.0, out);
        }
    }
    let key = auth_chad_keys::SigningKey::ed25519(&key.seed());
    let target = auth_chad_dpop::Target { method, path, token };
    let now = auth_chad_core::UnixTime(NOW);
    auth_chad_dpop::prove(&key, now, &mut Dice(SeqRng(seed)), ISSUER, target, nonce).unwrap()
}

async fn world() -> World {
    world_with(Limits::default()).await
}

async fn world_with(limits: Limits) -> World {
    let m = limited_app(limits);
    let owner = Person::new(1);
    let outsider = Person::new(2);
    let as_owner = Client { token: "sat_owner".into(), key: SigningKey::from_seed(&[50; 32]) };
    let as_outsider = Client { token: "sat_outsider".into(), key: SigningKey::from_seed(&[51; 32]) };
    for (client, who, seed) in [(&as_owner, &owner, 50), (&as_outsider, &outsider, 51)] {
        seed_user(&m.store, who, &who.id.to_string(), false).await;
        seed_session(&m.store, who, &client.token, &[seed; 32]).await;
    }
    let app = Arc::new(m.app);
    let router = router(Arc::clone(&app), &MASTER).unwrap();
    World { router, app, owner, as_owner, as_outsider, seed: AtomicU8::new(0) }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl World {
    fn proof(&self, client: &Client, method: &Method, path: &str, nonce: Option<&str>) -> String {
        let seed = self.seed.fetch_add(17, Ordering::Relaxed);
        dpop(seed, &client.key, method.as_str(), path, Some(&client.token), nonce)
    }

    async fn send(&self, req: Request<Body>) -> Reply {
        let res = tower::ServiceExt::oneshot(self.router.clone(), req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
        Reply { status, headers, body }
    }

    async fn call(
        &self,
        client: &Client,
        method: Method,
        path: &str,
        body: Option<Value>,
        if_match: Option<u64>,
    ) -> Reply {
        let nonce = self.app.nonce();
        let path_only = path.split('?').next().unwrap();
        let mut req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("authorization", format!("DPoP {}", client.token))
            .header("dpop", self.proof(client, &method, path_only, Some(&nonce)));
        if let Some(seq) = if_match {
            req = req.header("if-match", format!("\"log:{seq}\""));
        }
        let req = match body {
            Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        self.send(req.unwrap()).await
    }

    async fn create(&self) -> Reply {
        let (entries, wraps) = new_project(&self.owner, &PROJECT);
        let body = CreateProjectRequest { entries, wraps: wraps.iter().map(dto).collect() };
        self.call(&self.as_owner, Method::POST, "/v1/projects", Some(serde_json::to_value(body).unwrap()), None).await
    }

    fn rec(&self, n: u8, version: u64, prev: Option<&Record>, name: &str) -> Record {
        let spec = RecordSpec {
            project: &PROJECT,
            env: &ENV,
            secret: secret(n),
            version,
            epoch: 1,
            log_seq: 3,
            prev,
            name,
            value: Some("v"),
        };
        record(&self.owner.keys, Writer::User(self.owner.id), &spec)
    }
}

fn dto(w: &Wrap) -> WrapDto {
    WrapDto { env_id: w.env, epoch: w.epoch, recipient: w.recipient.as_writer(), sealed: w.sealed.clone() }
}

fn base() -> String {
    format!("/v1/projects/{PROJECT}")
}

fn secrets_path() -> String {
    format!("{}/envs/{ENV}/secrets", base())
}

#[tokio::test]
async fn public_endpoints_and_headers() {
    let w = world().await;
    let r = w.send(Request::get("/.well-known/secrets-server").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["issuer"], ISSUER);
    assert_eq!(r.body["token_endpoint"], format!("{ISSUER}/oauth/token"));
    assert_eq!(r.body["verification_uri"], "https://secrets.example.com/device");
    assert_eq!(r.body["protocol_versions"], json!(["1"]));
    assert_eq!(r.body["auth_path"], "/v1/auth");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["dpop-nonce"].to_str().unwrap(), w.app.nonce());
    let r = w.send(Request::get("/healthz").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = w.send(Request::get("/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.body, json!({ "error": "not_found" }), "one shape for every refusal");
    assert_eq!(r.headers["content-type"], "application/json");
}

#[tokio::test]
async fn authentication_failures_are_401_with_challenges() {
    let w = world().await;
    let r = w.send(Request::get(base() + "/log").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"].to_str().unwrap().starts_with("DPoP "));
    let path = base() + "/log";
    let no_nonce = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("dpop", w.proof(&w.as_owner, &Method::GET, &path, None))
        .body(Body::empty())
        .unwrap();
    let r = w.send(no_nonce).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error"], "use_dpop_nonce");
    assert!(r.headers["www-authenticate"].to_str().unwrap().contains("use_dpop_nonce"));
    assert!(r.headers.contains_key("dpop-nonce"));
    let nonce = w.app.nonce();
    let proof = w.proof(&w.as_owner, &Method::GET, &path, Some(&nonce));
    let twice = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("dpop", &proof)
        .header("dpop", &proof)
        .body(Body::empty())
        .unwrap();
    assert_eq!(w.send(twice).await.body["error"], "invalid_request");
    let wrong_key = Client { token: "sat_owner".into(), key: SigningKey::from_seed(&[52; 32]) };
    let r = w.call(&wrong_key, Method::GET, &path, None, None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("unauthenticated")));
}

#[tokio::test]
async fn project_lifecycle_over_http() {
    let w = world().await;
    let r = w.create().await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.body["seq"], 3);
    assert_eq!(w.create().await.status, StatusCode::CONFLICT);

    let r = w.call(&w.as_owner, Method::GET, &(base() + "/log?after_seq=1"), None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let entries: Vec<SignedEntry> = serde_json::from_value(r.body["entries"].clone()).unwrap();
    assert_eq!(entries.iter().map(|e| e.entry.seq).collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(w.call(&w.as_outsider, Method::GET, &(base() + "/log"), None, None).await.status, StatusCode::NOT_FOUND);

    let r = w.call(&w.as_owner, Method::GET, &(base() + "/keys"), None, None).await;
    assert_eq!(r.body["keys"].as_array().unwrap().len(), 1);
    let r = w.call(&w.as_owner, Method::GET, &format!("{}/wraps?env={ENV}", base()), None, None).await;
    assert_eq!(r.body["wraps"][0]["recipient"]["kind"], "user");

    let head = entries.last().unwrap().head().unwrap();
    let rename =
        chain(&w.owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "renamed".into() }]);
    let body = json!({ "entries": rename });
    let path = base() + "/log";
    assert_eq!(
        w.call(&w.as_owner, Method::POST, &path, Some(body.clone()), None).await.status,
        StatusCode::PRECONDITION_REQUIRED
    );
    let r = w.call(&w.as_owner, Method::POST, &path, Some(body.clone()), Some(2)).await;
    assert_eq!((r.status, r.body["head"].as_u64()), (StatusCode::PRECONDITION_FAILED, Some(3)));
    let r = w.call(&w.as_owner, Method::POST, &path, Some(body), Some(3)).await;
    assert_eq!((r.status, r.body["seq"].as_u64()), (StatusCode::OK, Some(4)));
}

#[tokio::test]
async fn secrets_over_http() {
    let w = world().await;
    w.create().await;
    let v1 = w.rec(1, 1, None, "API_KEY");
    let put = |records: Vec<Record>| json!({ "records": records });
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(put(vec![v1.clone()])), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(put(vec![v1.clone()])), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::CONFLICT, Some("version_conflict")));
    let dup = w.rec(2, 1, None, "API_KEY");
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(put(vec![dup])), None).await;
    assert_eq!(r.body["error"], "name_exists");
    assert_eq!(r.body["secret_id"], json!(secret(1)));
    let v2 = w.rec(1, 2, Some(&v1), "API_KEY");
    w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(put(vec![v2.clone()])), None).await;

    let r = w.call(&w.as_owner, Method::GET, &secrets_path(), None, None).await;
    let list: Vec<Record> = serde_json::from_value(r.body["records"].clone()).unwrap();
    assert_eq!(list, vec![v2.clone()]);
    let r = w.call(&w.as_owner, Method::GET, &(secrets_path() + "?values=0"), None, None).await;
    assert_eq!(r.body["records"][0]["ciphertext"], "");
    let hmac = secrets_core::encoding::b64_encode(&v2.body.name_hmac);
    let r = w.call(&w.as_owner, Method::GET, &format!("{}?name_hmac={hmac}", secrets_path()), None, None).await;
    assert_eq!(r.body["records"][0]["version"], 2);
    let one = format!("{}/{}", secrets_path(), secret(1));
    assert_eq!(w.call(&w.as_owner, Method::GET, &one, None, None).await.body["version"], 2);
    assert_eq!(
        w.call(&w.as_owner, Method::GET, &(one.clone() + "/versions"), None, None).await.body["records"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(w.call(&w.as_owner, Method::GET, &(one.clone() + "/records/1"), None, None).await.body["version"], 1);
    assert_eq!(w.call(&w.as_owner, Method::GET, &(one + "/records/9"), None, None).await.status, StatusCode::NOT_FOUND);
    let missing = format!("{}/{}", secrets_path(), secret(7));
    assert_eq!(w.call(&w.as_owner, Method::GET, &missing, None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.call(&w.as_outsider, Method::GET, &secrets_path(), None, None).await.status, StatusCode::NOT_FOUND);
    let bad_id = format!("/v1/projects/prj_bad/envs/{ENV}/secrets");
    assert_eq!(w.call(&w.as_owner, Method::GET, &bad_id, None, None).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn malformed_and_oversized_bodies() {
    let w = world().await;
    w.create().await;
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(json!({ "records": "nope" })), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")));
    let huge = json!({ "records": [], "pad": "x".repeat(secrets_server_http::BULK_BODY) });
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(huge), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::PAYLOAD_TOO_LARGE, Some("payload_too_large")));
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(json!({ "records": [] })), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let leaves =
        json!({ "confirm": "x", "app": { "projects": [] }, "pad": "x".repeat(secrets_server_http::SMALL_BODY) });
    let r = w.call(&w.as_owner, Method::POST, "/v1/auth/me/delete", Some(leaves.clone()), None).await;
    assert_eq!(r.body["error"], "unconfirmed", "the leaves of a deletion get the bulk limit");
    let r = w.call(&w.as_owner, Method::POST, "/v1/auth/me/identifier/start", Some(leaves), None).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "the other routes of the account API keep the small one");
}

async fn form(w: &World, path: &str, key: &SigningKey, body: &str, nonce: Option<&str>) -> Reply {
    let seed = w.seed.fetch_add(17, Ordering::Relaxed);
    let proof = dpop(seed, key, "POST", path, None, nonce);
    let req = Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", proof)
        .body(Body::from(body.to_owned()))
        .unwrap();
    w.send(req).await
}

/// The device polls just before the next approval commits.
async fn poll_first(w: &World, device_code: &str) {
    use auth_chad_core::{Reader as _, row::Field as _, rows::DeviceRequest};
    let key = auth_chad_core::token_hash(device_code).store();
    let found = w.app.store().get::<DeviceRequest>(&[key]).await.unwrap().unwrap();
    let polled = DeviceRequest { last_poll: Some(auth_chad_core::UnixTime(NOW + 1)), ..found.row.clone() };
    w.app.store().race(found.replace(polled));
}

fn device_data(keys: &KeyPair) -> String {
    let enc = secrets_core::encoding::b64_encode(&keys.public().enc.0);
    format!(r#"{{"enc_key":"{enc}","client_info":"test"}}"#)
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", v.replace('%', "%25").replace('"', "%22").replace(' ', "%20")))
        .collect::<Vec<_>>()
        .join("&")
}

#[tokio::test]
async fn device_login_over_http() {
    let w = world().await;
    let device = KeyPair::generate(&mut SeqRng(160)).unwrap();
    let public = device.public();
    let data = device_data(&device);
    let enc = secrets_core::encoding::b64_encode(&public.enc.0);
    let body = form_body(&[("scope", "user"), ("device_name", "laptop"), ("data", &data), ("enc_key", &enc)]);
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("use_dpop_nonce")));
    let nonce = r.headers["dpop-nonce"].to_str().unwrap().to_owned();
    let bad = form_body(&[("scope", "user"), ("device_name", "laptop"), ("data", "{}")]);
    let r = form(&w, "/oauth/device_authorization", &device.sig, &bad, Some(&nonce)).await;
    assert_eq!(r.body["error"], "invalid_scope", "the data has the encryption key");
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, Some(&nonce)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["verification_uri"], "https://secrets.example.com/device");
    let user_code = r.body["user_code"].as_str().unwrap().to_owned();
    let device_code = r.body["device_code"].as_str().unwrap().to_owned();
    assert_eq!(
        r.body["verification_uri_complete"],
        format!("https://secrets.example.com/device?user_code={user_code}")
    );

    let poll = format!("grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={device_code}");
    let r = form(&w, "/oauth/token", &device.sig, &poll, Some(&nonce)).await;
    assert_eq!(r.body["error"], "authorization_pending");
    let r = form(&w, "/oauth/token", &device.sig, "grant_type=password", Some(&nonce)).await;
    assert_eq!(r.body["error"], "unsupported_grant_type");

    let r = w.call(&w.as_owner, Method::GET, &format!("/v1/auth/device/{user_code}"), None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!((r.body["scope"].as_str(), r.body["data"].as_str()), (Some("user"), Some(data.as_str())));
    let key = auth_chad_keys::from_canonical(r.body["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(key.jwk().x.unwrap(), secrets_core::encoding::b64_encode(public.sig.as_bytes()));
    assert_eq!(r.body["enc_key"], enc, "authchad seals to the key of the data");
    let device_id = auth_chad_core::DeviceId::parse(r.body["device"].as_str().unwrap()).unwrap();
    let label = w.owner.id.encode();
    let to = auth_chad_e2ee::DeviceContext { namespace: "secrets/v1", user: label.as_str(), device: device_id };
    let mut draws = auth_chad_testing::SeqDraws::default();
    let secret = w.owner.keys.secret_bytes();
    let suite = auth_chad_e2ee::DeviceSuite::X25519;
    let envelope = auth_chad_e2ee::seal_to_device(&mut draws, suite, &public.enc.0, to, &secret).unwrap();
    let path = format!("/v1/auth/device/{user_code}/approve");
    let r = w
        .call(
            &w.as_owner,
            Method::POST,
            &path,
            Some(json!({ "app": { "kind": "machine", "entries": [], "wraps": [] }, "envelope": envelope })),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "a user device is no machine: {}", r.body);
    let bare = w.call(&w.as_owner, Method::POST, &path, Some(json!({ "app": { "kind": "user" } })), None).await;
    assert_eq!(bare.body["error"], "invalid_request", "a user device gets its envelope");
    let approve = json!({ "app": { "kind": "user" }, "envelope": envelope });
    poll_first(&w, &device_code).await;
    assert_eq!(
        w.call(&w.as_owner, Method::POST, &path, Some(approve.clone()), None).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.call(&w.as_owner, Method::POST, &path, Some(approve), None).await.status, StatusCode::NOT_FOUND);

    let r = form(&w, "/oauth/token", &device.sig, &poll, Some(&nonce)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["token_type"], "DPoP");
    assert_eq!(
        (&r.body["envelope"], &r.body["user"]),
        (&json!(envelope), &json!(auth_chad_core::UserId(*w.owner.id.as_bytes())))
    );
    let key = auth_chad_e2ee::DeviceKey::from_bytes(suite, *device.enc.as_bytes());
    let opened = auth_chad_e2ee::open_on_device(&key, to, &envelope).unwrap();
    assert_eq!(*opened, *secret, "the device opens it");
    let as_device = Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: device.sig };
    let r = w.call(&as_device, Method::GET, "/v1/me/keys", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!((r.body.get("envelope"), &r.body["user_id"]), (None, &json!(w.owner.id)));
    w.create().await;
    let r = w.call(&as_device, Method::GET, "/v1/projects", None, None).await;
    assert_eq!(r.body["projects"], json!([PROJECT]));
    assert_eq!(w.call(&w.as_outsider, Method::GET, "/v1/projects", None, None).await.body["projects"], json!([]));

    let r = w.call(&w.as_owner, Method::GET, "/v1/auth/devices?kind=user", None, None).await;
    let id = r.body[0]["id"].as_str().unwrap().to_owned();
    let gone = format!("/v1/auth/devices/{id}");
    let name = |n: &str| Some(json!({ "name": n }));
    let r = w.call(&w.as_outsider, Method::PATCH, &gone, name("mine now"), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "another account's device");
    let r = w.call(&w.as_owner, Method::PATCH, &gone, name("bad\nname"), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")));
    assert_eq!(
        w.call(&w.as_owner, Method::PATCH, &gone, name("work laptop"), None).await.status,
        StatusCode::NO_CONTENT
    );
    let r = w.call(&w.as_owner, Method::GET, "/v1/auth/devices?kind=user", None, None).await;
    assert_eq!(r.body[0]["name"], "work laptop");
    let r = w.call(&as_device, Method::GET, "/v1/me/keys", None, None).await;
    assert_eq!(r.body["device_name"], "work laptop", "the device sees its new name");
    assert_eq!(w.call(&w.as_outsider, Method::DELETE, &gone, None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.call(&w.as_owner, Method::DELETE, &gone, None, None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.call(&as_device, Method::GET, "/v1/me/keys", None, None).await.status, StatusCode::UNAUTHORIZED);
    let r = w.call(&w.as_owner, Method::GET, &(base() + "/pending"), None, None).await;
    assert_eq!(r.body["rotation_required"][0]["env_id"], json!(ENV), "the device held the identity key");
}

#[tokio::test]
async fn only_owners_see_and_approve_a_machine_of_their_project() {
    let w = world().await;
    w.create().await;
    let device = KeyPair::generate(&mut SeqRng(161)).unwrap();
    let scope = format!("env:{PROJECT}/{ENV}:read");
    let body = form_body(&[("scope", &scope), ("device_name", "ci"), ("data", &device_data(&device))]);
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, Some(&w.app.nonce())).await;
    let code = r.body["user_code"].as_str().unwrap().to_owned();
    let page = format!("/v1/auth/device/{code}");
    assert_eq!(w.call(&w.as_outsider, Method::GET, &page, None, None).await.status, StatusCode::FORBIDDEN);
    let deny = format!("{page}/deny");
    assert_eq!(w.call(&w.as_outsider, Method::POST, &deny, None, None).await.status, StatusCode::FORBIDDEN);
    let r = w.call(&w.as_owner, Method::GET, &page, None, None).await;
    assert_eq!((r.status, r.body["name"].as_str()), (StatusCode::OK, Some("ci")));
    assert_eq!(w.call(&w.as_owner, Method::POST, &deny, None, None).await.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_machine_approval_gets_the_codes_of_the_project_routes() {
    let w = world().await;
    w.create().await;
    let device = KeyPair::generate(&mut SeqRng(162)).unwrap();
    let scope = format!("env:{PROJECT}/{ENV}:read");
    let body = form_body(&[("scope", &scope), ("device_name", "ci"), ("data", &device_data(&device))]);
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, Some(&w.app.nonce())).await;
    let code = r.body["user_code"].as_str().unwrap().to_owned();
    let device_code = r.body["device_code"].as_str().unwrap().to_owned();
    let page = w.call(&w.as_owner, Method::GET, &format!("/v1/auth/device/{code}"), None, None).await;
    let id = auth_chad_core::DeviceId::parse(page.body["device"].as_str().unwrap()).unwrap();
    let id = secrets_core::id::Id::from_bytes(id.0);
    let log = w.app.store().log_entries(&PROJECT).await.unwrap();
    let stale = log.get(log.len() - 2).unwrap().head().unwrap();
    let head = log.last().unwrap().head().unwrap();
    let grant = EntryBody::DeviceGrant {
        device_id: id,
        device_fpr: device.public().fingerprint(),
        env_id: ENV,
        access: secrets_core::log::Access::Read,
    };
    let wraps = [dto(&wrap(&PROJECT, &ENV, 1, Principal::Device(id), &device.public()))];
    let path = format!("/v1/auth/device/{code}/approve");
    let approve = |at| json!({ "app": { "kind": "machine", "entries": chain(&w.owner, &PROJECT, Some(at), vec![grant.clone()]), "wraps": wraps } });
    let r = w.call(&w.as_owner, Method::POST, &path, Some(approve(stale)), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("integrity_error")), "{}", r.body);
    poll_first(&w, &device_code).await;
    let r = w.call(&w.as_owner, Method::POST, &path, Some(approve(head)), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);

    let rename = format!("/v1/projects/{PROJECT}/devices/{id}");
    let name = |n: &str| Some(json!({ "name": n }));
    let r = w.call(&w.as_outsider, Method::PATCH, &rename, name("deploy"), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "not a member of the project");
    let r = w.call(&w.as_owner, Method::PATCH, &rename, name(""), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")));
    let unknown = format!("/v1/projects/{PROJECT}/devices/{DEVICE}");
    assert_eq!(w.call(&w.as_owner, Method::PATCH, &unknown, name("x"), None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.call(&w.as_owner, Method::PATCH, &rename, name("deploy"), None).await.status, StatusCode::NO_CONTENT);
    let r = w.call(&w.as_owner, Method::GET, &format!("/v1/projects/{PROJECT}/devices"), None, None).await;
    assert_eq!(r.body["devices"][0]["device_name"], "deploy");
    let own = format!("/v1/auth/devices/{}", auth_chad_core::DeviceId(*id.as_bytes()));
    let r = w.call(&w.as_owner, Method::PATCH, &own, name("other"), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "a machine gets its name from its project's owners");
}

#[tokio::test]
async fn refusals_of_the_limits() {
    let w = world_with(Limits { create_projects: CreateProjects::Admins, ..Limits::default() }).await;
    let r = w.create().await;
    assert_eq!((r.status, &r.body), (StatusCode::FORBIDDEN, &json!({ "error": "projects_admins_only" })));
    let r = w.call(&w.as_owner, Method::GET, "/v1/me", None, None).await;
    let none = json!({ "create_projects": false, "projects_per_account": 0, "envs_per_project": 0,
        "members_per_project": 0, "machines_per_project": 0 });
    assert_eq!((r.body["admin"].as_bool(), &r.body["limits"]), (Some(false), &none));

    let w = world_with(Limits { projects_per_account: 1, machines_per_project: 1, ..Limits::default() }).await;
    let r = w.call(&w.as_owner, Method::GET, "/v1/me", None, None).await;
    assert_eq!(
        (r.body["limits"]["create_projects"].as_bool(), r.body["limits"]["projects_per_account"].as_u64()),
        (Some(true), Some(1))
    );
    assert_eq!(w.create().await.status, StatusCode::CREATED);
    let (_, entries, wraps) = nth_project(&w.owner, 1);
    let body = CreateProjectRequest { entries, wraps: wraps.iter().map(dto).collect() };
    let r = w.call(&w.as_owner, Method::POST, "/v1/projects", Some(serde_json::to_value(body).unwrap()), None).await;
    let full = json!({ "error": "limit_reached", "limit": "projects_per_account", "max": 1 });
    assert_eq!((r.status, &r.body), (StatusCode::FORBIDDEN, &full));

    let ci = device_keys().public();
    w.app.store().put_keys(&ci).await.unwrap();
    let head = w.app.store().log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let grant = EntryBody::DeviceGrant {
        device_id: DEVICE,
        device_fpr: ci.fingerprint(),
        env_id: ENV,
        access: secrets_core::log::Access::Read,
    };
    let first = chain(&w.owner, &PROJECT, Some(head), vec![grant]);
    let ci_wrap = wrap(&PROJECT, &ENV, 1, Principal::Device(DEVICE), &ci);
    w.app.append_log(&w.owner.principal(), &PROJECT, head.seq, &first, &[ci_wrap], &[]).await.unwrap();
    let device = KeyPair::generate(&mut SeqRng(163)).unwrap();
    let scope = format!("env:{PROJECT}/{ENV}:read");
    let body = form_body(&[("scope", &scope), ("device_name", "ci"), ("data", &device_data(&device))]);
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, Some(&w.app.nonce())).await;
    let code = r.body["user_code"].as_str().unwrap().to_owned();
    let page = w.call(&w.as_owner, Method::GET, &format!("/v1/auth/device/{code}"), None, None).await;
    let id = auth_chad_core::DeviceId::parse(page.body["device"].as_str().unwrap()).unwrap();
    let id = secrets_core::id::Id::from_bytes(id.0);
    let head = first.last().unwrap().head().unwrap();
    let grant = EntryBody::DeviceGrant {
        device_id: id,
        device_fpr: device.public().fingerprint(),
        env_id: ENV,
        access: secrets_core::log::Access::Read,
    };
    let wraps = [dto(&wrap(&PROJECT, &ENV, 1, Principal::Device(id), &device.public()))];
    let approve = json!({ "app": { "kind": "machine", "entries": chain(&w.owner, &PROJECT, Some(head), vec![grant]), "wraps": wraps } });
    let r = w.call(&w.as_owner, Method::POST, &format!("/v1/auth/device/{code}/approve"), Some(approve), None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("limit_reached")), "{}", r.body);
}

async fn json_post(w: &World, path: &str, body: &Value, key: Option<&SigningKey>, token: Option<&str>) -> Reply {
    let mut req = Request::post(path).header("content-type", "application/json");
    if let Some(key) = key {
        let nonce = w.app.nonce();
        let seed = w.seed.fetch_add(17, Ordering::Relaxed);
        req = req.header("dpop", dpop(seed, key, "POST", path, token, Some(&nonce)));
    }
    if let Some(token) = token {
        req = req.header("authorization", format!("DPoP {token}"));
    }
    w.send(req.body(Body::from(body.to_string())).unwrap()).await
}

fn envelope(n: u8) -> Value {
    let b64 = secrets_core::encoding::b64_encode;
    json!({ "salt": b64(&[n; 32]), "nonce": b64(&[n; 24]), "ciphertext": b64(&[n; 64]), "tag": b64(&[n; 16]) })
}

async fn signup(w: &World, invite: &str, seed: u8, browser: &SigningKey) -> (Reply, Person) {
    let b64 = secrets_core::encoding::b64_encode;
    let start = json!({ "invite": invite, "display_name": "Jane Doe" });
    let r = json_post(w, "/v1/auth/signup/start", &start, None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["rp_id"], "secrets.example.com");
    let challenge = secrets_core::encoding::b64_decode(r.body["challenge"].as_str().unwrap()).unwrap();
    let authenticator = soft(seed);
    let created = authenticator.create(&challenge);
    let identity = Person::new(seed);
    let verifier = recovery_verifier(&[seed; 32]);
    let finish = json!({
        "ceremony": r.body["ceremony"],
        "credential": {
            "id": b64(&authenticator.credential_id),
            "client_data_json": b64(&created.client_data_json),
            "attestation_object": b64(&created.attestation_object),
        },
        "e2ee": { "envelope": envelope(1), "recovery_envelope": envelope(2), "recovery_verifier": verifier },
        "app": { "identity": { "sig_pub": b64(identity.public().sig.as_bytes()), "enc_pub": b64(&identity.public().enc.0) } },
    });
    (json_post(w, "/v1/auth/signup/finish", &finish, Some(browser), None).await, identity)
}

/// The token of an invite link.
fn token(made: &secrets_server_app::NewInvite) -> String {
    made.link.rsplit('=').next().unwrap().to_owned()
}

fn soft(seed: u8) -> auth_chad_testing::SoftAuthenticator {
    auth_chad_testing::SoftAuthenticator::new(seed, "secrets.example.com", "https://secrets.example.com").unwrap()
}

fn recovery_verifier(key: &[u8; 32]) -> String {
    let signer = auth_chad_recovery::recovery_signer("secrets/v1", key).unwrap();
    signer.public().jwk().x.unwrap()
}

#[tokio::test]
async fn passkey_accounts_over_http() {
    let w = world().await;
    let invite = token(&w.app.host_invite("jane@example.com", true).await.unwrap());
    let r = w.send(Request::get(format!("/v1/auth/invites/{invite}")).body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let browser = SigningKey::from_seed(&[70; 32]);
    let start = json!({ "invite": invite, "identifier": "bob@example.com", "display_name": "Jane Doe" });
    let r = json_post(&w, "/v1/auth/signup/start", &start, None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "the invite names another address");
    let start = json!({ "invite": invite, "identifier": "Jane Doe", "display_name": "Jane Doe" });
    assert_eq!(json_post(&w, "/v1/auth/signup/start", &start, None, None).await.status, StatusCode::FORBIDDEN);
    let old = auth_chad_core::rows::Invite {
        hash: auth_chad_core::token_hash("old-invite"),
        tenant: auth_chad_core::Tenant::ROOT,
        creator: None,
        identifier: None,
        data: String::new(),
        created: auth_chad_core::UnixTime(0),
        expires: auth_chad_core::UnixTime(u64::MAX),
    };
    w.app.store().commit(secrets_server_app::Batch::auth(vec![auth_chad_core::Write::insert(old)])).await.unwrap();
    let start = json!({ "invite": "old-invite", "display_name": "Jane Doe" });
    let r = json_post(&w, "/v1/auth/signup/start", &start, None, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "an invite from before addresses stops before the passkey");
    let (r, identity) = signup(&w, &invite, 5, &browser).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let session =
        Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: SigningKey::from_seed(&[70; 32]) };
    let r = w.call(&session, Method::GET, "/v1/me", None, None).await;
    assert_eq!(
        (r.status, r.body["display_name"].as_str(), r.body["email"].as_str()),
        (StatusCode::OK, Some("Jane Doe"), Some("jane@example.com"))
    );
    assert_eq!((&r.body["admin"], &r.body["mail"]), (&json!(true), &json!(true)), "the host's invite");
    let r = w.call(&session, Method::GET, "/v1/users/JANE%40example.com", None, None).await;
    assert_eq!(r.body["fingerprint"], identity.public().fingerprint().display().as_str());
    let r = w.call(&session, Method::GET, "/v1/auth/recovery", None, None).await;
    assert_eq!(r.body["has_key"], true);
    let r = w.call(&w.as_owner, Method::GET, "/v1/auth/recovery", None, None).await;
    assert_eq!(r.body["has_key"], false, "an account from before has no recovery key");

    let r = w.call(&session, Method::POST, "/v1/auth/invites", Some(json!({ "data": "admin" })), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "only the host makes admins");
    let r = w.call(&session, Method::POST, "/v1/auth/invites", Some(json!({})), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "invites come from /v1/invites");
    let ask = || Some(json!({ "email": "Bob@Example.com" }));
    let r = w.call(&w.as_owner, Method::POST, "/v1/invites", ask(), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "only admins invite");
    let r = w.call(&session, Method::POST, "/v1/invites", Some(json!({ "email": "bob" })), None).await;
    assert_eq!((r.status, &r.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));
    let r = w.call(&session, Method::POST, "/v1/invites", ask(), None).await;
    assert_eq!(
        (r.status, &r.body["email"], &r.body["mailed"]),
        (StatusCode::OK, &json!("Bob@example.com"), &json!(true))
    );
    let token = r.body["link"].as_str().unwrap().rsplit('=').next().unwrap().to_owned();
    let r = w.call(&session, Method::GET, "/v1/auth/invites", None, None).await;
    assert_eq!((r.status, &r.body[0]["identifier"]), (StatusCode::OK, &json!("bob@example.com")));
    assert!(!secrets_server_app::makes_admin(r.body[0]["data"].as_str().unwrap()));
    assert!(!r.body.to_string().contains(&token), "the list does not show the link");
    let path = format!("/v1/auth/invites/{}", r.body[0]["id"].as_str().unwrap());
    assert_eq!(w.call(&w.as_owner, Method::DELETE, &path, None, None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(w.call(&session, Method::DELETE, &path, None, None).await.status, StatusCode::NO_CONTENT);
    let open = || Request::get(format!("/v1/auth/invites/{token}")).body(Body::empty()).unwrap();
    assert_eq!(w.send(open()).await.status, StatusCode::NOT_FOUND);

    let user = w.app.find_account("jane@example.com").await.unwrap();
    let r = json_post(&w, "/v1/auth/login/start", &json!({}), None, None).await;
    let challenge = secrets_core::encoding::b64_decode(r.body["challenge"].as_str().unwrap()).unwrap();
    let got = soft(5).get(&challenge, 1);
    let b64 = secrets_core::encoding::b64_encode;
    let login = json!({
        "ceremony": r.body["ceremony"],
        "credential": {
            "id": b64(&soft(5).credential_id),
            "user_handle": b64(&user.0),
            "client_data_json": b64(&got.client_data_json),
            "authenticator_data": b64(&got.authenticator_data),
            "signature": b64(&got.signature),
        },
    });
    let r = json_post(&w, "/v1/auth/login/finish", &login, Some(&browser), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["envelope"], envelope(1), "the passkey's envelope");
    let token = r.body["access_token"].as_str().unwrap().to_owned();
    let r = json_post(&w, "/v1/auth/session", &json!({}), Some(&browser), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let renewed =
        Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: SigningKey::from_seed(&[70; 32]) };
    let r = w.call(&renewed, Method::GET, "/v1/auth/sessions", None, None).await;
    assert_eq!(r.body.as_array().unwrap().len(), 2);
    assert_eq!(w.call(&renewed, Method::DELETE, "/v1/auth/session", None, None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.call(&renewed, Method::GET, "/v1/me", None, None).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn recovery_with_the_recovery_key() {
    let w = world().await;
    let invite = token(&w.app.host_invite("jane@example.com", false).await.unwrap());
    let browser = SigningKey::from_seed(&[71; 32]);
    let (r, _) = signup(&w, &invite, 6, &browser).await;
    assert_eq!(r.status, StatusCode::OK);
    let start = |name: &str| json!({ "identifier": name, "display_name": "Jane" });
    let r = json_post(&w, "/v1/auth/recovery/key/start", &start("Jane@example.com"), None, None).await;
    assert_eq!((r.status, &r.body["envelope"]), (StatusCode::OK, &envelope(2)), "the recovery envelope");
    let nobody = json_post(&w, "/v1/auth/recovery/key/start", &start("nobody@example.com"), None, None).await;
    let again = json_post(&w, "/v1/auth/recovery/key/start", &start("nobody@example.com"), None, None).await;
    assert_eq!(nobody.status, StatusCode::OK);
    assert_eq!(nobody.body["envelope"], again.body["envelope"], "a decoy, the same each time");
    assert_ne!(nobody.body["envelope"], envelope(2));

    let challenge = secrets_core::encoding::b64_decode(r.body["challenge"].as_str().unwrap()).unwrap();
    let user = auth_chad_core::UserId::parse(r.body["user_id"].as_str().unwrap()).unwrap();
    let challenge: [u8; 32] = challenge.try_into().unwrap();
    let message = auth_chad_recovery::recovery_message("secrets/v1", &challenge, user);
    let b64 = secrets_core::encoding::b64_encode;
    let finish = |key: &[u8; 32], seed: u8| {
        let signer = auth_chad_recovery::recovery_signer("secrets/v1", key).unwrap();
        let created = soft(seed).create(&challenge);
        json!({
            "ceremony": r.body["ceremony"],
            "credential": {
                "id": b64(&soft(seed).credential_id),
                "client_data_json": b64(&created.client_data_json),
                "attestation_object": b64(&created.attestation_object),
            },
            "signature": b64(&signer.sign(&message).expect("sign")),
            "envelope": envelope(3),
        })
    };
    let wrong = json_post(&w, "/v1/auth/recovery/key/finish", &finish(&[9; 32], 40), Some(&browser), None).await;
    assert_ne!(wrong.status, StatusCode::OK, "the recovery key proves it");
    let ok = json_post(&w, "/v1/auth/recovery/key/finish", &finish(&[6; 32], 41), Some(&browser), None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let session = Client { token: ok.body["access_token"].as_str().unwrap().to_owned(), key: browser };
    let r = w.call(&session, Method::GET, "/v1/auth/recovery", None, None).await;
    assert!(r.body["hold_until"].as_u64().is_some(), "the account is on hold");
    let r = w.call(&session, Method::POST, "/v1/me/identity/start", None, None).await;
    assert_eq!(r.body["error"], "on_hold", "no new identity key during the hold");
    let r = json_post(&w, "/v1/auth/recovery/email", &json!({ "address": "jane@example.com" }), None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "email cannot restore the key");
}

#[derive(Clone, Default)]
struct Lines(Arc<std::sync::Mutex<Vec<String>>>);

impl secrets_server_http::LogSink for Lines {
    fn write_line(&self, line: &str) {
        self.0.lock().unwrap().push(line.to_owned());
    }
}

#[tokio::test]
async fn cors_request_log_and_rate_limits() {
    use secrets_server_http::{HttpOptions, LogField, LogFormat, RateLimits, RequestLogConfig, router_with};
    let w = world().await;
    let lines = Lines::default();
    let options = HttpOptions {
        request_log: Some(RequestLogConfig {
            format: LogFormat::Logfmt,
            fields: vec![LogField::Method, LogField::Route, LogField::Status, LogField::Actor, LogField::ClientIp],
        }),
        client_ip_header: Some(axum::http::HeaderName::from_static("x-real-ip")),
        rate_limits: RateLimits { auth_per_minute: 2, writes_per_minute: 1 },
        hide_ips: false,
        web_bundle: None,
    };
    let accounts = secrets_server_http::accounts(&w.app, &MASTER, &options).unwrap();
    let routes = router_with(Arc::clone(&w.app), &accounts, options, lines.clone());
    let send = |req: Request<Body>| tower::ServiceExt::oneshot(routes.clone(), req);

    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/projects")
        .header("origin", "https://secrets.example.com")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "dpop, authorization")
        .body(Body::empty())
        .unwrap();
    let res = send(preflight).await.unwrap();
    assert_eq!(res.headers()["access-control-allow-origin"], "https://secrets.example.com");
    assert!(res.headers().get("access-control-allow-credentials").is_none());
    let evil = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/projects")
        .header("origin", "https://evil.example.com")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    assert!(send(evil).await.unwrap().headers().get("access-control-allow-origin").is_none());
    let simple = Request::get("/healthz").header("origin", "https://secrets.example.com").body(Body::empty()).unwrap();
    let res = send(simple).await.unwrap();
    let exposed = res.headers()["access-control-expose-headers"].to_str().unwrap().to_ascii_lowercase();
    assert!(exposed.contains("dpop-nonce"));
    assert_eq!(res.headers()["x-request-id"].len(), 22);

    let path = format!("/v1/projects/{PROJECT}/log");
    let nonce = w.app.nonce();
    let req = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("x-real-ip", "203.0.113.9")
        .header("dpop", w.proof(&w.as_owner, &Method::GET, &path, Some(&nonce)))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(req).await.unwrap().status(), StatusCode::NOT_FOUND);
    let logged = lines.0.lock().unwrap().clone();
    let last = logged.last().unwrap();
    assert_eq!(
        last,
        &format!("method=GET route=/v1/projects/{{p}}/log status=404 actor={} client_ip=203.0.113.9", w.owner.id)
    );
    assert!(!last.contains(&PROJECT.to_string()));

    let login = |ip: &str| Request::post("/v1/auth/login/start").header("x-real-ip", ip).body(Body::empty()).unwrap();
    assert_eq!(send(login("203.0.113.10")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(send(login("203.0.113.10")).await.unwrap().status(), StatusCode::OK);
    let limited = send(login("203.0.113.10")).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS, "the account API counts in the store");
    assert_eq!(limited.headers()["cache-control"], "no-store");
    assert_eq!(limited.headers()["x-request-id"].len(), 22);
    let last = lines.0.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last, "method=POST route=/v1/auth/login/start status=429 actor=- client_ip=203.0.113.10");
    assert_eq!(send(login("203.0.113.11")).await.unwrap().status(), StatusCode::OK);
    let account = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/auth/login/start")
        .header("origin", "https://secrets.example.com")
        .body(Body::empty())
        .unwrap();
    let res = send(account).await.unwrap();
    assert_eq!(res.headers()["access-control-allow-origin"], "https://secrets.example.com", "the web app's origin");

    let write = |ip: &str| {
        let path = "/v1/projects";
        let nonce = w.app.nonce();
        Request::post(path)
            .header("authorization", "DPoP sat_owner")
            .header("x-real-ip", ip.to_owned())
            .header("content-type", "application/json")
            .header("dpop", w.proof(&w.as_owner, &Method::POST, path, Some(&nonce)))
            .body(Body::from("{}"))
            .unwrap()
    };
    assert_eq!(send(write("203.0.113.12")).await.unwrap().status(), StatusCode::BAD_REQUEST);
    let limited = send(write("203.0.113.12")).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS, "writes of this application, in this process");
    assert_eq!(limited.headers()["retry-after"], "60");
}

#[tokio::test]
async fn serves_a_web_bundle_outside_the_api() {
    use secrets_server_http::{HttpOptions, NoLog, WebBundle, router_with};
    let w = world().await;
    let files: Vec<(String, Vec<u8>)> = [
        ("index.html", "<!doctype html>"),
        ("signup/index.html", "<!doctype html>"),
        ("app.wasm", "\0asm"),
        ("config.json", "{}"),
        ("_headers", "/*\n  Content-Security-Policy: default-src 'none'\n  Cache-Control: public, no-cache\n"),
        (".well-known/secrets-server", "{\"issuer\":\"https://evil.example.com\"}"),
    ]
    .into_iter()
    .map(|(p, b)| (p.into(), b.into()))
    .collect();
    let web = Arc::new(WebBundle::new(files, "/v1/auth").unwrap());
    let options = HttpOptions { web_bundle: Some(web), ..HttpOptions::default() };
    let accounts = secrets_server_http::accounts(&w.app, &MASTER, &options).unwrap();
    let routes = router_with(Arc::clone(&w.app), &accounts, options, NoLog);
    let send = |method: Method, path: &str, tag: Option<&str>| {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(tag) = tag {
            req = req.header("if-none-match", tag);
        }
        tower::ServiceExt::oneshot(routes.clone(), req.body(Body::empty()).unwrap())
    };

    let res = send(Method::GET, "/", None).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(res.headers()["content-security-policy"], "default-src 'none'");
    assert_eq!(res.headers()["cache-control"], "public, no-cache");
    assert!(res.headers().get("dpop-nonce").is_none());
    let tag = res.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes(), "<!doctype html>");

    let res = send(Method::GET, "/", Some(&tag)).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert!(res.into_body().collect().await.unwrap().to_bytes().is_empty());
    let res = send(Method::HEAD, "/app.wasm", None).await.unwrap();
    assert_eq!((res.status(), &res.headers()["content-type"]), (StatusCode::OK, &"application/wasm".parse().unwrap()));
    assert_eq!(res.headers()["content-length"], "4");
    assert!(res.into_body().collect().await.unwrap().to_bytes().is_empty());
    assert_eq!(send(Method::GET, "/signup", None).await.unwrap().status(), StatusCode::OK);

    let res = send(Method::GET, "/.well-known/secrets-server", None).await.unwrap();
    assert_eq!(res.headers()["cache-control"], "no-store");
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("\"issuer\":\"https://secrets-api.example.com\""));
    assert_eq!(send(Method::GET, "/healthz", None).await.unwrap().status(), StatusCode::OK);
    for (method, path) in [
        (Method::POST, "/"),
        (Method::PUT, "/index.html"),
        (Method::DELETE, "/config.json"),
        (Method::GET, "/_headers"),
        (Method::GET, "/../index.html"),
        (Method::GET, "/%2e%2e/index.html"),
        (Method::GET, "/signup/../config.json"),
        (Method::GET, "/missing.html"),
        (Method::GET, "/signup/index.html/"),
    ] {
        let res = send(method.clone(), path, None).await.unwrap();
        assert!(res.status().is_client_error(), "{method} {path}");
        assert_eq!(res.headers()["content-type"], "application/json", "{method} {path}");
    }
}
