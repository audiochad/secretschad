#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use secrets_api::{CreateProjectRequest, WrapDto};
use secrets_core::jose::{DpopRequest, dpop_proof, jwk_thumbprint};
use secrets_core::keys::SigningKey;
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::record::{Record, Writer};
use secrets_core::testing::SeqRng;
use secrets_server_app::{AccessToken, App, Auth, KeyStore, MemoryReplayGuard, TokenStore, Wrap, token_hash};
use secrets_server_http::{Ports, Services, Site, router};
use secrets_store_tests::MemStore;
use secrets_store_tests::fixtures::{ENV, PROJECT, Person, RecordSpec, chain, new_project, record, secret};
use serde_json::{Value, json};

const NOW: u64 = 1_795_464_840;
const ISSUER: &str = "https://secrets-api.example.com";

struct TestPorts;

impl Ports for TestPorts {
    type Store = Arc<MemStore>;
    type Replay = MemoryReplayGuard;
    type Clock = FixedClock;
}

struct Client {
    token: &'static str,
    key: SigningKey,
}

struct World {
    router: Router,
    services: Arc<Services<TestPorts>>,
    owner: Person,
    as_owner: Client,
    as_outsider: Client,
    seed: AtomicU8,
}

async fn world() -> World {
    let store = Arc::new(MemStore::default());
    let owner = Person::new(1);
    let outsider = Person::new(2);
    store.put_keys(&owner.public()).await.unwrap();
    store.put_keys(&outsider.public()).await.unwrap();
    let as_owner = Client { token: "sat_owner", key: SigningKey::from_seed(&[50; 32]) };
    let as_outsider = Client { token: "sat_outsider", key: SigningKey::from_seed(&[51; 32]) };
    for (client, who) in [(&as_owner, &owner), (&as_outsider, &outsider)] {
        let token = AccessToken {
            principal: who.principal(),
            jkt: jwk_thumbprint(&client.key.verifying_key()),
            expires: UnixTime(NOW + 900),
        };
        store.put_access_token(&token_hash(client.token), &token).await.unwrap();
    }
    let clock = FixedClock(UnixTime(NOW));
    let services = Arc::new(Services::<TestPorts> {
        app: App::new(Arc::clone(&store)),
        auth: Auth::new(Arc::clone(&store), MemoryReplayGuard::default(), clock, [3; 32], ISSUER),
        site: Site { issuer: ISSUER.into(), web_app: "https://secrets.example.com".into(), server_version: "0.0.0" },
    });
    World { router: router(Arc::clone(&services)), services, owner, as_owner, as_outsider, seed: AtomicU8::new(0) }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl World {
    fn proof(&self, client: &Client, method: &Method, path: &str, nonce: Option<&str>) -> String {
        let htu = format!("{ISSUER}{path}");
        let req = DpopRequest { htm: method.as_str(), htu: &htu, access_token: Some(client.token), nonce };
        let seed = self.seed.fetch_add(17, Ordering::Relaxed);
        dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(NOW)), &client.key, req).unwrap()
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
        let nonce = self.services.auth.nonce();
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
    WrapDto { env_id: w.env, epoch: w.epoch, recipient: w.recipient.as_writer(), sealed: w.sealed }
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
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["dpop-nonce"].to_str().unwrap(), w.services.auth.nonce());
    let r = w.send(Request::get("/healthz").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = w.send(Request::get("/nope").body(Body::empty()).unwrap()).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    assert_eq!(r.headers["content-type"], "application/problem+json");
    assert_eq!(r.body["type"], format!("{ISSUER}/problems/not_found"));
}

#[tokio::test]
async fn authentication_failures_are_401_with_challenges() {
    let w = world().await;
    let r = w.send(Request::get(base() + "/log").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers["www-authenticate"], r#"DPoP algs="EdDSA""#);
    let path = base() + "/log";
    let no_nonce = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("dpop", w.proof(&w.as_owner, &Method::GET, &path, None))
        .body(Body::empty())
        .unwrap();
    let r = w.send(no_nonce).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["code"], "use_dpop_nonce");
    assert!(r.headers["www-authenticate"].to_str().unwrap().contains("use_dpop_nonce"));
    assert!(r.headers.contains_key("dpop-nonce"));
    let nonce = w.services.auth.nonce();
    let proof = w.proof(&w.as_owner, &Method::GET, &path, Some(&nonce));
    let twice = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("dpop", &proof)
        .header("dpop", &proof)
        .body(Body::empty())
        .unwrap();
    assert_eq!(w.send(twice).await.body["code"], "invalid_dpop_proof");
    let wrong_key = Client { token: "sat_owner", key: SigningKey::from_seed(&[52; 32]) };
    assert_eq!(w.call(&wrong_key, Method::GET, &path, None, None).await.body["code"], "invalid_token");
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
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::CONFLICT, Some("version_conflict")));
    let dup = w.rec(2, 1, None, "API_KEY");
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(put(vec![dup])), None).await;
    assert_eq!(r.body["code"], "name_exists");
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
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")));
    let huge = json!({ "records": [], "pad": "x".repeat(secrets_server_http::BULK_BODY) });
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(huge), None).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::PAYLOAD_TOO_LARGE, Some("payload_too_large")));
    let r = w.call(&w.as_owner, Method::PUT, &secrets_path(), Some(json!({ "records": [] })), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
}
