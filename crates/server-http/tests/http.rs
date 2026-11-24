#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use secrets_api::{CreateProjectRequest, WrapDto};
use secrets_core::envelope::seal_identity_to_device;
use secrets_core::jose::{DpopRequest, dpop_proof, jwk_thumbprint};
use secrets_core::keys::KeyPair;
use secrets_core::keys::SigningKey;
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::record::{Record, Writer};
use secrets_core::testing::SeqRng;
use secrets_server_app::{AccessToken, App, KeyStore, TokenStore, Wrap, token_hash};
use secrets_server_http::router;
use secrets_store_tests::fixtures::{
    ENV, ISSUER, MemPorts, NOW, PROJECT, Person, RecordSpec, chain, mem_app, new_project, record, secret,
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

async fn world() -> World {
    let m = mem_app();
    let owner = Person::new(1);
    let outsider = Person::new(2);
    m.store.put_keys(&owner.public()).await.unwrap();
    m.store.put_keys(&outsider.public()).await.unwrap();
    let as_owner = Client { token: "sat_owner".into(), key: SigningKey::from_seed(&[50; 32]) };
    let as_outsider = Client { token: "sat_outsider".into(), key: SigningKey::from_seed(&[51; 32]) };
    for (client, who) in [(&as_owner, &owner), (&as_outsider, &outsider)] {
        let token = AccessToken {
            principal: who.principal(),
            device: None,
            session: None,
            jkt: jwk_thumbprint(&client.key.verifying_key()),
            expires: UnixTime(NOW + 900),
        };
        m.store.put_access_token(&token_hash(&client.token), &token).await.unwrap();
    }
    let app = Arc::new(m.app);
    World { router: router(Arc::clone(&app)), app, owner, as_owner, as_outsider, seed: AtomicU8::new(0) }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl World {
    fn proof(&self, client: &Client, method: &Method, path: &str, nonce: Option<&str>) -> String {
        let htu = format!("{ISSUER}{path}");
        let req = DpopRequest { htm: method.as_str(), htu: &htu, access_token: Some(&client.token), nonce };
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
    assert_eq!(r.headers["dpop-nonce"].to_str().unwrap(), w.app.nonce());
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
    let nonce = w.app.nonce();
    let proof = w.proof(&w.as_owner, &Method::GET, &path, Some(&nonce));
    let twice = Request::get(&path)
        .header("authorization", "DPoP sat_owner")
        .header("dpop", &proof)
        .header("dpop", &proof)
        .body(Body::empty())
        .unwrap();
    assert_eq!(w.send(twice).await.body["code"], "invalid_dpop_proof");
    let wrong_key = Client { token: "sat_owner".into(), key: SigningKey::from_seed(&[52; 32]) };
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

async fn form(w: &World, path: &str, key: &SigningKey, body: &str, nonce: Option<&str>) -> Reply {
    let htu = format!("{ISSUER}{path}");
    let req = DpopRequest { htm: "POST", htu: &htu, access_token: None, nonce };
    let seed = w.seed.fetch_add(17, Ordering::Relaxed);
    let proof = dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(NOW)), key, req).unwrap();
    let req = Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", proof)
        .body(Body::from(body.to_owned()))
        .unwrap();
    w.send(req).await
}

#[tokio::test]
async fn device_login_over_http() {
    let w = world().await;
    let device = KeyPair::generate(&mut SeqRng(160));
    let public = device.public();
    let b64 = secrets_core::encoding::b64_encode;
    let body = format!(
        "client_id=secrets-cli&scope=user&device_name=laptop&device_sig_key={}&device_enc_key={}&dpop_jkt={}&client_info=test",
        b64(public.sig.as_bytes()),
        b64(&public.enc.0),
        b64(&jwk_thumbprint(&public.sig))
    );
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, None).await;
    assert_eq!((r.status, r.body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("use_dpop_nonce")));
    let nonce = r.headers["dpop-nonce"].to_str().unwrap().to_owned();
    let r = form(&w, "/oauth/device_authorization", &device.sig, &body, Some(&nonce)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["verification_uri"], "https://secrets.example.com/device");
    let user_code = r.body["user_code"].as_str().unwrap().to_owned();
    let device_code = r.body["device_code"].as_str().unwrap().to_owned();
    assert_eq!(
        r.body["verification_uri_complete"],
        format!("https://secrets.example.com/device?user_code={user_code}")
    );

    let poll = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=secrets-cli&device_code={device_code}"
    );
    let r = form(&w, "/oauth/token", &device.sig, &poll, Some(&nonce)).await;
    assert_eq!(r.body["error"], "authorization_pending");
    let r = form(&w, "/oauth/token", &device.sig, "grant_type=password", Some(&nonce)).await;
    assert_eq!(r.body["error"], "unsupported_grant_type");

    let r = w.call(&w.as_owner, Method::GET, &format!("/v1/device_requests/{user_code}"), None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["scope"]["kind"], "user");
    assert_eq!(r.body["fingerprint"], public.fingerprint().display().as_str());
    let device_id: secrets_core::id::Id<secrets_core::id::Device> =
        serde_json::from_value(r.body["device_id"].clone()).unwrap();
    let envelope =
        seal_identity_to_device(&mut SeqRng(1), &public.enc, &w.owner.id, &device_id, &w.owner.keys).unwrap();
    let approve = json!({ "kind": "user", "envelope": envelope });
    let path = format!("/v1/device_requests/{user_code}/approve");
    assert_eq!(
        w.call(&w.as_owner, Method::POST, &path, Some(approve.clone()), None).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.call(&w.as_owner, Method::POST, &path, Some(approve), None).await.status, StatusCode::NOT_FOUND);

    let r = form(&w, "/oauth/token", &device.sig, &poll, Some(&nonce)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["token_type"], "DPoP");
    assert_eq!(r.body["user_id"], json!(w.owner.id));
    let as_device = Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: device.sig };
    let r = w.call(&as_device, Method::GET, "/v1/me/keys", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["envelope"], json!(envelope));
    w.create().await;
    let r = w.call(&as_device, Method::GET, "/v1/projects", None, None).await;
    assert_eq!(r.body["projects"], json!([PROJECT]));
    assert_eq!(w.call(&w.as_outsider, Method::GET, "/v1/projects", None, None).await.body["projects"], json!([]));
}

async fn json_post(w: &World, path: &str, body: &Value, key: Option<&SigningKey>, token: Option<&str>) -> Reply {
    let mut req = Request::post(path).header("content-type", "application/json");
    if let Some(key) = key {
        let htu = format!("{ISSUER}{path}");
        let nonce = w.app.nonce();
        let dpop = DpopRequest { htm: "POST", htu: &htu, access_token: token, nonce: Some(&nonce) };
        let seed = w.seed.fetch_add(17, Ordering::Relaxed);
        req = req.header("dpop", dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(NOW)), key, dpop).unwrap());
    }
    if let Some(token) = token {
        req = req.header("authorization", format!("DPoP {token}"));
    }
    w.send(req.body(Body::from(body.to_string())).unwrap()).await
}

#[tokio::test]
async fn passkey_accounts_over_http() {
    let w = world().await;
    let invite = w.app.host_invite(true).await.unwrap();
    let r = w.send(Request::get(format!("/v1/invites/{invite}")).body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = json_post(
        &w,
        "/v1/signup/start",
        &json!({ "invite": invite, "handle": "jane", "display_name": "Jane Doe" }),
        None,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["pub_key_cred_params"], json!([-7, -8]));
    assert_eq!(r.body["rp_id"], "secrets.example.com");
    let challenge = secrets_core::encoding::b64_decode(r.body["challenge"].as_str().unwrap()).unwrap();
    let authenticator =
        secrets_webauthn::testing::SoftAuthenticator::new(5, "secrets.example.com", "https://secrets.example.com")
            .unwrap();
    let created = authenticator.create(&challenge);
    let b64 = secrets_core::encoding::b64_encode;
    let env =
        json!({ "salt": b64(&[1; 32]), "nonce": b64(&[2; 24]), "ciphertext": b64(&[3; 64]), "tag": b64(&[4; 16]) });
    let identity = Person::new(3).public();
    let finish = json!({
        "ceremony": r.body["ceremony"],
        "credential": {
            "id": b64(&authenticator.credential_id),
            "client_data_json": b64(&created.client_data_json),
            "attestation_object": b64(&created.attestation_object),
            "envelope": env,
        },
        "identity": { "sig_pub": b64(identity.sig.as_bytes()), "enc_pub": b64(&identity.enc.0) },
        "recovery_envelope": env,
    });
    let browser = SigningKey::from_seed(&[70; 32]);
    assert_eq!(json_post(&w, "/v1/signup/finish", &finish, None, None).await.status, StatusCode::UNAUTHORIZED);
    let r = json_post(&w, "/v1/signup/finish", &finish, Some(&browser), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["user"]["handle"], "jane");
    let session =
        Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: SigningKey::from_seed(&[70; 32]) };
    let r = w.call(&session, Method::GET, "/v1/me", None, None).await;
    assert_eq!((r.status, r.body["display_name"].as_str()), (StatusCode::OK, Some("Jane Doe")));
    assert_eq!(r.body["admin"], true);
    let r = w.call(&session, Method::POST, "/v1/invites", None, None).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let token = r.body["token"].as_str().unwrap().to_owned();
    let r = w.call(&session, Method::GET, "/v1/invites", None, None).await;
    let path = format!("/v1/invites/{}", r.body["invites"][0]["id"].as_str().unwrap());
    assert_eq!((r.status, &r.body["invites"][0]["admin"]), (StatusCode::OK, &json!(false)));
    assert!(!r.body.to_string().contains(&token), "the list does not show the link");
    let open = || Request::get(format!("/v1/invites/{token}")).body(Body::empty()).unwrap();
    assert_eq!(w.send(open()).await.status, StatusCode::NO_CONTENT);
    let anonymous = Request::delete(&path).body(Body::empty()).unwrap();
    assert_eq!(w.send(anonymous).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(w.call(&session, Method::DELETE, &path, None, None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.call(&session, Method::DELETE, &path, None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.call(&session, Method::DELETE, "/v1/invites/x", None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.send(open()).await.status, StatusCode::NOT_FOUND);
    let r = w.call(&session, Method::GET, "/v1/users/jane", None, None).await;
    assert_eq!(r.body["fingerprint"], identity.fingerprint().display().as_str());

    let user = w.app.user_by_handle("jane").await.unwrap().0;
    let user_handle = *user.id.as_bytes();
    let r = json_post(&w, "/v1/login/start", &json!({}), None, None).await;
    let challenge = secrets_core::encoding::b64_decode(r.body["challenge"].as_str().unwrap()).unwrap();
    let got = authenticator.get(&challenge, 1);
    let login = json!({
        "ceremony": r.body["ceremony"],
        "credential_id": b64(&authenticator.credential_id),
        "user_handle": b64(&user_handle),
        "client_data_json": b64(&got.client_data_json),
        "authenticator_data": b64(&got.authenticator_data),
        "signature": b64(&got.signature),
    });
    let r = json_post(&w, "/v1/login/finish", &login, Some(&browser), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.get("prf_salt").is_none());
    let token = r.body["access_token"].as_str().unwrap().to_owned();

    let r = json_post(&w, "/v1/session/renew", &json!({}), Some(&browser), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let renewed =
        Client { token: r.body["access_token"].as_str().unwrap().to_owned(), key: SigningKey::from_seed(&[70; 32]) };
    assert_eq!(w.call(&renewed, Method::POST, "/v1/logout", None, None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.call(&renewed, Method::GET, "/v1/me", None, None).await.status, StatusCode::UNAUTHORIZED);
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
        rate_limits: RateLimits { auth_per_minute: 2, writes_per_minute: 100 },
        hide_ips: false,
    };
    let routes = router_with(Arc::clone(&w.app), options, lines.clone());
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

    let login = || Request::post("/v1/login/start").header("x-real-ip", "203.0.113.10").body(Body::empty()).unwrap();
    assert_eq!(send(login()).await.unwrap().status(), StatusCode::OK);
    assert_eq!(send(login()).await.unwrap().status(), StatusCode::OK);
    let limited = send(login()).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers()["retry-after"], "60");
    assert_eq!(limited.headers()["cache-control"], "no-store");
    assert_eq!(limited.headers()["x-request-id"].len(), 22);
    let last = lines.0.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last, "method=POST route=/v1/login/start status=429 actor=- client_ip=203.0.113.10");
    let other_ip = Request::post("/v1/login/start").header("x-real-ip", "203.0.113.11").body(Body::empty()).unwrap();
    assert_eq!(send(other_ip).await.unwrap().status(), StatusCode::OK);
}
