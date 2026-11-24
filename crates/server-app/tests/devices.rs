#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use secrets_core::encoding::b64_encode;
use secrets_core::envelope::seal_identity_to_device;
use secrets_core::id::{Device, Id};
use secrets_core::jose::{DpopProof, bearer_assertion, jwk_thumbprint};
use secrets_core::keys::{KeyPair, SigningKey};
use secrets_core::log::{Access, EntryBody, Role};
use secrets_core::ports::UnixTime;
use secrets_core::testing::SeqRng;
use secrets_server_app::{
    AppError, AuthorizationRequest, Caller, DeviceAuthorization, Grant, KeyStore, OAuthError, Principal, ProjectStore,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{ENV, ISSUER, MemApp, NOW, PROJECT, Person, chain, mem_app, new_project, wrap};

fn proof_for(key: &SigningKey) -> DpopProof {
    let vk = key.verifying_key();
    DpopProof { key: vk, jkt: jwk_thumbprint(&vk), jti: "j".into(), iat: UnixTime(NOW) }
}

fn user(p: &Person) -> Caller {
    Caller { principal: p.principal(), device: None, session: None, ip: None }
}

struct Flow {
    m: MemApp,
    owner: Person,
    device: KeyPair,
}

fn flow() -> Flow {
    let f = Flow { m: mem_app(), owner: Person::new(1), device: KeyPair::generate(&mut SeqRng(150)) };
    block_on(f.m.store.put_keys(&f.owner.public())).unwrap();
    f
}

impl Flow {
    fn authorize(&self, scope: &str) -> Result<DeviceAuthorization, OAuthError> {
        let public = self.device.public();
        let sig = b64_encode(public.sig.as_bytes());
        let enc = b64_encode(&public.enc.0);
        let jkt = b64_encode(&jwk_thumbprint(&public.sig));
        let req = AuthorizationRequest {
            client_id: "secrets-cli",
            scope,
            device_name: "laptop",
            device_sig_key: &sig,
            device_enc_key: &enc,
            dpop_jkt: &jkt,
            client_info: "secrets-chad/0.1.0 linux-x86_64",
        };
        block_on(self.m.app.authorize_device(req, &proof_for(&self.device.sig)))
    }

    fn poll(&self, code: &str) -> Result<secrets_server_app::IssuedToken, OAuthError> {
        let grant = Grant::DeviceCode { device_code: code, client_id: "secrets-cli" };
        block_on(self.m.app.token(grant, &proof_for(&self.device.sig), Some([203, 0, 113, 7].into())))
    }

    fn device_id(&self, user_code: &str) -> Id<Device> {
        block_on(self.m.app.pending_device(&user(&self.owner), user_code)).unwrap().request.device_id
    }
}

#[test]
fn user_device_flow() {
    let f = flow();
    let auth = f.authorize("user").unwrap();
    assert_eq!((auth.expires_in, auth.interval, auth.user_code.len()), (600, 5, 9));
    assert!(auth.user_code.chars().all(|c| c == '-' || "BCDFGHJKLMNPQRSTVWXZ".contains(c)));
    assert_eq!(f.poll(&auth.device_code), Err(OAuthError::AuthorizationPending));
    assert_eq!(f.poll(&auth.device_code), Err(OAuthError::SlowDown));
    f.m.clock.advance(5);
    assert_eq!(f.poll(&auth.device_code), Err(OAuthError::AuthorizationPending));

    let pending = block_on(f.m.app.pending_device(&user(&f.owner), &auth.user_code.to_lowercase())).unwrap();
    assert_eq!(pending.keys, f.device.public());
    assert_eq!(pending.request.name, "laptop");
    let id = pending.request.device_id;
    let envelope =
        seal_identity_to_device(&mut SeqRng(1), &f.device.public().enc, &f.owner.id, &id, &f.owner.keys).unwrap();
    let device_caller = Caller { principal: Principal::Device(id), device: Some(id), session: None, ip: None };
    assert_eq!(
        block_on(f.m.app.approve_user_device(&device_caller, &auth.user_code, &envelope)),
        Err(AppError::Forbidden)
    );
    block_on(f.m.app.approve_user_device(&user(&f.owner), &auth.user_code, &envelope)).unwrap();
    assert_eq!(
        block_on(f.m.app.approve_user_device(&user(&f.owner), &auth.user_code, &envelope)),
        Err(AppError::NotFound)
    );

    let token = f.poll(&auth.device_code).unwrap();
    assert!(token.access_token.starts_with("sat_"));
    assert_eq!((token.scope, token.device_id, token.user_id, token.expires_in), ("user", id, Some(f.owner.id), 900));
    assert_eq!(f.poll(&auth.device_code), Err(OAuthError::InvalidGrant));
    let page = block_on(f.m.app.account_audit_page(&user(&f.owner), None)).unwrap();
    let rows: Vec<_> = page.iter().map(|(_, e)| (e.action.as_str(), e.device, e.target, e.ip)).collect();
    let ip = Some([203, 0, 113, 7].into());
    assert_eq!(rows, [("device_login", Some(id), None, ip), ("device_approve", None, Some(id), None)]);

    let caller = Caller { principal: f.owner.principal(), device: Some(id), session: None, ip: None };
    let me = block_on(f.m.app.me_keys(&caller)).unwrap();
    assert_eq!(me.envelope, Some(envelope));
    assert_eq!(block_on(f.m.app.me_keys(&user(&f.owner))), Err(AppError::NotFound));
}

#[test]
fn denied_expired_and_bad_requests() {
    let f = flow();
    let a = f.authorize("user").unwrap();
    let id = f.device_id(&a.user_code);
    block_on(f.m.app.deny_device(&user(&f.owner), &a.user_code)).unwrap();
    assert_eq!(block_on(f.m.app.deny_device(&user(&f.owner), &a.user_code)), Err(AppError::NotFound));
    let page = block_on(f.m.app.account_audit_page(&user(&f.owner), None)).unwrap();
    let rows: Vec<_> = page.iter().map(|(_, e)| (e.action.as_str(), e.target)).collect();
    assert_eq!(rows, [("device_deny", Some(id))]);
    assert_eq!(f.poll(&a.device_code), Err(OAuthError::AccessDenied));
    let b = f.authorize("user").unwrap();
    f.m.clock.advance(600);
    assert_eq!(f.poll(&b.device_code), Err(OAuthError::ExpiredToken));
    assert_eq!(block_on(f.m.app.pending_device(&user(&f.owner), &b.user_code)).err(), Some(AppError::NotFound));
    assert_eq!(f.poll("unknown"), Err(OAuthError::InvalidGrant));
    let other = SigningKey::from_seed(&[3; 32]);
    let c = f.authorize("user").unwrap();
    let grant = Grant::DeviceCode { device_code: &c.device_code, client_id: "secrets-cli" };
    assert_eq!(block_on(f.m.app.token(grant, &proof_for(&other), None)), Err(OAuthError::InvalidDpopProof));
    let grant = Grant::DeviceCode { device_code: &c.device_code, client_id: "other" };
    assert_eq!(block_on(f.m.app.token(grant, &proof_for(&f.device.sig), None)), Err(OAuthError::InvalidClient));
    assert_eq!(f.authorize("admin"), Err(OAuthError::InvalidScope));
    let public = f.device.public();
    let sig = b64_encode(public.sig.as_bytes());
    let enc = b64_encode(&public.enc.0);
    let jkt = b64_encode(&jwk_thumbprint(&public.sig));
    let base = AuthorizationRequest {
        client_id: "secrets-cli",
        scope: "user",
        device_name: "laptop",
        device_sig_key: &sig,
        device_enc_key: &enc,
        dpop_jkt: &jkt,
        client_info: "x",
    };
    let try_req =
        |r: AuthorizationRequest<'_>, key: &SigningKey| block_on(f.m.app.authorize_device(r, &proof_for(key)));
    assert_eq!(try_req(AuthorizationRequest { client_id: "x", ..base }, &f.device.sig), Err(OAuthError::InvalidClient));
    assert_eq!(
        try_req(AuthorizationRequest { device_name: "", ..base }, &f.device.sig),
        Err(OAuthError::InvalidRequest)
    );
    assert_eq!(
        try_req(AuthorizationRequest { device_name: "a\nb", ..base }, &f.device.sig),
        Err(OAuthError::InvalidRequest)
    );
    assert_eq!(
        try_req(AuthorizationRequest { device_sig_key: "AAAA", ..base }, &f.device.sig),
        Err(OAuthError::InvalidRequest)
    );
    assert_eq!(try_req(base, &other), Err(OAuthError::InvalidDpopProof));
    let wrong_jkt = b64_encode(&[0; 32]);
    assert_eq!(
        try_req(AuthorizationRequest { dpop_jkt: &wrong_jkt, ..base }, &f.device.sig),
        Err(OAuthError::InvalidDpopProof)
    );
}

#[test]
fn machine_device_flow_and_renewal() {
    let f = flow();
    let bob = Person::new(2);
    block_on(f.m.store.put_keys(&bob.public())).unwrap();
    let (entries, wraps) = new_project(&f.owner, &PROJECT);
    block_on(f.m.app.create_project(&f.owner.principal(), &entries, &wraps)).unwrap();
    let head = entries.last().unwrap().head().unwrap();
    let add_bob =
        EntryBody::MemberAdd { user_id: bob.id, identity_fpr: bob.public().fingerprint(), role: Role::Writer };
    let add = chain(&f.owner, &PROJECT, Some(head), vec![add_bob]);
    let bob_wrap = wrap(&PROJECT, &ENV, 1, bob.principal(), &bob.public());
    block_on(f.m.app.append_log(&f.owner.principal(), &PROJECT, 3, &add, &[bob_wrap], &[])).unwrap();

    let scope = format!("env:{PROJECT}/{ENV}:read-write");
    let a = f.authorize(&scope).unwrap();
    assert_eq!(block_on(f.m.app.pending_device(&user(&bob), &a.user_code)).err(), Some(AppError::Forbidden));
    assert_eq!(block_on(f.m.app.pending_device(&user(&Person::new(9)), &a.user_code)).err(), Some(AppError::NotFound));
    let id = f.device_id(&a.user_code);
    let fpr = f.device.public().fingerprint();
    let head = add.last().unwrap().head().unwrap();
    let wrong = chain(
        &f.owner,
        &PROJECT,
        Some(head),
        vec![EntryBody::DeviceGrant { device_id: id, device_fpr: fpr, env_id: ENV, access: Access::Read }],
    );
    let dev_wrap = wrap(&PROJECT, &ENV, 1, Principal::Device(id), &f.device.public());
    assert!(block_on(f.m.app.approve_machine_device(&user(&f.owner), &a.user_code, &wrong, &[dev_wrap])).is_err());
    let grant = chain(
        &f.owner,
        &PROJECT,
        Some(head),
        vec![EntryBody::DeviceGrant { device_id: id, device_fpr: fpr, env_id: ENV, access: Access::ReadWrite }],
    );
    assert_eq!(
        block_on(f.m.app.approve_machine_device(&user(&f.owner), &a.user_code, &grant, &[])),
        Err(AppError::Wraps)
    );
    assert_eq!(
        block_on(f.m.app.approve_user_device(
            &user(&f.owner),
            &a.user_code,
            &secrets_core::wrap::Sealed { enc: [0; 32], ciphertext: [0; 64], tag: [0; 16] }
        )),
        Err(AppError::Forbidden)
    );
    let h = block_on(f.m.app.approve_machine_device(&user(&f.owner), &a.user_code, &grant, &[dev_wrap])).unwrap();
    assert_eq!(h.seq, 5);

    let token = f.poll(&a.device_code).unwrap();
    assert_eq!((token.scope, token.user_id), ("machine", None));
    let caller = Caller { principal: Principal::Device(id), device: Some(id), session: None, ip: None };
    assert_eq!(block_on(f.m.app.projects(&caller)).unwrap(), vec![PROJECT]);
    assert_eq!(block_on(f.m.app.log(&caller.principal, &PROJECT, 0)).unwrap().len(), 5);
    assert_eq!(block_on(f.m.app.me_keys(&caller)).unwrap().envelope, None);
    assert_eq!(block_on(f.m.app.projects(&user(&bob))).unwrap(), vec![PROJECT]);
    assert_eq!(block_on(f.m.store.log_entries(&PROJECT)).unwrap().len(), 5);

    let token_url = format!("{ISSUER}/oauth/token");
    let assertion = bearer_assertion(&mut SeqRng(9), f.m.app.clock(), &f.device.sig, &id, &token_url).unwrap();
    let renewed =
        block_on(f.m.app.token(Grant::JwtBearer { assertion: &assertion }, &proof_for(&f.device.sig), None)).unwrap();
    assert_eq!(renewed.device_id, id);
    assert_ne!(renewed.access_token, token.access_token);
    assert_eq!(
        block_on(f.m.app.token(Grant::JwtBearer { assertion: &assertion }, &proof_for(&f.device.sig), None)),
        Err(OAuthError::InvalidGrant)
    );
    let fresh = bearer_assertion(&mut SeqRng(10), f.m.app.clock(), &f.device.sig, &id, &token_url).unwrap();
    let other = SigningKey::from_seed(&[3; 32]);
    assert_eq!(
        block_on(f.m.app.token(Grant::JwtBearer { assertion: &fresh }, &proof_for(&other), None)),
        Err(OAuthError::InvalidDpopProof)
    );
    let forged = bearer_assertion(&mut SeqRng(11), f.m.app.clock(), &other, &id, &token_url).unwrap();
    assert_eq!(
        block_on(f.m.app.token(Grant::JwtBearer { assertion: &forged }, &proof_for(&other), None)),
        Err(OAuthError::InvalidGrant)
    );
    let unknown =
        bearer_assertion(&mut SeqRng(12), f.m.app.clock(), &f.device.sig, &Id::from_bytes([77; 16]), &token_url)
            .unwrap();
    assert_eq!(
        block_on(f.m.app.token(Grant::JwtBearer { assertion: &unknown }, &proof_for(&f.device.sig), None)),
        Err(OAuthError::InvalidGrant)
    );
}
