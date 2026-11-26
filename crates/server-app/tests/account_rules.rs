#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::{Code, UnixTime};
use auth_chad_dpop::{Proof, Target, prove};
use auth_chad_e2ee::Envelope;
use auth_chad_keys::SigningKey;
use auth_chad_passkey::{Assertion, CreationOptions, NewCredential, RequestOptions};
use auth_chad_testing::{SeqDraws, SoftAuthenticator};
use secrets_core::id::{Id, User};
use secrets_core::keys::{Purpose, Signature};
use secrets_server_app::{
    App, AppError, AuthRequest, AuthorizationRequest, Caller, Grant, LIMITS, NewAccount, NewIdentity, Principal,
    SessionGrant,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    ISSUER, MemApp, MemPorts, NOW, Person, WEB_APP, caller, caller_at, device_keys, mem_app,
};

const RP_ID: &str = "secrets.example.com";

struct World {
    m: MemApp,
    draws: SeqDraws,
}

fn world() -> World {
    World { m: mem_app(), draws: SeqDraws::default() }
}

fn envelope(n: u8) -> Envelope {
    Envelope { salt: [n; 32], nonce: [n; 24], ciphertext: [n; 64], tag: [n; 16] }
}

fn soft(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new(seed, RP_ID, WEB_APP).unwrap()
}

fn created(key: &SoftAuthenticator, o: &CreationOptions) -> NewCredential {
    let made = key.create(&o.challenge);
    NewCredential {
        id: key.credential_id.clone(),
        client_data_json: made.client_data_json,
        attestation_object: made.attestation_object,
    }
}

fn asserted(key: &SoftAuthenticator, user: Id<User>, o: &RequestOptions, count: u32) -> Assertion {
    let got = key.get(&o.challenge, count);
    Assertion {
        id: key.credential_id.clone(),
        user_handle: user.as_bytes().to_vec(),
        client_data_json: got.client_data_json,
        authenticator_data: got.authenticator_data,
        signature: got.signature,
    }
}

struct Account {
    person: Person,
    key: SoftAuthenticator,
    browser: SigningKey,
    grant: SessionGrant,
}

impl World {
    fn text(&self, key: &SigningKey, path: &str, token: Option<&str>) -> String {
        let target = Target { method: "POST", path, token };
        let nonce = self.m.app.nonce();
        let now = UnixTime(secrets_core::ports::Clock::now(&*self.m.clock).0);
        prove(key, now, &mut self.draws.clone(), ISSUER, target, Some(&nonce)).unwrap()
    }

    fn proof(&self, key: &SigningKey) -> Proof {
        let text = self.text(key, "/x", None);
        block_on(self.m.app.verify_proof("POST", "/x", None, &text)).unwrap()
    }

    fn signup(&self, seed: u8, handle: &str, admin: bool) -> Account {
        block_on(async {
            let app = &self.m.app;
            let invite = app.host_invite(admin).await.unwrap();
            let options = app.signup_start(&invite, handle, "Jane Doe").await.unwrap();
            let (person, key, browser) = (Person::new(seed), soft(seed), SigningKey::ed25519(&[seed; 32]));
            let new = created(&key, &options);
            let (a, b, proof) = (envelope(seed), envelope(seed + 1), self.proof(&browser));
            let keys = person.public();
            let new = NewAccount { credential: &new, envelope: &a, keys: &keys, recovery: &b };
            let grant = app.signup_finish(&options.ceremony, new, &proof, None).await.unwrap();
            Account { person, key, browser, grant }
        })
    }

    fn login(&self, a: &Account, count: u32) -> Result<SessionGrant, AppError> {
        block_on(async {
            let options = self.m.app.login_start().unwrap();
            let answer = asserted(&a.key, a.grant.user.id, &options, count);
            let proof = self.proof(&a.browser);
            self.m.app.login_finish(&options.ceremony, &answer, &proof, None).await
        })
    }

    fn caller(&self, a: &Account) -> Result<Caller, AppError> {
        let token = &a.grant.opened.token;
        let text = self.text(&a.browser, "/y", Some(token));
        let authorization = format!("DPoP {token}");
        let req = AuthRequest {
            method: "POST",
            path: "/y",
            authorization: Some(&authorization),
            dpop: Some(&text),
            ip: None,
        };
        block_on(self.m.app.authenticate(req))
    }
}

#[test]
fn signup_stores_the_profile_and_both_envelopes() {
    let w = world();
    let a = w.signup(1, "jane", true);
    assert_eq!((a.grant.user.handle.as_str(), a.grant.user.profile.admin), ("jane", true));
    assert_eq!(a.grant.user.profile.display_name, "Jane Doe");
    let again = w.login(&a, 1).unwrap();
    assert_eq!((again.user.id, again.envelope), (a.grant.user.id, envelope(1)));
    let recovery = block_on(w.m.app.recovery_start("jane")).unwrap();
    assert_eq!(recovery.envelope, envelope(2));
    let (user, keys) = block_on(w.m.app.user_by_handle("jane")).unwrap();
    assert_eq!((user.id, keys), (a.grant.user.id, a.person.public()));
    assert_eq!(block_on(w.m.app.user_by_handle("nobody")).err(), Some(AppError::NotFound));
    let invite = block_on(w.m.app.host_invite(false)).unwrap();
    for bad in ["ab", "Jane", "jane doe", &"a".repeat(33)] {
        assert!(block_on(w.m.app.signup_start(&invite, bad, "J")).is_err(), "{bad}");
    }
    assert!(block_on(w.m.app.signup_start(&invite, "bob", "")).is_err());
    let taken = block_on(w.m.app.signup_start(&invite, "jane", "J")).err();
    assert_eq!(taken, Some(AppError::Conflict(secrets_server_app::Conflict::Duplicate)));
}

#[test]
fn the_limits_of_this_application_hold() {
    assert_eq!((LIMITS.browser_idle, LIMITS.browser_absolute, LIMITS.device_code), (3600, 43_200, 600));
    let w = world();
    let a = w.signup(1, "jane", false);
    w.m.clock.advance(899);
    assert!(w.caller(&a).is_ok());
    w.m.clock.advance(1);
    assert_eq!(w.caller(&a).err(), Some(AppError::Auth(Code::Unauthenticated)), "15 minutes");
    let renew = |token: &str| block_on(w.m.app.renew_session(token, &w.proof(&a.browser)));
    let next = renew(&a.grant.opened.token).unwrap();
    w.m.clock.advance(3600);
    assert!(renew(&next.token).is_err(), "idle for an hour");
}

#[test]
fn account_changes_need_a_recent_passkey() {
    let w = world();
    let a = w.signup(1, "jane", false);
    let old = caller_at(Principal::User(a.grant.user.id), Some(NOW - 901));
    let device = caller_at(Principal::User(a.grant.user.id), None);
    let app = &w.m.app;
    let sealed = secrets_core::wrap::Sealed { enc: [0; 32], ciphertext: [0; 64], tag: [0; 16] };
    for who in [&old, &device] {
        let want = Some(AppError::Auth(Code::StepUp));
        assert_eq!(block_on(app.add_passkey_start(who)).err(), want);
        assert_eq!(block_on(app.remove_passkey(who, b"x")).err(), want);
        assert_eq!(block_on(app.set_recovery(who, &envelope(9))).err(), want);
        assert_eq!(block_on(app.approve_user_device(who, "BCDF-GHJK", &sealed)).err(), want);
        assert_eq!(block_on(app.approve_machine_device(who, "BCDF-GHJK", &[], &[])).err(), want);
    }
    block_on(app.set_recovery(&w.caller(&a).unwrap(), &envelope(9))).unwrap();
    assert_eq!(block_on(app.recovery_start("jane")).unwrap().envelope, envelope(9));
}

#[test]
fn passkeys_come_and_go_with_their_envelopes() {
    let w = world();
    let a = w.signup(1, "jane", false);
    let (app, me) = (&w.m.app, w.caller(&a).unwrap());
    let second = soft(40);
    let options = block_on(app.add_passkey_start(&me)).unwrap();
    let new = created(&second, &options);
    block_on(app.add_passkey_finish(&me, &options.ceremony, &new, &envelope(7))).unwrap();
    assert_eq!(block_on(app.passkeys(&me)).unwrap().len(), 2);
    let options = app.login_start().unwrap();
    let answer = asserted(&second, a.grant.user.id, &options, 1);
    let got = block_on(app.login_finish(&options.ceremony, &answer, &w.proof(&a.browser), None)).unwrap();
    assert_eq!(got.envelope, envelope(7));
    block_on(app.remove_passkey(&me, &second.credential_id)).unwrap();
    let last = block_on(app.remove_passkey(&me, &a.key.credential_id)).err();
    assert_eq!(last, Some(AppError::Auth(Code::LastPasskey)));
}

#[test]
fn recovery_needs_the_identity_key_and_holds_the_account() {
    let w = world();
    let a = w.signup(1, "jane", false);
    let app = &w.m.app;
    w.m.clock.advance(1);
    let before = w.caller(&a).unwrap();
    let run = |signer: &Person, seed: u8| {
        let start = block_on(app.recovery_start("jane")).unwrap();
        let options = start.registration;
        let challenge = secrets_core::encoding::b64_encode(&options.challenge);
        let body = serde_json::json!({ "challenge": challenge, "user_id": a.grant.user.id });
        let signature: Signature = signer.keys.sig.sign(Purpose::RecoveryProof, &body).unwrap();
        let new = created(&soft(seed), &options);
        let proof = w.proof(&a.browser);
        block_on(app.recovery_finish(&options.ceremony, &signature.0, &new, &envelope(5), &proof, None))
    };
    assert!(run(&Person::new(9), 30).is_err());
    let grant = run(&a.person, 31).unwrap();
    assert_eq!((grant.user.id, grant.envelope), (a.grant.user.id, envelope(5)));
    assert!(w.caller(&a).is_err(), "other sessions end");
    let held = Some(AppError::Auth(Code::OnHold));
    assert_eq!(block_on(app.set_recovery(&before, &envelope(9))).err(), held);
    assert_eq!(block_on(app.remove_passkey(&before, &a.key.credential_id)).err(), held, "the older passkey stays");
}

#[test]
fn invites_are_for_admins() {
    let w = world();
    let (admin, user) = (w.signup(1, "jane", true), w.signup(20, "bob", false));
    let (app, admin, user) = (&w.m.app, w.caller(&admin).unwrap(), w.caller(&user).unwrap());
    let machine = caller(Principal::Device(Id::from_bytes([9; 16])));
    let made = block_on(app.create_invite(&admin)).unwrap();
    let hash = auth_chad_core::token_hash(&made.token);
    for who in [&user, &machine] {
        assert_eq!(block_on(app.create_invite(who)).err(), Some(AppError::Forbidden));
        assert_eq!(block_on(app.invites(who)).err(), Some(AppError::Forbidden));
        assert_eq!(block_on(app.cancel_invite(who, &hash)).err(), Some(AppError::Forbidden));
    }
    let list = block_on(app.invites(&admin)).unwrap();
    assert_eq!(list.len(), 1);
    assert!(!App::<MemPorts>::makes_admin(&list[0]), "an invite from the web app never makes an admin");
    block_on(app.cancel_invite(&admin, &hash)).unwrap();
    assert!(block_on(app.check_invite(&made.token)).is_err());
}

#[test]
fn only_a_session_replaces_the_identity() {
    let w = world();
    let a = w.signup(1, "jane", false);
    let app = &w.m.app;
    let device = caller(Principal::User(a.grant.user.id));
    assert_eq!(app.replace_identity_start(&device).err(), Some(AppError::Forbidden));
    let me = w.caller(&a).unwrap();
    let options = app.replace_identity_start(&me).unwrap();
    let next = Person::new(60);
    let challenge = secrets_core::encoding::b64_encode(&options.challenge);
    let body = serde_json::json!({ "challenge": challenge, "user_id": a.grant.user.id });
    let sign = |who: &Person| who.keys.sig.sign(Purpose::IdentityProof, &body).unwrap().0;
    let new = |keys, signature| NewIdentity {
        keys,
        signature,
        envelope: envelope(70),
        recovery: envelope(71),
        projects: &[],
    };
    let answer = asserted(&a.key, a.grant.user.id, &options, 1);
    let run = |new| block_on(app.replace_identity(&me, &options.ceremony, &answer, new));
    assert!(run(new(next.public(), sign(&a.person))).is_err(), "the new key signs");
    assert!(run(new(a.person.public(), sign(&a.person))).is_err(), "the same key");
    run(new(next.public(), sign(&next))).unwrap();
    assert_eq!(block_on(app.user_by_handle("jane")).unwrap().1, next.public());
    let back = w.login(&a, 2).unwrap();
    assert_eq!(back.envelope, envelope(70));
    let events = block_on(app.account_events(&me, None)).unwrap();
    assert!(events.iter().any(|e| e.action == "identity_replace"));
}

#[test]
fn a_device_request_must_use_its_own_key() {
    let w = world();
    let keys = device_keys();
    let device = SigningKey::ed25519(&keys.sig.seed());
    let b64 = secrets_core::encoding::b64_encode;
    let (sig, enc) = (b64(keys.public().sig.as_bytes()), b64(&keys.public().enc.0));
    let ask = AuthorizationRequest {
        client_id: "secrets-cli",
        scope: "user",
        device_name: "laptop",
        device_sig_key: &sig,
        device_enc_key: &enc,
        client_info: "",
    };
    let app = &w.m.app;
    let code = |ask, key: &SigningKey| match block_on(app.authorize_device(ask, &w.proof(key))) {
        Err(AppError::Auth(code)) => Some(code),
        _ => None,
    };
    assert_eq!(code(ask, &device), None);
    assert_eq!(code(ask, &SigningKey::ed25519(&[3; 32])), Some(Code::DpopProof));
    assert_eq!(code(AuthorizationRequest { client_id: "x", ..ask }, &device), Some(Code::InvalidClient));
    assert_eq!(code(AuthorizationRequest { scope: "admin", ..ask }, &device), Some(Code::InvalidScope));
    assert_eq!(code(AuthorizationRequest { device_enc_key: "AA", ..ask }, &device), Some(Code::InvalidRequest));
    let p256 = SigningKey::es256(&[3; 32]).unwrap();
    assert_eq!(code(ask, &p256), Some(Code::InvalidRequest), "identities are Ed25519");
    let grant = Grant::DeviceCode { device_code: "nope", client_id: "secrets-cli" };
    let got = block_on(app.token(grant, &w.proof(&device), None)).err();
    assert_eq!(got, Some(AppError::Auth(Code::InvalidGrant)));
}

#[test]
fn handles() {
    for ok in ["abc", "jane_doe", "jane-doe", "j4ne", "007", "___", "---", &"a".repeat(32)] {
        assert!(secrets_server_app::valid_handle(ok), "{ok}");
    }
    for bad in ["", "ab", "Jane", "jane doe", "jane.doe", "jan\u{e9}", "jane/", &"a".repeat(33)] {
        assert!(!secrets_server_app::valid_handle(bad), "{bad}");
    }
}
