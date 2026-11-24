#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use secrets_core::encoding::b64_encode;
use secrets_core::envelope::IdentityEnvelope;
use secrets_core::jose::{DpopProof, jwk_thumbprint};
use secrets_core::keys::{Purpose, SigningKey};
use secrets_core::ports::UnixTime;
use secrets_server_app::{
    AppError, AssertionData, Caller, NewCredential, Principal, SessionGrant, TokenStore, token_hash,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{MemApp, NOW, Person, WEB_APP, mem_app};
use secrets_webauthn::testing::SoftAuthenticator;

const RP_ID: &str = "secrets.example.com";

fn proof_for(key: &SigningKey) -> DpopProof {
    let vk = key.verifying_key();
    DpopProof { key: vk, jkt: jwk_thumbprint(&vk), jti: "j".into(), iat: UnixTime(NOW) }
}

fn browser() -> SigningKey {
    SigningKey::from_seed(&[60; 32])
}

fn envelope(n: u8) -> IdentityEnvelope {
    IdentityEnvelope { salt: [n; 32], nonce: [n; 24], ciphertext: [n; 64], tag: [n; 16] }
}

fn authenticator(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new(seed, RP_ID, WEB_APP).unwrap()
}

struct Account {
    m: MemApp,
    person: Person,
    key: SoftAuthenticator,
    grant: SessionGrant,
}

fn credential<'a>(
    key: &'a SoftAuthenticator,
    created: &'a secrets_webauthn::testing::Created,
    n: u8,
) -> NewCredential<'a> {
    NewCredential {
        credential_id: &key.credential_id,
        client_data_json: &created.client_data_json,
        attestation_object: &created.attestation_object,
        envelope: envelope(n),
    }
}

const IP: Option<std::net::IpAddr> = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)));

fn signup() -> Account {
    signup_as(false)
}

fn signup_as(admin: bool) -> Account {
    let m = mem_app();
    let person = Person::new(1);
    let invite = block_on(m.app.host_invite(admin)).unwrap();
    let opts = block_on(m.app.signup_start(&invite, "jane", "Jane Doe")).unwrap();
    assert_eq!((opts.rp_id.as_str(), opts.user_name.as_str()), (RP_ID, "jane"));
    let key = authenticator(5);
    let created = key.create(&opts.ceremony.challenge);
    let grant = block_on(m.app.signup_finish(
        &opts.ceremony.token,
        &credential(&key, &created, 2),
        &person.public(),
        &envelope(3),
        &proof_for(&browser()),
        IP,
    ))
    .unwrap();
    assert_eq!(block_on(m.app.check_invite(&invite)), Err(AppError::NotFound));
    Account { m, person, key, grant }
}

fn login(a: &Account, count: u32) -> Result<SessionGrant, AppError> {
    login_as(a, count, a.grant.user.id.as_bytes())
}

fn login_as(a: &Account, count: u32, user_handle: &[u8]) -> Result<SessionGrant, AppError> {
    let c = a.m.app.login_start().unwrap();
    let got = a.key.get(&c.challenge, count);
    let data = AssertionData {
        credential_id: &a.key.credential_id,
        user_handle,
        client_data_json: &got.client_data_json,
        authenticator_data: &got.authenticator_data,
        signature: &got.signature,
    };
    block_on(a.m.app.login_finish(&c.token, &data, &proof_for(&browser()), IP))
}

#[test]
fn signup_then_login() {
    let a = signup();
    assert_eq!(a.grant.user.handle, "jane");
    assert_eq!(a.grant.envelope, envelope(2));
    let token = block_on(a.m.store.access_token(&token_hash(&a.grant.access_token))).unwrap().unwrap();
    assert_eq!(token.principal, Principal::User(a.grant.user.id));
    assert!(token.session.is_some() && token.device.is_none());
    assert_eq!(token.jkt, jwk_thumbprint(&browser().verifying_key()));

    let again = login(&a, 1).unwrap();
    assert_eq!((again.user.id, again.credential_id), (a.grant.user.id, a.key.credential_id.clone()));
    assert_eq!(login(&a, 1), Err(AppError::Forbidden));
    assert!(login(&a, 2).is_ok());
    let (user, keys) = block_on(a.m.app.user_by_handle("jane")).unwrap();
    assert_eq!((user.display_name.as_str(), keys), ("Jane Doe", a.person.public()));
    assert_eq!(block_on(a.m.app.user_by_handle("nobody")).err(), Some(AppError::NotFound));
}

#[test]
fn signup_rules() {
    let m = mem_app();
    let invite = block_on(m.app.host_invite(false)).unwrap();
    for bad in ["ab", "Jane", "jane doe", &"a".repeat(33)] {
        assert!(block_on(m.app.signup_start(&invite, bad, "Jane")).is_err(), "{bad}");
    }
    assert!(block_on(m.app.signup_start(&invite, "jane", "")).is_err());
    assert_eq!(block_on(m.app.signup_start("nope", "jane", "Jane")).err(), Some(AppError::NotFound));
    let a = signup();
    let invite = block_on(a.m.app.host_invite(false)).unwrap();
    assert_eq!(
        block_on(a.m.app.signup_start(&invite, "jane", "Other")).err(),
        Some(AppError::Conflict(secrets_server_app::Conflict::Duplicate))
    );
}

#[test]
fn ceremonies_are_signed_single_use_and_typed() {
    let a = signup();
    let c = a.m.app.login_start().unwrap();
    let got = a.key.get(&c.challenge, 1);
    let data = AssertionData {
        credential_id: &a.key.credential_id,
        user_handle: a.grant.user.id.as_bytes(),
        client_data_json: &got.client_data_json,
        authenticator_data: &got.authenticator_data,
        signature: &got.signature,
    };
    let finish = |token: &str| block_on(a.m.app.login_finish(token, &data, &proof_for(&browser()), IP));
    let mut tampered = c.token.clone();
    tampered.insert(3, 'A');
    assert!(matches!(finish(&tampered), Err(AppError::Invalid(_))));
    assert!(matches!(finish("garbage"), Err(AppError::Invalid(_))));
    a.m.clock.advance(301);
    assert!(matches!(finish(&c.token), Err(AppError::Invalid(_))));
    a.m.clock.set(NOW);
    assert!(finish(&c.token).is_ok());
    assert!(matches!(finish(&c.token), Err(AppError::Invalid(_))));
    let caller = Caller { principal: Principal::User(a.grant.user.id), device: None, session: None, ip: None };
    let add = block_on(a.m.app.add_passkey_start(&caller)).unwrap();
    assert!(matches!(finish(&add.ceremony.token), Err(AppError::Invalid(_))));
}

#[test]
fn sessions_renew_within_limits_and_end_at_logout() {
    let a = signup();
    let renew = |token: &str, key: &SigningKey| block_on(a.m.app.renew_session(token, &proof_for(key)));
    a.m.clock.advance(1000);
    let second = renew(&a.grant.access_token, &browser()).unwrap();
    assert_ne!(second, a.grant.access_token);
    assert_eq!(renew(&second, &SigningKey::from_seed(&[61; 32])), Err(AppError::Forbidden));
    a.m.clock.advance(3600);
    assert_eq!(renew(&second, &browser()), Err(AppError::Forbidden));
    let b = signup();
    let session = block_on(b.m.store.access_token(&token_hash(&b.grant.access_token))).unwrap().unwrap().session;
    let caller = Caller { principal: Principal::User(b.grant.user.id), device: None, session, ip: None };
    block_on(b.m.app.logout(&caller)).unwrap();
    assert_eq!(block_on(b.m.store.access_token(&token_hash(&b.grant.access_token))).unwrap(), None);
    assert_eq!(
        block_on(b.m.app.renew_session(&b.grant.access_token, &proof_for(&browser()))),
        Err(AppError::Forbidden)
    );
}

#[test]
fn recovery_with_the_identity_key() {
    let a = signup();
    let opts = block_on(a.m.app.recovery_start("jane")).unwrap();
    assert_eq!(opts.envelope, envelope(3));
    assert_eq!(block_on(a.m.app.recovery_start("nobody")).err(), Some(AppError::NotFound));
    let challenge = b64_encode(&opts.registration.ceremony.challenge);
    let body = serde_json::json!({ "challenge": challenge, "user_id": a.grant.user.id });
    let wrong = Person::new(2).keys.sig.sign(Purpose::RecoveryProof, &body).unwrap();
    let new_key = authenticator(9);
    let created = new_key.create(&opts.registration.ceremony.challenge);
    let cred = credential(&new_key, &created, 4);
    assert_eq!(
        block_on(a.m.app.recovery_finish(
            &opts.registration.ceremony.token,
            &wrong.0,
            &cred,
            &proof_for(&browser()),
            IP
        ))
        .err(),
        Some(AppError::Invalid(secrets_core::Error::BadSignature))
    );
    let opts = block_on(a.m.app.recovery_start("jane")).unwrap();
    let challenge = b64_encode(&opts.registration.ceremony.challenge);
    let body = serde_json::json!({ "challenge": challenge, "user_id": a.grant.user.id });
    let sig = a.person.keys.sig.sign(Purpose::RecoveryProof, &body).unwrap();
    let created = new_key.create(&opts.registration.ceremony.challenge);
    let grant = block_on(a.m.app.recovery_finish(
        &opts.registration.ceremony.token,
        &sig.0,
        &credential(&new_key, &created, 4),
        &proof_for(&browser()),
        IP,
    ))
    .unwrap();
    assert_eq!((grant.credential_id, grant.envelope), (new_key.credential_id.clone(), envelope(4)));
    let caller = Caller { principal: Principal::User(a.grant.user.id), device: None, session: None, ip: None };
    let page = block_on(a.m.app.account_audit_page(&caller, None)).unwrap();
    let rows: Vec<_> = page.iter().rev().map(|(_, e)| (e.action.as_str(), e.ip)).collect();
    assert_eq!(rows, [("signup", IP), ("recovery", IP)]);
}

#[test]
fn passkey_management() {
    let a = signup();
    let caller = Caller { principal: Principal::User(a.grant.user.id), device: None, session: None, ip: None };
    assert_eq!(
        block_on(a.m.app.remove_passkey(&caller, &a.key.credential_id)).err(),
        Some(AppError::Conflict(secrets_server_app::Conflict::State))
    );
    let opts = block_on(a.m.app.add_passkey_start(&caller)).unwrap();
    let second = authenticator(7);
    let created = second.create(&opts.ceremony.challenge);
    block_on(a.m.app.add_passkey_finish(&caller, &opts.ceremony.token, &credential(&second, &created, 6))).unwrap();
    assert_eq!(block_on(a.m.app.passkeys(&caller)).unwrap().len(), 2);
    block_on(a.m.app.remove_passkey(&caller, &a.key.credential_id)).unwrap();
    assert_eq!(login(&a, 5), Err(AppError::Forbidden));
    block_on(a.m.app.set_recovery(&caller, &envelope(9))).unwrap();
    assert_eq!(block_on(a.m.app.recovery_start("jane")).unwrap().envelope, envelope(9));
    let device = Caller {
        principal: Principal::Device(secrets_store_tests::fixtures::DEVICE),
        device: None,
        session: None,
        ip: None,
    };
    assert_eq!(block_on(a.m.app.passkeys(&device)).err(), Some(AppError::Forbidden));
}

#[test]
fn account_changes_are_recorded_for_their_owner_only() {
    let a = signup();
    login(&a, 1).unwrap();
    assert!(login(&a, 1).is_err());
    let user = Principal::User(a.grant.user.id);
    let caller = Caller { principal: user, device: None, session: None, ip: None };
    let opts = block_on(a.m.app.add_passkey_start(&caller)).unwrap();
    let second = authenticator(7);
    let created = second.create(&opts.ceremony.challenge);
    block_on(a.m.app.add_passkey_finish(&caller, &opts.ceremony.token, &credential(&second, &created, 6))).unwrap();
    block_on(a.m.app.remove_passkey(&caller, &second.credential_id)).unwrap();
    block_on(a.m.app.set_recovery(&caller, &envelope(9))).unwrap();
    let page = block_on(a.m.app.account_audit_page(&caller, None)).unwrap();
    let rows: Vec<_> = page.iter().rev().map(|(_, e)| (e.action.as_str(), e.ip)).collect();
    let want =
        [("signup", IP), ("login", IP), ("passkey_add", None), ("passkey_remove", None), ("recovery_key_set", None)];
    assert_eq!(rows, want);
    assert!(page.iter().all(|(_, e)| e.actor == Some(user) && e.device.is_none() && e.project.is_none()));
    let other = Caller { principal: Principal::User(Person::new(2).id), ..caller };
    assert_eq!(block_on(a.m.app.account_audit_page(&other, None)).unwrap(), vec![]);
    let machine = Caller { principal: Principal::Device(secrets_store_tests::fixtures::DEVICE), ..caller };
    assert_eq!(block_on(a.m.app.account_audit_page(&machine, None)).err(), Some(AppError::Forbidden));
}

#[test]
fn login_requires_the_user_handle_of_the_credential() {
    let a = signup();
    let id = a.grant.user.id;
    for wrong in [&[][..], &[0; 16], &id.as_bytes()[..15], id.encode().as_str().as_bytes()] {
        assert_eq!(login_as(&a, 1, wrong), Err(AppError::Forbidden));
    }
    assert!(login_as(&a, 1, id.as_bytes()).is_ok());
}

#[test]
fn the_registration_counter_is_the_starting_point() {
    let m = mem_app();
    let invite = block_on(m.app.host_invite(false)).unwrap();
    let opts = block_on(m.app.signup_start(&invite, "jane", "Jane Doe")).unwrap();
    let key = authenticator(5);
    let created = key.create_counted(&opts.ceremony.challenge, 40);
    let person = Person::new(1);
    let cred = credential(&key, &created, 2);
    let proof = proof_for(&browser());
    let grant =
        block_on(m.app.signup_finish(&opts.ceremony.token, &cred, &person.public(), &envelope(3), &proof, IP)).unwrap();
    let a = Account { m, person, key, grant };
    assert_eq!(login(&a, 1), Err(AppError::Forbidden));
    assert_eq!(login(&a, 40), Err(AppError::Forbidden));
    assert!(login(&a, 41).is_ok());
}

#[test]
fn invites_last_exactly_seven_days() {
    let m = mem_app();
    let invite = block_on(m.app.host_invite(false)).unwrap();
    m.clock.set(NOW + 604_800 - 1);
    assert!(block_on(m.app.signup_start(&invite, "jane", "Jane")).is_ok());
    m.clock.set(NOW + 604_800);
    assert_eq!(block_on(m.app.check_invite(&invite)), Err(AppError::NotFound));
    assert_eq!(block_on(m.app.signup_start(&invite, "jane", "Jane")).err(), Some(AppError::NotFound));
}

fn session_of(a: &Account) -> Caller {
    let token = block_on(a.m.store.access_token(&token_hash(&a.grant.access_token))).unwrap().unwrap();
    Caller { principal: token.principal, device: None, session: token.session, ip: IP }
}

#[test]
fn admins_create_list_and_cancel_invites() {
    let a = signup_as(true);
    assert!(a.grant.user.admin);
    let admin = session_of(&a);
    let first = block_on(a.m.app.create_invite(&admin)).unwrap();
    assert_eq!(first.expires, UnixTime(NOW + 604_800));
    a.m.clock.set(NOW + 1);
    let second = block_on(a.m.app.create_invite(&admin)).unwrap();
    assert_ne!(first.token, second.token);
    let list = block_on(a.m.app.invites(&admin)).unwrap();
    let want = |i: &secrets_server_app::NewInvite| (token_hash(&i.token), false, i.expires);
    assert_eq!(
        list.iter().map(|i| (i.hash, i.admin, i.expires)).collect::<Vec<_>>(),
        [want(&first), want(&second)],
        "an invite from the web app never makes an admin"
    );

    assert_eq!(block_on(a.m.app.check_invite(&first.token)), Ok(()));
    block_on(a.m.app.cancel_invite(&admin, &list[0].hash)).unwrap();
    assert_eq!(block_on(a.m.app.check_invite(&first.token)), Err(AppError::NotFound));
    assert_eq!(block_on(a.m.app.cancel_invite(&admin, &list[0].hash)), Err(AppError::NotFound));
    a.m.clock.set(NOW + 604_801);
    assert_eq!(block_on(a.m.app.invites(&admin)), Ok(vec![]), "expired");
    let rows = block_on(a.m.app.account_audit_page(&admin, None)).unwrap();
    let mut actions: Vec<_> = rows.iter().map(|r| r.1.action.as_str()).collect();
    actions.reverse();
    assert_eq!(actions, ["signup", "invite_create", "invite_create", "invite_cancel"]);
}

#[test]
fn other_users_and_machines_cannot_invite() {
    let a = signup();
    assert!(!a.grant.user.admin);
    let user = session_of(&a);
    let machine = Caller { principal: Principal::Device(secrets_core::id::Id::from_bytes([9; 16])), ..user };
    let open = block_on(a.m.app.host_invite(false)).unwrap();
    for caller in [&user, &machine] {
        assert_eq!(block_on(a.m.app.create_invite(caller)).err(), Some(AppError::Forbidden));
        assert_eq!(block_on(a.m.app.invites(caller)).err(), Some(AppError::Forbidden));
        assert_eq!(block_on(a.m.app.cancel_invite(caller, &token_hash(&open))), Err(AppError::Forbidden));
    }
    assert_eq!(block_on(a.m.app.check_invite(&open)), Ok(()));
}

#[test]
fn a_cancelled_invite_ends_a_signup_that_started() {
    let a = signup_as(true);
    let admin = session_of(&a);
    let invite = block_on(a.m.app.create_invite(&admin)).unwrap();
    let opts = block_on(a.m.app.signup_start(&invite.token, "bob", "Bob")).unwrap();
    block_on(a.m.app.cancel_invite(&admin, &token_hash(&invite.token))).unwrap();
    let key = authenticator(6);
    let created = key.create(&opts.ceremony.challenge);
    let cred = credential(&key, &created, 2);
    let proof = proof_for(&browser());
    let keys = Person::new(2).public();
    let done = block_on(a.m.app.signup_finish(&opts.ceremony.token, &cred, &keys, &envelope(3), &proof, IP));
    assert_eq!(done.err(), Some(AppError::NotFound));
    assert_eq!(block_on(a.m.app.user_by_handle("bob")).err(), Some(AppError::NotFound));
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

#[test]
fn session_tokens_last_fifteen_minutes() {
    let a = signup();
    let record = block_on(a.m.store.access_token(&token_hash(&a.grant.access_token))).unwrap().unwrap();
    assert_eq!(record.expires, UnixTime(NOW + 900));
}

#[test]
fn session_limits_are_exact() {
    let renew = |a: &Account, at: u64| {
        a.m.clock.set(NOW + at);
        block_on(a.m.app.renew_session(&a.grant.access_token, &proof_for(&browser()))).is_ok()
    };
    let idle = signup();
    assert!(renew(&idle, 3599));
    assert!(renew(&idle, 3599 + 3599));
    assert!(!renew(&idle, 3599 + 3599 + 3600));
    let absolute = signup();
    for at in (3000..=42_000).step_by(3000) {
        assert!(renew(&absolute, at), "{at}");
    }
    assert!(renew(&absolute, 43_199));
    assert!(!renew(&absolute, 43_200));
}
