#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::Code;
use auth_chad_core::Reader;
use auth_chad_core::row::Field;
use auth_chad_core::rows::Invite;
use secrets_server_app::{
    ADDRESS_CODES_PER_DAY, AppError, CODE_MINUTES, CODES_PER_DAY, Limits, Mail, MailSettings, Notices,
    SIGNUP_INVITE_MINUTES, SignupMode, SignupSettings, WRONG_CODES_PER_DAY, is_open_invite, makes_admin,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{MemApp, NOW, Person, mem_app, mem_app_signup, open_app, queued, seed_user};

fn open() -> MemApp {
    open_app(SignupSettings::default())
}

fn last_mail(m: &MemApp) -> (String, Mail) {
    queued(&m.store).pop().unwrap()
}

fn code_of(mail: &Mail) -> String {
    let Mail::SignupCode { code, .. } = mail else { return String::new() };
    code.clone()
}

fn other_code(code: &str) -> &'static str {
    if code == "000000" { "000001" } else { "000000" }
}

fn invites(m: &MemApp) -> Vec<Invite> {
    let rows = block_on(m.store.find_by::<Invite>("tenant", auth_chad_core::Tenant::ROOT.store())).unwrap();
    rows.into_iter().map(|r| r.row).collect()
}

#[test]
fn signup_is_closed_by_default_and_without_mail() {
    let m = mem_app();
    assert_eq!(block_on(m.app.signup_start(None, "jane@example.com")), Err(AppError::Auth(Code::SignupClosed)));
    assert_eq!(block_on(m.app.signup_finish(None, "x.y", "123456")), Err(AppError::Auth(Code::SignupClosed)));
    let open = SignupSettings { mode: SignupMode::Open, ..SignupSettings::default() };
    let silent = mem_app_signup(Limits::default(), None, open);
    let refused = block_on(silent.app.signup_start(None, "jane@example.com"));
    assert_eq!(refused, Err(AppError::Auth(Code::SignupClosed)), "open signup needs mail");
    assert_eq!(queued(&m.store), vec![]);
}

#[test]
fn a_mailed_code_gives_a_short_invite_for_the_proved_address() {
    let m = open();
    let state = block_on(m.app.signup_start(Some("192.0.2.1"), " Jane.Doe@Example.COM ")).unwrap();
    let (to, mail) = last_mail(&m);
    assert_eq!(to, "Jane.Doe@example.com");
    let code = code_of(&mail);
    assert!(matches!(&mail, Mail::SignupCode { minutes, .. } if *minutes == CODE_MINUTES));
    assert_eq!(block_on(m.app.signup_finish(None, &state, other_code(&code))), Err(AppError::WrongCode));
    assert_eq!(
        block_on(m.app.signup_finish(None, &state, &code)),
        Err(AppError::Auth(Code::Ceremony)),
        "a wrong code uses it"
    );
    assert_eq!(invites(&m), vec![]);

    let state = block_on(m.app.signup_start(Some("192.0.2.1"), "jane.doe@example.com")).unwrap();
    let code = code_of(&last_mail(&m).1);
    let token = block_on(m.app.signup_finish(None, &state, &format!(" {code} "))).unwrap();
    assert_eq!(block_on(m.app.signup_finish(None, &state, &code)), Err(AppError::Auth(Code::Ceremony)), "used once");
    let forged = format!("{state}x");
    assert_eq!(block_on(m.app.signup_finish(None, &forged, &code)), Err(AppError::Auth(Code::Ceremony)));
    let made = invites(&m);
    assert_eq!(made.len(), 1);
    let invite = &made[0];
    assert_eq!(invite.hash, auth_chad_core::token_hash(&token));
    assert_eq!(invite.identifier.as_deref(), Some("jane.doe@example.com"));
    assert_eq!(invite.expires.0, NOW + SIGNUP_INVITE_MINUTES * 60);
    assert!(is_open_invite(&invite.data) && !makes_admin(&invite.data) && invite.creator.is_none());
    assert!(invite.data.contains("\"email\":\"jane.doe@example.com\""), "the address as written the second time");
}

#[test]
fn a_code_expires() {
    let m = open();
    let state = block_on(m.app.signup_start(None, "jane@example.com")).unwrap();
    let code = code_of(&last_mail(&m).1);
    m.clock.advance(CODE_MINUTES * 60);
    assert_eq!(block_on(m.app.signup_finish(None, &state, &code)), Err(AppError::Auth(Code::Ceremony)));
}

#[test]
fn an_address_with_an_account_gets_the_same_answer_and_another_mail() {
    let m = open();
    block_on(seed_user(&m.store, &Person::new(1), "alice", false));
    let state = block_on(m.app.signup_start(None, "ALICE@example.com")).unwrap();
    let (to, mail) = last_mail(&m);
    assert_eq!(to, "ALICE@example.com");
    assert_eq!(mail, Mail::AccountExists { address: "ALICE@example.com".into() });
    let fresh = block_on(m.app.signup_start(None, "jane@example.com")).unwrap();
    assert_eq!(state.len(), fresh.len() + "ALICE".len() - "jane".len(), "the same state, for another address");
    assert_eq!(block_on(m.app.signup_finish(None, &state, "123456")), Err(AppError::WrongCode), "no code is right");
    assert_eq!(invites(&m), vec![]);
}

#[test]
fn codes_for_one_address_are_limited() {
    let roomy =
        || open_app(SignupSettings { per_ip_per_hour: 1000, per_domain_per_hour: 1000, ..SignupSettings::default() });
    let ip = |n: usize| format!("198.51.100.{n}");
    let m = roomy();
    block_on(m.app.signup_start(Some(&ip(1)), "jane@example.com")).unwrap();
    block_on(m.app.signup_start(Some(&ip(2)), "jane+x@example.com")).unwrap();
    let third = block_on(m.app.signup_start(Some(&ip(3)), "JANE+other@example.com"));
    assert_eq!(third, Err(AppError::Auth(Code::RateLimited)), "2 a minute for one address; a +tag counts as it");

    let m = roomy();
    for _ in 0..CODES_PER_DAY {
        block_on(m.app.signup_start(Some(&ip(1)), "jane@example.com")).unwrap();
        m.clock.advance(60);
    }
    let over = block_on(m.app.signup_start(Some(&ip(1)), "jane@example.com"));
    assert_eq!(over, Err(AppError::TooManyCodes), "10 a day for one address from one client");
    for n in 2..=ADDRESS_CODES_PER_DAY / CODES_PER_DAY {
        for _ in 0..CODES_PER_DAY {
            block_on(m.app.signup_start(Some(&ip(n)), "jane@example.com")).unwrap();
            m.clock.advance(60);
        }
    }
    let capped = block_on(m.app.signup_start(Some(&ip(50)), "jane@example.com"));
    assert_eq!(capped, Err(AppError::TooManyCodes), "30 a day for one address from all clients");

    let m = roomy();
    for _ in 0..WRONG_CODES_PER_DAY {
        let state = block_on(m.app.signup_start(Some(&ip(1)), "jane@example.com")).unwrap();
        let code = code_of(&last_mail(&m).1);
        let wrong = block_on(m.app.signup_finish(Some(&ip(1)), &state, other_code(&code)));
        assert_eq!(wrong, Err(AppError::WrongCode));
        m.clock.advance(60);
    }
    let blocked = block_on(m.app.signup_start(Some(&ip(1)), "jane@example.com"));
    assert_eq!(blocked, Err(AppError::TooManyCodes), "after 5 wrong codes, that client gets no code for a day");
    let state = block_on(m.app.signup_start(Some(&ip(2)), "jane@example.com")).unwrap();
    let code = code_of(&last_mail(&m).1);
    assert!(block_on(m.app.signup_finish(Some(&ip(2)), &state, &code)).is_ok(), "another client still signs up");
}

#[test]
fn ipv6_clients_count_by_their_64_prefix_and_domains_per_hour() {
    let m = open_app(SignupSettings { per_ip_per_hour: 2, per_domain_per_hour: 3, ..SignupSettings::default() });
    let start = |ip: &str, email: &str| block_on(m.app.signup_start(Some(ip), email));
    start("2001:db8:1:2::1", "a@example.com").unwrap();
    start("2001:db8:1:2::ffff", "b@example.com").unwrap();
    assert_eq!(start("2001:db8:1:2:1:2:3:4", "c@example.com"), Err(AppError::Auth(Code::RateLimited)), "one /64");
    start("2001:db8:1:3::1", "c@example.com").unwrap();
    assert_eq!(start("192.0.2.9", "d@example.com"), Err(AppError::Auth(Code::RateLimited)), "3 an hour for a domain");
    start("192.0.2.9", "d@example.org").unwrap();
}

#[test]
fn signups_are_limited_per_client_address_and_per_server() {
    let m = open_app(SignupSettings { per_ip_per_hour: 2, per_hour: 3, ..SignupSettings::default() });
    let start = |ip: &str, n: u8| block_on(m.app.signup_start(Some(ip), &format!("p{n}@example.com")));
    start("192.0.2.1", 1).unwrap();
    start("192.0.2.1", 2).unwrap();
    assert_eq!(start("192.0.2.1", 3), Err(AppError::Auth(Code::RateLimited)), "per client address");
    start("192.0.2.2", 4).unwrap();
    assert_eq!(start("192.0.2.3", 5), Err(AppError::Auth(Code::RateLimited)), "per server");
    m.clock.advance(60 * 60);
    start("192.0.2.1", 6).unwrap();
    let mails = queued(&m.store).len();
    assert_eq!(mails, 4, "a refused start mails nothing");
}

#[test]
fn domain_lists_refuse_and_allow() {
    let list = |l: &[&str]| l.iter().map(|d| String::from(*d)).collect::<Vec<_>>();
    let blocked = open_app(SignupSettings { blocked_domains: list(&["example.org"]), ..SignupSettings::default() });
    assert_eq!(block_on(blocked.app.signup_start(None, "jane@Example.ORG")), Err(AppError::DomainRefused));
    block_on(blocked.app.signup_start(None, "jane@example.com")).unwrap();
    let company = open_app(SignupSettings { allowed_domains: list(&["example.com"]), ..SignupSettings::default() });
    assert_eq!(block_on(company.app.signup_start(None, "jane@example.net")), Err(AppError::DomainRefused));
    block_on(company.app.signup_start(None, "jane@example.com")).unwrap();
    assert_eq!(block_on(company.app.signup_start(None, "jane")), Err(AppError::Auth(Code::InvalidRequest)));
    assert_eq!(
        block_on(company.app.signup_start(None, "j\u{e4}ne@example.com")),
        Err(AppError::Auth(Code::InvalidRequest)),
        "ASCII only"
    );
}

#[test]
fn notices_settings_do_not_stop_signup_codes() {
    let open = SignupSettings { mode: SignupMode::Open, ..SignupSettings::default() };
    let m = mem_app_signup(Limits::default(), Some(MailSettings { notices: Notices::NONE }), open);
    block_on(m.app.signup_start(None, "jane@example.com")).unwrap();
    assert!(matches!(last_mail(&m).1, Mail::SignupCode { .. }));
}
