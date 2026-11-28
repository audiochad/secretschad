#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::Code;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Invite, User as Account};
use auth_chad_core::{Reader, UserId};
use auth_chad_email::{self as codes, Checked, Outbox};
use secrets_core::log::{EntryBody, Role};
use secrets_server_app::{
    AdminError, AppError, AuthStore, Batch, Caller, Conflict, LOOKUPS_PER_MINUTE, Limits, Mail, MailSettings, Notice,
    Notices, ProfileStore, ProjectStore,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    Dice, ENV, MemApp, PROJECT, Person, caller, chain, in_ctx, mem_app, mem_app_with, new_project, queued,
    seed_legacy_user, seed_user, wrap,
};

struct World {
    m: MemApp,
    admin: Person,
    alice: Person,
}

fn world_with(m: MemApp) -> World {
    let w = World { m, admin: Person::new(2), alice: Person::new(1) };
    block_on(async {
        seed_user(&w.m.store, &w.admin, "root", true).await;
        seed_user(&w.m.store, &w.alice, "alice", false).await;
    });
    w
}

fn world() -> World {
    world_with(mem_app())
}

fn identifier(w: &World, p: &Person) -> Option<String> {
    block_on(w.m.store.get::<Account>(&[UserId(*p.id.as_bytes()).store()])).unwrap().unwrap().row.identifier
}

fn email(w: &World, p: &Person) -> Option<String> {
    block_on(w.m.store.profile(&p.id)).unwrap().unwrap().email
}

/// The code of the newest code mail.
fn last_code(w: &World) -> String {
    queued(&w.m.store)
        .into_iter()
        .rev()
        .find_map(|(_, m)| match m {
            Mail::Code { code, .. } => Some(code),
            _ => None,
        })
        .unwrap()
}

/// What authchad's `me/identifier/start` does.
fn change_start(w: &World, me: &Caller, email: &str) -> Result<String, AppError> {
    in_ctx(&w.m, None, |ctx| {
        block_on(async {
            let fresh = me.who.fresh::<{ codes::CHANGE_FRESH }>(ctx.now).map_err(|_| AppError::Auth(Code::StepUp))?;
            let store = AuthStore(w.m.store.clone());
            let made = codes::change_start(ctx, &store, &mut Dice(&w.m.app), &Outbox, fresh, None, email).await?;
            Ok(w.m.store.commit(Batch::auth(made.writes)).await.map(|()| made.out)?)
        })
    })
}

/// What authchad's `me/identifier` does, with this application's hook.
fn change_finish(w: &World, me: &Caller, state: &str, code: &str) -> Result<String, AppError> {
    in_ctx(&w.m, None, |ctx| {
        block_on(async {
            let fresh = me.who.fresh::<{ codes::CHANGE_FRESH }>(ctx.now).map_err(|_| AppError::Auth(Code::StepUp))?;
            let store = AuthStore(w.m.store.clone());
            let done =
                codes::change_finish(ctx, &store, &mut Dice(&w.m.app), &Outbox, fresh, None, state, code).await?;
            match done.out {
                Checked::Wrong => {
                    w.m.store.commit(Batch::auth(done.writes)).await?;
                    Err(AppError::WrongCode)
                }
                Checked::Right(address) => {
                    let user = me.who.in_person()?;
                    w.m.app.commit_identifier(user, &address, done.writes).await.map(|()| address.display)
                }
            }
        })
    })
}

#[test]
fn an_invite_names_one_address_and_is_mailed_with_mail() {
    let w = world();
    let made = block_on(w.m.app.host_invite(" Jane.Doe@Example.COM", true)).unwrap();
    assert!(made.mailed && made.link.starts_with("https://secrets.example.com/signup?invite="));
    assert_eq!(made.address, "Jane.Doe@example.com");
    let invites = block_on(w.m.store.find_by::<Invite>("creator", None::<UserId>.store())).unwrap();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].row.identifier.as_deref(), Some("jane.doe@example.com"), "the key: lower case");
    let mails = queued(&w.m.store);
    assert_eq!(mails.len(), 1);
    let (to, mail) = &mails[0];
    assert_eq!(to, "Jane.Doe@example.com");
    assert!(matches!(mail, Mail::Invite { link, by: None, .. } if *link == made.link));
    assert_eq!(block_on(w.m.app.host_invite("ALICE@example.com", false)), Err(AppError::Conflict(Conflict::Duplicate)));
    assert_eq!(block_on(w.m.app.host_invite("alice", false)), Err(AppError::Auth(Code::InvalidRequest)));

    let off = world_with(mem_app_with(Limits::default(), None));
    let made = block_on(off.m.app.host_invite("jane@example.com", false)).unwrap();
    assert!(!made.mailed);
    assert_eq!(queued(&off.m.store), vec![], "without [mail], nothing is queued");
}

#[test]
fn only_admins_invite_from_the_web_and_never_an_admin() {
    let w = world();
    let by_alice = block_on(w.m.app.invite(&caller(w.alice.principal()), "jane@example.com"));
    assert_eq!(by_alice, Err(AppError::Forbidden));
    block_on(w.m.app.invite(&caller(w.admin.principal()), "jane@example.com")).unwrap();
    let invites = block_on(w.m.store.find_by::<Invite>("tenant", auth_chad_core::Tenant::ROOT.store())).unwrap();
    assert!(!secrets_server_app::makes_admin(&invites[0].row.data));
    assert!(matches!(&queued(&w.m.store)[0].1, Mail::Invite { by: Some(by), .. } if by == "root"));
}

#[test]
fn a_mailed_code_proves_a_new_address_once() {
    let w = world();
    let me = caller(w.alice.principal());
    let state = change_start(&w, &me, "Alice.New@Example.com").unwrap();
    assert_eq!(queued(&w.m.store).last().unwrap().0, "Alice.New@example.com", "the code goes to the new address");
    let code = last_code(&w);
    let wrong = if code == "000000" { "000001" } else { "000000" };
    assert_eq!(change_finish(&w, &me, &state, wrong), Err(AppError::WrongCode));
    assert_eq!(change_finish(&w, &me, &state, &code), Err(AppError::Auth(Code::Ceremony)), "used up");
    assert_eq!(email(&w, &w.alice).as_deref(), Some("alice@example.com"));

    let state = change_start(&w, &me, "Alice.New@Example.com").unwrap();
    let code = last_code(&w);
    let other = caller(w.admin.principal());
    assert_eq!(change_finish(&w, &other, &state, &code), Err(AppError::Forbidden));
    assert_eq!(change_finish(&w, &me, &state, &format!(" {code} ")).unwrap(), "Alice.New@example.com");
    assert_eq!(email(&w, &w.alice).as_deref(), Some("Alice.New@example.com"));
    assert_eq!(identifier(&w, &w.alice).as_deref(), Some("alice.new@example.com"));
    assert!(block_on(w.m.app.user_by_email(&other, "alice.new@EXAMPLE.com")).is_ok());
    assert_eq!(block_on(w.m.app.user_by_email(&other, "alice@example.com")).err(), Some(AppError::NotFound));
    assert_eq!(change_finish(&w, &me, &state, &code), Err(AppError::Auth(Code::Ceremony)));
    let forged = format!("{state}x");
    assert_eq!(change_finish(&w, &me, &forged, &code), Err(AppError::Auth(Code::Ceremony)));
}

#[test]
fn codes_expire_are_rate_limited_and_need_mail() {
    let w = world();
    let me = caller(w.alice.principal());
    let state = change_start(&w, &me, "a1@example.com").unwrap();
    let code = last_code(&w);
    w.m.clock.advance(secrets_server_app::CODE_MINUTES * 60);
    assert_eq!(change_finish(&w, &me, &state, &code), Err(AppError::Auth(Code::Ceremony)), "expired");
    change_start(&w, &me, "a2@example.com").unwrap();
    change_start(&w, &me, "a3@example.com").unwrap();
    assert_eq!(change_start(&w, &me, "a4@example.com"), Err(AppError::Auth(Code::RateLimited)));
    let admin = caller(w.admin.principal());
    let taken = change_start(&w, &admin, "Alice@example.com").unwrap();
    assert!(!taken.is_empty(), "an address of another account gets the same answer");
    assert_eq!(
        queued(&w.m.store).last().cloned(),
        Some(("Alice@example.com".into(), Mail::AddressTaken { address: "Alice@example.com".into() })),
        "and its owner gets a notice without a code"
    );
    assert_eq!(change_finish(&w, &admin, &taken, "123456"), Err(AppError::WrongCode), "no code is right");
    assert_eq!(change_start(&w, &me, "nope"), Err(AppError::Auth(Code::InvalidRequest)));
}

#[test]
fn the_host_gives_an_old_account_an_address() {
    let w = world();
    let carol = Person::new(3);
    block_on(seed_legacy_user(&w.m.store, &carol, "carol", false));
    let me = caller(w.alice.principal());
    assert_eq!(block_on(w.m.app.user_by_email(&me, "carol")).err(), Some(AppError::NotFound), "no handles");
    assert_eq!(email(&w, &carol), None);
    let change = block_on(w.m.app.set_email("@Carol", "Carol@Example.com")).unwrap();
    assert_eq!((change.before, change.after.as_str()), (None, "Carol@example.com"));
    assert_eq!(identifier(&w, &carol).as_deref(), Some("carol@example.com"));
    let (found, keys) = block_on(w.m.app.user_by_email(&me, "carol@example.com")).unwrap();
    assert_eq!((found.id, found.profile.email.as_deref()), (carol.id, Some("Carol@example.com")));
    assert_eq!(keys, carol.public());
    assert_eq!(block_on(w.m.app.set_email("carol", "c@example.com")), Err(AdminError::NotFound), "the handle is gone");
    assert_eq!(block_on(w.m.app.set_email("carol@example.com", "alice@example.com")), Err(AdminError::Taken));
    assert_eq!(block_on(w.m.app.set_email("carol@example.com", "carol")), Err(AdminError::Address));
    let again = block_on(w.m.app.set_email("carol@example.com", "carol@example.com")).unwrap();
    assert_eq!(again.before.as_deref(), Some("Carol@example.com"), "its own address is not taken");
    assert_eq!(block_on(w.m.app.find_account("carol@EXAMPLE.com")), Some(UserId(*carol.id.as_bytes())));
}

#[test]
fn an_old_account_is_found_by_its_handle_for_a_recovery() {
    let w = world();
    let carol = Person::new(3);
    block_on(seed_legacy_user(&w.m.store, &carol, "carol", false));
    assert_eq!(block_on(w.m.app.find_account("carol")), Some(UserId(*carol.id.as_bytes())));
    assert_eq!(block_on(w.m.app.find_account("alice")), None, "an account with an address only by it");
    assert_eq!(block_on(w.m.app.find_account("Alice@example.com")), Some(UserId(*w.alice.id.as_bytes())));
}

#[test]
fn lookups_have_a_daily_cap_per_account() {
    let w = world();
    let me = caller(w.admin.principal());
    let cap = secrets_server_app::SignupSettings::default().lookups_per_day;
    for n in 0..cap {
        if n % 25 == 24 {
            w.m.clock.advance(60);
        }
        block_on(w.m.app.user_by_email(&me, &format!("nobody{n}@example.com"))).err();
    }
    w.m.clock.advance(60);
    let over = block_on(w.m.app.user_by_email(&me, "alice@example.com")).err();
    assert_eq!(over, Some(AppError::Auth(Code::RateLimited)), "misses count too");
    assert!(block_on(w.m.app.user_by_email(&caller(w.alice.principal()), "root@example.com")).is_ok(), "per account");
    w.m.clock.advance(24 * 60 * 60);
    assert!(block_on(w.m.app.user_by_email(&me, "alice@example.com")).is_ok());
}

#[test]
fn lookups_are_exact_and_rate_limited() {
    let w = world();
    let me = caller(w.admin.principal());
    for _ in 0..LOOKUPS_PER_MINUTE {
        block_on(w.m.app.user_by_email(&me, "alice@example.com")).unwrap();
    }
    assert_eq!(
        block_on(w.m.app.user_by_email(&me, "alice@example.com")).err(),
        Some(AppError::Auth(Code::RateLimited))
    );
    w.m.clock.advance(60);
    assert!(block_on(w.m.app.user_by_email(&me, "alice@example.com")).is_ok());
    for inexact in ["alice@", "alice@example", "ALICE", "alice@example.co", "lice@example.com"] {
        assert_eq!(block_on(w.m.app.user_by_email(&me, inexact)).err(), Some(AppError::NotFound), "{inexact}");
    }
}

#[test]
fn notices_go_to_the_address_of_the_account() {
    let w = world();
    let (entries, wraps) = new_project(&w.alice, &PROJECT);
    block_on(w.m.app.create_project(&w.alice.principal(), &entries, &wraps)).unwrap();
    let head = entries.last().unwrap().head().unwrap();
    let add =
        EntryBody::MemberAdd { user_id: w.admin.id, identity_fpr: w.admin.public().fingerprint(), role: Role::Writer };
    let entries = chain(&w.alice, &PROJECT, Some(head), vec![add]);
    let wraps = [wrap(&PROJECT, &ENV, 1, w.admin.principal(), &w.admin.public())];
    block_on(w.m.app.append_log(&w.alice.principal(), &PROJECT, head.seq, &entries, &wraps, &[])).unwrap();
    let member = Mail::Member { by: "alice".into(), project: "app".into(), role: "writer".into() };
    assert_eq!(queued(&w.m.store), vec![("root@example.com".into(), member.clone())]);
    block_on(w.m.app.commit_recovery(UserId(*w.alice.id.as_bytes()), Vec::new())).unwrap();
    let options = secrets_server_app::AccessOptions { disable: true, revoke_machines: false, apply: true };
    block_on(w.m.app.set_access("alice@example.com", options)).unwrap();
    let to_alice = |m: Mail| ("alice@example.com".to_owned(), m);
    let to_root = ("root@example.com".to_owned(), member);
    assert_eq!(queued(&w.m.store), vec![to_root, to_alice(Mail::Recovery), to_alice(Mail::Disabled)]);
}

#[test]
fn notices_can_be_turned_off_one_by_one() {
    let only_disabled = Notices::NONE.with(Notice::Disabled);
    let w = world_with(mem_app_with(Limits::default(), Some(MailSettings { notices: only_disabled })));
    block_on(w.m.app.commit_recovery(UserId(*w.alice.id.as_bytes()), Vec::new())).unwrap();
    assert_eq!(queued(&w.m.store), vec![]);
    let options = secrets_server_app::AccessOptions { disable: true, revoke_machines: false, apply: true };
    block_on(w.m.app.set_access("alice@example.com", options)).unwrap();
    assert_eq!(queued(&w.m.store), vec![("alice@example.com".into(), Mail::Disabled)]);
}

#[test]
fn delivery_renders_sends_and_retries() {
    let w = world();
    block_on(w.m.app.host_invite("jane@example.com", false)).unwrap();
    let rows = block_on(w.m.store.find_by::<auth_chad_core::rows::Outbox>("attempts", 0u32.store())).unwrap();
    let row = &rows[0].row;
    w.m.mail.fail(true);
    assert!(!block_on(w.m.app.deliver(&row.kind, &row.to, &row.data)), "a failed send tries again");
    w.m.mail.fail(false);
    assert!(block_on(w.m.app.deliver(&row.kind, &row.to, &row.data)));
    let sent = w.m.mail.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "jane@example.com");
    assert!(sent[0].subject.contains("secrets.example.com") && sent[0].html.contains("signup?invite="));
    assert!(block_on(w.m.app.deliver("other.kind", "x@example.com", "{}")), "not ours: dropped");
    assert_eq!(w.m.mail.sent().len(), 1);
    assert_eq!(block_on(w.m.app.mail_test("jane@example.com")).unwrap(), "jane@example.com");
    assert_eq!(w.m.mail.sent()[1].subject, "Test mail from secrets.example.com");
    w.m.mail.fail(true);
    assert_eq!(block_on(w.m.app.mail_test("jane@example.com")), Err(AppError::MailFailed));
    let off = world_with(mem_app_with(Limits::default(), None));
    assert_eq!(block_on(off.m.app.mail_test("jane@example.com")), Err(AppError::MailOff));
}

#[test]
fn only_ascii_addresses_so_case_folding_cannot_alias_another() {
    let w = world();
    let kelvin = "\u{212A}im@example.com";
    assert_eq!(block_on(w.m.app.host_invite(kelvin, false)).err(), Some(AppError::Auth(Code::InvalidRequest)));
    assert_eq!(block_on(w.m.app.set_email("alice@example.com", kelvin)), Err(AdminError::Address));
    let me = caller(w.alice.principal());
    for unicode in [kelvin, "j\u{e4}ne@example.com", "jane@b\u{fc}cher.example"] {
        assert_eq!(change_start(&w, &me, unicode), Err(AppError::Auth(Code::InvalidRequest)), "{unicode}");
    }
    assert!(block_on(w.m.app.host_invite("kim@xn--bcher-kva.example", false)).is_ok(), "punycode");
}

#[test]
fn codes_have_a_daily_cap_per_account_and_per_address() {
    let w = world();
    let me = caller(w.alice.principal());
    for n in 0..secrets_server_app::CODES_PER_DAY {
        change_start(&w, &me, &format!("new{n}@example.com")).unwrap();
        w.m.clock.advance(60);
    }
    assert_eq!(change_start(&w, &me, "one-more@example.com"), Err(AppError::TooManyCodes), "the account");
    let other = caller(w.admin.principal());
    assert!(change_start(&w, &other, "one-more@example.com").is_ok(), "another account");
    w.m.clock.advance(24 * 60 * 60);
    let me = fresh(&w, &w.alice);
    assert!(change_start(&w, &me, "one-more@example.com").is_ok(), "a day later");

    let w = world();
    let target = "wanted@example.com";
    for n in 0..secrets_server_app::CODES_PER_DAY {
        let who = if n % 2 == 0 { caller(w.alice.principal()) } else { caller(w.admin.principal()) };
        change_start(&w, &who, target).unwrap();
        w.m.clock.advance(60);
    }
    assert_eq!(change_start(&w, &caller(w.alice.principal()), target), Err(AppError::TooManyCodes), "the address");
}

#[test]
fn five_wrong_codes_close_an_address_for_a_day() {
    let w = world();
    let me = caller(w.alice.principal());
    let target = "guessed@example.com";
    for _ in 0..secrets_server_app::WRONG_CODES_PER_DAY {
        let state = change_start(&w, &me, target).unwrap();
        let wrong = if last_code(&w) == "000000" { "000001" } else { "000000" };
        assert_eq!(change_finish(&w, &me, &state, wrong), Err(AppError::WrongCode));
        w.m.clock.advance(60);
    }
    assert_eq!(change_start(&w, &me, target), Err(AppError::TooManyCodes));
    assert_eq!(change_start(&w, &caller(w.admin.principal()), target), Err(AppError::TooManyCodes));
    assert!(change_start(&w, &me, "other@example.com").is_ok(), "only that address");
    w.m.clock.advance(24 * 60 * 60);
    assert!(change_start(&w, &fresh(&w, &w.alice), target).is_ok(), "a day later");
}

/// A caller whose passkey use is now.
fn fresh(w: &World, p: &Person) -> secrets_server_app::Caller {
    secrets_store_tests::fixtures::caller_at(p.principal(), Some(secrets_core::ports::Clock::now(&*w.m.clock).0))
}

#[test]
fn a_new_address_needs_a_recent_passkey_and_the_old_address_hears_of_it() {
    let w = world();
    let old_login = caller(w.alice.principal());
    w.m.clock.advance(16 * 60);
    assert_eq!(change_start(&w, &old_login, "alice.new@example.com"), Err(AppError::Auth(Code::StepUp)));
    assert_eq!(change_finish(&w, &old_login, "x.y", "123456"), Err(AppError::Auth(Code::StepUp)));
    let me = fresh(&w, &w.alice);
    let state = change_start(&w, &me, "Alice.New@example.com").unwrap();
    change_finish(&w, &me, &state, &last_code(&w)).unwrap();
    let notice = Mail::AddressChanged { new: "A\u{2026}@example.com".into() };
    assert_eq!(queued(&w.m.store).last().cloned(), Some(("alice@example.com".into(), notice)));
}
