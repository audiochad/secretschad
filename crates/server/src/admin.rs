use secrets_core::ports::UnixTime;
use secrets_core::time::rfc3339;
use secrets_server_app::{
    AccessPlan, Activity, EmailChange, Forgotten, MachinePlan, MailStatus, NewInvite, SuiteStatus, UserSummary,
};
use serde_json::{Value, json};

pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum Admin<'a> {
    Invite {
        email: &'a str,
        admin: bool,
    },
    Users {
        json: bool,
    },
    /// `who` is the address of the account, or its old handle while it has none.
    Access {
        who: &'a str,
        disable: bool,
        dry_run: bool,
        revoke_machines: bool,
    },
    Activity {
        limit: u32,
        json: bool,
    },
    SetEmail {
        who: &'a str,
        email: &'a str,
    },
    MailTest {
        email: &'a str,
    },
    MailStatus {
        json: bool,
    },
    Suites {
        json: bool,
    },
    ForgetPastWraps {
        dry_run: bool,
    },
}

fn word(w: &str) -> bool {
    !w.is_empty() && !w.starts_with('-')
}

/// The words after `admin`.
pub fn parse<'a>(words: &[&'a str]) -> Option<Admin<'a>> {
    match words {
        ["invite", email] if word(email) => Some(Admin::Invite { email, admin: false }),
        ["invite", email, "--admin"] | ["invite", "--admin", email] if word(email) => {
            Some(Admin::Invite { email, admin: true })
        }
        ["set-email", who, email] if word(who) && word(email) => Some(Admin::SetEmail { who, email }),
        ["mail-test", email] if word(email) => Some(Admin::MailTest { email }),
        ["mail-status"] => Some(Admin::MailStatus { json: false }),
        ["mail-status", "--json"] => Some(Admin::MailStatus { json: true }),
        ["suites"] => Some(Admin::Suites { json: false }),
        ["suites", "--json"] => Some(Admin::Suites { json: true }),
        ["forget-past-wraps"] => Some(Admin::ForgetPastWraps { dry_run: false }),
        ["forget-past-wraps", "--dry-run"] => Some(Admin::ForgetPastWraps { dry_run: true }),
        ["users"] => Some(Admin::Users { json: false }),
        ["users", "--json"] => Some(Admin::Users { json: true }),
        [verb @ ("disable" | "enable"), rest @ ..] => access(*verb == "disable", rest),
        ["activity", rest @ ..] => activity_args(rest),
        _ => None,
    }
}

fn access<'a>(disable: bool, words: &[&'a str]) -> Option<Admin<'a>> {
    let (mut who, mut dry_run, mut revoke_machines) = (None, false, false);
    for word in words {
        match *word {
            "--dry-run" if !dry_run => dry_run = true,
            "--revoke-machines" if disable && !revoke_machines => revoke_machines = true,
            w if who.is_none() && !w.starts_with('-') => who = Some(w.strip_prefix('@').unwrap_or(w)),
            _ => return None,
        }
    }
    let who = who.filter(|h| !h.is_empty())?;
    Some(Admin::Access { who, disable, dry_run, revoke_machines })
}

fn activity_args<'a>(mut words: &[&str]) -> Option<Admin<'a>> {
    let (mut limit, mut json) = (None, false);
    loop {
        words = match words {
            [] => break,
            ["--json", rest @ ..] if !json => {
                json = true;
                rest
            }
            ["--limit", n, rest @ ..] if limit.is_none() => {
                limit = Some(n.parse::<u32>().ok().filter(|n| (1..=MAX_LIMIT).contains(n))?);
                rest
            }
            _ => return None,
        };
    }
    Some(Admin::Activity { limit: limit.unwrap_or(DEFAULT_LIMIT), json })
}

fn time(t: UnixTime) -> String {
    rfc3339(t).as_str().into()
}

fn lines(rows: impl Iterator<Item = String>) -> String {
    rows.map(|r| r + "\n").collect()
}

fn json_lines(value: &Value) -> String {
    format!("{value}\n")
}

pub fn users(users: &[UserSummary], as_json: bool) -> String {
    if as_json {
        let rows: Vec<Value> = users
            .iter()
            .map(|u| {
                json!({
                    "email": u.email,
                    "handle": u.handle,
                    "display_name": u.display_name,
                    "created": time(u.created),
                    "last_seen": u.last_seen.map(time),
                    "admin": u.admin,
                    "disabled": u.disabled,
                    "projects": u.projects,
                    "devices": u.devices,
                })
            })
            .collect();
        return json_lines(&Value::Array(rows));
    }
    lines(users.iter().map(|u| {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            name(u),
            u.display_name,
            time(u.created),
            u.last_seen.map_or_else(|| "-".into(), time),
            if u.admin { "admin" } else { "-" },
            if u.disabled { "disabled" } else { "enabled" },
            u.projects,
            u.devices,
        )
    }))
}

/// The address of an account, or `@handle (no email)` for an account from before addresses.
fn name(u: &UserSummary) -> String {
    match (&u.email, &u.handle) {
        (Some(email), _) => email.clone(),
        (None, Some(handle)) => format!("@{handle} (no email)"),
        (None, None) => "-".into(),
    }
}

pub fn invite(made: &NewInvite) -> String {
    let sent = if made.mailed {
        format!("mailed to {}", made.address)
    } else {
        format!("for {}: send it over a channel you trust ([mail] is off)", made.address)
    };
    format!("{}\n{sent}, works once until {}\n", made.link, time(made.expires))
}

pub fn email_change(change: &EmailChange) -> String {
    match &change.before {
        Some(before) => format!("{before} is now {}\n", change.after),
        None => format!("the account now has the address {}\n", change.after),
    }
}

pub fn activity(rows: &[Activity], as_json: bool, ips: bool) -> String {
    let ip = |a: &Activity| a.ip.clone().filter(|_| ips);
    if as_json {
        let rows: Vec<Value> = rows
            .iter()
            .map(|a| json!({ "time": time(a.time), "who": a.who, "action": a.action, "ip": ip(a) }))
            .collect();
        return json_lines(&Value::Array(rows));
    }
    lines(rows.iter().map(|a| {
        let who = a.who.as_deref().unwrap_or("-");
        let mut row = format!("{}\t{who}\t{}", time(a.time), a.action);
        if ips {
            row.push('\t');
            row.push_str(ip(a).as_deref().unwrap_or("-"));
        }
        row
    }))
}

/// The outbox: `mode` is who sends (`off`, `in-process` or `separate`). No address and no content.
pub fn mail_status(status: &MailStatus, mode: &str, as_json: bool) -> String {
    if as_json {
        return json_lines(&json!({
            "mail": mode,
            "waiting": status.waiting,
            "oldest_age_seconds": status.oldest_age,
            "retried": status.retried,
        }));
    }
    let oldest = status.oldest_age.map_or_else(|| "-".into(), |a| a.to_string());
    format!("mail\t{mode}\nwaiting\t{}\noldest_age_seconds\t{oldest}\nretried\t{}\n", status.waiting, status.retried)
}

/// What a cleanup of wraps that serve no one did, or would do (`dry_run`): counts only, no name and no ID.
pub fn forgotten(f: &Forgotten, dry_run: bool) -> String {
    let verb = if dry_run { "would delete" } else { "deleted" };
    format!(
        "{verb} {} wraps that serve no one in {} projects; skipped {} projects (log not verified or changed)\n",
        f.wraps, f.projects, f.skipped
    )
}

/// How far the instance moved to the post-quantum formats: counts only, no name and no ID.
pub fn suites(s: &SuiteStatus, as_json: bool) -> String {
    if as_json {
        return json_lines(&json!({
            "device_envelopes": {
                "xwing": s.envelopes_xwing,
                "x25519": s.envelopes_x25519,
                "none": s.devices_without_envelope,
            },
            "recovery_verifiers": { "composite": s.recovery_composite, "ed25519_only": s.recovery_ed25519_only },
            "wraps": {
                "xwing": s.wraps_xwing,
                "x25519": s.wraps_x25519,
                "x25519_rewrappable": s.wraps_x25519_rewrappable,
            },
            "key_sets_without_xwing": s.key_sets_without_xwing,
            "projects_unverified": s.projects_unverified,
        }));
    }
    let rows = [
        ("device_envelopes_xwing", s.envelopes_xwing),
        ("device_envelopes_x25519", s.envelopes_x25519),
        ("devices_without_envelope", s.devices_without_envelope),
        ("recovery_verifiers_composite", s.recovery_composite),
        ("recovery_verifiers_ed25519_only", s.recovery_ed25519_only),
        ("wraps_xwing", s.wraps_xwing),
        ("wraps_x25519", s.wraps_x25519),
        ("wraps_x25519_rewrappable", s.wraps_x25519_rewrappable),
        ("key_sets_without_xwing", s.key_sets_without_xwing),
        ("projects_unverified", s.projects_unverified),
    ];
    rows.iter().fold(String::new(), |mut out, (name, n)| {
        use std::fmt::Write as _;
        writeln!(out, "{name}\t{n}").ok();
        out
    })
}

fn machine(m: &MachinePlan) -> String {
    let projects: Vec<String> =
        m.projects.iter().map(|p| format!("project {}: {}", p.name, p.environments.join(", "))).collect();
    let grants = if projects.is_empty() { "no grants".into() } else { projects.join("; ") };
    format!("revoke machine {} ({grants})", m.name)
}

pub fn plan(plan: &AccessPlan, dry_run: bool) -> String {
    let who = &plan.name;
    let verb = if plan.disable { "disable" } else { "enable" };
    if !plan.changed {
        return format!("{who} is {verb}d already: nothing to do\n");
    }
    let mut lines = vec![format!("{verb} {who}")];
    if plan.disable {
        lines.push(format!("end every session and token of {who}"));
        lines.push(format!("revoke {} user devices", plan.devices));
        lines.push(format!("delete {} open server invites of {who}", plan.invites));
        if plan.revoke_machines {
            lines.extend(plan.machines.iter().map(machine));
        }
        lines.push(format!("mark {} environments in {} projects rotation_required", plan.environments, plan.projects));
        if !plan.revoke_machines && !plan.machines.is_empty() {
            let names: Vec<&str> = plan.machines.iter().map(|m| m.name.as_str()).collect();
            lines.push(format!(
                "{} machines that {who} approved stay active ({}): --revoke-machines revokes them",
                names.len(),
                names.join(", ")
            ));
        }
        if plan.member_of > 0 {
            lines.push(format!(
                "{who} stays a member of {} projects: an owner should remove them as a member, so that later rotations do not seal keys to their identity",
                plan.member_of
            ));
        }
    } else {
        lines.push(format!("{who} can log in again with a passkey; revoked devices stay revoked"));
    }
    lines.push((if dry_run { "dry run: nothing changed" } else { "done" }).into());
    lines.into_iter().map(|l| l + "\n").collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_admin_commands() {
        let jane = "jane@example.com";
        assert_eq!(parse(&["invite", jane, "--admin"]), Some(Admin::Invite { email: jane, admin: true }));
        assert_eq!(parse(&["invite", "--admin", jane]), Some(Admin::Invite { email: jane, admin: true }));
        assert_eq!(parse(&["invite", jane]), Some(Admin::Invite { email: jane, admin: false }));
        assert_eq!(parse(&["set-email", "alice", jane]), Some(Admin::SetEmail { who: "alice", email: jane }));
        assert_eq!(parse(&["mail-test", jane]), Some(Admin::MailTest { email: jane }));
        assert_eq!(parse(&["users", "--json"]), Some(Admin::Users { json: true }));
        assert_eq!(parse(&["mail-status"]), Some(Admin::MailStatus { json: false }));
        assert_eq!(parse(&["mail-status", "--json"]), Some(Admin::MailStatus { json: true }));
        assert_eq!(parse(&["suites"]), Some(Admin::Suites { json: false }));
        assert_eq!(parse(&["suites", "--json"]), Some(Admin::Suites { json: true }));
        assert_eq!(parse(&["forget-past-wraps"]), Some(Admin::ForgetPastWraps { dry_run: false }));
        assert_eq!(parse(&["forget-past-wraps", "--dry-run"]), Some(Admin::ForgetPastWraps { dry_run: true }));
        assert_eq!(
            parse(&["disable", "@alice"]),
            Some(Admin::Access { who: "alice", disable: true, dry_run: false, revoke_machines: false })
        );
        assert_eq!(
            parse(&["enable", "--dry-run", "alice"]),
            Some(Admin::Access { who: "alice", disable: false, dry_run: true, revoke_machines: false })
        );
        assert_eq!(
            parse(&["disable", "--revoke-machines", "alice", "--dry-run"]),
            Some(Admin::Access { who: "alice", disable: true, dry_run: true, revoke_machines: true })
        );
        assert_eq!(parse(&["activity"]), Some(Admin::Activity { limit: DEFAULT_LIMIT, json: false }));
        assert_eq!(parse(&["activity", "--json", "--limit", "5"]), Some(Admin::Activity { limit: 5, json: true }));
        for bad in [
            &["users", "--all"][..],
            &["invite"],
            &["invite", "--admin"],
            &["invite", "a@example.com", "--admin", "--admin"],
            &["set-email", "alice"],
            &["mail-test"],
            &["mail-test", "--x"],
            &["mail-status", "--all"],
            &["mail-status", "--json", "--json"],
            &["suites", "--all"],
            &["suites", "PROJECT"],
            &["forget-past-wraps", "--json"],
            &["disable"],
            &["disable", "--dry-run"],
            &["disable", "a", "b"],
            &["disable", "@"],
            &["enable", "alice", "--revoke-machines"],
            &["disable", "alice", "--dry-run", "--dry-run"],
            &["activity", "--limit", "0"],
            &["activity", "--limit", "x"],
            &["activity", "--limit"],
            &["activity", "--json", "--json"],
            &["delete", "alice"],
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    fn summary() -> UserSummary {
        UserSummary {
            email: Some("alice@example.com".into()),
            handle: None,
            display_name: "Alice".into(),
            created: UnixTime(0),
            last_seen: None,
            admin: true,
            disabled: false,
            projects: 2,
            devices: 1,
        }
    }

    #[test]
    fn formats_users() {
        assert_eq!(
            users(&[summary()], false),
            "alice@example.com\tAlice\t1970-01-01T00:00:00Z\t-\tadmin\tenabled\t2\t1\n"
        );
        let old = UserSummary { email: None, handle: Some("bob".into()), ..summary() };
        assert!(users(&[old], false).starts_with("@bob (no email)\tAlice\t"));
        let parsed: Value = serde_json::from_str(&users(&[summary()], true)).unwrap();
        assert_eq!(parsed[0]["last_seen"], Value::Null);
        assert_eq!(parsed[0]["projects"], 2);
    }

    #[test]
    fn formats_the_cleanup_counts() {
        let f = Forgotten { wraps: 7, projects: 2, skipped: 1 };
        assert_eq!(
            forgotten(&f, true),
            "would delete 7 wraps that serve no one in 2 projects; skipped 1 projects (log not verified or changed)\n"
        );
        assert!(forgotten(&f, false).starts_with("deleted 7 wraps"));
    }

    #[test]
    fn formats_the_suite_counts() {
        let s = SuiteStatus {
            envelopes_xwing: 3,
            envelopes_x25519: 1,
            recovery_composite: 4,
            recovery_ed25519_only: 2,
            wraps_xwing: 10,
            wraps_x25519: 5,
            wraps_x25519_rewrappable: 4,
            key_sets_without_xwing: 1,
            ..SuiteStatus::default()
        };
        let text = suites(&s, false);
        assert!(text.starts_with("device_envelopes_xwing\t3\ndevice_envelopes_x25519\t1\n"), "{text}");
        assert!(text.contains("\nwraps_x25519_rewrappable\t4\nkey_sets_without_xwing\t1\n"), "{text}");
        let parsed: Value = serde_json::from_str(&suites(&s, true)).unwrap();
        assert_eq!(parsed["recovery_verifiers"]["ed25519_only"], 2);
        assert_eq!(parsed["wraps"]["x25519_rewrappable"], 4);
        assert_eq!(parsed["device_envelopes"]["none"], 0);
    }

    #[test]
    fn formats_the_mail_status() {
        let status = MailStatus { waiting: 3, oldest_age: Some(125), retried: 1 };
        assert_eq!(
            mail_status(&status, "separate", false),
            "mail\tseparate\nwaiting\t3\noldest_age_seconds\t125\nretried\t1\n"
        );
        assert_eq!(
            mail_status(&MailStatus::default(), "off", false),
            "mail\toff\nwaiting\t0\noldest_age_seconds\t-\nretried\t0\n"
        );
        let parsed: Value = serde_json::from_str(&mail_status(&status, "in-process", true)).unwrap();
        assert_eq!(parsed, json!({ "mail": "in-process", "waiting": 3, "oldest_age_seconds": 125, "retried": 1 }));
    }

    #[test]
    fn activity_shows_addresses_only_when_kept() {
        let row = Activity {
            time: UnixTime(60),
            who: Some("alice@example.com".into()),
            action: "login".into(),
            ip: Some("192.0.2.1".into()),
        };
        assert_eq!(
            activity(std::slice::from_ref(&row), false, true),
            "1970-01-01T00:01:00Z\talice@example.com\tlogin\t192.0.2.1\n"
        );
        assert!(!activity(std::slice::from_ref(&row), false, false).contains("192.0.2.1"));
        assert!(!activity(std::slice::from_ref(&row), true, false).contains("192.0.2.1"));
        let host = Activity { who: None, ip: None, action: "invite_create".into(), ..row };
        assert_eq!(activity(&[host], false, true), "1970-01-01T00:01:00Z\t-\tinvite_create\t-\n");
    }

    #[test]
    fn plans_say_what_changes() {
        let ci = MachinePlan {
            name: "ci".into(),
            projects: vec![secrets_server_app::MachineProject {
                name: "shop".into(),
                environments: vec!["prod".into()],
            }],
        };
        let p = AccessPlan {
            name: "alice@example.com".into(),
            disable: true,
            changed: true,
            devices: 2,
            projects: 1,
            environments: 3,
            invites: 1,
            member_of: 1,
            machines: vec![ci],
            revoke_machines: false,
        };
        let dry = plan(&p, true);
        assert!(dry.contains("revoke 2 user devices") && dry.contains("3 environments in 1 projects"), "{dry}");
        assert!(dry.contains("delete 1 open server invites"));
        assert!(
            dry.contains("1 machines that alice@example.com approved stay active (ci): --revoke-machines revokes them")
        );
        assert!(
            dry.contains("alice@example.com stays a member of 1 projects: an owner should remove them as a member")
        );
        assert!(!dry.contains("revoke machine"));
        assert!(dry.ends_with("dry run: nothing changed\n"));
        let revoking = plan(&AccessPlan { revoke_machines: true, ..p.clone() }, true);
        assert!(revoking.contains("revoke machine ci (project shop: prod)\n") && !revoking.contains("stay active"));
        assert_eq!(
            plan(&AccessPlan { changed: false, ..p.clone() }, false),
            "alice@example.com is disabled already: nothing to do\n"
        );
        assert!(plan(&AccessPlan { disable: false, ..p }, false).contains("revoked devices stay revoked"));
    }

    #[test]
    fn formats_invites_and_changes() {
        let made = NewInvite {
            address: "jane@example.com".into(),
            link: "https://secrets.example.com/signup?invite=t".into(),
            expires: UnixTime(0),
            mailed: false,
        };
        assert_eq!(
            invite(&made),
            "https://secrets.example.com/signup?invite=t\nfor jane@example.com: send it over a channel you trust ([mail] is off), works once until 1970-01-01T00:00:00Z\n"
        );
        assert!(invite(&NewInvite { mailed: true, ..made }).contains("\nmailed to jane@example.com, works once"));
        let change = EmailChange { before: None, after: "jane@example.com".into() };
        assert_eq!(email_change(&change), "the account now has the address jane@example.com\n");
        let again = EmailChange { before: Some("jane@example.com".into()), after: "j@example.com".into() };
        assert_eq!(email_change(&again), "jane@example.com is now j@example.com\n");
    }
}
