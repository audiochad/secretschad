use secrets_core::ports::UnixTime;
use secrets_core::time::rfc3339;
use secrets_server_app::{AccessPlan, Activity, UserSummary};
use serde_json::{Value, json};

pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum Admin<'a> {
    Invite { admin: bool },
    Users { json: bool },
    Access { handle: &'a str, disable: bool, dry_run: bool },
    Activity { limit: u32, json: bool },
}

/// The words after `admin`.
pub fn parse<'a>(words: &[&'a str]) -> Option<Admin<'a>> {
    match words {
        ["invite"] => Some(Admin::Invite { admin: false }),
        ["invite", "--admin"] => Some(Admin::Invite { admin: true }),
        ["users"] => Some(Admin::Users { json: false }),
        ["users", "--json"] => Some(Admin::Users { json: true }),
        [verb @ ("disable" | "enable"), rest @ ..] => access(*verb == "disable", rest),
        ["activity", rest @ ..] => activity_args(rest),
        _ => None,
    }
}

fn access<'a>(disable: bool, words: &[&'a str]) -> Option<Admin<'a>> {
    let (handle, dry_run) = match words {
        [handle] => (*handle, false),
        [handle, "--dry-run"] | ["--dry-run", handle] => (*handle, true),
        _ => return None,
    };
    let handle = handle.strip_prefix('@').unwrap_or(handle);
    (!handle.is_empty() && !handle.starts_with('-')).then_some(Admin::Access { handle, disable, dry_run })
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
            "@{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            u.handle,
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

pub fn activity(rows: &[Activity], as_json: bool, ips: bool) -> String {
    let ip = |a: &Activity| a.ip.clone().filter(|_| ips);
    if as_json {
        let rows: Vec<Value> = rows
            .iter()
            .map(|a| json!({ "time": time(a.time), "handle": a.handle, "action": a.action, "ip": ip(a) }))
            .collect();
        return json_lines(&Value::Array(rows));
    }
    lines(rows.iter().map(|a| {
        let handle = a.handle.as_ref().map_or_else(|| "-".into(), |h| format!("@{h}"));
        let mut row = format!("{}\t{handle}\t{}", time(a.time), a.action);
        if ips {
            row.push('\t');
            row.push_str(ip(a).as_deref().unwrap_or("-"));
        }
        row
    }))
}

pub fn plan(plan: &AccessPlan, dry_run: bool) -> String {
    let handle = &plan.handle;
    let verb = if plan.disable { "disable" } else { "enable" };
    if !plan.changed {
        return format!("@{handle} is {verb}d already: nothing to do\n");
    }
    let change = if plan.disable {
        format!(
            "end every session and token of @{handle}\nrevoke {} user devices\nmark {} environments in {} projects rotation_required",
            plan.devices, plan.environments, plan.projects
        )
    } else {
        format!("@{handle} can log in again with a passkey; revoked devices stay revoked")
    };
    let end = if dry_run { "dry run: nothing changed" } else { "done" };
    format!("{verb} @{handle}\n{change}\n{end}\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_admin_commands() {
        assert_eq!(parse(&["invite", "--admin"]), Some(Admin::Invite { admin: true }));
        assert_eq!(parse(&["users", "--json"]), Some(Admin::Users { json: true }));
        assert_eq!(
            parse(&["disable", "@alice"]),
            Some(Admin::Access { handle: "alice", disable: true, dry_run: false })
        );
        assert_eq!(
            parse(&["enable", "--dry-run", "alice"]),
            Some(Admin::Access { handle: "alice", disable: false, dry_run: true })
        );
        assert_eq!(parse(&["activity"]), Some(Admin::Activity { limit: DEFAULT_LIMIT, json: false }));
        assert_eq!(parse(&["activity", "--json", "--limit", "5"]), Some(Admin::Activity { limit: 5, json: true }));
        for bad in [
            &["users", "--all"][..],
            &["disable"],
            &["disable", "--dry-run"],
            &["disable", "a", "b"],
            &["disable", "@"],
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
            handle: "alice".into(),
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
        assert_eq!(users(&[summary()], false), "@alice\tAlice\t1970-01-01T00:00:00Z\t-\tadmin\tenabled\t2\t1\n");
        let parsed: Value = serde_json::from_str(&users(&[summary()], true)).unwrap();
        assert_eq!(parsed[0]["last_seen"], Value::Null);
        assert_eq!(parsed[0]["projects"], 2);
    }

    #[test]
    fn activity_shows_addresses_only_when_kept() {
        let row = Activity {
            time: UnixTime(60),
            handle: Some("alice".into()),
            action: "login".into(),
            ip: Some("192.0.2.1".into()),
        };
        assert_eq!(
            activity(std::slice::from_ref(&row), false, true),
            "1970-01-01T00:01:00Z\t@alice\tlogin\t192.0.2.1\n"
        );
        assert!(!activity(std::slice::from_ref(&row), false, false).contains("192.0.2.1"));
        assert!(!activity(std::slice::from_ref(&row), true, false).contains("192.0.2.1"));
        let host = Activity { handle: None, ip: None, action: "invite_create".into(), ..row };
        assert_eq!(activity(&[host], false, true), "1970-01-01T00:01:00Z\t-\tinvite_create\t-\n");
    }

    #[test]
    fn plans_say_what_changes() {
        let p = AccessPlan {
            handle: "alice".into(),
            disable: true,
            changed: true,
            devices: 2,
            projects: 1,
            environments: 3,
        };
        let dry = plan(&p, true);
        assert!(dry.contains("revoke 2 user devices") && dry.contains("3 environments in 1 projects"));
        assert!(dry.ends_with("dry run: nothing changed\n"));
        assert_eq!(
            plan(&AccessPlan { changed: false, ..p.clone() }, false),
            "@alice is disabled already: nothing to do\n"
        );
        assert!(plan(&AccessPlan { disable: false, ..p }, false).contains("revoked devices stay revoked"));
    }
}
