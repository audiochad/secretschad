/// The guide that `secrets-server agent` prints.
pub const GUIDE: &str = include_str!("../agent.md");

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::GUIDE;

    const PLACEHOLDERS: [(&str, &str); 8] = [
        ("<deployment>", "edge"),
        ("<domain>", "secrets.example.com"),
        ("<api-domain>", "secrets-api.example.com"),
        ("<dir>", "secrets-setup"),
        ("<database>", "postgres:///secrets?host=/run/postgresql"),
        ("<listen>", "127.0.0.1:9000"),
        ("<handle>", "alex"),
        ("<email>", "alex@example.com"),
    ];

    fn server_commands() -> Vec<String> {
        let mut commands = Vec::new();
        let mut code = false;
        for line in GUIDE.lines().map(str::trim) {
            if line.starts_with("```") {
                code = line == "```sh";
                continue;
            }
            let line = line.split(" #").next().unwrap_or_default();
            let line = line.strip_prefix("sudo -u secrets ").unwrap_or(line);
            let first = line.split_whitespace().next().unwrap_or_default();
            if code && first.rsplit('/').next() == Some("secrets-server") {
                commands.push(PLACEHOLDERS.iter().fold(line.to_owned(), |l, (from, to)| l.replace(from, to)));
            }
        }
        commands
    }

    #[test]
    fn every_command_in_the_guide_parses() {
        let commands = server_commands();
        assert_eq!(commands.len(), 15);
        for line in commands {
            assert!(!line.contains('<') && !line.contains('>'), "{line}");
            let args: Vec<String> = line.split_whitespace().skip(1).map(str::to_owned).collect();
            assert!(crate::command(&args).is_ok(), "{line}");
        }
    }

    #[test]
    fn guide_has_the_rules_and_exit_codes() {
        for text in [
            "setup",
            "--dry-run",
            "admin invite <email> --admin",
            "admin set-email",
            "admin mail-test",
            "admin mail-status",
            "admin suites",
            "admin forget-past-wraps --dry-run",
            "x25519_wraps_until",
            "--mail-worker separate",
            "admin disable",
            "SHA256SUMS",
            "/healthz",
            "| 2 |",
            "| 5 |",
            "Never delete",
        ] {
            assert!(GUIDE.contains(text), "{text}");
        }
    }
}
