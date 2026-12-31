use crate::github::State;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Good,
    /// Something is not set up. It can be on purpose.
    Note,
    Bad,
}

pub struct Line {
    level: Level,
    what: &'static str,
    text: String,
}

pub fn line(level: Level, what: &'static str, text: impl Into<String>) -> Line {
    Line { level, what, text: text.into() }
}

pub fn gh(state: &State) -> Line {
    match state {
        State::Ready => line(Level::Good, "gh", "installed and logged in"),
        State::LoggedOut => line(Level::Note, "gh", "not logged in: `gh auth login`. Only for machine create --github"),
        State::Missing => {
            line(Level::Note, "gh", "not installed: https://cli.github.com. Only for machine create --github")
        }
    }
}

pub fn render(lines: &[Line]) -> String {
    let row = |l: &Line| {
        let mark = match l.level {
            Level::Good => "ok",
            Level::Note => "note",
            Level::Bad => "FAIL",
        };
        format!("{mark:<5} {:<8} {}\n", l.what, l.text)
    };
    lines.iter().map(row).collect()
}

pub fn code(lines: &[Line]) -> u8 {
    u8::from(lines.iter().any(|l| l.level == Level::Bad))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failure_fails() {
        let lines = [line(Level::Good, "server", "x"), gh(&State::Missing), gh(&State::LoggedOut), gh(&State::Ready)];
        assert_eq!(code(&lines), 0);
        let text = render(&lines);
        assert!(text.starts_with("ok    server   x\nnote  gh       not installed"), "{text}");
        assert!(
            text.contains("note  gh       not logged in") && text.ends_with("ok    gh       installed and logged in\n")
        );
        let bad = [line(Level::Good, "server", "x"), line(Level::Bad, "login", "no")];
        assert!(code(&bad) == 1 && render(&bad).contains("FAIL  login    no"));
    }
}
