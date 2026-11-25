/// What one source says: the flags, the variables, or the project file.
#[derive(Clone, Copy, Default)]
pub struct Level<'a> {
    pub project: Option<&'a str>,
    /// An environment, or `project/environment`.
    pub env: Option<&'a str>,
}

/// A project is given twice: with `project/environment`, and with another option that counts at least as much.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Conflict;

fn split(env: &str) -> (Option<&str>, &str) {
    env.split_once('/').map_or((None, env), |(project, env)| (Some(project), env))
}

fn first<'a>(levels: &[Level<'a>], of: impl Fn(&Level<'a>) -> Option<&'a str>) -> Option<(usize, &'a str)> {
    levels.iter().enumerate().find_map(|(i, l)| of(l).map(|text| (i, text)))
}

/// The project. The first level that has one wins.
pub fn project<'a>(levels: &[Level<'a>]) -> Result<Option<&'a str>, Conflict> {
    let plain = first(levels, |l| l.project);
    let with_env = first(levels, |l| l.env).and_then(|(i, env)| split(env).0.map(|p| (i, p)));
    match (plain, with_env) {
        (Some((i, _)), Some((j, _))) if i == j => Err(Conflict),
        (Some((i, p)), Some((j, _))) if i < j => Ok(Some(p)),
        (_, Some((_, p))) | (Some((_, p)), None) => Ok(Some(p)),
        (None, None) => Ok(None),
    }
}

/// The environment in that project.
pub fn env<'a>(levels: &[Level<'a>]) -> Result<Option<&'a str>, Conflict> {
    let Some((at, text)) = first(levels, |l| l.env) else { return Ok(None) };
    let (project, env) = split(text);
    let other = first(levels, |l| l.project).is_some_and(|(i, _)| i <= at);
    if project.is_some() && other { Err(Conflict) } else { Ok(Some(env)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Level<'static> = Level { project: None, env: None };

    const fn level<'a>(project: &'a str, env: &'a str) -> Level<'a> {
        Level {
            project: if project.is_empty() { None } else { Some(project) },
            env: if env.is_empty() { None } else { Some(env) },
        }
    }

    #[test]
    fn the_first_source_wins() {
        for (levels, want_project, want_env) in [
            ([NONE, NONE, NONE], Ok(None), Ok(None)),
            ([level("a", "x"), level("b", "y"), level("c", "z")], Ok(Some("a")), Ok(Some("x"))),
            ([NONE, NONE, level("c", "z")], Ok(Some("c")), Ok(Some("z"))),
            ([level("a", ""), level("", "y"), NONE], Ok(Some("a")), Ok(Some("y"))),
            ([level("", "x"), NONE, level("c", "z")], Ok(Some("c")), Ok(Some("x"))),
            ([level("", "s/x"), NONE, NONE], Ok(Some("s")), Ok(Some("x"))),
            ([level("", "s/x"), level("b", "y"), level("c", "z")], Ok(Some("s")), Ok(Some("x"))),
            ([NONE, level("", "s/y"), level("c", "z")], Ok(Some("s")), Ok(Some("y"))),
            ([level("", "s/x,y"), NONE, NONE], Ok(Some("s")), Ok(Some("x,y"))),
            ([level("a", "s/x"), NONE, NONE], Err(Conflict), Err(Conflict)),
            ([level("s", "s/x"), NONE, NONE], Err(Conflict), Err(Conflict)),
        ] {
            assert_eq!((project(&levels), env(&levels)), (want_project, want_env));
        }
    }

    #[test]
    fn an_environment_of_another_project_is_not_used() {
        let levels = [level("a", ""), level("", "b/prod"), NONE];
        assert_eq!((project(&levels), env(&levels)), (Ok(Some("a")), Err(Conflict)));
    }
}
