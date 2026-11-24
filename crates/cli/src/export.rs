use std::fmt::Write as _;

use serde_json::{Map, Value};

use crate::dotenv;
use crate::error::Failure;

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Format {
    Env,
    Json,
    Docker,
}

pub fn render(format: Format, pairs: &[(&str, &str)], existing: Option<&str>, time: &str) -> Result<String, Failure> {
    match format {
        Format::Env => match existing {
            None => Ok(dotenv::render(pairs)),
            Some(old) => dotenv::merge(old, pairs, time)
                .map_err(|n| Failure::new(1, format!("cannot merge: line {n} is not a valid .env line"))),
        },
        Format::Json => {
            let mut map = match existing {
                None => Map::new(),
                Some(old) => match serde_json::from_str(old) {
                    Ok(Value::Object(m)) => m,
                    _ => return Err(Failure::new(1, "cannot merge: the file is not one JSON object")),
                },
            };
            for (k, v) in pairs {
                map.insert((*k).into(), Value::String((*v).into()));
            }
            let mut out = serde_json::to_string_pretty(&Value::Object(map)).unwrap_or_default();
            out.push('\n');
            Ok(out)
        }
        Format::Docker => {
            if existing.is_some() {
                return Err(Failure::new(2, "--merge does not support the docker format"));
            }
            if let Some((k, _)) = pairs.iter().find(|(_, v)| v.contains(['\n', '\r'])) {
                return Err(Failure::new(1, format!("{k} contains a newline, which the docker format cannot hold")));
            }
            let mut out = String::new();
            for (k, v) in pairs {
                writeln!(out, "{k}={v}").ok();
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PAIRS: &[(&str, &str)] = &[("A", "1"), ("B", "x\"y")];

    #[test]
    fn json() {
        assert_eq!(render(Format::Json, PAIRS, None, "").unwrap(), "{\n  \"A\": \"1\",\n  \"B\": \"x\\\"y\"\n}\n");
        let merged = render(Format::Json, PAIRS, Some(r#"{"Z":[1],"A":"old","Y":2}"#), "").unwrap();
        let keys: Vec<String> = serde_json::from_str::<Map<String, Value>>(&merged).unwrap().keys().cloned().collect();
        assert_eq!(keys, ["Z", "A", "Y", "B"]);
        assert!(merged.contains("\"A\": \"1\""));
        assert!(render(Format::Json, PAIRS, Some("[]"), "").is_err());
    }

    #[test]
    fn docker_and_env() {
        assert_eq!(render(Format::Docker, PAIRS, None, "").unwrap(), "A=1\nB=x\"y\n");
        assert!(render(Format::Docker, &[("A", "1\n2")], None, "").is_err());
        assert!(render(Format::Docker, PAIRS, Some(""), "").is_err());
        assert_eq!(render(Format::Env, PAIRS, None, "").unwrap(), "A=\"1\"\nB=\"x\\\"y\"\n");
        assert!(render(Format::Env, PAIRS, Some("bad"), "").is_err());
    }
}
