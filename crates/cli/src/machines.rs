use secrets_client::Machine;
use secrets_core::id::{Device, Id, User};

/// The machines that an answer names: numbers from 1, `all`, `none`, or nothing for the usual ones.
pub fn pick(answer: &str, machines: &[Machine], usual: impl Fn(&Machine) -> bool) -> Option<Vec<Id<Device>>> {
    let ids = |keep: &dyn Fn(&Machine) -> bool| machines.iter().filter(|m| keep(m)).map(|m| m.device).collect();
    match answer.trim() {
        "" => Some(ids(&usual)),
        "all" => Some(ids(&|_| true)),
        "none" => Some(Vec::new()),
        list => {
            let mut out = Vec::new();
            for word in list.split([',', ' ']).filter(|w| !w.is_empty()) {
                let n: usize = word.parse().ok()?;
                let device = machines.get(n.checked_sub(1)?)?.device;
                if !out.contains(&device) {
                    out.push(device);
                }
            }
            Some(out)
        }
    }
}

/// The machines with these IDs or names. Names compare without the spaces around them. The error is the first that is
/// unknown, or a name of two machines.
pub fn find<'a>(wanted: &'a [String], machines: &[Machine]) -> Result<Vec<Id<Device>>, &'a str> {
    let mut out = Vec::new();
    for text in wanted {
        let key = text.trim();
        let by_id = machines.iter().find(|m| m.device.to_string() == key);
        let mut named = machines.iter().filter(|m| m.name.trim() == key);
        let device = match (by_id, named.next(), named.next()) {
            (Some(m), ..) | (None, Some(m), None) => m.device,
            _ => return Err(text),
        };
        if !out.contains(&device) {
            out.push(device);
        }
    }
    Ok(out)
}

pub fn approved<'a>(machines: &'a [Machine], user: &Id<User>) -> Vec<&'a str> {
    machines.iter().filter(|m| m.approved_by(user)).map(|m| m.name.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrets_core::fingerprint::Fingerprint;

    const BOB: Id<User> = Id::from_bytes([2; 16]);

    const fn id(n: u8) -> Id<Device> {
        Id::from_bytes([n; 16])
    }

    fn three() -> [Machine; 3] {
        [(1, "web", [1; 16]), (2, "ci", [2; 16]), (3, "web", [2; 16])].map(|(n, name, by)| Machine {
            device: id(n),
            name: name.into(),
            fpr: Fingerprint::from_bytes([n; 20]),
            grants: Vec::new(),
            by: vec![Id::from_bytes(by)],
        })
    }

    #[test]
    fn answers() {
        let all = three();
        for (answer, want) in [
            ("", Some(vec![id(2), id(3)])),
            ("\n", Some(vec![id(2), id(3)])),
            ("all", Some(vec![id(1), id(2), id(3)])),
            ("none", Some(vec![])),
            ("1", Some(vec![id(1)])),
            ("3, 1 3", Some(vec![id(3), id(1)])),
            ("0", None),
            ("4", None),
            ("1 x", None),
            ("-1", None),
            ("ci", None),
        ] {
            assert_eq!(pick(answer, &all, |m| m.approved_by(&BOB)), want, "{answer}");
        }
    }

    #[test]
    fn names_and_ids() {
        let all = three();
        let ask = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let (first, third) = (id(1).to_string(), id(3).to_string());
        assert_eq!(find(&ask(&["ci", &third, "ci"]), &all), Ok(vec![id(2), id(3)]));
        assert_eq!(find(&ask(&[&first, "web"]), &all), Err("web"), "two have this name");
        assert_eq!(find(&ask(&["no"]), &all), Err("no"));
        assert_eq!(find(&ask(&[" ci "]), &all), Ok(vec![id(2)]), "spaces around a name");
        assert_eq!(approved(&all, &BOB), ["ci", "web"]);
    }
}
