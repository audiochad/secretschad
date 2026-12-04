use std::collections::BTreeMap;

use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::Head;
use secrets_core::record::{HASH_LEN, Record};
use serde::{Deserialize, Serialize};

use crate::Error;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct HeadPin {
    seq: u64,
    #[serde(with = "secrets_core::serde_b64::array")]
    hash: [u8; HASH_LEN],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SecretPin {
    version: u64,
    #[serde(with = "secrets_core::serde_b64::array")]
    hash: [u8; HASH_LEN],
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Pins {
    #[serde(default)]
    heads: BTreeMap<Id<Project>, HeadPin>,
    #[serde(default)]
    secrets: BTreeMap<Id<Secret>, SecretPin>,
    #[serde(default)]
    users: BTreeMap<Id<User>, Fingerprint>,
    /// Key sets whose X-Wing key this client has seen, with the SHA-256 of that key. A key set here must come with
    /// the same X-Wing key again, so that a server cannot make a writer seal to its X25519 key.
    #[serde(default)]
    xwing: BTreeMap<Fingerprint, XWingPin>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct XWingPin(#[serde(with = "secrets_core::serde_b64::array")] [u8; HASH_LEN]);

impl XWingPin {
    fn of(keys: &PublicKeys) -> Option<Self> {
        keys.xwing.as_ref().map(|x| Self(x.digest()))
    }
}

impl Pins {
    pub fn head(&self, project: &Id<Project>) -> Option<Head> {
        self.heads.get(project).map(|p| Head { seq: p.seq, hash: p.hash })
    }

    pub fn set_head(&mut self, project: &Id<Project>, head: Head) {
        self.heads.insert(*project, HeadPin { seq: head.seq, hash: head.hash });
    }

    pub fn user(&self, user: &Id<User>) -> Option<Fingerprint> {
        self.users.get(user).copied()
    }

    pub fn set_user(&mut self, user: &Id<User>, fpr: Fingerprint) {
        self.users.insert(*user, fpr);
    }

    /// Checks key sets that the server sent against the X-Wing pins, then pins every X-Wing key seen. A pinned key set
    /// without its X-Wing key, or with another one, is an integrity error, and nothing is pinned.
    pub fn check_keys(&mut self, keys: &[PublicKeys]) -> Result<(), Error> {
        for k in keys {
            if let Some(pin) = self.xwing.get(&k.fingerprint())
                && XWingPin::of(k) != Some(*pin)
            {
                return Err(Error::Integrity("the server left out or changed the X-Wing key of a pinned key"));
            }
        }
        for k in keys {
            if let Some(pin) = XWingPin::of(k) {
                self.xwing.insert(k.fingerprint(), pin);
            }
        }
        Ok(())
    }

    pub fn xwing_pinned(&self, fpr: &Fingerprint) -> bool {
        self.xwing.contains_key(fpr)
    }

    pub fn check_record(&mut self, record: &Record) -> Result<(), Error> {
        let b = &record.body;
        let hash = record.hash()?;
        if let Some(pin) = self.secrets.get(&b.secret_id) {
            let same = b.version == pin.version && hash == pin.hash;
            let next = b.version == pin.version.saturating_add(1) && b.prev_record_hash == Some(pin.hash);
            let later = b.version > pin.version.saturating_add(1);
            if !same && !next && !later {
                return Err(Error::Integrity("a secret went back to an older or different version"));
            }
        }
        self.secrets.insert(b.secret_id, SecretPin { version: b.version, hash });
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use secrets_core::keys::KeyPair;
    use secrets_core::testing::SeqRng;

    use super::*;

    #[test]
    fn a_seen_xwing_key_is_required_again() {
        let (a, b) = (KeyPair::generate(&mut SeqRng(1)).unwrap(), KeyPair::generate(&mut SeqRng(2)).unwrap());
        let strip = |k: &KeyPair| PublicKeys { xwing: None, ..k.public() };
        let mut pins = Pins::default();
        pins.check_keys(&[strip(&a), b.public()]).unwrap();
        assert!(!pins.xwing_pinned(&a.public().fingerprint()), "a key without X-Wing pins nothing");
        assert!(pins.xwing_pinned(&b.public().fingerprint()));
        let before = pins.clone();
        assert!(pins.check_keys(&[a.public(), strip(&b)]).is_err());
        assert_eq!(pins, before, "a refused list pins nothing");
        let other = KeyPair::generate(&mut SeqRng(3)).unwrap();
        let swapped = PublicKeys { xwing: other.public().xwing, ..b.public() };
        assert!(pins.check_keys(&[swapped]).is_err(), "another X-Wing key");
        pins.check_keys(&[a.public(), b.public()]).unwrap();
        assert!(pins.xwing_pinned(&a.public().fingerprint()), "an old key gains X-Wing once");
        let json = serde_json::to_string(&pins).unwrap();
        assert_eq!(serde_json::from_str::<Pins>(&json).unwrap(), pins);
        assert_eq!(serde_json::from_str::<Pins>("{}").unwrap(), Pins::default(), "pins from before X-Wing");
    }
}
