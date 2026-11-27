use std::collections::BTreeMap;

use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project, Secret, User};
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
