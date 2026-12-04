use std::collections::BTreeSet;

use secrets_api::{KeysResponse, LogResponse, RecordsResponse, WrapDto, WrapsResponse};
use secrets_core::envelope::{EnvKey, EnvKeyRef, unwrap_env_key};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project as ProjectKind, User};
use secrets_core::keys::{KeyPair, PublicKeys};
use secrets_core::log::{EntryBody, EnvStatus, Head, ProjectState, SignedEntry, replay};
use secrets_core::record::{EnvSubkeys, Record, Writer, open_record};
use secrets_core::value::{SecretType, TypedValue};
use zeroize::Zeroizing;

use crate::api::{Api, Call};
use crate::ports::{Clock, Draws, Http};
use crate::{Error, Pins};

pub enum Identity {
    User { id: Id<User>, keys: KeyPair },
    Machine { id: Id<Device>, keys: KeyPair },
}

impl Identity {
    pub const fn writer(&self) -> Writer {
        match self {
            Self::User { id, .. } => Writer::User(*id),
            Self::Machine { id, .. } => Writer::Device(*id),
        }
    }

    pub const fn keys(&self) -> &KeyPair {
        match self {
            Self::User { keys, .. } | Self::Machine { keys, .. } => keys,
        }
    }

    fn unwrap(&self, at: EnvKeyRef<'_>, wrap: &WrapDto) -> Result<EnvKey, Error> {
        let key = match self {
            Self::User { id, keys } => unwrap_env_key(keys, at, id, &wrap.sealed),
            Self::Machine { id, keys } => unwrap_env_key(keys, at, id, &wrap.sealed),
        };
        key.map_err(|_| Error::Integrity("a key wrap does not open"))
    }
}

#[derive(Default)]
pub struct EnvKeys(Vec<(Id<Env>, u32, EnvKey)>);

impl EnvKeys {
    pub fn get(&self, env: &Id<Env>, epoch: u32) -> Option<&EnvKey> {
        self.0.iter().find(|(e, n, _)| e == env && *n == epoch).map(|(_, _, k)| k)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id<Env>, u32, &EnvKey)> {
        self.0.iter().map(|(env, epoch, key)| (env, *epoch, key))
    }

    pub fn open(project: &Project, identity: &Identity, wraps: &[WrapDto]) -> Result<Self, Error> {
        let mut out = Vec::with_capacity(wraps.len());
        for wrap in wraps {
            if wrap.recipient != identity.writer() {
                return Err(Error::Integrity("the server sent a key wrap for someone else"));
            }
            let at = EnvKeyRef { project: project.state.project(), env: &wrap.env_id, epoch: wrap.epoch };
            let key = identity.unwrap(at, wrap)?;
            project
                .state
                .check_env_key(&wrap.env_id, wrap.epoch, &key)
                .map_err(|_| Error::Integrity("an environment key does not match the signed log"))?;
            out.push((wrap.env_id, wrap.epoch, key));
        }
        Ok(Self(out))
    }
}

pub struct Secret {
    pub record: Record,
    pub name: Zeroizing<String>,
    pub value: Option<Zeroizing<String>>,
    pub kind: SecretType,
}

impl Secret {
    pub fn typed(&self) -> Option<TypedValue<'_>> {
        self.value.as_ref().map(|v| TypedValue::new(self.kind, v))
    }
}

pub struct Rekeyed {
    pub user: Id<User>,
    pub fpr: Fingerprint,
}

pub struct Project {
    pub state: ProjectState,
    pub keys: Vec<PublicKeys>,
    pub rekeyed: Vec<Rekeyed>,
}

fn rekeyed_since(entries: &[SignedEntry], pinned: Option<Head>) -> Vec<Rekeyed> {
    let Some(pin) = pinned else { return Vec::new() };
    entries
        .iter()
        .filter(|e| e.entry.seq > pin.seq)
        .filter_map(|e| match &e.entry.body {
            EntryBody::MemberRekey { user_id, identity_fpr, .. } => {
                Some(Rekeyed { user: *user_id, fpr: *identity_fpr })
            }
            _ => None,
        })
        .collect()
}

impl Project {
    pub fn verify(
        id: &Id<ProjectKind>,
        entries: &[SignedEntry],
        keys: Vec<PublicKeys>,
        pinned: Option<Head>,
    ) -> Result<Self, Error> {
        let state = replay(entries, keys.as_slice()).map_err(|_| Error::Integrity("the project log is not valid"))?;
        if state.project() != id {
            return Err(Error::Integrity("the server sent the log of another project"));
        }
        if pinned.is_some_and(|p| state.check_checkpoint(&p).is_err()) {
            return Err(Error::Integrity("the project log was rolled back or forked"));
        }
        Ok(Self { state, keys, rekeyed: rekeyed_since(entries, pinned) })
    }

    pub fn check_self(&self, identity: &Identity) -> Result<(), Error> {
        let mine = identity.keys().public().fingerprint();
        let pinned = match identity {
            Identity::User { id, .. } => self.state.member(id).is_some_and(|m| m.fpr == mine),
            Identity::Machine { id, .. } => self.state.grants().iter().any(|g| g.device == *id && g.fpr == mine),
        };
        if pinned { Ok(()) } else { Err(Error::Integrity("the project log does not pin this identity")) }
    }

    pub fn env_by_name(&self, name_or_id: &str) -> Option<Id<Env>> {
        let live = || self.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
        live().find(|e| e.name == name_or_id || e.id.encode().as_str() == name_or_id).map(|e| e.id)
    }

    pub fn open_latest(
        &self,
        env: &Id<Env>,
        keys: &EnvKeys,
        records: &[Record],
        pins: &mut Pins,
    ) -> Result<Vec<Secret>, Error> {
        let epoch = self.state.env(env).map(|e| e.epoch).ok_or(Error::NotFound("environment"))?;
        let mut names: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut out = Vec::with_capacity(records.len());
        for record in records {
            let b = &record.body;
            if b.env_id != *env || b.epoch != epoch {
                return Err(Error::Integrity("a secret is from another environment or an old key epoch"));
            }
            if !ids.insert(b.secret_id) || !names.insert(b.name_hmac) {
                return Err(Error::Integrity("the server sent two secrets with the same name or ID"));
            }
            let secret = self.open(keys, record)?;
            pins.check_record(record)?;
            out.push(secret);
        }
        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn open(&self, keys: &EnvKeys, record: &Record) -> Result<Secret, Error> {
        let b = &record.body;
        let writer = self
            .keys
            .iter()
            .find(|k| self.state.authorize_record(b, k).is_ok())
            .ok_or(Error::Integrity("a secret was written by someone without write access"))?;
        let key = keys.get(&b.env_id, b.epoch).ok_or(Error::NotFound("key for this environment"))?;
        let subkeys = EnvSubkeys::derive(key, &b.env_id, b.epoch)?;
        let opened =
            open_record(&subkeys, &writer.sig, record).map_err(|_| Error::Integrity("a secret does not verify"))?;
        Ok(Secret { record: record.clone(), name: opened.name, value: opened.value, kind: opened.kind })
    }

    pub fn writable(&self, env: &Id<Env>) -> Result<u32, Error> {
        match self.state.env(env) {
            Some(e) if e.status == EnvStatus::Active => Ok(e.epoch),
            Some(_) => Err(Error::RotationRequired),
            None => Err(Error::NotFound("environment")),
        }
    }
}

impl<H: Http, C: Clock, D: Draws + Clone> Api<H, C, D> {
    pub async fn project(&mut self, id: &Id<ProjectKind>, pins: &mut Pins) -> Result<Project, Error> {
        let log: LogResponse<'static> = self.fetch(Call::get(&format!("/v1/projects/{id}/log"))).await?;
        let keys: KeysResponse<'static> = self.fetch(Call::get(&format!("/v1/projects/{id}/keys"))).await?;
        let keys = keys.keys.iter().map(PublicKeys::try_from).collect::<Result<Vec<_>, _>>()?;
        let project = Project::verify(id, &log.entries, keys, pins.head(id))?;
        pins.check_keys(&project.keys)?;
        pins.set_head(id, project.state.head());
        Ok(project)
    }

    pub async fn env_keys(&mut self, project: &Project, identity: &Identity) -> Result<EnvKeys, Error> {
        project.check_self(identity)?;
        let path = format!("/v1/projects/{}/wraps", project.state.project());
        let wraps: WrapsResponse<'static> = self.fetch(Call::get(&path)).await?;
        EnvKeys::open(project, identity, &wraps.wraps)
    }

    pub async fn secrets(
        &mut self,
        project: &Project,
        env: &Id<Env>,
        keys: &EnvKeys,
        pins: &mut Pins,
    ) -> Result<Vec<Secret>, Error> {
        let path = format!("/v1/projects/{}/envs/{env}/secrets", project.state.project());
        let records: RecordsResponse<'static> = self.fetch(Call::get(&path)).await?;
        project.open_latest(env, keys, &records.records, pins)
    }
}
