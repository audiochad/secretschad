use secrets_api::{LogResponse, RecordsResponse, RewrapRequest, RewrapsResponse, WrapSlotDto};
use secrets_core::id::{Env, Id, Project as ProjectKind, Secret as SecretKind, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{EntryBody, Role, SignedEntry};
use secrets_core::record::{Record, check_successor};
use secrets_core::value::{SecretType, TypedValue};
use zeroize::Zeroizing;

use crate::api::{Api, Call};
use crate::plan::{self, Opened, Owner, Rewrap, Trigger};
use crate::ports::{Clock, Draws, Http};
use crate::{EnvKeys, Error, Identity, Pins, Project, Secret};

/// The most JSON bytes of wraps in one re-wrap request: an `xwing` wrap is about 1.7 KB, and the server takes at most
/// 1 MiB in one request.
pub const REWRAP_CHUNK_BYTES: usize = 256 * 1024;

/// A refusal that means the plan is out of date: the log moved (`412`), another owner replaced a wrap at the same
/// time (`409`), or before the request (`400 wraps_mismatch`: the slot is no longer listed).
fn stale(e: &Error) -> bool {
    matches!(e, Error::Status { status: 409 | 412, .. })
        || matches!(e, Error::Status { status: 400, code, .. } if code == "wraps_mismatch")
}

/// How many times `rewrap_retrying` plans again after the server refused a request because the project changed.
pub const REWRAP_RETRIES: u32 = 2;

/// What a re-wrap did: wraps that the server stored, and wraps that the last plan left `x25519`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rewrapped {
    pub sent: usize,
    pub left: usize,
}

pub struct Workspace {
    pub project: Project,
    pub keys: EnvKeys,
}

impl Workspace {
    pub const fn parts(&self) -> Opened<'_> {
        Opened { project: &self.project, env_keys: &self.keys }
    }

    pub fn history(&self, current: &Record, records: Vec<Record>) -> Result<Vec<Version>, Error> {
        let broken = Error::Integrity("the history of a secret is not complete");
        if records.last().is_none_or(|r| r != current) || records.first().is_none_or(|r| r.body.version != 1) {
            return Err(broken);
        }
        for pair in records.windows(2) {
            if let [prev, next] = pair {
                check_successor(prev, next).map_err(|_| broken.clone())?;
            }
        }
        records
            .into_iter()
            .map(|record| match self.project.open(&self.keys, &record) {
                Ok(s) => Ok(Version { record, value: s.value, kind: s.kind, readable: true }),
                Err(Error::NotFound(_)) => {
                    Ok(Version { record, value: None, kind: SecretType::String, readable: false })
                }
                Err(e) => Err(e),
            })
            .collect()
    }
}

pub struct Version {
    pub record: Record,
    pub value: Option<Zeroizing<String>>,
    pub kind: SecretType,
    pub readable: bool,
}

impl<H: Http, C: Clock, D: Draws + Clone> Api<H, C, D> {
    pub async fn open(
        &mut self,
        id: &Id<ProjectKind>,
        identity: &Identity,
        pins: &mut Pins,
    ) -> Result<Workspace, Error> {
        let mut project = self.project(id, pins).await?;
        self.own_keys(&mut project, identity).await?;
        let keys = self.env_keys(&project, identity).await?;
        Ok(Workspace { project, keys })
    }

    /// Puts the caller's own key set, from its key pair, in place of the one the server sent, so a server cannot leave
    /// out its X-Wing key. If the server had none, sends it. Every client calls this after it loads a project.
    pub async fn own_keys(&mut self, project: &mut Project, identity: &Identity) -> Result<(), Error> {
        let own = identity.keys().public_ref();
        let mut publish = false;
        for k in project.keys.iter_mut().filter(|k| k.fingerprint() == own.fingerprint()) {
            publish |= k.xwing.is_none();
            k.clone_from(own);
        }
        if publish {
            self.publish_xwing(identity).await?;
        }
        Ok(())
    }

    /// Sends the X-Wing key of the caller's own key set to the server, which stores it once. A server from before
    /// X-Wing does not know the route; then nothing changes.
    pub async fn publish_xwing(&mut self, identity: &Identity) -> Result<(), Error> {
        let body = secrets_api::PublicKeysDto::from(identity.keys().public_ref());
        match self.submit(Call::put("/v1/me/keys"), &body).await {
            Err(Error::Status { status: 404 | 405, .. }) => Ok(()),
            other => other,
        }
    }

    pub async fn log(&mut self, project: &Project) -> Result<Vec<SignedEntry>, Error> {
        let id = project.state.project();
        let log: LogResponse<'static> = self.fetch(Call::get(&format!("/v1/projects/{id}/log"))).await?;
        Project::verify(id, &log.entries, project.keys.clone(), Some(project.state.head()))?;
        Ok(log.entries.into_owned())
    }

    pub async fn history(
        &mut self,
        ws: &Workspace,
        env: &Id<Env>,
        secret: &Id<SecretKind>,
        current: &Record,
    ) -> Result<Vec<Version>, Error> {
        let path = format!("/v1/projects/{}/envs/{env}/secrets/{secret}/versions", ws.project.state.project());
        let records: RecordsResponse<'static> = self.fetch(Call::get(&path)).await?;
        ws.history(current, records.records.into_owned())
    }

    pub async fn set(
        &mut self,
        ws: &Workspace,
        identity: &Identity,
        env: &Id<Env>,
        existing: &[Secret],
        changes: &[(&str, Option<TypedValue<'_>>)],
    ) -> Result<(), Error> {
        let req = plan::write(&mut self.rng(), &self.clock(), identity, ws.parts(), env, existing, changes)?;
        self.write(&ws.project, env, &req).await
    }

    pub async fn change(&mut self, ws: &Workspace, identity: &Identity, body: EntryBody) -> Result<(), Error> {
        let req = plan::change(&self.clock(), Owner::of(identity)?, &ws.project, body)?;
        self.append(&ws.project, &req).await
    }

    pub async fn create_env(&mut self, ws: &Workspace, identity: &Identity, name: &str) -> Result<Id<Env>, Error> {
        let owner = Owner::of(identity)?;
        let (env, req) = plan::create_env(&mut self.rng(), &self.clock(), owner, &ws.project, name)?;
        self.append(&ws.project, &req).await?;
        Ok(env)
    }

    pub async fn share(
        &mut self,
        ws: &Workspace,
        identity: &Identity,
        user: &Id<User>,
        keys: &PublicKeys,
        role: Role,
    ) -> Result<(), Error> {
        let owner = Owner::of(identity)?;
        let req = plan::add_member(&mut self.rng(), &self.clock(), owner, ws.parts(), user, keys, role)?;
        self.append(&ws.project, &req).await
    }

    /// Plans `xwing` wraps for the `x25519` wraps of earlier epochs that the server lists (owners only).
    pub async fn plan_rewrap(&mut self, ws: &Workspace, identity: &Identity) -> Result<Rewrap, Error> {
        Owner::of(identity)?;
        let slots = self.rewraps(&ws.project).await?;
        if slots.is_empty() {
            return Ok(Rewrap { request: RewrapRequest { wraps: Vec::new() }, left: 0 });
        }
        let entries = self.log(&ws.project).await?;
        plan::rewrap(&mut self.rng(), ws.parts(), &entries, &slots)
    }

    /// How many `x25519` wraps the caller can move to `xwing` now ([`plan::rewrap_ready`]): the listed slots, checked
    /// against the log. No request for the log when the server lists none.
    pub async fn rewrap_ready(&mut self, ws: &Workspace) -> Result<usize, Error> {
        let slots = self.rewraps(&ws.project).await?;
        if slots.is_empty() {
            return Ok(0);
        }
        let entries = self.log(&ws.project).await?;
        Ok(plan::rewrap_ready(ws.parts(), &entries, &slots))
    }

    /// The slots whose wrap is `x25519`, as the server lists them (owners only). `plan_rewrap` checks them against the
    /// log.
    pub async fn rewraps(&mut self, project: &Project) -> Result<Vec<WrapSlotDto>, Error> {
        let path = format!("/v1/projects/{}/rewraps", project.state.project());
        let listed: RewrapsResponse<'static> = self.fetch(Call::get(&path)).await?;
        Ok(listed.slots.into_owned())
    }

    /// Sends the wraps of `plan_rewrap`, in requests of at most `REWRAP_CHUNK_BYTES`. The server replaces the
    /// `x25519` wrap of each slot, one request at a time. After a failure, plan again: the server lists only the slots
    /// that are still `x25519`.
    pub async fn rewrap(&mut self, project: &Project, request: &RewrapRequest) -> Result<(), Error> {
        self.rewrap_in_chunks(project, request, REWRAP_CHUNK_BYTES).await
    }

    /// Sends `plan`, a plan of `plan_rewrap` for `ws`. After a refusal because the plan is out of date (`409`, `412`,
    /// `400 wraps_mismatch`), it
    /// opens the project again and plans again, at most `REWRAP_RETRIES` times: the server lists only the slots that
    /// are still `x25519`. `progress` gets the wraps stored and the wraps planned so far, after each request.
    pub async fn rewrap_retrying(
        &mut self,
        ws: &Workspace,
        identity: &Identity,
        pins: &mut Pins,
        plan: Rewrap,
        mut progress: impl FnMut(usize, usize),
    ) -> Result<Rewrapped, Error> {
        let id = ws.project.state.project();
        let mut fresh: Option<Workspace> = None;
        let mut plan = plan;
        let mut sent = 0;
        let mut attempt = 0;
        loop {
            let at = fresh.as_ref().unwrap_or(ws);
            let total = sent + plan.request.wraps.len();
            progress(sent, total);
            let step = |n: usize| {
                sent += n;
                progress(sent, total);
            };
            match self.rewrap_reporting(&at.project, &plan.request, REWRAP_CHUNK_BYTES, step).await {
                Ok(()) => return Ok(Rewrapped { sent, left: plan.left }),
                Err(e) if stale(&e) && attempt < REWRAP_RETRIES => {
                    attempt += 1;
                    let opened = self.open(id, identity, pins).await?;
                    plan = self.plan_rewrap(&opened, identity).await?;
                    fresh = Some(opened);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `rewrap` with another bound on the JSON size of the wraps in one request.
    pub async fn rewrap_in_chunks(
        &mut self,
        project: &Project,
        request: &RewrapRequest,
        max_bytes: usize,
    ) -> Result<(), Error> {
        self.rewrap_reporting(project, request, max_bytes, |_| ()).await
    }

    /// `rewrap_in_chunks` that calls `sent` with the number of wraps of each request after the server stored them.
    pub async fn rewrap_reporting(
        &mut self,
        project: &Project,
        request: &RewrapRequest,
        max_bytes: usize,
        mut sent: impl FnMut(usize),
    ) -> Result<(), Error> {
        let mut chunks: Vec<RewrapRequest> = Vec::new();
        let mut size = 0;
        for w in &request.wraps {
            let n = serde_json::to_vec(w).map_err(|_| Error::Invalid("a key wrap does not encode"))?.len() + 1;
            match chunks.last_mut() {
                Some(chunk) if size + n <= max_bytes => chunk.wraps.push(w.clone()),
                _ => {
                    chunks.push(RewrapRequest { wraps: vec![w.clone()] });
                    size = 0;
                }
            }
            size += n;
        }
        let path = format!("/v1/projects/{}/rewraps", project.state.project());
        for chunk in &chunks {
            let call = Call { if_match: Some(project.state.head().seq), ..Call::post(&path) };
            self.submit(call, chunk).await?;
            sent(chunk.wraps.len());
        }
        Ok(())
    }

    pub async fn rotate(
        &mut self,
        ws: &Workspace,
        identity: &Identity,
        trigger: Trigger<'_>,
        pins: &mut Pins,
    ) -> Result<Vec<Secret>, Error> {
        let mut latest = Vec::new();
        for env in plan::affected(&ws.project, trigger) {
            latest.extend(self.secrets(&ws.project, &env, &ws.keys, pins).await?);
        }
        let owner = Owner::of(identity)?;
        let req = plan::rotate(&mut self.rng(), &self.clock(), owner, &ws.project, trigger, &latest)?;
        self.append(&ws.project, &req).await?;
        Ok(latest)
    }
}
