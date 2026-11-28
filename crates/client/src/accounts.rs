//! The account: passkeys, the identity key, recovery, sessions, invites and activity, through the account API.

use auth_chad_client::Signup;
pub use auth_chad_client::{Created, Passkeys, Prf, Used};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::{SessionId, UserId};
use auth_chad_e2ee::{self as e2ee, Context, Envelope, Method, RECOVERY_KID};
pub use auth_chad_e2ee::{RecoveryError, RecoveryKey};
pub use auth_chad_passkey::RequestOptions;
use secrets_api::auth::{Event, Invite, Passkey, RecoveryStatus, Session};
use secrets_api::{
    DeleteAccountRequest, DeletePlanResponse, EmailFinishRequest, EmailStartRequest, EmailStartResponse, InviteRequest,
    InviteResponse, MeResponse, ProjectRekeyDto, PublicKeysDto, ReplaceIdentityRequest, SignupApp,
};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, User};
use secrets_core::keys::{KeyPair, Purpose};
use secrets_core::log::{EntryBody, Role};
use serde::Serialize;
use serde_json::json;

use crate::api::{Api, Call, NAMESPACE};
use crate::error::NO_PRF;
use crate::plan::{self, Opened, Owner};
use crate::ports::{Clock, Draws, Http, Rng};
use crate::{Error, Identity, Pins};

/// Why a typed recovery key does not confirm the one shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unconfirmed {
    /// Not 56 characters, without spaces and dashes.
    Length,
    /// A character that a recovery key never has.
    Character,
    /// A typo: the checksum does not match.
    Typo,
    /// A valid recovery key, but another one.
    Other,
}

/// Checks a typed recovery key against the one shown, with the rules of a recovery: case, spaces and dashes do not
/// matter, `O` reads as `0`, `I` and `L` as `1`.
pub fn confirm_recovery_key(shown: &RecoveryKey, typed: &str) -> Result<(), Unconfirmed> {
    match RecoveryKey::parse(typed) {
        Ok(key) if key.as_bytes() == shown.as_bytes() => Ok(()),
        Ok(_) => Err(Unconfirmed::Other),
        Err(RecoveryError::Length) => Err(Unconfirmed::Length),
        Err(RecoveryError::Encoding) => Err(Unconfirmed::Character),
        Err(RecoveryError::Checksum) => Err(Unconfirmed::Typo),
    }
}

/// Account events per page.
const EVENTS_PAGE: usize = 100;

/// The input of the passkey PRF.
pub fn prf_input() -> Vec<u8> {
    e2ee::prf_input(NAMESPACE)
}

fn label(user: &Id<User>) -> String {
    user.encode().as_str().to_owned()
}

fn seal(
    rng: &mut impl Draws,
    unlock: &[u8; 32],
    user: &Id<User>,
    kid: &str,
    method: Method,
    keys: &KeyPair,
) -> Result<Envelope, Error> {
    let user = label(user);
    let context = Context { namespace: NAMESPACE, user: &user, kid, method };
    e2ee::seal(rng, unlock, context, &keys.secret_bytes()).map_err(|_| Error::Core(secrets_core::Error::Crypto))
}

/// The public key of a recovery key's signer, as the server keeps it.
fn verifier(key: &RecoveryKey) -> Result<[u8; 32], Error> {
    let signer = auth_chad_recovery::recovery_signer(NAMESPACE, key.as_bytes()).map_err(|_| Error::Response)?;
    let x = signer.public().jwk().x.ok_or(Error::Response)?;
    unb64_array(&x).map_err(|_| Error::Response)
}

fn identity(user: UserId, secret: &[u8; 64]) -> Identity {
    Identity::User { id: Id::from_bytes(user.0), keys: KeyPair::from_secret_bytes(secret) }
}

#[derive(Serialize)]
struct IdentityProof<'a> {
    challenge: &'a str,
    user_id: Id<User>,
}

/// The most account events that an export holds.
const EXPORT_EVENTS: usize = 10_000;

/// What `secrets-chad account export` and the web app's "Download my data" write. It holds no key, no secret name and
/// no secret value.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct AccountExport {
    pub format: &'static str,
    pub note: &'static str,
    /// Unix seconds.
    pub exported: u64,
    pub profile: ExportProfile,
    pub devices: Vec<ExportDevice>,
    pub passkeys: Vec<ExportPasskey>,
    pub projects: Vec<ExportProject>,
    /// The account's own events, newest first.
    pub events: Vec<Event>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportProfile {
    pub email: Option<String>,
    pub display_name: String,
    pub created: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportDevice {
    pub name: String,
    pub created: u64,
    pub revoked: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportPasskey {
    pub created: u64,
    pub last_used: Option<u64>,
    /// The passkey syncs between devices of its provider.
    pub syncs: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportProject {
    pub project_id: String,
    pub name: String,
    pub role: &'static str,
}

pub const EXPORT_FORMAT: &str = "secretschad-account-export/1";
pub const EXPORT_NOTE: &str = "This file has no keys and no secret names or values. Export the values of an environment with secrets-chad export.";

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Writer => "writer",
        Role::Reader => "reader",
    }
}

/// A page of account events, newest first.
pub struct Events {
    pub events: Vec<Event>,
    /// Ask for more with this.
    pub next: Option<String>,
}

pub struct NewIdentity {
    pub recovery: RecoveryKey,
    keys: KeyPair,
}

impl NewIdentity {
    pub fn generate<D: Draws>(draws: D) -> Self {
        let mut rng = Rng(draws);
        Self { keys: KeyPair::generate(&mut rng), recovery: RecoveryKey::generate(&mut rng) }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.keys.public().fingerprint()
    }

    pub fn into_identity(self, user: Id<User>) -> Identity {
        Identity::User { id: user, keys: self.keys }
    }
}

impl<H: Http, C: Clock, D: Draws + Clone> Api<H, C, D> {
    /// Creates an account with an invite and a new passkey. The account gets the email address of the invite. The
    /// identity key is made here, so that its public part is in the signup. Show the recovery key once.
    pub async fn signup(
        &mut self,
        passkeys: &impl Passkeys,
        invite: &str,
        display_name: &str,
    ) -> Result<(Identity, RecoveryKey), Error> {
        let keys = KeyPair::generate(&mut self.rng());
        let secret = keys.secret_bytes();
        let app = json!(SignupApp { identity: PublicKeysDto::from(&keys.public()) });
        let ask = Signup { invite: Some(invite), identifier: None, display_name, app, secret: Some(&secret) };
        let (session, made) = self.client.signup(passkeys, ask, true).await?;
        let made = made.ok_or(Error::Response)?;
        Ok((Identity::User { id: Id::from_bytes(session.user.0), keys }, made.recovery))
    }

    /// Logs in with a passkey, which opens the identity key.
    pub async fn login(&mut self, passkeys: &impl Passkeys) -> Result<Identity, Error> {
        let back = self.client.login(passkeys, true).await?;
        let secret = back
            .secret
            .ok_or(Error::Integrity("this passkey has no key of this account: add it again when logged in"))?;
        Ok(identity(back.session.user, &secret))
    }

    /// Logs in with the recovery key and a new passkey. `account` is the email address of the account. The account is
    /// on hold for a while after it.
    pub async fn recover(
        &mut self,
        passkeys: &impl Passkeys,
        account: &str,
        display_name: &str,
        typed: &str,
    ) -> Result<Identity, Error> {
        let key = RecoveryKey::parse(typed).map_err(|_| Error::Invalid("that is not a valid recovery key"))?;
        let account = account.trim();
        let back = self.client.recover(passkeys, account, display_name, &key).await.map_err(|e| match e {
            auth_chad_client::Error::Key => Error::Invalid("this recovery key does not belong to this account"),
            e => e.into(),
        })?;
        let secret = back.secret.ok_or(Error::Response)?;
        Ok(identity(back.session.user, &secret))
    }

    /// Uses the passkey again, for a change that needs a recent one.
    pub async fn step_up(&mut self, passkeys: &impl Passkeys, action: &str) -> Result<(), Error> {
        Ok(self.client.step_up(passkeys, action).await?)
    }

    pub async fn passkeys(&mut self) -> Result<Vec<Passkey>, Error> {
        self.account_get("/passkeys").await
    }

    /// Adds a passkey with its envelope of the identity key. `user_name` is the account's email address, which the
    /// passkey manager shows.
    pub async fn add_passkey(
        &mut self,
        passkeys: &impl Passkeys,
        identity: &Identity,
        user_name: &str,
        display_name: &str,
    ) -> Result<(), Error> {
        let secret = Owner::of(identity)?.keys.secret_bytes();
        Ok(self.client.add_passkey(passkeys, user_name, display_name, Some(&secret)).await?)
    }

    /// Removes a passkey, by the ID of the list.
    pub async fn remove_passkey(&mut self, id: &str) -> Result<(), Error> {
        self.account_send::<()>("DELETE", &format!("/passkeys/{}", segment(id)?), None).await.map(|_| ())
    }

    /// A new recovery key. Show it, and set it with [`Api::set_recovery_key`] once the person saved it.
    pub fn new_recovery_key(&self) -> RecoveryKey {
        RecoveryKey::generate(&mut self.rng())
    }

    /// Replaces the recovery key: the identity key sealed with it, and the public key that proves a recovery with it.
    pub async fn set_recovery_key(&mut self, identity: &Identity, key: &RecoveryKey) -> Result<(), Error> {
        let owner = Owner::of(identity)?;
        let envelope = seal(&mut self.rng(), key.as_bytes(), owner.id, RECOVERY_KID, Method::Recovery, owner.keys)?;
        let body = json!({ "verifier": b64(&verifier(key)?), "envelope": envelope });
        self.account_send("PUT", "/recovery/key", Some(&body)).await.map(|_| ())
    }

    /// Whether the account has a recovery key, and a recovery that holds it.
    pub async fn recovery_status(&mut self) -> Result<RecoveryStatus, Error> {
        self.account_get("/recovery").await
    }

    pub async fn sessions(&mut self) -> Result<Vec<Session>, Error> {
        self.account_get("/sessions").await
    }

    pub async fn end_session(&mut self, id: &SessionId) -> Result<(), Error> {
        self.account_send::<()>("DELETE", &format!("/sessions/{}", b64(&id.0)), None).await.map(|_| ())
    }

    pub async fn logout(&mut self) -> Result<(), Error> {
        Ok(self.client.logout().await?)
    }

    pub async fn me(&mut self) -> Result<MeResponse, Error> {
        self.fetch(Call::get("/v1/me")).await
    }

    /// An invite for one account with this email address. Admins only. The link is shown once; with mail, the server
    /// mails it to the address too.
    pub async fn create_invite(&mut self, email: &str) -> Result<InviteResponse, Error> {
        self.answer(Call::post("/v1/invites"), &InviteRequest { email: email.trim().into() }).await
    }

    /// Mails a code to a new email address of the account. Needs a server with mail.
    pub async fn email_start(&mut self, email: &str) -> Result<EmailStartResponse, Error> {
        self.answer(Call::post("/v1/me/email/start"), &EmailStartRequest { email: email.trim().into() }).await
    }

    /// Gives the account the new address, with the code from the mail. A wrong code needs a new one.
    pub async fn email_finish(&mut self, state: &str, code: &str) -> Result<(), Error> {
        self.submit(Call::post("/v1/me/email"), &EmailFinishRequest { state: state.into(), code: code.trim().into() })
            .await
    }

    pub async fn invites(&mut self) -> Result<Vec<Invite>, Error> {
        self.account_get("/invites").await
    }

    pub async fn cancel_invite(&mut self, id: &str) -> Result<(), Error> {
        self.account_send::<()>("DELETE", &format!("/invites/{}", segment(id)?), None).await.map(|_| ())
    }

    /// The account's own events, newest first, before the one with this ID.
    pub async fn account_events(&mut self, before: Option<&str>) -> Result<Events, Error> {
        let path = match before {
            Some(id) => format!("/events?before={}", segment(id)?),
            None => "/events".into(),
        };
        let events: Vec<Event> = self.account_get(&path).await?;
        let next = events.last().filter(|_| events.len() == EVENTS_PAGE).map(|e| e.id.clone());
        Ok(Events { events, next })
    }

    /// The projects of the account, and those where it is the only owner: they block a deletion.
    pub async fn delete_plan(&mut self) -> Result<DeletePlanResponse, Error> {
        self.fetch(Call::get("/v1/me/delete")).await
    }

    /// Deletes the account. It signs a leave of every project, so the other members see it in the log. The server
    /// needs a passkey used in the last 15 minutes ([`Error::StepUp`] otherwise) and `confirm`, the account's address.
    pub async fn delete_account(&mut self, identity: &Identity, confirm: &str, pins: &mut Pins) -> Result<(), Error> {
        let me = Owner::of(identity)?;
        let found = self.delete_plan().await?;
        if !found.sole_owner.is_empty() {
            return Err(Error::Status { status: 409, code: "sole_owner".into(), message: None });
        }
        let mut projects = Vec::with_capacity(found.projects.len());
        for project_id in found.projects {
            let project = self.project(&project_id, pins).await?;
            let body = EntryBody::MemberRemove { user_id: *me.id, devices: Vec::new(), rotations: Vec::new() };
            let change = plan::change(&self.clock(), me, &project, body)?;
            projects.push(ProjectRekeyDto { project_id, change });
        }
        let body = DeleteAccountRequest { confirm: confirm.trim().into(), projects };
        self.submit(Call::post("/v1/me/delete"), &body).await
    }

    /// Deletes a project. Owners only; the server needs a passkey used in the last 15 minutes ([`Error::StepUp`]
    /// otherwise) and `confirm`, the project's name.
    pub async fn delete_project(
        &mut self,
        project: &Id<secrets_core::id::Project>,
        confirm: &str,
    ) -> Result<(), Error> {
        let body = secrets_api::DeleteProjectRequest { confirm: confirm.trim().into() };
        self.submit(Call::delete(&format!("/v1/projects/{project}")), &body).await
    }

    /// The account's data, without keys and secret values: profile, devices, passkeys, the projects with their names
    /// and roles from the verified logs, and the account's own events.
    pub async fn account_export(&mut self, identity: &Identity, pins: &mut Pins) -> Result<AccountExport, Error> {
        let me = self.me().await?;
        let user = Owner::of(identity)?.id;
        let devices = self.my_devices().await?;
        let passkeys = self.passkeys().await?;
        let mut projects = Vec::new();
        for project_id in self.project_ids().await? {
            let project = self.project(&project_id, pins).await?;
            let role = project.state.member(user).map_or("member", |m| role_name(m.role));
            let name = project.state.name().to_owned();
            projects.push(ExportProject { project_id: project_id.encode().as_str().to_owned(), name, role });
        }
        let mut events = Vec::new();
        let mut before: Option<String> = None;
        loop {
            let page = self.account_events(before.as_deref()).await?;
            events.extend(page.events);
            match page.next {
                Some(next) if events.len() < EXPORT_EVENTS => before = Some(next),
                _ => break,
            }
        }
        events.truncate(EXPORT_EVENTS);
        Ok(AccountExport {
            format: EXPORT_FORMAT,
            note: EXPORT_NOTE,
            exported: secrets_core::ports::Clock::now(&self.clock()).0,
            profile: ExportProfile { email: me.user.email, display_name: me.user.display_name, created: me.created },
            devices: devices
                .into_iter()
                .map(|d| ExportDevice { name: d.device_name, created: d.created, revoked: d.revoked })
                .collect(),
            passkeys: passkeys
                .into_iter()
                .map(|p| ExportPasskey { created: p.created.0, last_used: p.last_used.map(|t| t.0), syncs: p.syncs })
                .collect(),
            projects,
            events,
        })
    }

    /// The challenge to sign for a new identity key, with the passkey and its PRF.
    pub async fn replace_identity_start(&mut self) -> Result<RequestOptions, Error> {
        self.fetch(Call::post("/v1/me/identity/start")).await
    }

    pub async fn rekey_projects(
        &mut self,
        identity: &Identity,
        new: &NewIdentity,
        pins: &mut Pins,
    ) -> Result<Vec<ProjectRekeyDto>, Error> {
        let old = Owner::of(identity)?;
        let mut out = Vec::new();
        for project_id in self.project_ids().await? {
            let project = self.project(&project_id, pins).await?;
            let env_keys = self.env_keys(&project, identity).await?;
            let mut latest = Vec::new();
            for env in plan::rekey_rotates(&project, old.id) {
                latest.extend(self.secrets(&project, &env, &env_keys, pins).await?);
            }
            let opened = Opened { project: &project, env_keys: &env_keys };
            let change = plan::rekey(&mut self.rng(), &self.clock(), old, &new.keys, opened, &latest)?;
            out.push(ProjectRekeyDto { project_id, change });
        }
        Ok(out)
    }

    /// Replaces the identity key. `answer` is the passkey's answer to the challenge, with its PRF output: the new key
    /// is sealed for that passkey and for the new recovery key.
    pub async fn replace_identity(
        &mut self,
        identity: &Identity,
        new: &NewIdentity,
        options: &RequestOptions,
        answer: Used,
        projects: Vec<ProjectRekeyDto>,
    ) -> Result<(), Error> {
        let user = Owner::of(identity)?.id;
        let prf = answer.prf.ok_or(Error::Invalid(NO_PRF))?;
        let mut rng = self.rng();
        let kid = e2ee::passkey_kid(&answer.credential.id);
        let envelope = seal(&mut rng, &prf, user, &kid, Method::Prf, &new.keys)?;
        let recovery = new.recovery.as_bytes();
        let recovery_envelope = seal(&mut rng, recovery, user, RECOVERY_KID, Method::Recovery, &new.keys)?;
        let challenge = b64(&options.challenge);
        let proof = IdentityProof { challenge: &challenge, user_id: *user };
        let body = ReplaceIdentityRequest {
            ceremony: options.ceremony.clone(),
            credential: answer.credential,
            identity: PublicKeysDto::from(&new.keys.public()),
            signature: new.keys.sig.sign(Purpose::IdentityProof, &proof)?.0,
            envelope,
            recovery_envelope,
            recovery_verifier: verifier(&new.recovery)?,
            projects,
        };
        self.submit(Call::post("/v1/me/identity"), &body).await
    }
}

/// An email address as a path segment: every byte except letters, digits, `-`, `.`, `_` and `~` percent-encoded. The
/// server checks the address.
pub(crate) fn address_segment(text: &str) -> Result<String, Error> {
    if text.is_empty() || text.len() > 254 {
        return Err(Error::Invalid("not a valid email address"));
    }
    let mut out = String::with_capacity(text.len() * 3);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            for nibble in [b >> 4, b & 15] {
                out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0').to_ascii_uppercase());
            }
        }
    }
    Ok(out)
}

/// A path segment from the server or a person: letters, digits, `-` and `_` only.
pub(crate) fn segment(text: &str) -> Result<&str, Error> {
    let ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(text) } else { Err(Error::Invalid("not a valid code, ID or handle")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> RecoveryKey {
        RecoveryKey::from_bytes([byte; 32])
    }

    #[test]
    fn a_recovery_key_confirms_with_the_rules_of_a_recovery() {
        let shown = key(7);
        let text = shown.display().as_str().to_owned();
        assert_eq!(confirm_recovery_key(&shown, &text), Ok(()));
        let loose = text.replace('-', " ").to_lowercase().replace('0', "o").replace('1', "l");
        assert_eq!(confirm_recovery_key(&shown, &loose), Ok(()));
        assert_eq!(confirm_recovery_key(&shown, &text.replace('-', "")), Ok(()));
    }

    #[test]
    fn a_wrong_recovery_key_says_what_is_wrong() {
        let shown = key(7);
        let text = shown.display().as_str().to_owned();
        assert_eq!(confirm_recovery_key(&shown, &text[..text.len() - 5]), Err(Unconfirmed::Length));
        assert_eq!(confirm_recovery_key(&shown, &text.replacen(&text[..1], "U", 1)), Err(Unconfirmed::Character));
        let first = text.as_bytes()[0];
        let typo = if first == b'2' { "3" } else { "2" };
        assert_eq!(confirm_recovery_key(&shown, &format!("{typo}{}", &text[1..])), Err(Unconfirmed::Typo));
        assert_eq!(confirm_recovery_key(&shown, key(8).display().as_str()), Err(Unconfirmed::Other));
    }
}
