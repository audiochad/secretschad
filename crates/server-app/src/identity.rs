//! Email identity: invites for an address, proof of a new address by a mailed code, the admin's change of an address,
//! lookups by exact address, and the mails of the server. An address never logs anyone in and never recovers an
//! account.

use auth_chad_core::email::{self, Address};
use auth_chad_core::encoding::b64;
use auth_chad_core::rows::User as Account;
use auth_chad_core::shared::{counted, mark};
use auth_chad_core::{Code, Ctx, Draws, Stored, UserId, Write, Writes, shared};
use auth_chad_email as codes;
use auth_chad_signup as signup;
use secrets_core::id::{Id, User};
use secrets_core::keys::PublicKeys;
use secrets_core::ports::UnixTime;
use serde::{Deserialize, Serialize};

use crate::accounts::UserRecord;
use crate::admin::AdminError;
use crate::app::App;
use crate::auth::{Caller, from_user, user_id};
use crate::error::AppError;
use crate::mail::{self, Mail, Notice, Sender};
use crate::ports::{AuthStore, Batch, Conflict, MailTransport, Ports, Profile, ProfileStore, ProjectStore};

const DAY: u64 = 24 * 60 * 60;
/// Lookups by address that one account makes in a minute.
pub const LOOKUPS_PER_MINUTE: u32 = 30;

#[derive(Serialize, Deserialize)]
struct InviteData {
    #[serde(default)]
    admin: bool,
    email: String,
    /// The invite of an open signup, made when the mailed code was entered.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    open: bool,
}

/// The data of a server invite: the address as written, and the admin flag that only the host gives.
fn invite_data(admin: bool, address: &Address) -> String {
    serde_json::to_string(&InviteData { admin, email: address.display.clone(), open: false }).unwrap_or_default()
}

/// The data of the invite that a proved address gets in an open signup. It never makes an admin.
pub fn open_invite_data(address: &Address) -> String {
    serde_json::to_string(&InviteData { admin: false, email: address.display.clone(), open: true }).unwrap_or_default()
}

fn read_invite(data: &str) -> Option<InviteData> {
    serde_json::from_str(data).ok()
}

/// A new server invite. `link` is a secret: it creates one account, with `address`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewInvite {
    pub address: String,
    pub link: String,
    pub expires: UnixTime,
    /// The server queued a mail with the link to the address.
    pub mailed: bool,
}

/// What `set_email` did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EmailChange {
    pub before: Option<String>,
    pub after: String,
}

/// Is this the invite of an open signup, made for an address that a mailed code proved?
pub fn is_open_invite(data: &str) -> bool {
    read_invite(data).is_some_and(|i| i.open)
}

/// Does this invite give the admin flag?
pub fn makes_admin(data: &str) -> bool {
    read_invite(data).is_some_and(|i| i.admin)
}

/// The address of a new account: the one of its invite, whose key is the account's identifier.
pub(crate) fn signup_address(identifier: Option<&str>, data: Option<&str>) -> Option<Address> {
    let address = email::parse(&read_invite(data?)?.email)?;
    (Some(address.key.as_str()) == identifier).then_some(address)
}

/// Is the address taken by another account than `user`?
fn taken_by_other(found: Option<&Stored<Account>>, user: UserId) -> bool {
    found.is_some_and(|a| a.row.id != user)
}

impl<P: Ports> App<P> {
    pub(crate) fn sender(&self) -> Sender<'_> {
        Sender { origin: &self.settings.web_app, brand: &self.settings.brand }
    }

    /// The account with this lookup key.
    pub(crate) async fn by_key(&self, key: &str) -> Result<Option<Stored<Account>>, AppError> {
        Ok(codes::by_key(&AuthStore(self.store.clone()), key).await?)
    }

    /// The account with this address, or, while an account has no address yet, with this old handle.
    pub(crate) async fn by_name(&self, name: &str) -> Result<Option<Stored<Account>>, AppError> {
        match email::key(name) {
            Some(key) => self.by_key(&key).await,
            None => self.by_key(&name.trim().trim_start_matches('@').to_ascii_lowercase()).await,
        }
    }

    /// The address that gets authchad's notice of a passkey change, if the server mails, sends this notice, and the
    /// user has an address.
    pub async fn passkey_notice_address(&self, user: auth_chad_core::UserId) -> Option<String> {
        let on = self.settings.mail.is_some_and(|m| m.notices.has(Notice::Passkey));
        if !on {
            return None;
        }
        self.store.profile(&crate::auth::from_user(user)).await.ok()?.and_then(|p| p.email)
    }

    /// The outbox entry of a notice to the address of `user`, if the server mails, sends this notice, and the user has
    /// an address.
    pub(crate) async fn notice(
        &self,
        ctx: &Ctx<'_>,
        draws: &mut impl Draws,
        user: &Id<User>,
        notice: Notice,
        mail: Mail,
    ) -> Result<Option<Write>, AppError> {
        let on = self.settings.mail.is_some_and(|m| m.notices.has(notice));
        if !on {
            return Ok(None);
        }
        let to = self.store.profile(user).await?.and_then(|p| p.email);
        Ok(to.map(|to| mail::queue(ctx, draws, &to, mail)))
    }

    /// Sends a queued mail of this application. `false` tries again later; an entry that is not one is dropped.
    pub async fn deliver(&self, kind: &str, to: &str, data: &str) -> bool {
        let Some((time, mail)) = mail::unqueue(kind, data) else { return true };
        let message = mail::render(&self.sender(), to, time, &mail);
        self.mail.send(&message).await.is_ok()
    }

    /// Sends a mail of the outbox: of this application, or of authchad's email flows, with this application's
    /// templates. `false` tries again later; an entry that is neither is dropped.
    pub async fn send(&self, mail: auth_chad_recovery::Mail<'_>) -> bool {
        if let auth_chad_recovery::Mail::App { kind, to, data } = mail {
            return self.deliver(kind, to, data).await;
        }
        let Some((to, mail)) = mail::library(&mail) else { return true };
        let now = UnixTime(self.ctx(None).now.0);
        let message = mail::render(&self.sender(), &to, now, &mail);
        self.mail.send(&message).await.is_ok()
    }

    /// Sends a test mail now, without the outbox. Returns the address.
    pub async fn mail_test(&self, to: &str) -> Result<String, AppError> {
        let address = email::parse(to).ok_or(AppError::Auth(Code::InvalidRequest))?;
        if self.settings.mail.is_none() {
            return Err(AppError::MailOff);
        }
        let now = UnixTime(self.ctx(None).now.0);
        let message = mail::render(&self.sender(), &address.display, now, &Mail::Test);
        self.mail.send(&message).await.map_err(|_| AppError::MailFailed)?;
        Ok(address.display)
    }

    async fn create_invite(
        &self,
        creator: Option<UserId>,
        by: Option<String>,
        email: &str,
        admin: bool,
    ) -> Result<NewInvite, AppError> {
        let address = email::parse(email).ok_or(AppError::Auth(Code::InvalidRequest))?;
        if self.by_key(&address.key).await?.is_some() {
            return Err(AppError::Conflict(Conflict::Duplicate));
        }
        let ctx = self.ctx(None);
        let mut dice = self.dice();
        let data = invite_data(admin, &address);
        let made = signup::create_invite(&ctx, &mut dice, creator, Some(&address.key), &data);
        let link = format!("{}/signup?invite={}", self.settings.web_app, made.out.token);
        let expires = made.out.expires.0;
        let mut writes = made.writes;
        let mailed = self.settings.mail.is_some();
        if mailed {
            let mail = Mail::Invite { link: link.clone(), address: address.display.clone(), by, expires };
            writes.push(mail::queue(&ctx, &mut dice, &address.display, mail));
        }
        self.store.commit(Batch::auth(writes)).await?;
        Ok(NewInvite { address: address.display, link, expires: UnixTime(expires), mailed })
    }

    /// An invite from the host, for one address. Only this can make an admin.
    pub async fn host_invite(&self, email: &str, admin: bool) -> Result<NewInvite, AppError> {
        self.create_invite(None, None, email, admin).await
    }

    /// An invite from an admin of the web app, for one address. It never makes an admin.
    pub async fn invite(&self, caller: &Caller, email: &str) -> Result<NewInvite, AppError> {
        if !self.is_admin(caller.who()).await {
            return Err(AppError::Forbidden);
        }
        let user = caller.user()?;
        let by = self.store.profile(&user).await?.map(|p| p.display_name);
        self.create_invite(Some(user_id(&user)), by, email, false).await
    }

    /// The account with exactly this address, and its identity key. Only for a person who adds a member, and only so
    /// often.
    pub async fn user_by_email(&self, caller: &Caller, text: &str) -> Result<(UserRecord, PublicKeys), AppError> {
        let user = caller.user()?;
        let mut dice = self.dice();
        let key = format!("lookup.{}", b64(user.as_bytes()));
        let store = AuthStore(self.store.clone());
        let now = self.ctx(None).now;
        if !shared::allow(&store, &mut dice, &key, now, LOOKUPS_PER_MINUTE).await? {
            return Err(AppError::Auth(Code::RateLimited));
        }
        let per_day = usize::try_from(self.settings.signup.lookups_per_day).unwrap_or(usize::MAX);
        let day = format!("lookups.{}", b64(user.as_bytes()));
        if counted(&store, &day, now, per_day).await? >= per_day {
            return Err(AppError::Auth(Code::RateLimited));
        }
        self.store.commit(Batch::auth(vec![mark(&day, now, DAY, &mut dice)])).await?;
        let key = email::key(text).ok_or(AppError::NotFound)?;
        let account = self.by_key(&key).await?.map(|s| s.row).filter(|a| !a.disabled).ok_or(AppError::NotFound)?;
        let record = self.record(account).await?;
        let keys = self.identity(&record).await?;
        Ok((record, keys))
    }

    /// Commits a new address that a mailed code proved (authchad's `me/identifier`): authchad's writes, and the address
    /// as written in the profile.
    pub async fn commit_identifier(&self, user: UserId, address: &Address, writes: Writes) -> Result<(), AppError> {
        let user = from_user(user);
        Ok(self.store.commit(Batch { new_email: Some((&user, &address.display)), ..Batch::auth(writes) }).await?)
    }

    /// This application's part of an account export (authchad's `me/export`): the profile.
    pub async fn export_profile(&self, user: UserId) -> Result<Option<Profile>, AppError> {
        Ok(self.store.profile(&from_user(user)).await?)
    }

    /// Gives an account an address, from the host. `who` is its address, or its old handle while it has none.
    pub async fn set_email(&self, who: &str, email: &str) -> Result<EmailChange, AdminError> {
        let address = email::parse(email).ok_or(AdminError::Address)?;
        let stored = self.by_name(who).await?.ok_or(AdminError::NotFound)?;
        if taken_by_other(self.by_key(&address.key).await?.as_ref(), stored.row.id) {
            return Err(AdminError::Taken);
        }
        let user = from_user(stored.row.id);
        let before = self.store.profile(&user).await?.and_then(|p| p.email);
        let ctx = self.ctx(None);
        let mut dice = self.dice();
        let row = Account { identifier: Some(address.key.clone()), ..stored.row.clone() };
        let event = ctx.event(&mut dice, Some(row.id), "email_set");
        let writes = vec![stored.replace(row), Write::insert(event)];
        self.store.commit(Batch { new_email: Some((&user, &address.display)), ..Batch::auth(writes) }).await?;
        Ok(EmailChange { before, after: address.display })
    }

    /// The account with this address or old handle, for a recovery with a key.
    pub async fn find_account(&self, name: &str) -> Option<UserId> {
        self.by_name(name).await.ok().flatten().map(|s| s.row.id)
    }

    /// Commits a recovery with the notice to the address of the account.
    pub async fn commit_recovery(&self, user: UserId, mut writes: auth_chad_core::Writes) -> Result<(), AppError> {
        let ctx = self.ctx(None);
        let mut dice = self.dice();
        writes.extend(self.notice(&ctx, &mut dice, &from_user(user), Notice::Recovery, Mail::Recovery).await?);
        Ok(self.store.commit(Batch::auth(writes)).await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn invite_data_names_the_address_and_the_flag() {
        let a = email::parse("Jane@Example.com").unwrap();
        let data = invite_data(true, &a);
        assert!(makes_admin(&data) && !makes_admin(&invite_data(false, &a)) && !makes_admin("admin"));
        assert_eq!(signup_address(Some("jane@example.com"), Some(&data)), Some(a.clone()));
        assert_eq!(signup_address(Some("bob@example.com"), Some(&data)), None);
        assert_eq!(signup_address(None, Some(&data)), None);
        assert_eq!(signup_address(Some("jane@example.com"), Some("admin")), None, "an invite from before addresses");
        let open = open_invite_data(&a);
        assert!(is_open_invite(&open) && !makes_admin(&open) && !is_open_invite(&data));
        assert_eq!(signup_address(Some("jane@example.com"), Some(&open)), Some(a));
    }
}
