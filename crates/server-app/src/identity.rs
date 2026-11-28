//! Email identity: invites for an address, proof of a new address by a mailed code, the admin's change of an address,
//! lookups by exact address, and the mails of the server. An address never logs anyone in and never recovers an
//! account.

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::{b64, b64_into, unb64, unb64_array};
use auth_chad_core::row::{Field, Row};
use auth_chad_core::rows::{Limit, Used, User as Account};
use auth_chad_core::store::Query;
use auth_chad_core::{Code, Ctx, Draws, Reader, Stored, UnixTime as AuthTime, UserId, Write, shared};
use auth_chad_signup as signup;
use secrets_core::id::{Id, User};
use secrets_core::keys::PublicKeys;
use secrets_core::ports::UnixTime;
use serde::{Deserialize, Serialize};

use crate::abuse::{address_bucket, ip_bucket};
use crate::accounts::UserRecord;
use crate::admin::AdminError;
use crate::app::App;
use crate::auth::{Caller, from_user, user_id};
use crate::email::{self, Address};
use crate::error::AppError;
use crate::mail::{self, Mail, Notice, Sender};
use crate::ports::{AuthStore, Batch, Conflict, MailTransport, Ports, ProfileStore, ProjectStore};

/// How long a mailed code works.
pub const CODE_MINUTES: u64 = 10;
/// Codes that one account, or one address, gets in a minute.
const CODES_PER_MINUTE: u32 = 2;
/// Codes that one account, or one address from one client address bucket, gets in a day.
pub const CODES_PER_DAY: usize = 10;
/// Codes that one address gets in a day from all client addresses together: the hard cap.
pub const ADDRESS_CODES_PER_DAY: usize = 30;
/// Wrong codes for one address from one client address bucket in a day, after which that bucket gets no code for it for
/// a day.
pub const WRONG_CODES_PER_DAY: usize = 5;
const DAY: u64 = 24 * 60 * 60;
/// Lookups by address that one account makes in a minute.
pub const LOOKUPS_PER_MINUTE: u32 = 30;
const CODE_LABEL: &[u8] = b"secrets email code";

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
pub(crate) fn open_invite_data(address: &Address) -> String {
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

#[derive(Serialize, Deserialize)]
struct CodeState {
    user: Id<User>,
    address: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    challenge: [u8; 32],
    expires: u64,
}

/// Six digits from the server's key and the challenge: the code is stored nowhere.
pub(crate) fn code_of(keys: &auth_chad_core::Keys, challenge: &[u8; 32]) -> Result<String, AppError> {
    let mac = keys.ceremony_mac(&[CODE_LABEL, b"code", challenge]).map_err(|_| AppError::Backend)?;
    let [a, b, c, d, ..] = mac;
    Ok(format!("{:06}", u32::from_be_bytes([a, b, c, d]) % 1_000_000))
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One counted event for `key`, for a day.
pub(crate) fn day_mark(key: &str, now: AuthTime, draws: &mut impl Draws) -> Write {
    mark(key, now, DAY, draws)
}

/// One counted event for `key`, for `seconds`.
pub(crate) fn mark(key: &str, now: AuthTime, seconds: u64, draws: &mut impl Draws) -> Write {
    Write::insert(Limit { hash: day_hash(key), id: draws.bytes("day"), expires: now.plus(seconds) })
}

/// The daily counts of a code to `address`, from client address `bucket`.
pub(crate) fn address_marks(address: &Address, bucket: &str, now: AuthTime, draws: &mut impl Draws) -> [Write; 2] {
    let a = address_bucket(&address.key);
    [day_mark(&format!("codes_to.{a}.{bucket}"), now, draws), day_mark(&format!("codes_to.{a}"), now, draws)]
}

/// One wrong code for `address` from client address `bucket`.
pub(crate) fn wrong_mark(address: &Address, bucket: &str, now: AuthTime, draws: &mut impl Draws) -> Write {
    day_mark(&format!("wrong.{}.{bucket}", address_bucket(&address.key)), now, draws)
}

pub(crate) fn used_mark(challenge: &[u8; 32], expires: u64) -> Used {
    let mut input = Vec::from(CODE_LABEL);
    input.extend_from_slice(challenge);
    Used { hash: sha256(&input), expires: AuthTime(expires) }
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

/// The counter rows of `key` in the last day are rows of authchad's limits table with a hash of their own and a day of
/// expiry.
fn day_hash(key: &str) -> [u8; 32] {
    sha256(format!("day.{key}").as_bytes())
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
        Ok(self.store.find_by::<Account>("identifier", String::from(key).store()).await?.into_iter().next())
    }

    /// The account with this address, or, while an account has no address yet, with this old handle.
    pub(crate) async fn by_name(&self, name: &str) -> Result<Option<Stored<Account>>, AppError> {
        match email::key(name) {
            Some(key) => self.by_key(&key).await,
            None => self.by_key(&name.trim().trim_start_matches('@').to_ascii_lowercase()).await,
        }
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
        if !self.is_admin(&caller.who).await {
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
        if self.counted(&day, now, per_day).await? >= per_day {
            return Err(AppError::Auth(Code::RateLimited));
        }
        self.store.commit(Batch::auth(vec![day_mark(&day, now, &mut dice)])).await?;
        let key = email::key(text).ok_or(AppError::NotFound)?;
        let account = self.by_key(&key).await?.map(|s| s.row).filter(|a| !a.disabled).ok_or(AppError::NotFound)?;
        let record = self.record(account).await?;
        let keys = self.identity(&record).await?;
        Ok((record, keys))
    }

    /// Mails a code to a new address of the caller. Needs `[mail]`. Returns the state that `email_finish` takes back.
    pub async fn email_start(&self, caller: &Caller, email: &str) -> Result<String, AppError> {
        let user = from_user(caller.who.in_person()?);
        if self.settings.mail.is_none() {
            return Err(AppError::MailOff);
        }
        let address = email::parse(email).ok_or(AppError::Auth(Code::InvalidRequest))?;
        let ip = caller.address();
        let ctx = self.ctx_of(caller, ip.as_deref());
        let mut dice = self.dice();
        let mine = format!("codes.{}", b64(user.as_bytes()));
        self.codes_allowed(&mut dice, &format!("email_code.{}", b64(user.as_bytes())), &mine, ctx.now).await?;
        let bucket = ip_bucket(ip.as_deref());
        self.address_allowed(&mut dice, &address, &bucket, ctx.now).await?;
        let challenge: [u8; 32] = dice.bytes("email_code");
        let expires = ctx.now.plus(CODE_MINUTES * 60).0;
        let state = CodeState { user, address: address.display.clone(), challenge, expires };
        let token = self.seal_state(b"state", &state)?;
        let mail = if self.by_key(&address.key).await?.is_some() {
            Mail::AddressTaken { address: address.display.clone() }
        } else {
            Mail::Code {
                code: code_of(&self.keys, &challenge)?,
                address: address.display.clone(),
                minutes: CODE_MINUTES,
            }
        };
        let mut writes = vec![
            mail::queue(&ctx, &mut dice, &address.display, mail),
            Write::insert(ctx.event(&mut dice, Some(user_id(&user)), "email_code")),
            day_mark(&mine, ctx.now, &mut dice),
        ];
        writes.extend(address_marks(&address, &bucket, ctx.now, &mut dice));
        self.store.commit(Batch::auth(writes)).await?;
        Ok(token)
    }

    /// A minute limit and a day limit of codes for one sender: an account, or an address that asks to sign up.
    pub(crate) async fn codes_allowed(
        &self,
        dice: &mut impl Draws,
        minute_key: &str,
        day_key: &str,
        now: AuthTime,
    ) -> Result<(), AppError> {
        let store = AuthStore(self.store.clone());
        if !shared::allow(&store, dice, minute_key, now, CODES_PER_MINUTE).await? {
            return Err(AppError::Auth(Code::RateLimited));
        }
        if self.counted(day_key, now, CODES_PER_DAY).await? >= CODES_PER_DAY {
            return Err(AppError::TooManyCodes);
        }
        Ok(())
    }

    /// The limits of the codes that one address gets, for an address change and a signup together. Wrong codes and the
    /// daily count are per address and client address bucket, so one client cannot block an address for everyone; the
    /// address has a higher daily cap over all buckets. A `+tag` counts as the address.
    pub(crate) async fn address_allowed(
        &self,
        dice: &mut impl Draws,
        address: &Address,
        bucket: &str,
        now: AuthTime,
    ) -> Result<(), AppError> {
        let a = address_bucket(&address.key);
        let wrong = self.counted(&format!("wrong.{a}.{bucket}"), now, WRONG_CODES_PER_DAY).await?;
        let all = self.counted(&format!("codes_to.{a}"), now, ADDRESS_CODES_PER_DAY).await?;
        if wrong >= WRONG_CODES_PER_DAY || all >= ADDRESS_CODES_PER_DAY {
            return Err(AppError::TooManyCodes);
        }
        self.codes_allowed(dice, &format!("email_code_to.{a}"), &format!("codes_to.{a}.{bucket}"), now).await
    }

    /// The counter rows of `key` that have not expired, up to `max`.
    pub(crate) async fn counted(&self, key: &str, now: AuthTime, max: usize) -> Result<usize, AppError> {
        let query = Query {
            table: Limit::TABLE,
            column: "hash",
            value: day_hash(key).store(),
            descending: false,
            after: None,
            limit: u32::try_from(max.saturating_add(1)).unwrap_or(u32::MAX),
        };
        let rows = self.store.find::<Limit>(query).await?;
        Ok(rows.iter().filter(|r| r.row.expires > now).count())
    }

    /// A state that the client keeps and gives back: JSON and a MAC under the server's key, for one `purpose`.
    pub(crate) fn seal_state(&self, purpose: &[u8], state: &impl Serialize) -> Result<String, AppError> {
        let json = serde_json::to_vec(state).map_err(|_| AppError::Backend)?;
        let tag = self.keys.ceremony_mac(&[CODE_LABEL, purpose, &json]).map_err(|_| AppError::Backend)?;
        let mut token = b64(&json);
        token.push('.');
        b64_into(&tag, &mut token);
        Ok(token)
    }

    /// A state of `seal_state` back, if its MAC is right. A wrong one is `ceremony`.
    pub(crate) fn open_state<T: serde::de::DeserializeOwned>(
        &self,
        purpose: &[u8],
        token: &str,
    ) -> Result<T, AppError> {
        const REFUSED: AppError = AppError::Auth(Code::Ceremony);
        let (body, tag) = token.split_once('.').ok_or(REFUSED)?;
        let json = unb64(body).map_err(|_| REFUSED)?;
        let tag: [u8; 32] = unb64_array(tag).map_err(|_| REFUSED)?;
        let expected = self.keys.ceremony_mac(&[CODE_LABEL, purpose, &json]).map_err(|_| AppError::Backend)?;
        if !auth_chad_core::crypto::equal(&expected, &tag) {
            return Err(REFUSED);
        }
        serde_json::from_slice(&json).map_err(|_| REFUSED)
    }

    fn code_state(&self, token: &str) -> Result<CodeState, AppError> {
        let state: CodeState = self.open_state(b"state", token)?;
        if state.expires <= self.ctx(None).now.0 {
            return Err(AppError::Auth(Code::Ceremony));
        }
        Ok(state)
    }

    /// Takes the mailed code back. A state works once: a wrong code uses it up, and the person asks for a new code.
    pub async fn email_finish(&self, caller: &Caller, token: &str, code: &str) -> Result<String, AppError> {
        let user = from_user(caller.who.in_person()?);
        let state = self.code_state(token)?;
        if state.user != user {
            return Err(AppError::Forbidden);
        }
        let mark = used_mark(&state.challenge, state.expires);
        if self.store.get::<Used>(&[mark.hash.store()]).await?.is_some() {
            return Err(AppError::Auth(Code::Ceremony));
        }
        let spent = Write::insert(mark);
        let address = email::parse(&state.address).ok_or(AppError::Auth(Code::InvalidRequest))?;
        let stored = self.store.get::<Account>(&[user_id(&user).store()]).await?.ok_or(AppError::NotFound)?;
        let ip = caller.address();
        let right = same(code.trim(), &code_of(&self.keys, &state.challenge)?);
        if !right || taken_by_other(self.by_key(&address.key).await?.as_ref(), stored.row.id) {
            let wrong = wrong_mark(&address, &ip_bucket(ip.as_deref()), self.ctx(None).now, &mut self.dice());
            self.store.commit(Batch::auth(vec![spent, wrong])).await?;
            return Err(AppError::WrongCode);
        }
        let ctx = self.ctx_of(caller, ip.as_deref());
        let mut dice = self.dice();
        let row = Account { identifier: Some(address.key.clone()), ..stored.row.clone() };
        let event = ctx.event(&mut dice, Some(row.id), "email_change");
        let writes = vec![spent, stored.replace(row), Write::insert(event)];
        self.store.commit(Batch { new_email: Some((&user, &address.display)), ..Batch::auth(writes) }).await?;
        Ok(address.display)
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

    #[test]
    fn codes_are_six_digits_and_compare_in_full() {
        let keys = auth_chad_core::Keys::new(&[7; 32], "test").unwrap();
        let code = code_of(&keys, &[1; 32]).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        assert_ne!(code, code_of(&keys, &[2; 32]).unwrap());
        assert!(same(&code, &code) && !same(&code, "") && !same("123456", "123457"));
    }
}
