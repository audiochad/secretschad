//! Open signup, before there is a session: the account API mails a code to an address (`signup/code/start`), and the
//! code gives an invite for it (`signup/code`). `mount` is the path of the account API, from the discovery document.

use std::borrow::Cow;

use secrets_api::{
    EmailFinishRequest, EmailStartRequest, EmailStartResponse, ErrorBody, SignupInfo, SignupInviteResponse,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::ports::{Http, Request, Response};

fn answer<T: DeserializeOwned>(res: &Response) -> Result<T, Error> {
    if res.status < 300 {
        return serde_json::from_slice(&res.body).map_err(|_| Error::Response);
    }
    let (code, message) = serde_json::from_slice::<ErrorBody>(&res.body)
        .map_or_default(|b| (b.error.into_owned(), b.message.map(Cow::into_owned)));
    Err(Error::status(res.status, code, message))
}

async fn call<H: Http, T: DeserializeOwned>(
    http: &H,
    issuer: &str,
    method: &'static str,
    path: &str,
    body: Option<&impl Serialize>,
) -> Result<T, Error> {
    let body = body.map(serde_json::to_vec).transpose().map_err(|_| Error::Response)?.unwrap_or_default();
    let headers = if body.is_empty() { Vec::new() } else { vec![("content-type", "application/json".to_owned())] };
    let url = format!("{}{path}", issuer.trim_end_matches('/'));
    answer(&http.send(Request { method, url, headers, body }).await?)
}

/// Whether anyone may sign up on the server at `issuer`.
pub async fn signup_info<H: Http>(http: &H, issuer: &str) -> Result<SignupInfo, Error> {
    call(http, issuer, "GET", "/v1/signup", None::<&()>).await
}

/// Asks the server to mail a signup code to `email`. The answer is the same for an address that has an account: its
/// mail says so, and no code is right for it.
pub async fn signup_code<H: Http>(
    http: &H,
    issuer: &str,
    mount: &str,
    email: &str,
) -> Result<EmailStartResponse, Error> {
    let body = EmailStartRequest { address: email.trim().into() };
    call(http, issuer, "POST", &format!("{mount}/signup/code/start"), Some(&body)).await
}

/// The code from the mail gives the token of an invite for the address. It logs nobody in: the person creates a
/// passkey with the invite, as with a server invite.
pub async fn signup_invite<H: Http>(
    http: &H,
    issuer: &str,
    mount: &str,
    state: &str,
    code: &str,
) -> Result<SignupInviteResponse, Error> {
    let body = EmailFinishRequest { state: state.into(), code: code.trim().into() };
    call(http, issuer, "POST", &format!("{mount}/signup/code"), Some(&body)).await
}
