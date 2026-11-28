use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::request::Parts;
use secrets_api::{EmailFinishRequest, EmailStartRequest, EmailStartResponse, SignupInfo, SignupInviteResponse};
use secrets_server_app::{App, CODE_MINUTES, Ports, SIGNUP_INVITE_MINUTES, SignupMode};

use crate::Fail;
use crate::error::{ApiError, Failure};
use crate::extract::Body;

type St<P> = State<Arc<App<P>>>;
type Result<T> = core::result::Result<T, ApiError>;

/// The client's address, for the limits of signups. It is there also when the server stores no addresses. `false`
/// when `client_ip_header` is set and the request lacks it.
pub struct Client(Option<IpAddr>, bool);

impl<S: Sync> axum::extract::FromRequestParts<S> for Client {
    type Rejection = core::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = core::result::Result<Self, Self::Rejection>> + Send {
        let missing = parts.extensions.get::<crate::ops::MissingClientIp>().is_some();
        core::future::ready(Ok(Self(parts.extensions.get::<IpAddr>().copied(), !missing)))
    }
}

pub async fn info<P: Ports>(State(s): St<P>) -> Json<SignupInfo> {
    let open = s.settings().signup.mode == SignupMode::Open && s.settings().mail.is_some();
    Json(SignupInfo { open })
}

pub async fn start<P: Ports>(
    State(s): St<P>,
    Client(ip, known): Client,
    Body(req): Body<EmailStartRequest>,
) -> Result<Json<EmailStartResponse>> {
    if !known {
        return Err(s.fail(Failure::NoClientIp));
    }
    let ip = ip.map(|i| i.to_string());
    let state = s.signup_start(ip.as_deref(), &req.email).await.map_err(|e| s.fail(e))?;
    Ok(Json(EmailStartResponse { state, minutes: CODE_MINUTES }))
}

pub async fn finish<P: Ports>(
    State(s): St<P>,
    Client(ip, _): Client,
    Body(req): Body<EmailFinishRequest>,
) -> Result<Json<SignupInviteResponse>> {
    let ip = ip.map(|i| i.to_string());
    let invite = s.signup_finish(ip.as_deref(), &req.state, &req.code).await.map_err(|e| s.fail(e))?;
    Ok(Json(SignupInviteResponse { invite, minutes: SIGNUP_INVITE_MINUTES }))
}
