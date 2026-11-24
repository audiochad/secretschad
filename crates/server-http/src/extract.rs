use std::convert::Infallible;
use std::future::ready;
use std::net::IpAddr;
use std::sync::Arc;

use auth_chad_core::Code;
use axum::Json;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use secrets_server_app::{App, AppError, AuthRequest, Caller, Ports};
use serde::de::DeserializeOwned;

use crate::Fail;
use crate::error::{ApiError, Failure};

pub struct Authed(pub Caller);

impl<P: Ports> FromRequestParts<Arc<App<P>>> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<App<P>>) -> Result<Self, ApiError> {
        let dpop = dpop_header(&parts.headers).map_err(|e| s.fail(e))?;
        let authorization = parts.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let ip = client_ip(parts);
        let req = AuthRequest { method: parts.method.as_str(), path: parts.uri.path(), authorization, dpop, ip };
        let caller = s.authenticate(req).await.map_err(|e| s.fail(e))?;
        if let Some(slot) = parts.extensions.get::<crate::ops::ActorSlot>() {
            let actor = match caller.principal() {
                secrets_server_app::Principal::User(u) => u.encode().as_str().to_owned(),
                secrets_server_app::Principal::Device(d) => d.encode().as_str().to_owned(),
            };
            slot.0.set(actor).ok();
        }
        Ok(Authed(caller))
    }
}

pub struct Ip(pub Option<IpAddr>);

impl<S: Sync> FromRequestParts<S> for Ip {
    type Rejection = Infallible;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Infallible>> {
        ready(Ok(Self(client_ip(parts))))
    }
}

fn client_ip(parts: &Parts) -> Option<IpAddr> {
    parts.extensions.get::<crate::ops::ClientIp>().map(|i| i.0)
}

pub struct Body<T>(pub T);

impl<P: Ports, T: DeserializeOwned> FromRequest<Arc<App<P>>> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, s: &Arc<App<P>>) -> Result<Self, ApiError> {
        match Json::<T>::from_request(req, s).await {
            Ok(Json(v)) => Ok(Self(v)),
            Err(r) => Err(s.fail(match r.status() {
                StatusCode::PAYLOAD_TOO_LARGE => Failure::PayloadTooLarge,
                StatusCode::UNSUPPORTED_MEDIA_TYPE => Failure::UnsupportedMediaType,
                _ => Failure::BadRequest,
            })),
        }
    }
}

pub fn dpop_header(parts: &axum::http::HeaderMap) -> Result<Option<&str>, AppError> {
    let mut proofs = parts.get_all("dpop").iter();
    match (proofs.next(), proofs.next()) {
        (Some(v), None) => Ok(v.to_str().ok()),
        (None, _) => Ok(None),
        (Some(_), Some(_)) => Err(AppError::Auth(Code::DpopProof)),
    }
}
