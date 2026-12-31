use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use secrets_server_app::{App, AppError, Caller, Ports, Principal};
use serde::de::DeserializeOwned;

use crate::Fail;
use crate::error::{ApiError, Failure};

/// A user or device of this application, as the account API authenticated it.
pub struct Authed(pub Caller);

impl<P: Ports> FromRequestParts<Arc<App<P>>> for Authed {
    type Rejection = ApiError;

    fn from_request_parts(parts: &mut Parts, s: &Arc<App<P>>) -> impl Future<Output = Result<Self, ApiError>> + Send {
        core::future::ready(authed(parts, s))
    }
}

fn authed<P: Ports>(parts: &Parts, s: &App<P>) -> Result<Authed, ApiError> {
    let found = auth_chad_axum::Caller::of(parts).and_then(|c| c.first_party().cloned());
    let who = found.map_err(|r| s.fail(AppError::from(auth_chad_core::Error(r.0))))?;
    let ip = parts.extensions.get::<crate::ops::ClientIp>().map(|i| i.0);
    let caller = Caller::new(who, ip).map_err(|e| s.fail(e))?;
    if let Some(slot) = parts.extensions.get::<crate::ops::ActorSlot>() {
        let actor = match caller.principal() {
            Principal::User(u) => u.encode().as_str().to_owned(),
            Principal::Device(d) => d.encode().as_str().to_owned(),
        };
        slot.0.set(actor).ok();
    }
    Ok(Authed(caller))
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
