use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use secrets_server_app::{AuthError, AuthRequest, Principal};
use serde::de::DeserializeOwned;

use crate::error::{ApiError, Failure};
use crate::{Ports, Services};

pub struct Authed(pub Principal);

impl<P: Ports> FromRequestParts<Arc<Services<P>>> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<Services<P>>) -> Result<Self, ApiError> {
        let mut proofs = parts.headers.get_all("dpop").iter();
        let dpop = match (proofs.next(), proofs.next()) {
            (Some(v), None) => v.to_str().ok(),
            (None, _) => None,
            (Some(_), Some(_)) => return Err(s.fail(AuthError::InvalidProof)),
        };
        let authorization = parts.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let req = AuthRequest { method: parts.method.as_str(), path: parts.uri.path(), authorization, dpop };
        s.auth.authenticate(req).await.map(Authed).map_err(|e| s.fail(e))
    }
}

pub struct Body<T>(pub T);

impl<P: Ports, T: DeserializeOwned> FromRequest<Arc<Services<P>>> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, s: &Arc<Services<P>>) -> Result<Self, ApiError> {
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
