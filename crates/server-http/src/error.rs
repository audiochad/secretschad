use std::borrow::Cow;
use std::sync::Arc;

use auth_chad_core::Code;
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use secrets_api::Problem;
use secrets_core::id::{Id, Secret};
use secrets_server_app::{AppError, Conflict};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    App(AppError),
    BadRequest,
    NotFound,
    PayloadTooLarge,
    UnsupportedMediaType,
    PreconditionRequired,
    RateLimited,
}

impl From<AppError> for Failure {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

#[derive(Debug)]
pub struct ApiError {
    issuer: Arc<str>,
    failure: Failure,
}

struct Shape {
    status: StatusCode,
    code: &'static str,
    title: &'static str,
    head: Option<u64>,
    secret_id: Option<Id<Secret>>,
    challenge: Option<&'static str>,
}

const fn shape(status: StatusCode, code: &'static str, title: &'static str) -> Shape {
    Shape { status, code, title, head: None, secret_id: None, challenge: None }
}

const fn challenge(code: &'static str, title: &'static str, value: &'static str) -> Shape {
    Shape { challenge: Some(value), ..shape(StatusCode::UNAUTHORIZED, code, title) }
}

const fn auth(code: Code) -> Shape {
    match code {
        Code::Unauthenticated => {
            challenge("invalid_token", "Log in", r#"DPoP error="invalid_token", algs="ES256 EdDSA""#)
        }
        Code::DpopProof => challenge(
            "invalid_dpop_proof",
            "Invalid DPoP proof",
            r#"DPoP error="invalid_dpop_proof", algs="ES256 EdDSA""#,
        ),
        Code::DpopNonce => {
            challenge("use_dpop_nonce", "DPoP nonce required", r#"DPoP error="use_dpop_nonce", algs="ES256 EdDSA""#)
        }
        Code::StepUp => {
            challenge("step_up_required", "Use your passkey again", r#"DPoP error="insufficient_user_authentication""#)
        }
        Code::Passkey => shape(StatusCode::FORBIDDEN, "passkey_refused", "The passkey was refused"),
        Code::Ceremony => shape(StatusCode::BAD_REQUEST, "ceremony_invalid", "Start again: this took too long"),
        Code::LastPasskey => shape(StatusCode::CONFLICT, "last_passkey", "An account keeps one passkey"),
        Code::OnHold => shape(StatusCode::FORBIDDEN, "on_hold", "Not possible for 72 hours after a recovery"),
        Code::Expired => shape(StatusCode::BAD_REQUEST, "expired_token", "Expired"),
        code => shape(StatusCode::BAD_REQUEST, code.as_str(), "Refused"),
    }
}

fn describe(f: Failure) -> Shape {
    match f {
        Failure::App(AppError::NotFound) | Failure::NotFound => shape(StatusCode::NOT_FOUND, "not_found", "Not found"),
        Failure::App(AppError::Forbidden) => shape(StatusCode::FORBIDDEN, "forbidden", "Not allowed"),
        Failure::App(AppError::Invalid(_)) => {
            shape(StatusCode::BAD_REQUEST, "integrity_error", "Integrity check failed")
        }
        Failure::App(AppError::Wraps) => {
            shape(StatusCode::BAD_REQUEST, "wraps_mismatch", "Missing or unexpected key wraps")
        }
        Failure::App(AppError::Records) => {
            shape(StatusCode::BAD_REQUEST, "records_mismatch", "Records do not match the rotation")
        }
        Failure::App(AppError::Conflict(Conflict::Head)) => {
            shape(StatusCode::CONFLICT, "log_changed", "The project log changed")
        }
        Failure::App(AppError::Conflict(Conflict::Version)) => {
            shape(StatusCode::CONFLICT, "version_conflict", "Version is not latest + 1")
        }
        Failure::App(AppError::Conflict(Conflict::Name(id))) => Shape {
            secret_id: Some(id),
            ..shape(StatusCode::CONFLICT, "name_exists", "A secret with this name exists")
        },
        Failure::App(AppError::Conflict(Conflict::Duplicate)) => {
            shape(StatusCode::CONFLICT, "duplicate", "Already exists")
        }
        Failure::App(AppError::Conflict(Conflict::Projects)) => {
            shape(StatusCode::CONFLICT, "projects_changed", "The projects of this user changed; load them again")
        }
        Failure::App(AppError::Conflict(Conflict::RotationRequired)) => {
            shape(StatusCode::CONFLICT, "rotation_required", "An owner must rotate this environment first")
        }
        Failure::App(AppError::Conflict(Conflict::State)) => {
            shape(StatusCode::CONFLICT, "request_not_pending", "The request is no longer pending")
        }
        Failure::App(AppError::Precondition(head)) => Shape {
            head: Some(head),
            ..shape(StatusCode::PRECONDITION_FAILED, "log_head_mismatch", "Log head mismatch")
        },
        Failure::App(AppError::Backend) => shape(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Storage unavailable"),
        Failure::App(AppError::Auth(code)) => auth(code),
        Failure::BadRequest => shape(StatusCode::BAD_REQUEST, "invalid_request", "Malformed request"),
        Failure::PayloadTooLarge => shape(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", "Request body too large"),
        Failure::UnsupportedMediaType => {
            shape(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type", "Expected application/json")
        }
        Failure::RateLimited => shape(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many requests"),
        Failure::PreconditionRequired => {
            shape(StatusCode::PRECONDITION_REQUIRED, "precondition_required", "If-Match: \"log:<seq>\" is required")
        }
    }
}

impl ApiError {
    pub fn new(issuer: &str, failure: Failure) -> Self {
        Self { issuer: issuer.into(), failure }
    }

    pub const fn failure(&self) -> Failure {
        self.failure
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let s = describe(self.failure);
        let problem = Problem {
            kind: Cow::Owned(format!("{}/problems/{}", self.issuer, s.code)),
            title: Cow::Borrowed(s.title),
            status: s.status.as_u16(),
            code: Cow::Borrowed(s.code),
            head: s.head,
            secret_id: s.secret_id,
        };
        let mut res = (s.status, Json(problem)).into_response();
        res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
        if let Some(value) = s.challenge {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(value));
        }
        res
    }
}
