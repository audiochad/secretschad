use std::borrow::Cow;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use secrets_api::ErrorBody;
use secrets_core::id::{Id, Secret, User};
use secrets_server_app::{AppError, Conflict, DenyStatus, Limit, Refusal};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    App(AppError),
    BadRequest,
    NotFound,
    PayloadTooLarge,
    UnsupportedMediaType,
    PreconditionRequired,
    RateLimited,
    /// `client_ip_header` is set and the request lacks it.
    NoClientIp,
}

impl From<AppError> for Failure {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A refusal: a status and `{"error": "<code>"}`, as the account API answers, with more fields for some codes.
#[derive(Debug)]
pub struct ApiError {
    failure: Failure,
}

struct Shape {
    status: StatusCode,
    code: &'static str,
    head: Option<u64>,
    secret_id: Option<Id<Secret>>,
    message: Option<Cow<'static, str>>,
    limit: Option<&'static str>,
    max: Option<u32>,
    user_id: Option<Id<User>>,
}

const fn shape(status: StatusCode, code: &'static str) -> Shape {
    Shape { status, code, message: None, head: None, secret_id: None, limit: None, max: None, user_id: None }
}

const fn deny_status(s: DenyStatus) -> StatusCode {
    match s {
        DenyStatus::Forbidden => StatusCode::FORBIDDEN,
        DenyStatus::PaymentRequired => StatusCode::PAYMENT_REQUIRED,
        DenyStatus::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
    }
}

fn refusal(r: Refusal) -> Shape {
    match r {
        Refusal::AdminsOnly => shape(StatusCode::FORBIDDEN, "projects_admins_only"),
        Refusal::Limit { limit, max } => {
            Shape { limit: Some(limit.as_str()), max: Some(max), ..shape(StatusCode::FORBIDDEN, "limit_reached") }
        }
        Refusal::Denied(d) => Shape {
            limit: d.limit().map(Limit::as_str),
            message: d.message().map(|m| Cow::Owned(m.to_owned())),
            ..shape(deny_status(d.status()), d.code())
        },
    }
}

fn describe(f: Failure) -> Shape {
    match f {
        Failure::App(AppError::NotFound) | Failure::NotFound => shape(StatusCode::NOT_FOUND, "not_found"),
        Failure::App(AppError::Forbidden) => shape(StatusCode::FORBIDDEN, "forbidden"),
        Failure::App(AppError::Invalid(_)) => shape(StatusCode::BAD_REQUEST, "integrity_error"),
        Failure::App(AppError::Wraps) => shape(StatusCode::BAD_REQUEST, "wraps_mismatch"),
        Failure::App(AppError::Records) => shape(StatusCode::BAD_REQUEST, "records_mismatch"),
        Failure::App(AppError::Conflict(Conflict::Head)) => shape(StatusCode::CONFLICT, "log_changed"),
        Failure::App(AppError::Conflict(Conflict::Version)) => shape(StatusCode::CONFLICT, "version_conflict"),
        Failure::App(AppError::Conflict(Conflict::Name(id))) => {
            Shape { secret_id: Some(id), ..shape(StatusCode::CONFLICT, "name_exists") }
        }
        Failure::App(AppError::Conflict(Conflict::Duplicate)) => shape(StatusCode::CONFLICT, "duplicate"),
        Failure::App(AppError::Conflict(Conflict::Projects)) => shape(StatusCode::CONFLICT, "projects_changed"),
        Failure::App(AppError::Conflict(Conflict::RotationRequired)) => {
            shape(StatusCode::CONFLICT, "rotation_required")
        }
        Failure::App(AppError::Conflict(Conflict::State)) => shape(StatusCode::CONFLICT, "conflict"),
        Failure::App(AppError::Precondition(head)) => {
            Shape { head: Some(head), ..shape(StatusCode::PRECONDITION_FAILED, "log_head_mismatch") }
        }
        Failure::App(AppError::Backend) => shape(StatusCode::SERVICE_UNAVAILABLE, "backend"),
        Failure::App(AppError::MailOff) => shape(StatusCode::CONFLICT, "mail_off"),
        Failure::App(AppError::MailFailed) => shape(StatusCode::BAD_GATEWAY, "mail_failed"),
        Failure::App(AppError::WrongCode) => shape(StatusCode::BAD_REQUEST, "wrong_code"),
        Failure::App(AppError::TooManyCodes) => shape(StatusCode::TOO_MANY_REQUESTS, "too_many_codes"),
        Failure::App(AppError::DomainRefused) => shape(StatusCode::FORBIDDEN, "domain_refused"),
        Failure::App(AppError::Unconfirmed) => shape(StatusCode::BAD_REQUEST, "unconfirmed"),
        Failure::App(AppError::SoleOwner) => shape(StatusCode::CONFLICT, "sole_owner"),
        Failure::App(AppError::LastAdmin) => shape(StatusCode::CONFLICT, "last_admin"),
        Failure::App(AppError::Refused(r)) => refusal(r),
        Failure::App(AppError::RefusedFor(user, r)) => Shape { user_id: Some(user), ..refusal(r) },
        Failure::App(AppError::Auth(code)) => shape(auth_chad_axum::status(code), code.as_str()),
        Failure::BadRequest => shape(StatusCode::BAD_REQUEST, "invalid_request"),
        Failure::PayloadTooLarge => shape(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
        Failure::UnsupportedMediaType => shape(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type"),
        Failure::RateLimited => shape(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        Failure::NoClientIp => shape(StatusCode::BAD_REQUEST, "client_ip_missing"),
        Failure::PreconditionRequired => shape(StatusCode::PRECONDITION_REQUIRED, "precondition_required"),
    }
}

/// The status and the code of a refusal of the application, as its own routes answer it.
pub(crate) fn status_and_code(e: AppError) -> (StatusCode, &'static str) {
    let s = describe(Failure::App(e));
    (s.status, s.code)
}

impl ApiError {
    pub const fn new(failure: Failure) -> Self {
        Self { failure }
    }

    pub const fn failure(&self) -> &Failure {
        &self.failure
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Failure::App(AppError::Auth(code)) = self.failure {
            return auth_chad_axum::Refused(code).into_response();
        }
        let s = describe(self.failure);
        let body = ErrorBody {
            error: Cow::Borrowed(s.code),
            message: s.message,
            head: s.head,
            secret_id: s.secret_id,
            limit: s.limit.map(Cow::Borrowed),
            max: s.max,
            user_id: s.user_id,
        };
        let mut res = (s.status, Json(body)).into_response();
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use secrets_server_app::Denial;
    use serde_json::{Value, json};

    async fn answer(r: Refusal) -> (StatusCode, Value) {
        let res = ApiError::new(Failure::App(AppError::Refused(r))).into_response();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn a_denial_has_its_status_code_message_and_limit() {
        for (status, http) in [
            (DenyStatus::Forbidden, StatusCode::FORBIDDEN),
            (DenyStatus::PaymentRequired, StatusCode::PAYMENT_REQUIRED),
            (DenyStatus::TooManyRequests, StatusCode::TOO_MANY_REQUESTS),
        ] {
            let told = Denial::new(status, "frozen", Some("Changes resume at noon.".into()), None).unwrap();
            let body = json!({ "error": "frozen", "message": "Changes resume at noon." });
            assert_eq!(answer(Refusal::Denied(told)).await, (http, body));
            let plain = Denial::new(status, "new_account", None, Some(Limit::ProjectsPerAccount)).unwrap();
            let body = json!({ "error": "new_account", "limit": "projects_per_account" });
            assert_eq!(answer(Refusal::Denied(plain)).await, (http, body));
        }
    }

    #[test]
    fn the_account_api_gets_the_status_and_code() {
        let d = Denial::new(DenyStatus::TooManyRequests, "frozen", Some("Later.".into()), None).unwrap();
        let got = status_and_code(AppError::Refused(Refusal::Denied(d)));
        assert_eq!(got, (StatusCode::TOO_MANY_REQUESTS, "frozen"));
    }
}
