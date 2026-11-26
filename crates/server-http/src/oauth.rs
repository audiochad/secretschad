use std::sync::Arc;

use auth_chad_core::Code;
use auth_chad_dpop::Proof;
use axum::Json;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use secrets_api::{
    ApproveRequest, DeviceAuthorizationResponse, DeviceDto, DeviceRequestView, DevicesResponse, EnvAccessDto,
    EnvRefDto, MeKeysResponse, OAuthErrorResponse, PublicKeysDto, RotationsResponse, ScopeDto, TokenResponse,
};
use secrets_core::id::Id;
use secrets_server_app::{
    App, AppError, AuthorizationRequest, Conflict, DeviceOwner, DeviceRecord, Grant, Ports, Scope, Wrap,
};
use serde::Deserialize;

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body, Ip, dpop_header};
use crate::routes::{id, to_wrap};

type St<P> = State<Arc<App<P>>>;

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

pub struct OAuthFailure(AppError);

impl IntoResponse for OAuthFailure {
    fn into_response(self) -> Response {
        let (status, error) = match self.0 {
            AppError::Auth(Code::InvalidClient) => (StatusCode::UNAUTHORIZED, Code::InvalidClient.as_str()),
            AppError::Auth(code) => (StatusCode::BAD_REQUEST, code.as_str()),
            AppError::Backend => (StatusCode::SERVICE_UNAVAILABLE, "server_error"),
            AppError::Conflict(Conflict::State | Conflict::Duplicate) | AppError::NotFound | AppError::Forbidden => {
                (StatusCode::BAD_REQUEST, "invalid_grant")
            }
            _ => (StatusCode::BAD_REQUEST, "invalid_request"),
        };
        (status, Json(OAuthErrorResponse { error: error.into() })).into_response()
    }
}

impl From<AppError> for OAuthFailure {
    fn from(e: AppError) -> Self {
        Self(e)
    }
}

const INVALID: OAuthFailure = OAuthFailure(AppError::Auth(Code::InvalidRequest));

async fn proof<P: Ports>(s: &App<P>, headers: &HeaderMap, path: &str) -> Result<Proof, OAuthFailure> {
    let missing = AppError::Auth(Code::DpopProof);
    let header = dpop_header(headers)?.ok_or(missing)?;
    Ok(s.verify_proof("POST", path, None, header).await?)
}

#[derive(Deserialize)]
pub struct AuthorizationForm {
    client_id: String,
    scope: String,
    device_name: String,
    device_sig_key: String,
    device_enc_key: String,
    /// Older clients send it. The proof has the key.
    #[serde(default, rename = "dpop_jkt")]
    _dpop_jkt: String,
    #[serde(default)]
    client_info: String,
}

pub async fn device_authorization<P: Ports>(
    State(s): St<P>,
    headers: HeaderMap,
    form: Result<Form<AuthorizationForm>, FormRejection>,
) -> Result<Json<DeviceAuthorizationResponse>, OAuthFailure> {
    let Form(f) = form.map_err(|_| INVALID)?;
    let checked = proof(&s, &headers, "/oauth/device_authorization").await?;
    let req = AuthorizationRequest {
        client_id: &f.client_id,
        scope: &f.scope,
        device_name: &f.device_name,
        device_sig_key: &f.device_sig_key,
        device_enc_key: &f.device_enc_key,
        client_info: &f.client_info,
    };
    let auth = s.authorize_device(req, &checked).await?;
    let verification_uri = format!("{}/device", s.settings().web_app);
    Ok(Json(DeviceAuthorizationResponse {
        verification_uri_complete: format!("{verification_uri}?user_code={}", auth.user_code),
        verification_uri,
        device_code: auth.device_code,
        user_code: auth.user_code,
        expires_in: auth.expires_in,
        interval: auth.interval,
    }))
}

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    device_code: Option<String>,
    client_id: Option<String>,
    assertion: Option<String>,
}

pub async fn token<P: Ports>(
    State(s): St<P>,
    Ip(ip): Ip,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Result<Json<TokenResponse>, OAuthFailure> {
    let Form(f) = form.map_err(|_| INVALID)?;
    let grant = match f.grant_type.as_str() {
        DEVICE_CODE_GRANT => Grant::DeviceCode {
            device_code: f.device_code.as_deref().ok_or(INVALID)?,
            client_id: f.client_id.as_deref().ok_or(INVALID)?,
        },
        JWT_BEARER_GRANT => Grant::JwtBearer { assertion: f.assertion.as_deref().ok_or(INVALID)? },
        _ => return Err(AppError::Auth(Code::UnsupportedGrant).into()),
    };
    let checked = proof(&s, &headers, "/oauth/token").await?;
    let issued = s.token(grant, &checked, ip).await?;
    Ok(Json(TokenResponse {
        access_token: issued.access_token,
        token_type: "DPoP".into(),
        expires_in: issued.expires_in,
        scope: if issued.user.is_some() { "user" } else { "machine" }.into(),
        device_id: Id::from_bytes(issued.device.0),
        user_id: issued.user.map(|u| Id::from_bytes(u.0)),
    }))
}

pub async fn device_request<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(code): Path<String>,
) -> Result<Json<DeviceRequestView>, ApiError> {
    let pending = s.pending_device(&caller, &code).await.map_err(|e| s.fail(e))?;
    let r = pending;
    let scope = match r.scope {
        Scope::User => ScopeDto::User,
        Scope::Machine { project, envs } => ScopeDto::Machine {
            project_id: project,
            envs: envs.iter().map(|e| EnvAccessDto { env_id: e.env, access: e.access }).collect(),
        },
        Scope::Unassigned => ScopeDto::Unassigned,
    };
    Ok(Json(DeviceRequestView {
        device_id: r.device_id,
        device_name: r.name,
        scope,
        fingerprint: r.fpr.display().as_str().into(),
        keys: PublicKeysDto::from(&r.keys),
        client_info: r.client_info,
        created: r.created,
        expires: r.expires,
    }))
}

pub async fn approve<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(code): Path<String>,
    Body(req): Body<ApproveRequest>,
) -> Result<StatusCode, ApiError> {
    match req {
        ApproveRequest::User { envelope } => {
            s.approve_user_device(&caller, &code, &envelope).await.map_err(|e| s.fail(e))?;
        }
        ApproveRequest::Machine { entries, wraps } => {
            let wraps: Vec<Wrap> = wraps.iter().map(to_wrap).collect();
            s.approve_machine_device(&caller, &code, &entries, &wraps).await.map_err(|e| s.fail(e))?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn deny<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(code): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.deny_device(&caller, &code).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn me_keys<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<MeKeysResponse>, ApiError> {
    let me = s.me_keys(&caller).await.map_err(|e| s.fail(e))?;
    let user_id = match me.device.owner {
        DeviceOwner::User(u) => Some(u),
        DeviceOwner::Machine(_) => None,
    };
    Ok(Json(MeKeysResponse { device_id: me.device.id, device_name: me.device.name, user_id, envelope: me.envelope }))
}

fn device(d: DeviceRecord) -> DeviceDto {
    DeviceDto {
        device_id: d.id,
        device_name: d.name,
        fingerprint: d.fpr.display().as_str().into(),
        created: d.created.0,
        revoked: d.revoked,
    }
}

pub async fn devices<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<DevicesResponse>, ApiError> {
    let list = s.my_devices(&caller).await.map_err(|e| s.fail(e))?;
    Ok(Json(DevicesResponse { devices: list.into_iter().map(device).collect() }))
}

pub async fn project_devices<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(project): Path<String>,
) -> Result<Json<DevicesResponse>, ApiError> {
    let project = id(&s, &project)?;
    let list = s.project_devices(&caller, &project).await.map_err(|e| s.fail(e))?;
    Ok(Json(DevicesResponse { devices: list.into_iter().map(device).collect() }))
}

pub async fn revoke_device<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(device): Path<String>,
) -> Result<Json<RotationsResponse>, ApiError> {
    let device = id(&s, &device)?;
    let flags = s.revoke_my_device(&caller, &device).await.map_err(|e| s.fail(e))?;
    let rotation_required = flags.into_iter().map(|(project_id, env_id)| EnvRefDto { project_id, env_id }).collect();
    Ok(Json(RotationsResponse { rotation_required }))
}

pub async fn pending<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(project): Path<String>,
) -> Result<Json<RotationsResponse>, ApiError> {
    let project_id = id(&s, &project)?;
    let envs = s.pending_rotations(&caller, &project_id).await.map_err(|e| s.fail(e))?;
    let rotation_required = envs.into_iter().map(|env_id| EnvRefDto { project_id, env_id }).collect();
    Ok(Json(RotationsResponse { rotation_required }))
}
