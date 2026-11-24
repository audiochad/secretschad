use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use secrets_api::{
    ApproveRequest, DeviceAuthorizationResponse, DeviceDto, DeviceRequestView, DevicesResponse, EnvAccessDto,
    EnvRefDto, MeKeysResponse, OAuthErrorResponse, PublicKeysDto, RotationsResponse, ScopeDto, TokenResponse,
};
use secrets_core::jose::DpopProof;
use secrets_server_app::{App, AuthError, AuthorizationRequest, DeviceOwner, Grant, OAuthError, Ports, Scope, Wrap};
use serde::Deserialize;

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body, Ip, dpop_header};
use crate::routes::{id, to_wrap};

type St<P> = State<Arc<App<P>>>;

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

pub struct OAuthFailure(OAuthError);

impl IntoResponse for OAuthFailure {
    fn into_response(self) -> Response {
        let status = match self.0 {
            OAuthError::InvalidClient => StatusCode::UNAUTHORIZED,
            OAuthError::ServerError => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(OAuthErrorResponse { error: self.0.to_string() })).into_response()
    }
}

impl From<OAuthError> for OAuthFailure {
    fn from(e: OAuthError) -> Self {
        Self(e)
    }
}

fn proof<P: Ports>(s: &App<P>, headers: &HeaderMap, path: &str) -> Result<DpopProof, OAuthFailure> {
    let header = dpop_header(headers).map_err(|_| OAuthError::InvalidDpopProof)?.ok_or(OAuthError::InvalidDpopProof)?;
    s.verify_proof("POST", path, None, header).map_err(|e| {
        OAuthFailure(match e {
            AuthError::UseNonce => OAuthError::UseDpopNonce,
            _ => OAuthError::InvalidDpopProof,
        })
    })
}

#[derive(Deserialize)]
pub struct AuthorizationForm {
    client_id: String,
    scope: String,
    device_name: String,
    device_sig_key: String,
    device_enc_key: String,
    dpop_jkt: String,
    #[serde(default)]
    client_info: String,
}

pub async fn device_authorization<P: Ports>(
    State(s): St<P>,
    headers: HeaderMap,
    form: Result<Form<AuthorizationForm>, FormRejection>,
) -> Result<Json<DeviceAuthorizationResponse>, OAuthFailure> {
    let Form(f) = form.map_err(|_| OAuthError::InvalidRequest)?;
    let checked = proof(&s, &headers, "/oauth/device_authorization")?;
    let req = AuthorizationRequest {
        client_id: &f.client_id,
        scope: &f.scope,
        device_name: &f.device_name,
        device_sig_key: &f.device_sig_key,
        device_enc_key: &f.device_enc_key,
        dpop_jkt: &f.dpop_jkt,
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
    let Form(f) = form.map_err(|_| OAuthError::InvalidRequest)?;
    let grant = match f.grant_type.as_str() {
        DEVICE_CODE_GRANT => Grant::DeviceCode {
            device_code: f.device_code.as_deref().ok_or(OAuthError::InvalidRequest)?,
            client_id: f.client_id.as_deref().ok_or(OAuthError::InvalidRequest)?,
        },
        JWT_BEARER_GRANT => Grant::JwtBearer { assertion: f.assertion.as_deref().ok_or(OAuthError::InvalidRequest)? },
        _ => return Err(OAuthError::UnsupportedGrantType.into()),
    };
    let checked = proof(&s, &headers, "/oauth/token")?;
    let issued = s.token(grant, &checked, ip).await?;
    Ok(Json(TokenResponse {
        access_token: issued.access_token,
        token_type: "DPoP".into(),
        expires_in: issued.expires_in,
        scope: issued.scope.into(),
        device_id: issued.device_id,
        user_id: issued.user_id,
    }))
}

pub async fn device_request<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(code): Path<String>,
) -> Result<Json<DeviceRequestView>, ApiError> {
    let pending = s.pending_device(&caller, &code).await.map_err(|e| s.fail(e))?;
    let r = pending.request;
    let scope = match r.scope {
        Scope::User => ScopeDto::User,
        Scope::Machine { project, envs } => ScopeDto::Machine {
            project_id: project,
            envs: envs.iter().map(|e| EnvAccessDto { env_id: e.env, access: e.access }).collect(),
        },
    };
    Ok(Json(DeviceRequestView {
        device_id: r.device_id,
        device_name: r.name,
        scope,
        fingerprint: r.fpr.display().as_str().into(),
        keys: PublicKeysDto::from(&pending.keys),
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

pub async fn devices<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<DevicesResponse>, ApiError> {
    let list = s.my_devices(&caller).await.map_err(|e| s.fail(e))?;
    let devices = list
        .into_iter()
        .map(|d| DeviceDto {
            device_id: d.id,
            device_name: d.name,
            fingerprint: d.fpr.display().as_str().into(),
            created: d.created.0,
            revoked: d.revoked,
        })
        .collect();
    Ok(Json(DevicesResponse { devices }))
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
