use std::sync::Arc;

use auth_chad_passkey::RequestOptions;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use secrets_api::{MeResponse, PeopleResponse, PublicKeysDto, ReplaceIdentityRequest, UserDto, UserKeysResponse};
use secrets_core::keys::PublicKeys;
use secrets_server_app::{App, AppError, NewIdentity, Ports, ProjectRekey, UserRecord};

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body};
use crate::routes::{id, to_wrap};

type St<P> = State<Arc<App<P>>>;
type Result<T> = core::result::Result<T, ApiError>;

fn user(u: UserRecord) -> UserDto {
    UserDto { user_id: u.id, handle: u.handle, display_name: u.profile.display_name }
}

pub async fn project_people<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(project): Path<String>,
) -> Result<Json<PeopleResponse>> {
    let project = id(&s, &project)?;
    let people = s.project_people(&caller, &project).await.map_err(|e| s.fail(e))?;
    Ok(Json(PeopleResponse { people: people.into_iter().map(user).collect() }))
}

pub async fn me<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<MeResponse>> {
    let me = s.me(&caller).await.map_err(|e| s.fail(e))?;
    let admin = me.profile.admin;
    Ok(Json(MeResponse { user: user(me), admin }))
}

pub async fn replace_identity_start<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<RequestOptions>> {
    s.replace_identity_start(&caller).await.map(Json).map_err(|e| s.fail(e))
}

pub async fn replace_identity<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<ReplaceIdentityRequest>,
) -> Result<StatusCode> {
    let keys = PublicKeys::try_from(&req.identity).map_err(|e| s.fail(AppError::Invalid(e)))?;
    let projects: Vec<ProjectRekey> = req
        .projects
        .into_iter()
        .map(|p| ProjectRekey {
            project: p.project_id,
            wraps: p.change.wraps.iter().map(to_wrap).collect(),
            entries: p.change.entries,
            records: p.change.records,
        })
        .collect();
    let new = NewIdentity {
        keys,
        signature: req.signature,
        envelope: req.envelope,
        recovery: req.recovery_envelope,
        recovery_verifier: req.recovery_verifier,
        projects: &projects,
    };
    s.replace_identity(&caller, &req.ceremony, &req.credential, new).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn user_by_handle<P: Ports>(
    State(s): St<P>,
    _caller: Authed,
    Path(handle): Path<String>,
) -> Result<Json<UserKeysResponse>> {
    let (u, keys) = s.user_by_handle(&handle).await.map_err(|e| s.fail(e))?;
    Ok(Json(UserKeysResponse {
        fingerprint: keys.fingerprint().display().as_str().into(),
        user: user(u),
        keys: PublicKeysDto::from(&keys),
    }))
}
