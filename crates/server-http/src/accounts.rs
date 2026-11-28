use std::sync::Arc;

use auth_chad_passkey::RequestOptions;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use secrets_api::{
    DeleteAccountRequest, DeletePlanResponse, EmailFinishRequest, EmailStartRequest, EmailStartResponse, InviteRequest,
    InviteResponse, LimitsDto, MeResponse, PeopleResponse, ProjectNameDto, PublicKeysDto, ReplaceIdentityRequest,
    UserDto, UserKeysResponse,
};
use secrets_core::keys::PublicKeys;
use secrets_server_app::{App, AppError, CODE_MINUTES, NewIdentity, Ports, ProjectLeave, ProjectRekey, UserRecord};

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body};
use crate::routes::{id, to_wrap};

type St<P> = State<Arc<App<P>>>;
type Result<T> = core::result::Result<T, ApiError>;

fn user(u: UserRecord) -> UserDto {
    UserDto { user_id: u.id, email: u.profile.email, display_name: u.profile.display_name }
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
    let (l, admin) = s.limits(&me.id).await.map_err(|e| s.fail(e))?;
    let limits = LimitsDto {
        create_projects: l.may_create_projects(admin),
        projects_per_account: l.projects_per_account,
        envs_per_project: l.envs_per_project,
        members_per_project: l.members_per_project,
        machines_per_project: l.machines_per_project,
    };
    let mail = s.settings().mail.is_some();
    let created = me.created;
    Ok(Json(MeResponse { user: user(me), admin, mail, limits, created }))
}

pub async fn delete_plan<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<DeletePlanResponse>> {
    let plan = s.delete_plan(&caller).await.map_err(|e| s.fail(e))?;
    let sole_owner =
        plan.sole_owner.into_iter().map(|(project_id, name)| ProjectNameDto { project_id, name }).collect();
    Ok(Json(DeletePlanResponse { sole_owner, projects: plan.projects }))
}

pub async fn delete_account<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<DeleteAccountRequest>,
) -> Result<StatusCode> {
    let leaves: Vec<ProjectLeave> =
        req.projects.into_iter().map(|p| ProjectLeave { project: p.project_id, entries: p.change.entries }).collect();
    s.delete_account(&caller, &req.confirm, &leaves).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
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

pub async fn user_by_email<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(email): Path<String>,
) -> Result<Json<UserKeysResponse>> {
    let (u, keys) = s.user_by_email(&caller, &email).await.map_err(|e| s.fail(e))?;
    Ok(Json(UserKeysResponse {
        fingerprint: keys.fingerprint().display().as_str().into(),
        user: user(u),
        keys: PublicKeysDto::from(&keys),
    }))
}

pub async fn invite<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<InviteRequest>,
) -> Result<Json<InviteResponse>> {
    let made = s.invite(&caller, &req.email).await.map_err(|e| s.fail(e))?;
    Ok(Json(InviteResponse { email: made.address, link: made.link, expires: made.expires.0, mailed: made.mailed }))
}

pub async fn email_start<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<EmailStartRequest>,
) -> Result<Json<EmailStartResponse>> {
    let state = s.email_start(&caller, &req.email).await.map_err(|e| s.fail(e))?;
    Ok(Json(EmailStartResponse { state, minutes: CODE_MINUTES }))
}

pub async fn email_finish<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<EmailFinishRequest>,
) -> Result<StatusCode> {
    s.email_finish(&caller, &req.state, &req.code).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}
