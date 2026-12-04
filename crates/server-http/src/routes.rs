use std::borrow::Cow;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use secrets_api::{
    AppendLogRequest, AuditEventDto, AuditResponse, CreateProjectRequest, Discovery, HeadResponse, KeysResponse,
    LogResponse, PROTOCOL_VERSION, ProjectsResponse, PublicKeysDto, RecordsResponse, RewrapRequest, RewrapsResponse,
    WrapDto, WrapSlotDto, WrapsResponse, WriteRecordsRequest,
};
use secrets_core::encoding::b64_decode_array;
use secrets_core::id::{Env, Id, IdKind, Project, Secret};
use secrets_core::log::Head;
use secrets_core::record::{Record, Writer};
use secrets_server_app::{AUDIT_PAGE, App, AuditEvent, Health, Ports, Principal, Wrap};

use crate::Fail;
use crate::error::{ApiError, Failure};
use crate::extract::{Authed, Body};

type St<P> = State<Arc<App<P>>>;
type Result<T> = core::result::Result<T, ApiError>;

const fn principal(w: Writer) -> Principal {
    match w {
        Writer::User(u) => Principal::User(u),
        Writer::Device(d) => Principal::Device(d),
    }
}

pub(crate) fn to_wrap(w: &WrapDto) -> Wrap {
    Wrap { env: w.env_id, epoch: w.epoch, recipient: principal(w.recipient), sealed: w.sealed.clone() }
}

fn to_dto(w: &Wrap) -> WrapDto {
    WrapDto { env_id: w.env, epoch: w.epoch, recipient: w.recipient.as_writer(), sealed: w.sealed.clone() }
}

fn head(h: Head) -> Json<HeadResponse> {
    Json(HeadResponse { seq: h.seq, hash: h.hash })
}

fn query<'a>(raw: Option<&'a str>, key: &str) -> Option<&'a str> {
    raw?.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| v)
}

pub(crate) fn id<P: Ports, K: IdKind>(s: &App<P>, raw: &str) -> Result<Id<K>> {
    Id::parse(raw).map_err(|_| s.fail(Failure::NotFound))
}

fn records(list: Vec<Record>) -> Json<RecordsResponse<'static>> {
    Json(RecordsResponse { records: Cow::Owned(list) })
}

fn if_match<P: Ports>(s: &App<P>, headers: &HeaderMap) -> Result<u64> {
    let value = headers.get(header::IF_MATCH).ok_or_else(|| s.fail(Failure::PreconditionRequired))?;
    value
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("\"log:"))
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| s.fail(Failure::BadRequest))
}

pub async fn nonce_header<P: Ports>(State(s): St<P>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    if let Ok(nonce) = HeaderValue::from_str(&s.nonce()) {
        res.headers_mut().insert("dpop-nonce", nonce);
    }
    res
}

pub async fn not_found<P: Ports>(State(s): St<P>) -> ApiError {
    s.fail(Failure::NotFound)
}

pub async fn discovery<P: Ports>(State(s): St<P>) -> Json<Discovery<'static>> {
    let issuer = &s.settings().issuer;
    let web = &s.settings().web_app;
    Json(Discovery {
        issuer: Cow::Owned(issuer.to_string()),
        api_base: Cow::Owned(format!("{issuer}/v1")),
        auth_path: Cow::Owned(s.settings().auth_path.to_string()),
        web_app: Cow::Owned(web.to_string()),
        device_authorization_endpoint: Cow::Owned(format!("{issuer}/oauth/device_authorization")),
        token_endpoint: Cow::Owned(format!("{issuer}/oauth/token")),
        verification_uri: Cow::Owned(format!("{web}/device")),
        protocol_versions: Cow::Owned(vec![Cow::Borrowed(PROTOCOL_VERSION)]),
        dpop_signing_alg_values_supported: Cow::Owned(vec![Cow::Borrowed("EdDSA")]),
        server_version: Cow::Borrowed(s.settings().server_version),
    })
}

pub async fn health<P: Ports>(State(s): St<P>) -> Result<&'static str> {
    s.store().ping().await.map(|()| "ok").map_err(|e| s.fail(secrets_server_app::AppError::from(e)))
}

pub async fn projects<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<ProjectsResponse<'static>>> {
    let list = s.projects(&caller).await.map_err(|e| s.fail(e))?;
    Ok(Json(ProjectsResponse { projects: Cow::Owned(list) }))
}

pub async fn create_project<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<CreateProjectRequest>,
) -> Result<Response> {
    let wraps: Vec<Wrap> = req.wraps.iter().map(to_wrap).collect();
    let h = s.create_project(&caller, &req.entries, &wraps).await.map_err(|e| s.fail(e))?;
    Ok((StatusCode::CREATED, head(h)).into_response())
}

pub async fn delete_project<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    Body(req): Body<secrets_api::DeleteProjectRequest>,
) -> Result<StatusCode> {
    let project: Id<Project> = id(&s, &p)?;
    s.delete_project(&caller, &project, &req.confirm).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn log<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    RawQuery(q): RawQuery,
) -> Result<Json<LogResponse<'static>>> {
    let project: Id<Project> = id(&s, &p)?;
    let after = match query(q.as_deref(), "after_seq") {
        Some(v) => v.parse().map_err(|_| s.fail(Failure::BadRequest))?,
        None => 0,
    };
    let entries = s.log(&caller.principal(), &project, after).await.map_err(|e| s.fail(e))?;
    Ok(Json(LogResponse { entries: Cow::Owned(entries) }))
}

pub async fn append_log<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    headers: HeaderMap,
    Body(req): Body<AppendLogRequest>,
) -> Result<Json<HeadResponse>> {
    let project: Id<Project> = id(&s, &p)?;
    let expected = if_match(&s, &headers)?;
    let wraps: Vec<Wrap> = req.wraps.iter().map(to_wrap).collect();
    let h =
        s.append_log(&caller, &project, expected, &req.entries, &wraps, &req.records).await.map_err(|e| s.fail(e))?;
    Ok(head(h))
}

pub async fn project_keys<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
) -> Result<Json<KeysResponse<'static>>> {
    let project: Id<Project> = id(&s, &p)?;
    let keys = s.project_keys(&caller.principal(), &project).await.map_err(|e| s.fail(e))?;
    Ok(Json(KeysResponse { keys: Cow::Owned(keys.iter().map(PublicKeysDto::from).collect()) }))
}

pub async fn wraps<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    RawQuery(q): RawQuery,
) -> Result<Json<WrapsResponse<'static>>> {
    let project: Id<Project> = id(&s, &p)?;
    let env: Option<Id<Env>> = query(q.as_deref(), "env").map(|e| id(&s, e)).transpose()?;
    let list = s.wraps(&caller.principal(), &project, env.as_ref()).await.map_err(|e| s.fail(e))?;
    Ok(Json(WrapsResponse { wraps: Cow::Owned(list.iter().map(to_dto).collect()) }))
}

pub async fn rewrap_slots<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
) -> Result<Json<RewrapsResponse<'static>>> {
    let project: Id<Project> = id(&s, &p)?;
    let slots = s.rewrap_slots(&caller.principal(), &project).await.map_err(|e| s.fail(e))?;
    let slots = slots
        .iter()
        .map(|w| WrapSlotDto { env_id: w.env, epoch: w.epoch, recipient: w.recipient.as_writer() })
        .collect();
    Ok(Json(RewrapsResponse { slots: Cow::Owned(slots) }))
}

pub async fn rewrap<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    headers: HeaderMap,
    Body(req): Body<RewrapRequest>,
) -> Result<StatusCode> {
    let project: Id<Project> = id(&s, &p)?;
    let expected = if_match(&s, &headers)?;
    let wraps: Vec<Wrap> = req.wraps.iter().map(to_wrap).collect();
    s.rewrap(&caller, &project, expected, &wraps).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn secrets<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((p, e)): Path<(String, String)>,
    RawQuery(q): RawQuery,
) -> Result<Json<RecordsResponse<'static>>> {
    let (project, env): (Id<Project>, Id<Env>) = (id(&s, &p)?, id(&s, &e)?);
    if let Some(raw) = query(q.as_deref(), "name_hmac") {
        let hmac = b64_decode_array(raw).map_err(|_| s.fail(Failure::BadRequest))?;
        let found = s.record_by_name(&caller, &project, &env, &hmac).await.map_err(|e| s.fail(e))?;
        return Ok(records(vec![found]));
    }
    let mut list = s.latest_records(&caller, &project, &env).await.map_err(|e| s.fail(e))?;
    if query(q.as_deref(), "values") == Some("0") {
        for r in &mut list {
            r.body.nonce.clear();
            r.body.ciphertext.clear();
        }
    }
    Ok(records(list))
}

pub async fn write_secrets<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((p, e)): Path<(String, String)>,
    Body(req): Body<WriteRecordsRequest>,
) -> Result<StatusCode> {
    let (project, env): (Id<Project>, Id<Env>) = (id(&s, &p)?, id(&s, &e)?);
    s.write_records(&caller, &project, &env, &req.records).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn secret<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((p, e, sec)): Path<(String, String, String)>,
) -> Result<Json<Record>> {
    let (project, env, secret): (Id<Project>, Id<Env>, Id<Secret>) = (id(&s, &p)?, id(&s, &e)?, id(&s, &sec)?);
    s.latest_record(&caller, &project, &env, &secret).await.map(Json).map_err(|e| s.fail(e))
}

pub async fn versions<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((p, e, sec)): Path<(String, String, String)>,
) -> Result<Json<RecordsResponse<'static>>> {
    let (project, env, secret): (Id<Project>, Id<Env>, Id<Secret>) = (id(&s, &p)?, id(&s, &e)?, id(&s, &sec)?);
    s.record_versions(&caller, &project, &env, &secret).await.map(records).map_err(|e| s.fail(e))
}

pub async fn version<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((p, e, sec, v)): Path<(String, String, String, String)>,
) -> Result<Json<Record>> {
    let (project, env, secret): (Id<Project>, Id<Env>, Id<Secret>) = (id(&s, &p)?, id(&s, &e)?, id(&s, &sec)?);
    let wanted: u64 = v.parse().map_err(|_| s.fail(Failure::NotFound))?;
    let list = s.record_versions(&caller, &project, &env, &secret).await.map_err(|e| s.fail(e))?;
    list.into_iter().find(|r| r.body.version == wanted).map(Json).ok_or_else(|| s.fail(Failure::NotFound))
}

fn cursor<P: Ports>(s: &App<P>, q: Option<&str>) -> Result<Option<u64>> {
    query(q, "cursor").map(|v| v.parse().map_err(|_| s.fail(Failure::BadRequest))).transpose()
}

fn audit_response(page: Vec<(u64, AuditEvent)>) -> Json<AuditResponse> {
    let full = page.len() == usize::try_from(AUDIT_PAGE).unwrap_or(usize::MAX);
    let next = page.last().filter(|_| full).map(|(id, _)| *id);
    let events = page
        .into_iter()
        .map(|(_, e)| AuditEventDto {
            time: e.time.0,
            action: e.action.as_str().into(),
            actor: e.actor.map(|a| a.as_writer()),
            device_id: e.device,
            ip: e.ip.map(|i| i.to_string()),
            env_id: e.env,
            secret_id: e.secret,
            number: e.number,
        })
        .collect();
    Json(AuditResponse { events, next })
}

pub async fn audit<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(p): Path<String>,
    RawQuery(q): RawQuery,
) -> Result<Json<AuditResponse>> {
    let project: Id<Project> = id(&s, &p)?;
    let before = cursor(&s, q.as_deref())?;
    s.audit_page(&caller, &project, before).await.map(audit_response).map_err(|e| s.fail(e))
}
