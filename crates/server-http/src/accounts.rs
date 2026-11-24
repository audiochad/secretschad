use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use secrets_api::{
    AddPasskeyRequest, CeremonyDto, CredentialDto, InviteDto, InvitesResponse, LoginFinishRequest, MeResponse,
    NewInviteResponse, PasskeyDto, PasskeysResponse, PeopleResponse, PublicKeysDto, RecoveryEnvelopeRequest,
    RecoveryFinishRequest, RecoveryStartRequest, RecoveryStartResponse, RegistrationOptionsDto, RenewResponse,
    ReplaceIdentityRequest, SessionResponse, SignupFinishRequest, SignupStartRequest, UserDto, UserKeysResponse,
};
use secrets_core::encoding::{b64_decode, b64_decode_array};
use secrets_core::jose::DpopProof;
use secrets_core::keys::PublicKeys;
use secrets_server_app::{
    App, AppError, AssertionData, AuthError, NewCredential, NewIdentity, Ports, ProjectRekey, RegistrationOptions,
    SESSION_TOKEN_TTL_SECS, SessionGrant, UserRecord,
};

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body, Ip, dpop_header};
use crate::routes::{id, to_wrap};

type St<P> = State<Arc<App<P>>>;
type Result<T> = core::result::Result<T, ApiError>;

const ALGORITHMS: [i64; 2] = [-7, -8];

fn proof<P: Ports>(s: &App<P>, headers: &HeaderMap, path: &str, token: Option<&str>) -> Result<DpopProof> {
    let header = dpop_header(headers).map_err(|e| s.fail(e))?.ok_or_else(|| s.fail(AuthError::Missing))?;
    s.verify_proof("POST", path, token, header).map_err(|e| s.fail(e))
}

fn options(o: RegistrationOptions) -> RegistrationOptionsDto {
    RegistrationOptionsDto {
        ceremony: o.ceremony.token,
        challenge: o.ceremony.challenge,
        user_id: o.user_id,
        user_name: o.user_name,
        display_name: o.display_name,
        rp_id: o.rp_id,
        pub_key_cred_params: ALGORITHMS.to_vec(),
    }
}

fn user(u: UserRecord) -> UserDto {
    UserDto { user_id: u.id, handle: u.handle, display_name: u.display_name }
}

fn session(g: SessionGrant) -> Json<SessionResponse> {
    Json(SessionResponse {
        access_token: g.access_token,
        token_type: "DPoP".into(),
        expires_in: g.expires_in,
        user: user(g.user),
        credential_id: g.credential_id,
        envelope: g.envelope,
    })
}

fn credential(c: &CredentialDto) -> NewCredential<'_> {
    NewCredential {
        credential_id: &c.id,
        client_data_json: &c.client_data_json,
        attestation_object: &c.attestation_object,
        envelope: c.envelope,
    }
}

fn assertion(r: &LoginFinishRequest) -> AssertionData<'_> {
    AssertionData {
        credential_id: &r.credential_id,
        user_handle: &r.user_handle,
        client_data_json: &r.client_data_json,
        authenticator_data: &r.authenticator_data,
        signature: &r.signature,
    }
}

pub async fn invite<P: Ports>(State(s): St<P>, Path(token): Path<String>) -> Result<StatusCode> {
    s.check_invite(&token).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn signup_start<P: Ports>(
    State(s): St<P>,
    Body(req): Body<SignupStartRequest>,
) -> Result<Json<RegistrationOptionsDto>> {
    let o = s.signup_start(&req.invite, &req.handle, &req.display_name).await.map_err(|e| s.fail(e))?;
    Ok(Json(options(o)))
}

pub async fn signup_finish<P: Ports>(
    State(s): St<P>,
    Ip(ip): Ip,
    headers: HeaderMap,
    Body(req): Body<SignupFinishRequest>,
) -> Result<Json<SessionResponse>> {
    let checked = proof(&s, &headers, "/v1/signup/finish", None)?;
    let keys = PublicKeys::try_from(&req.identity).map_err(|e| s.fail(AppError::Invalid(e)))?;
    let grant = s
        .signup_finish(&req.ceremony, &credential(&req.credential), &keys, &req.recovery_envelope, &checked, ip)
        .await
        .map_err(|e| s.fail(e))?;
    Ok(session(grant))
}

pub async fn login_start<P: Ports>(State(s): St<P>) -> Result<Json<CeremonyDto>> {
    let c = s.login_start().map_err(|e| s.fail(e))?;
    Ok(Json(CeremonyDto { ceremony: c.token, challenge: c.challenge }))
}

pub async fn login_finish<P: Ports>(
    State(s): St<P>,
    Ip(ip): Ip,
    headers: HeaderMap,
    Body(req): Body<LoginFinishRequest>,
) -> Result<Json<SessionResponse>> {
    let checked = proof(&s, &headers, "/v1/login/finish", None)?;
    s.login_finish(&req.ceremony, &assertion(&req), &checked, ip).await.map(session).map_err(|e| s.fail(e))
}

pub async fn recovery_start<P: Ports>(
    State(s): St<P>,
    Body(req): Body<RecoveryStartRequest>,
) -> Result<Json<RecoveryStartResponse>> {
    let o = s.recovery_start(&req.handle).await.map_err(|e| s.fail(e))?;
    Ok(Json(RecoveryStartResponse { registration: options(o.registration), envelope: o.envelope }))
}

pub async fn recovery_finish<P: Ports>(
    State(s): St<P>,
    Ip(ip): Ip,
    headers: HeaderMap,
    Body(req): Body<RecoveryFinishRequest>,
) -> Result<Json<SessionResponse>> {
    let checked = proof(&s, &headers, "/v1/recovery/finish", None)?;
    s.recovery_finish(&req.ceremony, &req.signature, &credential(&req.credential), &checked, ip)
        .await
        .map(session)
        .map_err(|e| s.fail(e))
}

pub async fn renew<P: Ports>(State(s): St<P>, headers: HeaderMap) -> Result<Json<RenewResponse>> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .ok_or_else(|| s.fail(AuthError::Missing))?;
    let checked = proof(&s, &headers, "/v1/session/renew", Some(token))?;
    let access_token = s.renew_session(token, &checked).await.map_err(|e| s.fail(e))?;
    Ok(Json(RenewResponse { access_token, expires_in: SESSION_TOKEN_TTL_SECS }))
}

pub async fn logout<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<StatusCode> {
    s.logout(&caller).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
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
    let admin = me.admin;
    Ok(Json(MeResponse { user: user(me), admin }))
}

pub async fn create_invite<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
) -> Result<(StatusCode, Json<NewInviteResponse>)> {
    let invite = s.create_invite(&caller).await.map_err(|e| s.fail(e))?;
    Ok((StatusCode::CREATED, Json(NewInviteResponse { token: invite.token, expires: invite.expires.0 })))
}

pub async fn invites<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<InvitesResponse>> {
    let list = s.invites(&caller).await.map_err(|e| s.fail(e))?;
    let invites = list.into_iter().map(|i| InviteDto { id: i.hash, admin: i.admin, expires: i.expires.0 }).collect();
    Ok(Json(InvitesResponse { invites }))
}

pub async fn cancel_invite<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let hash = b64_decode_array(&id).map_err(|_| s.fail(AppError::NotFound))?;
    s.cancel_invite(&caller, &hash).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn passkeys<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<PasskeysResponse>> {
    let list = s.passkeys(&caller).await.map_err(|e| s.fail(e))?;
    let passkeys =
        list.into_iter().map(|p| PasskeyDto { credential_id: p.credential_id, created: p.created.0 }).collect();
    Ok(Json(PasskeysResponse { passkeys }))
}

pub async fn add_passkey_start<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
) -> Result<Json<RegistrationOptionsDto>> {
    s.add_passkey_start(&caller).await.map(|o| Json(options(o))).map_err(|e| s.fail(e))
}

pub async fn add_passkey<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<AddPasskeyRequest>,
) -> Result<StatusCode> {
    s.add_passkey_finish(&caller, &req.ceremony, &credential(&req.credential)).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_passkey<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let id = b64_decode(&id).map_err(|_| s.fail(AppError::NotFound))?;
    s.remove_passkey(&caller, &id).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn replace_identity_start<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<CeremonyDto>> {
    let c = s.replace_identity_start(&caller).map_err(|e| s.fail(e))?;
    Ok(Json(CeremonyDto { ceremony: c.token, challenge: c.challenge }))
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
        projects: &projects,
    };
    s.replace_identity(&caller, &req.assertion.ceremony, &assertion(&req.assertion), new)
        .await
        .map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn set_recovery<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Body(req): Body<RecoveryEnvelopeRequest>,
) -> Result<StatusCode> {
    s.set_recovery(&caller, &req.envelope).await.map_err(|e| s.fail(e))?;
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
