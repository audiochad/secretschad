use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use secrets_api::{DeviceDto, DevicesResponse, EnvRefDto, MeKeysResponse, RenameDeviceRequest, RotationsResponse};
use secrets_server_app::{App, DeviceOwner, DeviceRecord, Ports};

use crate::Fail;
use crate::error::ApiError;
use crate::extract::{Authed, Body};
use crate::routes::id;

type St<P> = State<Arc<App<P>>>;

pub async fn me_keys<P: Ports>(State(s): St<P>, Authed(caller): Authed) -> Result<Json<MeKeysResponse>, ApiError> {
    let me = s.me_keys(&caller).await.map_err(|e| s.fail(e))?;
    let user_id = match me.device.owner {
        DeviceOwner::User(u) => Some(u),
        DeviceOwner::Machine(_) => None,
    };
    let xwing = s.has_xwing_key(&caller).await.map_err(|e| s.fail(e))?;
    Ok(Json(MeKeysResponse { device_id: me.device.id, device_name: me.device.name, user_id, xwing }))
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

pub async fn project_devices<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path(project): Path<String>,
) -> Result<Json<DevicesResponse>, ApiError> {
    let project = id(&s, &project)?;
    let list = s.project_devices(&caller, &project).await.map_err(|e| s.fail(e))?;
    Ok(Json(DevicesResponse { devices: list.into_iter().map(device).collect() }))
}

/// Renames a machine of the project, for an owner.
pub async fn rename_machine<P: Ports>(
    State(s): St<P>,
    Authed(caller): Authed,
    Path((project, device)): Path<(String, String)>,
    Body(req): Body<RenameDeviceRequest>,
) -> Result<StatusCode, ApiError> {
    let (project, device) = (id(&s, &project)?, id(&s, &device)?);
    s.rename_machine(&caller, &project, &device, &req.name).await.map_err(|e| s.fail(e))?;
    Ok(StatusCode::NO_CONTENT)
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
