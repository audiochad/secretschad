use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use secrets_api::SignupInfo;
use secrets_server_app::{App, Ports, SignupMode};

pub async fn info<P: Ports>(State(s): State<Arc<App<P>>>) -> Json<SignupInfo> {
    let open = s.settings().signup.mode == SignupMode::Open && s.settings().mail.is_some();
    Json(SignupInfo { open })
}
