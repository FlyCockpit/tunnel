//! The signed-in user's account preferences.

use std::sync::Arc;

use axum::{Json, extract::State};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Signed,
    checks::{audit, changed_meanwhile},
};
use crate::api::{ApiJson, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    gate_owner_link: bool,
}

pub(super) async fn update(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<Settings>,
) -> ApiResult<Json<Value>> {
    let (user, session) = (s.user().id.clone(), s.session.id_hash.clone());
    if !state.db.set_gate_owner_link(user, req.gate_owner_link, session, s.session.auth_epoch).await? {
        return Err(changed_meanwhile());
    }
    state.invalidate_tunnels();
    audit(
        &state,
        Some(&s.user().id),
        "account_settings_changed",
        Some(format!("gate_owner_link={}", req.gate_owner_link)),
        &s.ctx,
    )
    .await;
    Ok(Json(json!({ "gate_owner_link": req.gate_owner_link })))
}
