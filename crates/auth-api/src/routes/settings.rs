use auth_types::{SettingsDto, UpdateSettingsRequest};
use axum::{Json, Router, extract::State, routing::get};

use crate::{
    ApiState,
    dto::{ToDto, email_verification_from_dto},
    error::ApiError,
    extract::AuthCtx,
};

async fn get_settings(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<SettingsDto>, ApiError> {
    Ok(Json(state.settings.get(&ctx).await?.to_dto()))
}

async fn update_settings(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<SettingsDto>, ApiError> {
    if let Some(allowed) = req.allow_self_registration {
        state
            .settings
            .set_allow_self_registration(&ctx, allowed)
            .await?;
    }
    if let Some(mode) = req.email_verification {
        state
            .settings
            .set_email_verification(&ctx, email_verification_from_dto(mode))
            .await?;
    }
    Ok(Json(state.settings.get(&ctx).await?.to_dto()))
}

pub fn router() -> Router<ApiState> {
    Router::new().route("/", get(get_settings).put(update_settings))
}
