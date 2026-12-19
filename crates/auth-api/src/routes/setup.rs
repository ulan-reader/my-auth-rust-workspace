use std::sync::Arc;

use auth_types::{SetupRequest, SetupStatusDto};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use secrecy::SecretString;

use crate::{ApiState, error::ApiError, rate_limit::Governor};

async fn status(State(state): State<ApiState>) -> Result<Json<SetupStatusDto>, ApiError> {
    Ok(Json(SetupStatusDto {
        required: state.setup.is_required().await?,
    }))
}

async fn initialize(
    State(state): State<ApiState>,
    Json(req): Json<SetupRequest>,
) -> Result<StatusCode, ApiError> {
    state
        .setup
        .initialize(auth_core::service::SetupInput {
            setup_token: SecretString::from(req.setup_token),
            email: req.email,
            password: SecretString::from(req.password),
            first_name: req.first_name,
            second_name: req.second_name,
        })
        .await?;
    Ok(StatusCode::CREATED) // дальше обычный POST /auth/login
}

/// Под rate-limit: перебор секрета и хеширование пароля на каждом запросе.
pub fn router(governor: Arc<Governor>) -> Router<ApiState> {
    Router::new()
        .route("/", get(status).post(initialize))
        .layer(tower_governor::GovernorLayer::new(governor))
}
