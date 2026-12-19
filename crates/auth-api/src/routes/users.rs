use auth_core::{
    domain::{SessionId, UserId},
    service::{CreateUser, UpdateUser},
};
use auth_types::{
    CreateUserRequest, PageDto, PageQuery, SessionDto, SetActiveRequest, SetPasswordRequest,
    UpdateUserRequest, UserDto,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{delete as delete_route, get, patch, post},
};
use secrecy::SecretString;

use crate::{
    ApiState,
    dto::{ToDto, session_dto},
    error::ApiError,
    extract::AuthCtx,
};

async fn list(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Query(q): Query<PageQuery>,
) -> Result<Json<PageDto<UserDto>>, ApiError> {
    let req = auth_core::ports::PageRequest::new(q.page, q.per_page, q.search);
    let page = state.users.list(&ctx, &req).await?;
    Ok(Json(page.to_dto()))
}

async fn get_one(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<Json<UserDto>, ApiError> {
    let user = state.users.get(&ctx, UserId(id)).await?;
    Ok(Json(user.to_dto()))
}

async fn create(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<CreateUserRequest>,
) -> Result<Json<UserDto>, ApiError> {
    let user = state
        .users
        .create(
            &ctx,
            CreateUser {
                email: req.email,
                password: SecretString::from(req.password),
                first_name: req.first_name,
                second_name: req.second_name,
            },
        )
        .await?;
    Ok(Json(user.to_dto()))
}

async fn update(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<UserDto>, ApiError> {
    let upd = UpdateUser {
        email: req.email,
        first_name: req.first_name,
        second_name: req.second_name,
    };
    let user = state.users.update(&ctx, UserId(id), &upd).await?;
    Ok(Json(user.to_dto()))
}

async fn set_password(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
    Json(req): Json<SetPasswordRequest>,
) -> Result<(), ApiError> {
    let password = SecretString::from(req.password);
    state
        .users
        .set_password(&ctx, UserId(id), &password)
        .await?;
    Ok(())
}

async fn set_active(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
    Json(req): Json<SetActiveRequest>,
) -> Result<(), ApiError> {
    state
        .users
        .set_active(&ctx, UserId(id), req.is_active)
        .await?;
    Ok(())
}

async fn sessions(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<Json<Vec<SessionDto>>, ApiError> {
    let current = ctx.session_id;
    let list = state.users.sessions(&ctx, UserId(id)).await?;
    Ok(Json(
        list.into_iter()
            .map(|s| session_dto(s, Some(current)))
            .collect(),
    ))
}

async fn revoke_session(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path((id, session_id)): Path<(i64, i64)>,
) -> Result<(), ApiError> {
    state
        .users
        .revoke_session(&ctx, UserId(id), SessionId(session_id))
        .await?;
    Ok(())
}

/// Сбросить 2FA (потерял телефон и резервные коды).
async fn reset_two_factor(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<(), ApiError> {
    state.two_factor.admin_reset(&ctx, UserId(id)).await?;
    Ok(())
}

async fn unlock(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<(), ApiError> {
    state.users.unlock(&ctx, UserId(id)).await?;
    Ok(())
}

async fn delete(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<(), ApiError> {
    state.users.delete(&ctx, UserId(id)).await?;
    Ok(())
}

pub fn router() -> Router<ApiState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{id}", get(get_one).put(update).delete(delete))
        .route("/{id}/password", post(set_password))
        .route("/{id}/active", patch(set_active))
        .route("/{id}/unlock", post(unlock))
        .route("/{id}/2fa", delete_route(reset_two_factor))
        .route("/{id}/sessions", get(sessions))
        .route("/{id}/sessions/{session_id}", delete_route(revoke_session))
}
