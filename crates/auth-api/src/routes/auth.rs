//! `/auth/*`: вход, обновление токенов, выход, свой профиль.
//!
//! Два режима выдачи refresh-токена:
//! - **по умолчанию** — в JSON-теле (мобильные приложения, сервисы, curl);
//! - **cookie** — клиент шлёт заголовок `X-Auth-Cookie: 1`, и refresh-токен
//!   приходит в httpOnly-cookie, недоступной JavaScript страницы. Для браузерных
//!   админок: XSS на странице не сможет утащить долгоживущий токен.
//!
//! Cookie читается только при этом же заголовке. Нестандартный заголовок
//! заставляет браузер сначала спросить разрешения (CORS preflight), поэтому
//! чужой сайт не сможет дёрнуть `/auth/refresh` с cookie пользователя (CSRF).

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secrecy::SecretString;
use serde::Deserialize;

use crate::{ApiState, dto::TokenPairDto, error::ApiError, extract::AuthCtx};

/// Заголовок-согласие на режим cookie (значение `1`).
pub const COOKIE_MODE_HEADER: &str = "x-auth-cookie";
const REFRESH_COOKIE: &str = "refresh_token";

fn cookie_mode(headers: &HeaderMap) -> bool {
    headers
        .get(COOKIE_MODE_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1")
}

/// Refresh-токен из cookie — только в режиме cookie.
fn refresh_from_cookie(headers: &HeaderMap) -> Option<SecretString> {
    if !cookie_mode(headers) {
        return None;
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == REFRESH_COOKIE)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
        .map(|value| SecretString::from(value.to_owned()))
}

/// `Path=/auth`: cookie уходит только на эндпоинты входа/обновления/выхода.
/// `Secure` браузеры принимают и на `http://localhost`, так что разработке не мешает.
fn refresh_cookie(value: &str, max_age_secs: i64) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{REFRESH_COOKIE}={value}; HttpOnly; Secure; SameSite=Strict; Path=/auth; Max-Age={max_age_secs}"
    ))
    .map_err(|e| ApiError(auth_core::AuthError::internal(e)))
}

/// Ответ с парой токенов: обычный JSON или JSON без refresh + `Set-Cookie`.
fn tokens_response(
    tokens: auth_core::service::TokenPair,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let mut dto = TokenPairDto::from(tokens);
    if !cookie_mode(headers) {
        return Ok(Json(dto).into_response());
    }
    let refresh = dto.refresh_token.take().unwrap_or_default();
    let max_age = (dto.refresh_expires_at - chrono::Utc::now())
        .num_seconds()
        .max(0);
    let mut resp = Json(dto).into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, refresh_cookie(&refresh, max_age)?);
    Ok(resp)
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: SecretString,
    pub first_name: String,
    pub second_name: String,
}

async fn register(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let res = state
        .auth
        .register(auth_core::service::RegisterInput {
            email: req.email,
            password: req.password,
            first_name: req.first_name,
            second_name: req.second_name,
        })
        .await?;
    tokens_response(res.tokens, &headers)
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: SecretString,
}

async fn login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let res = state.auth.login(&req.email, &req.password).await?;
    tokens_response(res.tokens, &headers)
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: SecretString,
}

/// Токен из тела, а если тела нет — из cookie (в режиме cookie).
fn refresh_token(headers: &HeaderMap, body: Option<Json<RefreshRequest>>) -> Option<SecretString> {
    body.map(|Json(b)| b.refresh_token)
        .or_else(|| refresh_from_cookie(headers))
}

async fn refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<RefreshRequest>>,
) -> Result<Response, ApiError> {
    // Неудачу cookie не стираем: при гонке вкладок соседняя уже получила новую
    // cookie, и стирание выкинуло бы её.
    let token =
        refresh_token(&headers, body).ok_or(ApiError(auth_core::AuthError::Unauthorized))?;
    let tokens = state.auth.refresh(&token).await?;
    tokens_response(tokens, &headers)
}

async fn logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<RefreshRequest>>,
) -> Result<Response, ApiError> {
    if let Some(token) = refresh_token(&headers, body) {
        state.auth.logout(&token).await?;
    }
    let mut resp = ().into_response();
    if cookie_mode(&headers) {
        resp.headers_mut()
            .append(header::SET_COOKIE, refresh_cookie("", 0)?);
    }
    Ok(resp)
}

async fn logout_all(State(state): State<ApiState>, AuthCtx(ctx): AuthCtx) -> Result<(), ApiError> {
    state.auth.logout_all(ctx).await.map_err(ApiError::from)?;
    Ok(())
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: SecretString,
    pub new_password: SecretString,
}

#[derive(serde::Serialize)]
pub struct ChangePasswordResponse {
    /// Сколько ЧУЖИХ сессий отозвано (текущая, из-под которой сделан запрос, жива).
    pub other_sessions_revoked: u64,
}

async fn change_password(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<ChangePasswordResponse>, ApiError> {
    let other_sessions_revoked = state
        .auth
        .change_own_password(&ctx, &req.old_password, &req.new_password)
        .await?;
    Ok(Json(ChangePasswordResponse {
        other_sessions_revoked,
    }))
}

async fn me(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<crate::dto::UserDto>, ApiError> {
    Ok(Json(state.users.me(&ctx).await?.into()))
}

#[derive(Deserialize)]
pub struct MyPermissionsQuery {
    pub scope: Option<String>,
}

#[derive(serde::Serialize)]
pub struct MyPermissionsResponse {
    pub scope: Option<String>,
    pub permissions: Vec<String>,
}

/// Права текущего пользователя: глобальные, а с `?scope=` — плюс в этом scope.
async fn my_permissions(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Query(q): Query<MyPermissionsQuery>,
) -> Result<Json<MyPermissionsResponse>, ApiError> {
    let codes = state
        .access
        .my_permissions(&ctx, q.scope.as_deref())
        .await?;
    Ok(Json(MyPermissionsResponse {
        scope: q.scope,
        permissions: codes.into_iter().map(|c| c.as_str().to_owned()).collect(),
    }))
}

pub fn router(governor: std::sync::Arc<crate::rate_limit::Governor>) -> Router<ApiState> {
    let limited = Router::new()
        .route("/login", post(login))
        .route("/register", post(register))
        .route("/me/password", post(change_password))
        .layer(tower_governor::GovernorLayer::new(governor));

    let rest = Router::new()
        .route("/refresh", post(refresh))
        .route("/logout", post(logout))
        .route("/logout-all", post(logout_all))
        .route("/me", get(me))
        .route("/me/permissions", get(my_permissions));

    limited.merge(rest)
}
