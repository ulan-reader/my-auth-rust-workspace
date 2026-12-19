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

use auth_core::service::LoginOutcome;
use auth_core::{domain::SessionId, ports::ClientInfo};
use auth_types::{
    BackupCodesDto, ChangePasswordRequest, ChangePasswordResponse, DisableTwoFactorRequest,
    ForgotPasswordRequest, LoginChallengeDto, LoginRequest, LoginTwoFactorRequest,
    MyPermissionsQuery, MyPermissionsResponse, RefreshRequest, RegisterRequest,
    ResendVerificationRequest, ResetPasswordRequest, SessionDto, TotpSetupDto,
    TwoFactorCodeRequest, TwoFactorStatusDto, UserDto, VerifyEmailRequest,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secrecy::ExposeSecret;
use secrecy::SecretString;

use crate::{
    ApiState,
    dto::{ToDto, session_dto},
    error::ApiError,
    extract::AuthCtx,
    rate_limit::ClientIp,
};

/// Устройство и IP для сессии — только для списка «мои устройства».
fn client_info(headers: &HeaderMap, ip: Option<Extension<ClientIp>>) -> ClientInfo {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let ip = ip
        .and_then(|Extension(ClientIp(ip))| ip)
        .map(|ip| ip.to_string());
    ClientInfo::new(user_agent, ip)
}

/// Заголовок-согласие на режим cookie (значение `1`). Объявлен в `auth-types`,
/// чтобы клиенты брали ту же строку.
pub use auth_types::COOKIE_MODE_HEADER;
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
    let mut dto = tokens.to_dto();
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

async fn register(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ip: Option<Extension<ClientIp>>,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let client = client_info(&headers, ip);
    let res = state
        .auth
        .register_from(
            auth_core::service::RegisterInput {
                email: req.email,
                password: SecretString::from(req.password),
                first_name: req.first_name,
                second_name: req.second_name,
            },
            &client,
        )
        .await?;
    // письмо уходит уже после коммита регистрации; его сбой регистрацию не ломает
    state.email_verification.after_register(&res.user).await?;
    match res.tokens {
        Some(tokens) => tokens_response(tokens, &headers),
        // режим Block: сначала подтвердить email, потом входить
        None => Ok((
            axum::http::StatusCode::ACCEPTED,
            Json(serde_json::json!({ "email_verification_required": true })),
        )
            .into_response()),
    }
}

async fn verify_email(
    State(state): State<ApiState>,
    Json(req): Json<VerifyEmailRequest>,
) -> Result<(), ApiError> {
    state
        .email_verification
        .verify(&SecretString::from(req.token))
        .await?;
    Ok(())
}

/// Всегда 202 (если почта настроена): по ответу нельзя понять, есть ли такой адрес.
async fn resend_verification(
    State(state): State<ApiState>,
    Json(req): Json<ResendVerificationRequest>,
) -> Result<axum::http::StatusCode, ApiError> {
    state.email_verification.resend(&req.email).await?;
    Ok(axum::http::StatusCode::ACCEPTED)
}

async fn login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ip: Option<Extension<ClientIp>>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let password = SecretString::from(req.password);
    let client = client_info(&headers, ip);
    match state
        .auth
        .login_from(&req.email, &password, &client)
        .await?
    {
        LoginOutcome::Done(res) => tokens_response(res.tokens, &headers),
        // пароль верный, нужен код из приложения: 202 и токен шага
        LoginOutcome::SecondFactor(user) => {
            let (challenge, expires_at) = state.two_factor.start_challenge(&user).await?;
            let body = LoginChallengeDto {
                two_factor_required: true,
                challenge: challenge.expose_secret().to_owned(),
                expires_at,
            };
            Ok((axum::http::StatusCode::ACCEPTED, Json(body)).into_response())
        }
    }
}

/// Второй шаг входа: код из приложения или резервный код.
async fn login_two_factor(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ip: Option<Extension<ClientIp>>,
    Json(req): Json<LoginTwoFactorRequest>,
) -> Result<Response, ApiError> {
    let client = client_info(&headers, ip);
    let code = SecretString::from(req.code);
    let res = state
        .two_factor
        .verify_challenge(
            &SecretString::from(req.challenge),
            code.expose_secret(),
            &client,
        )
        .await?;
    tokens_response(res.tokens, &headers)
}

async fn two_factor_status(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<TwoFactorStatusDto>, ApiError> {
    let s = state.two_factor.status(&ctx).await?;
    Ok(Json(TwoFactorStatusDto {
        available: s.available,
        enabled: s.enabled,
        backup_codes_left: s.backup_codes_left,
    }))
}

async fn two_factor_setup(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<TotpSetupDto>, ApiError> {
    let setup = state.two_factor.setup(&ctx).await?;
    let qr_svg = qrcode::QrCode::new(setup.otpauth_url.as_bytes())
        .map_err(|e| {
            ApiError(auth_core::AuthError::internal(std::io::Error::other(
                e.to_string(),
            )))
        })?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(Json(TotpSetupDto {
        secret: setup.secret.expose_secret().to_owned(),
        otpauth_url: setup.otpauth_url,
        qr_svg,
    }))
}

fn backup_codes(codes: Vec<SecretString>) -> Json<BackupCodesDto> {
    Json(BackupCodesDto {
        codes: codes.iter().map(|c| c.expose_secret().to_owned()).collect(),
    })
}

async fn two_factor_enable(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<TwoFactorCodeRequest>,
) -> Result<Json<BackupCodesDto>, ApiError> {
    let code = SecretString::from(req.code);
    let codes = state.two_factor.enable(&ctx, code.expose_secret()).await?;
    Ok(backup_codes(codes))
}

async fn two_factor_disable(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<DisableTwoFactorRequest>,
) -> Result<(), ApiError> {
    let code = SecretString::from(req.code);
    state
        .two_factor
        .disable(
            &ctx,
            &SecretString::from(req.password),
            code.expose_secret(),
        )
        .await?;
    Ok(())
}

async fn two_factor_backup_codes(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<TwoFactorCodeRequest>,
) -> Result<Json<BackupCodesDto>, ApiError> {
    let code = SecretString::from(req.code);
    let codes = state
        .two_factor
        .regenerate_backup_codes(&ctx, code.expose_secret())
        .await?;
    Ok(backup_codes(codes))
}

/// Токен из тела, а если тела нет — из cookie (в режиме cookie).
fn refresh_token(headers: &HeaderMap, body: Option<Json<RefreshRequest>>) -> Option<SecretString> {
    body.map(|Json(b)| SecretString::from(b.refresh_token))
        .or_else(|| refresh_from_cookie(headers))
}

async fn refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ip: Option<Extension<ClientIp>>,
    body: Option<Json<RefreshRequest>>,
) -> Result<Response, ApiError> {
    // Неудачу cookie не стираем: при гонке вкладок соседняя уже получила новую
    // cookie, и стирание выкинуло бы её.
    let token =
        refresh_token(&headers, body).ok_or(ApiError(auth_core::AuthError::Unauthorized))?;
    let client = client_info(&headers, ip);
    let tokens = state.auth.refresh_from(&token, &client).await?;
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

/// Мои устройства: активные сессии, текущая отмечена.
async fn my_sessions(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<Vec<SessionDto>>, ApiError> {
    let current = ctx.session_id;
    let list = state.auth.my_sessions(&ctx).await?;
    Ok(Json(
        list.into_iter()
            .map(|s| session_dto(s, Some(current)))
            .collect(),
    ))
}

/// Выйти на одном своём устройстве.
async fn revoke_my_session(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Path(id): Path<i64>,
) -> Result<(), ApiError> {
    state.auth.revoke_my_session(&ctx, SessionId(id)).await?;
    Ok(())
}

async fn logout_all(State(state): State<ApiState>, AuthCtx(ctx): AuthCtx) -> Result<(), ApiError> {
    state.auth.logout_all(ctx).await.map_err(ApiError::from)?;
    Ok(())
}

async fn change_password(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<ChangePasswordResponse>, ApiError> {
    let other_sessions_revoked = state
        .auth
        .change_own_password(
            &ctx,
            &SecretString::from(req.old_password),
            &SecretString::from(req.new_password),
        )
        .await?;
    Ok(Json(ChangePasswordResponse {
        other_sessions_revoked,
    }))
}

/// Всегда 202 (если почта настроена): по ответу нельзя понять, есть ли такой адрес.
async fn forgot_password(
    State(state): State<ApiState>,
    Json(req): Json<ForgotPasswordRequest>,
) -> Result<axum::http::StatusCode, ApiError> {
    state.password_reset.request(&req.email).await?;
    Ok(axum::http::StatusCode::ACCEPTED)
}

async fn reset_password(
    State(state): State<ApiState>,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<(), ApiError> {
    state
        .password_reset
        .reset(
            &SecretString::from(req.token),
            &SecretString::from(req.new_password),
        )
        .await?;
    Ok(())
}

async fn me(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
) -> Result<Json<UserDto>, ApiError> {
    Ok(Json(state.users.me(&ctx).await?.to_dto()))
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
        // перебор токенов и рассылка писем — тоже под лимитом
        .route("/password/forgot", post(forgot_password))
        .route("/password/reset", post(reset_password))
        .route("/email/verify", post(verify_email))
        .route("/email/resend", post(resend_verification))
        // подбор кодов 2FA — тоже под лимитом
        .route("/login/2fa", post(login_two_factor))
        .route("/me/2fa/setup", post(two_factor_setup))
        .route("/me/2fa/enable", post(two_factor_enable))
        .route("/me/2fa/disable", post(two_factor_disable))
        .route("/me/2fa/backup-codes", post(two_factor_backup_codes))
        .layer(tower_governor::GovernorLayer::new(governor));

    let rest = Router::new()
        .route("/refresh", post(refresh))
        .route("/logout", post(logout))
        .route("/logout-all", post(logout_all))
        .route("/me", get(me))
        .route("/me/permissions", get(my_permissions))
        .route("/me/sessions", get(my_sessions))
        .route("/me/2fa", get(two_factor_status))
        .route(
            "/me/sessions/{id}",
            axum::routing::delete(revoke_my_session),
        );

    limited.merge(rest)
}
