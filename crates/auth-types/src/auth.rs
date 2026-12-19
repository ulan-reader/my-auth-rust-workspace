//! `/auth/*`: вход, обновление токенов, выход, свой профиль.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Secret;

/// Заголовок-согласие на режим cookie (значение `1`): refresh-токен приходит в
/// httpOnly-cookie, а не в теле ответа, и читается сервером оттуда же.
pub const COOKIE_MODE_HEADER: &str = "x-auth-cookie";

/// `POST /auth/login`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: Secret,
}

/// `POST /auth/register` (если самостоятельная регистрация включена).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: Secret,
    pub first_name: String,
    pub second_name: String,
}

/// Тело `POST /auth/refresh` и `/auth/logout`. В режиме cookie тело не нужно.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: Secret,
}

/// Ответ входа, регистрации и обновления.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TokenPairDto {
    pub access_token: String,
    pub access_expires_at: DateTime<Utc>,
    /// `None` в режиме cookie: токен лежит в httpOnly-cookie, JavaScript его не видит.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub refresh_expires_at: DateTime<Utc>,
}

/// `POST /auth/me/password` — смена своего пароля.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: Secret,
    pub new_password: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePasswordResponse {
    /// Сколько ЧУЖИХ сессий отозвано (текущая, из-под которой сделан запрос, жива).
    pub other_sessions_revoked: u64,
}

/// `GET /auth/me/permissions?scope=` — без `scope` только глобальные права,
/// с `scope` — глобальные плюс назначенные в этой области.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyPermissionsQuery {
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyPermissionsResponse {
    pub scope: Option<String>,
    pub permissions: Vec<String>,
}

/// `POST /auth/password/forgot` — прислать ссылку сброса. Ответ одинаковый
/// (`202`) для любого адреса: по нему нельзя узнать, зарегистрирован ли email.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

/// `POST /auth/password/reset` — новый пароль по токену из ссылки в письме.
/// Токен одноразовый; все сессии пользователя отзываются.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetPasswordRequest {
    pub token: Secret,
    pub new_password: Secret,
}

/// `POST /auth/email/verify` — токен из ссылки в письме подтверждения.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: Secret,
}

/// `POST /auth/email/resend` — прислать письмо подтверждения ещё раз.
/// Ответ одинаковый (`202`) для любого адреса.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendVerificationRequest {
    pub email: String,
}
