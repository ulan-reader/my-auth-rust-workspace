use auth_types::UserDto;

use crate::api::{use_api, Api, ApiError};

/// Вход, выход и свой профиль. Получить: `let auth = auth::use_auth();` в начале компонента.
/// Вся работа — в `auth-client`; сигнал сессии он обновит сам.
#[derive(Clone, Copy)]
pub struct AuthService {
    api: Api,
}

pub fn use_auth() -> AuthService {
    AuthService { api: use_api() }
}

impl AuthService {
    /// `Ok(Some(challenge))` — пароль верный, нужен код 2FA.
    pub async fn login(&self, email: &str, password: &str) -> Result<Option<String>, ApiError> {
        match self.api.client().login(email, password).await? {
            auth_client::LoginStep::Done => Ok(None),
            auth_client::LoginStep::TwoFactor { challenge } => Ok(Some(challenge)),
        }
    }

    pub async fn login_two_factor(&self, challenge: &str, code: &str) -> Result<(), ApiError> {
        self.api.client().login_two_factor(challenge, code).await
    }

    pub async fn logout(&self) {
        self.api.client().logout().await;
    }

    pub async fn forgot_password(&self, email: &str) -> Result<(), ApiError> {
        self.api.client().forgot_password(email).await
    }

    pub async fn reset_password(&self, token: &str, new_password: &str) -> Result<(), ApiError> {
        self.api.client().reset_password(token, new_password).await
    }

    pub async fn verify_email(&self, token: &str) -> Result<(), ApiError> {
        self.api.client().verify_email(token).await
    }

    pub async fn resend_verification(&self, email: &str) -> Result<(), ApiError> {
        self.api.client().resend_verification(email).await
    }

    /// Текущий пользователь.
    pub async fn me(&self) -> Result<UserDto, ApiError> {
        self.api.client().me().await
    }

    /// Глобальные права текущего пользователя — чтобы прятать недоступные кнопки.
    pub async fn my_permissions(&self) -> Result<Vec<String>, ApiError> {
        self.api.client().my_permissions(None).await
    }
}
