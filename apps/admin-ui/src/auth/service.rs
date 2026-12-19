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
    pub async fn login(&self, email: &str, password: &str) -> Result<(), ApiError> {
        self.api.client().login(email, password).await
    }

    pub async fn logout(&self) {
        self.api.client().logout().await;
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
