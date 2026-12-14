use super::{
    session::{use_session, SessionState},
    types::{LoginRequest, MyPermissionsDto, TokenPairDto},
};
use crate::{
    api::{use_api, Api, ApiError},
    features::users::types::UserDto,
};

/// Запросы входа/выхода. Получить: `let auth = auth::use_auth();` в начале компонента.
#[derive(Clone, Copy)]
pub struct AuthService {
    api: Api,
    session: SessionState,
}

pub fn use_auth() -> AuthService {
    AuthService {
        api: use_api(),
        session: use_session(),
    }
}

impl AuthService {
    /// При успехе сохраняет access-токен (`is_logged_in()` станет true),
    /// а refresh-токен браузер получает в httpOnly-cookie.
    pub async fn login(&self, email: &str, password: &str) -> Result<(), ApiError> {
        let pair: TokenPairDto = self
            .api
            .post_auth("/auth/login", Some(&LoginRequest { email, password }))
            .await?;
        self.session.set(pair.into());
        Ok(())
    }

    /// Гасит сессию на сервере (он же стирает refresh-cookie) и локально.
    /// Ошибку сервера игнорируем: пользователь нажал «Выйти» — из админки он выйдет
    /// в любом случае.
    pub async fn logout(&self) {
        let _ = self.api.post_auth::<(), ()>("/auth/logout", None).await;
        self.session.clear();
    }

    /// Текущий пользователь.
    pub async fn me(&self) -> Result<UserDto, ApiError> {
        self.api.get("/auth/me").await
    }

    /// Глобальные права текущего пользователя — чтобы прятать недоступные кнопки.
    pub async fn my_permissions(&self) -> Result<Vec<String>, ApiError> {
        let dto: MyPermissionsDto = self.api.get("/auth/me/permissions").await?;
        Ok(dto.permissions)
    }
}
