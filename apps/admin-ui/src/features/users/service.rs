//! Все запросы раздела «Пользователи». Только отсюда страница ходит в API.

use super::types::{
    CreateUserRequest, SetActiveRequest, SetPasswordRequest, UpdateUserRequest, UserDto,
};
use crate::api::{query, use_api, Api, ApiError, Method, Page};

#[derive(Clone, Copy)]
pub struct UsersService {
    api: Api,
}

/// Вызывать в начале компонента: `let users = use_users();`
pub fn use_users() -> UsersService {
    UsersService { api: use_api() }
}

impl UsersService {
    /// `page` — с 1; `search` ищет по email и имени, пустая строка — без фильтра.
    pub async fn list(&self, page: i64, search: &str) -> Result<Page<UserDto>, ApiError> {
        let q = query(&[("page", &page.to_string()), ("search", search)]);
        self.api.get(&format!("/users?{q}")).await
    }

    pub async fn create(&self, input: &CreateUserRequest) -> Result<UserDto, ApiError> {
        self.api.send(Method::POST, "/users", input).await
    }

    pub async fn update(&self, id: i64, input: &UpdateUserRequest) -> Result<UserDto, ApiError> {
        self.api
            .send(Method::PUT, &format!("/users/{id}"), input)
            .await
    }

    /// Пароль задаёт админ, старый не нужен. Сервер отзывает все сессии
    /// пользователя — войти придётся заново, с новым паролем.
    pub async fn set_password(&self, id: i64, password: &str) -> Result<(), ApiError> {
        self.api
            .send(
                Method::POST,
                &format!("/users/{id}/password"),
                &SetPasswordRequest {
                    password: password.into(),
                },
            )
            .await
    }

    /// Отключение сразу выкидывает пользователя: сервер отзывает его сессии.
    pub async fn set_active(&self, id: i64, is_active: bool) -> Result<(), ApiError> {
        self.api
            .send(
                Method::PATCH,
                &format!("/users/{id}/active"),
                &SetActiveRequest { is_active },
            )
            .await
    }

    /// Активные сессии (устройства) пользователя.
    pub async fn sessions(&self, id: i64) -> Result<Vec<auth_types::SessionDto>, ApiError> {
        self.api.get(&format!("/users/{id}/sessions")).await
    }

    pub async fn revoke_session(&self, id: i64, session_id: i64) -> Result<(), ApiError> {
        self.api
            .delete(&format!("/users/{id}/sessions/{session_id}"))
            .await
    }

    /// Сбросить 2FA (потерял телефон и резервные коды).
    pub async fn reset_two_factor(&self, id: i64) -> Result<(), ApiError> {
        self.api.delete(&format!("/users/{id}/2fa")).await
    }

    /// Снять временную блокировку за перебор пароля.
    pub async fn unlock(&self, id: i64) -> Result<(), ApiError> {
        self.api
            .send(Method::POST, &format!("/users/{id}/unlock"), &())
            .await
    }

    pub async fn delete(&self, id: i64) -> Result<(), ApiError> {
        self.api.delete(&format!("/users/{id}")).await
    }
}
