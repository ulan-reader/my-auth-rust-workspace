use serde::{Deserialize, Serialize};

use super::Session;

#[derive(Serialize)]
pub struct LoginRequest<'a> {
    pub email: &'a str,
    pub password: &'a str,
}

/// Ответ `/auth/login` и `/auth/refresh` в режиме cookie: refresh-токена в теле нет,
/// он в httpOnly-cookie. Остальные поля (сроки жизни) нам не нужны — serde их пропустит.
#[derive(Deserialize)]
pub struct TokenPairDto {
    pub access_token: String,
}

impl From<TokenPairDto> for Session {
    fn from(t: TokenPairDto) -> Self {
        Session {
            access_token: t.access_token,
        }
    }
}

/// `GET /auth/me/permissions`
#[derive(Deserialize)]
pub struct MyPermissionsDto {
    pub permissions: Vec<String>,
}
