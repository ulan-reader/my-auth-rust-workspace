//! `/users/*` и пользователь в ответах `/auth/me`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Secret;

/// Роль, выданная пользователю. `scope = None` — глобальная.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoleAssignmentDto {
    pub role_id: i64,
    pub role_code: String,
    pub role_name: String,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDto {
    pub id: i64,
    pub email: String,
    pub first_name: String,
    pub second_name: String,
    pub is_active: bool,
    /// Подтвердил ли email по ссылке из письма.
    #[serde(default)]
    pub email_verified: bool,
    pub roles: Vec<RoleAssignmentDto>,
}

impl UserDto {
    /// «Имя Фамилия», а если оба пустые — email.
    pub fn display_name(&self) -> String {
        let name = format!("{} {}", self.first_name, self.second_name);
        let name = name.trim();
        if name.is_empty() {
            self.email.clone()
        } else {
            name.to_owned()
        }
    }

    /// Одна-две буквы для аватара: из имени и фамилии, иначе из email.
    pub fn initials(&self) -> String {
        let first = |s: &str| s.chars().next();
        match (first(&self.first_name), first(&self.second_name)) {
            (Some(a), Some(b)) => format!("{a}{b}"),
            (Some(a), None) | (None, Some(a)) => a.to_string(),
            (None, None) => first(&self.email).map(String::from).unwrap_or_default(),
        }
        .to_uppercase()
    }
}

/// Сессия пользователя (одно устройство).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDto {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// `POST /users`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: Secret,
    pub first_name: String,
    pub second_name: String,
}

/// `PUT /users/{id}`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    pub email: String,
    pub first_name: String,
    pub second_name: String,
}

/// `POST /users/{id}/password` — пароль задаёт админ; все сессии пользователя отзываются.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPasswordRequest {
    pub password: Secret,
}

/// `PATCH /users/{id}/active` — отключение сразу отзывает сессии.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetActiveRequest {
    pub is_active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(first: &str, second: &str) -> UserDto {
        UserDto {
            id: 1,
            email: "anna@example.com".into(),
            first_name: first.into(),
            second_name: second.into(),
            is_active: true,
            email_verified: true,
            roles: Vec::new(),
        }
    }

    #[test]
    fn display_name_and_initials_fall_back_to_email() {
        assert_eq!(user("Анна", "Ли").display_name(), "Анна Ли");
        assert_eq!(user("Анна", "Ли").initials(), "АЛ");
        assert_eq!(user("", "").display_name(), "anna@example.com");
        assert_eq!(user("", "").initials(), "A");
    }
}
