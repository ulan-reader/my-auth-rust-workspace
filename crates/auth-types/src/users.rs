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
    /// Вход временно запрещён до этого момента (перебор пароля). Может быть в прошлом —
    /// тогда блокировка уже истекла.
    #[serde(default)]
    pub locked_until: Option<DateTime<Utc>>,
    /// Включена двухфакторная аутентификация.
    #[serde(default)]
    pub two_factor_enabled: bool,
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
    /// Когда был вход на этом устройстве.
    pub started_at: DateTime<Utc>,
    /// Последний вход или обновление токенов (каждые ~15 минут, пока открыто).
    pub last_active_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
    /// Сессия, из которой сделан запрос.
    #[serde(default)]
    pub current: bool,
}

impl SessionDto {
    /// «Chrome · Windows» по User-Agent — грубо, только чтобы узнать своё устройство.
    pub fn device(&self) -> String {
        let Some(ua) = self.user_agent.as_deref() else {
            return "Неизвестное устройство".into();
        };
        let browser = [
            ("Edg/", "Edge"),
            ("OPR/", "Opera"),
            ("YaBrowser", "Яндекс Браузер"),
            ("Firefox/", "Firefox"),
            ("Chrome/", "Chrome"),
            ("Safari/", "Safari"),
            ("curl/", "curl"),
            ("PostmanRuntime", "Postman"),
        ]
        .iter()
        .find(|(needle, _)| ua.contains(needle))
        .map(|(_, name)| *name);
        let os = [
            ("Windows", "Windows"),
            ("Android", "Android"),
            ("iPhone", "iPhone"),
            ("iPad", "iPad"),
            ("Mac OS X", "macOS"),
            ("Linux", "Linux"),
        ]
        .iter()
        .find(|(needle, _)| ua.contains(needle))
        .map(|(_, name)| *name);
        match (browser, os) {
            (Some(b), Some(o)) => format!("{b} · {o}"),
            (Some(x), None) | (None, Some(x)) => x.to_owned(),
            (None, None) => ua.chars().take(60).collect(),
        }
    }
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
            locked_until: None,
            two_factor_enabled: false,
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

    #[test]
    fn session_device_from_user_agent() {
        let s = |ua: Option<&str>| SessionDto {
            id: 1,
            started_at: chrono::DateTime::UNIX_EPOCH,
            last_active_at: chrono::DateTime::UNIX_EPOCH,
            expires_at: chrono::DateTime::UNIX_EPOCH,
            user_agent: ua.map(String::from),
            ip: None,
            current: false,
        };
        let chrome_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
        assert_eq!(s(Some(chrome_win)).device(), "Chrome · Windows");
        assert_eq!(s(Some("curl/8.5.0")).device(), "curl");
        assert_eq!(s(None).device(), "Неизвестное устройство");
    }
}
