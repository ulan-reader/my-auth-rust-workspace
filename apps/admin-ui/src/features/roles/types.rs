use serde::{Deserialize, Serialize};

/// Код системной роли: у неё всегда все права, её нельзя удалить и переименовать (код).
pub const ADMIN_ROLE_CODE: &str = "admin";

/// Где действует роль. Задаётся при создании и потом не меняется.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RoleScope {
    /// Назначается на всю систему.
    Global,
    /// Назначается внутри области, например `space:wiki` или `project:42`.
    Scoped,
}

impl RoleScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "Глобальная",
            Self::Scoped => "В области (scope)",
        }
    }
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct RoleDto {
    pub id: i64,
    pub code: String,
    pub name: String,
    pub scope: RoleScope,
}

impl RoleDto {
    pub fn is_system(&self) -> bool {
        self.code == ADMIN_ROLE_CODE
    }
}

/// Право из справочника (`GET /permissions`). Права заводит сервер миграциями,
/// из админки их можно только раздавать ролям.
#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct PermissionDto {
    pub id: i64,
    pub code: String,
    pub description: String,
}

impl PermissionDto {
    /// Группа права: часть кода до первой точки (`users.view` -> `users`).
    pub fn group(&self) -> &str {
        self.code.split('.').next().unwrap_or(&self.code)
    }
}

/// Понятное название группы прав; для незнакомых (свои права приложения) — как есть.
pub fn permission_group_label(group: &str) -> String {
    match group {
        "users" => "Пользователи".into(),
        "roles" => "Роли".into(),
        "permissions" => "Права".into(),
        "settings" => "Настройки".into(),
        "audit" => "Журнал".into(),
        other => other.to_owned(),
    }
}

/// `POST /roles`
#[derive(Serialize)]
pub struct CreateRole {
    pub code: String,
    pub name: String,
    pub scope: RoleScope,
}

/// `PUT /roles/{id}` — тип (scope) поменять нельзя, только код и название.
#[derive(Serialize)]
pub struct UpdateRole {
    pub code: String,
    pub name: String,
}

/// `PUT /roles/{id}/permissions` — полная замена набора прав.
#[derive(Serialize)]
pub struct SetPermissions<'a> {
    pub permission_ids: &'a [i64],
}
