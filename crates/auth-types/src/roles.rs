//! `/roles/*` и `/permissions`.

use serde::{Deserialize, Serialize};

/// Код системной роли: у неё всегда все права, её нельзя удалить и сменить ей код.
pub const ADMIN_ROLE_CODE: &str = "admin";

/// Где действует роль. Задаётся при создании и потом не меняется.
/// В JSON — `"global"` / `"scoped"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleScope {
    /// Назначается на всю систему (в том числе права админки).
    Global,
    /// Назначается внутри области — `space:wiki`, `project:42`.
    Scoped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// Право из справочника. Права заводит сервер миграциями (`register_permission`),
/// через API их только раздают ролям.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// `POST /roles`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRoleRequest {
    pub code: String,
    pub name: String,
    pub scope: RoleScope,
}

/// `PUT /roles/{id}` — тип (scope) поменять нельзя, только код и название.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRoleRequest {
    pub code: String,
    pub name: String,
}

/// `PUT /roles/{id}/permissions` — полная замена набора прав роли.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPermissionsRequest {
    pub permission_ids: Vec<i64>,
}

/// `?scope=` у `POST`/`DELETE /roles/{user_id}/{role_id}` (назначить/снять роль).
/// Для глобальной роли — без scope, для роли «в области» — обязателен.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeQuery {
    pub scope: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_is_lowercase_string_in_json() {
        assert_eq!(
            serde_json::to_string(&RoleScope::Scoped).unwrap(),
            "\"scoped\""
        );
        assert_eq!(
            serde_json::from_str::<RoleScope>("\"global\"").unwrap(),
            RoleScope::Global
        );
        assert!(serde_json::from_str::<RoleScope>("\"Global\"").is_err());
    }
}
