//! Типы раздела «Роли» — из общего крейта `auth-types`.
//! Здесь только то, что нужно лишь админке: русские подписи.

pub use auth_types::{
    CreateRoleRequest, PermissionDto, RoleDto, RoleScope, SetPermissionsRequest, UpdateRoleRequest,
};
use serde::Serialize;

/// Подпись типа роли для интерфейса. Трейт, а не метод: `RoleScope` из чужого
/// крейта, свои методы к нему напрямую не добавить.
pub trait RoleScopeLabel {
    fn label(self) -> &'static str;
}

impl RoleScopeLabel for RoleScope {
    fn label(self) -> &'static str {
        match self {
            RoleScope::Global => "Глобальная",
            RoleScope::Scoped => "В области (scope)",
        }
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
