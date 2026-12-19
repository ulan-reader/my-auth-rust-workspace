//! Все запросы раздела «Роли». Только отсюда страница ходит в API.

use super::types::{
    CreateRoleRequest, PermissionDto, RoleDto, SetPermissionsRequest, UpdateRoleRequest,
};
use crate::api::{query, use_api, Api, ApiError, Method, Page};

#[derive(Clone, Copy)]
pub struct RolesService {
    api: Api,
}

/// Вызывать в начале компонента: `let roles = use_roles();`
pub fn use_roles() -> RolesService {
    RolesService { api: use_api() }
}

impl RolesService {
    /// `page` — с 1; `search` ищет по коду и названию, пустая строка — без фильтра.
    pub async fn list(&self, page: i64, search: &str) -> Result<Page<RoleDto>, ApiError> {
        let q = query(&[("page", &page.to_string()), ("search", search)]);
        self.api.get(&format!("/roles?{q}")).await
    }

    /// Все роли одним списком (до 100 — больше сервер за раз не отдаёт).
    /// Нужен для выпадающего списка в окне назначения.
    pub async fn list_all(&self) -> Result<Vec<RoleDto>, ApiError> {
        let page: Page<RoleDto> = self.api.get("/roles?per_page=100").await?;
        Ok(page.items)
    }

    pub async fn create(&self, input: &CreateRoleRequest) -> Result<RoleDto, ApiError> {
        self.api.send(Method::POST, "/roles", input).await
    }

    pub async fn update(&self, id: i64, input: &UpdateRoleRequest) -> Result<RoleDto, ApiError> {
        self.api
            .send(Method::PUT, &format!("/roles/{id}"), input)
            .await
    }

    /// Сервер не даст удалить системную роль admin.
    pub async fn delete(&self, id: i64) -> Result<(), ApiError> {
        self.api.delete(&format!("/roles/{id}")).await
    }

    /// Назначить роль пользователю. `scope` — только для ролей «в области»
    /// (например `space:wiki`), для глобальных — `None`.
    pub async fn assign(
        &self,
        user_id: i64,
        role_id: i64,
        scope: Option<&str>,
    ) -> Result<(), ApiError> {
        let path = assignment_path(user_id, role_id, scope);
        self.api.send(Method::POST, &path, &()).await
    }

    /// Снять роль. `scope` — тот же, с которым роль назначали.
    pub async fn unassign(
        &self,
        user_id: i64,
        role_id: i64,
        scope: Option<&str>,
    ) -> Result<(), ApiError> {
        self.api
            .delete(&assignment_path(user_id, role_id, scope))
            .await
    }

    /// Весь справочник прав — чтобы показать галочки.
    pub async fn all_permissions(&self) -> Result<Vec<PermissionDto>, ApiError> {
        self.api.get("/permissions").await
    }

    /// Права, которые сейчас есть у роли.
    pub async fn permissions_of(&self, role_id: i64) -> Result<Vec<PermissionDto>, ApiError> {
        self.api.get(&format!("/roles/{role_id}/permissions")).await
    }

    /// Заменяет набор прав роли целиком. Сервер откажет, если среди прав
    /// есть такие, которых нет у тебя самого — нельзя раздать то, чего не имеешь.
    pub async fn set_permissions(
        &self,
        role_id: i64,
        permission_ids: &[i64],
    ) -> Result<Vec<PermissionDto>, ApiError> {
        self.api
            .send(
                Method::PUT,
                &format!("/roles/{role_id}/permissions"),
                &SetPermissionsRequest {
                    permission_ids: permission_ids.to_vec(),
                },
            )
            .await
    }
}

/// `/roles/{user_id}/{role_id}` и, если есть, `?scope=...`.
fn assignment_path(user_id: i64, role_id: i64, scope: Option<&str>) -> String {
    let q = query(&[("scope", scope.unwrap_or(""))]);
    if q.is_empty() {
        format!("/roles/{user_id}/{role_id}")
    } else {
        format!("/roles/{user_id}/{role_id}?{q}")
    }
}
