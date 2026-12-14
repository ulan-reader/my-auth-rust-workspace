//! Запросы раздела «Права». Справочник только читается: права заводит сервер
//! миграциями, из админки их раздают ролям (раздел «Роли»).

use crate::{
    api::{use_api, Api, ApiError},
    // тип общий с разделом ролей — брать чужие типы можно
    features::roles::types::PermissionDto,
};

#[derive(Clone, Copy)]
pub struct PermissionsService {
    api: Api,
}

/// Вызывать в начале компонента: `let permissions = use_permissions();`
pub fn use_permissions() -> PermissionsService {
    PermissionsService { api: use_api() }
}

impl PermissionsService {
    pub async fn list(&self) -> Result<Vec<PermissionDto>, ApiError> {
        self.api.get("/permissions").await
    }
}
