//! Запросы раздела «Журнал».

use super::types::{AuditDto, AuditFilter};
use crate::{
    api::{query, use_api, Api, ApiError, Page},
    features::users::types::UserDto,
};

#[derive(Clone, Copy)]
pub struct AuditService {
    api: Api,
}

/// Вызывать в начале компонента: `let audit = use_audit();`
pub fn use_audit() -> AuditService {
    AuditService { api: use_api() }
}

impl AuditService {
    /// Страница журнала, новые записи первыми.
    pub async fn list(&self, page: i64, filter: &AuditFilter) -> Result<Page<AuditDto>, ApiError> {
        let page = page.to_string();
        let actor = filter.actor_id.map(|id| id.to_string()).unwrap_or_default();
        let target = filter
            .target_id
            .map(|id| id.to_string())
            .unwrap_or_default();
        let q = query(&[
            ("page", &page),
            ("per_page", "50"),
            ("action", &filter.action),
            ("target_type", &filter.target_type),
            ("actor_id", &actor),
            ("target_id", &target),
        ]);
        self.api.get(&format!("/audit?{q}")).await
    }

    /// Пользователь по id — чтобы показать в журнале имя вместо номера.
    /// Свой запрос, а не сервис пользователей: разделы не вызывают чужие сервисы.
    /// `Ok(None)` — пользователя уже нет (удалён), а записи о нём остались.
    pub async fn user(&self, id: i64) -> Result<Option<UserDto>, ApiError> {
        match self.api.get(&format!("/users/{id}")).await {
            Ok(user) => Ok(Some(user)),
            Err(ApiError::Http { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
