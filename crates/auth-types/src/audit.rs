//! `/audit` — журнал: кто, когда и что менял.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Запись журнала. Новые сервер отдаёт первыми.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDto {
    pub id: i64,
    pub at: DateTime<Utc>,
    /// Кто сделал. `None` — сама система (например, реакция на кражу токена).
    pub actor_id: Option<i64>,
    /// `user.create`, `role.assign`, `auth.refresh.replay`, …
    pub action: String,
    /// `user`, `role` или `settings`.
    pub target_type: String,
    pub target_id: Option<i64>,
    pub scope: Option<String>,
    /// Подробности: старое/новое название, сколько сессий отозвано и т.п.
    pub details: BTreeMap<String, String>,
}

/// `GET /audit?actor_id=&action=&target_type=&target_id=&page=&per_page=`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub actor_id: Option<i64>,
    pub action: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<i64>,
}
