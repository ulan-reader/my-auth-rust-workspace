use std::collections::BTreeMap;

use serde::Deserialize;

/// Запись журнала (`GET /audit`). Новые сервер отдаёт первыми.
#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct AuditDto {
    pub id: i64,
    /// Время в RFC 3339 (UTC). Показываем в местном поясе — см. `page::local_time`.
    pub at: String,
    /// Кто сделал. `None` — сама система (например, реакция на кражу токена).
    pub actor_id: Option<i64>,
    pub action: String,
    /// `user`, `role` или `settings`.
    pub target_type: String,
    pub target_id: Option<i64>,
    pub scope: Option<String>,
    /// Подробности: старое/новое название, сколько сессий отозвано и т.п.
    pub details: BTreeMap<String, String>,
}

/// Фильтр журнала. Пустая строка / `None` — без фильтра.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditFilter {
    pub action: String,
    pub target_type: String,
    pub actor_id: Option<i64>,
    pub target_id: Option<i64>,
}

/// Все действия, которые пишет сервер (`audit_actions` в auth-core), с подписями.
/// Порядок — как в выпадающем списке фильтра.
pub const ACTIONS: &[(&str, &str)] = &[
    ("auth.login", "Вход"),
    ("auth.logout", "Выход"),
    ("auth.logout_all", "Выход со всех устройств"),
    (
        "auth.refresh.replay",
        "Повторный refresh-токен (возможная кража)",
    ),
    ("user.create", "Пользователь создан"),
    ("user.register", "Самостоятельная регистрация"),
    ("user.update", "Пользователь изменён"),
    ("user.password.set", "Пароль задан админом"),
    ("user.password.change", "Пароль сменён самим пользователем"),
    ("user.activate", "Пользователь включён"),
    ("user.deactivate", "Пользователь отключён"),
    ("user.delete", "Пользователь удалён"),
    ("role.create", "Роль создана"),
    ("role.update", "Роль изменена"),
    ("role.delete", "Роль удалена"),
    ("role.permissions.set", "Права роли изменены"),
    ("role.assign", "Роль назначена"),
    ("role.unassign", "Роль снята"),
    ("settings.update", "Настройки изменены"),
    ("setup.complete", "Первоначальная настройка"),
];

/// Подпись действия; незнакомый код (новая версия сервера) — как есть.
pub fn action_label(code: &str) -> String {
    ACTIONS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or_else(|| code.to_owned(), |(_, label)| (*label).to_owned())
}

/// Тревожные события подсвечиваем красным.
pub fn is_alarming(code: &str) -> bool {
    matches!(code, "auth.refresh.replay" | "user.delete" | "role.delete")
}

pub const TARGETS: &[(&str, &str)] = &[
    ("user", "Пользователь"),
    ("role", "Роль"),
    ("settings", "Настройки"),
];

pub fn target_label(code: &str) -> String {
    TARGETS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or_else(|| code.to_owned(), |(_, label)| (*label).to_owned())
}
