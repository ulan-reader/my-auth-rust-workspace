/// Запись журнала — общий тип API из `auth-types`.
pub use auth_types::AuditDto;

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
    (
        "user.password.reset_request",
        "Запрошен сброс пароля по email",
    ),
    ("user.password.reset", "Пароль сброшен по ссылке из письма"),
    (
        "user.email.verify_request",
        "Отправлено письмо подтверждения email",
    ),
    ("user.email.verify", "Email подтверждён"),
    ("auth.session.revoke", "Завершена сессия на устройстве"),
    ("user.2fa.enable", "Включена двухфакторная аутентификация"),
    ("user.2fa.disable", "Выключена двухфакторная аутентификация"),
    ("user.2fa.reset", "Администратор сбросил 2FA"),
    ("user.2fa.backup_codes", "Выпущены новые резервные коды 2FA"),
    ("user.lock", "Вход заблокирован: неверные пароли подряд"),
    ("user.unlock", "Вход разблокирован администратором"),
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
