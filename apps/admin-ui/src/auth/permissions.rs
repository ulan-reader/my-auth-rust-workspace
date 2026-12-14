//! Права текущего пользователя — чтобы не показывать кнопки, нажатие которых
//! всё равно закончится «запрещено». Это только удобство: решает всегда сервер,
//! и спрятанная кнопка ничего не защищает сама по себе.

use std::collections::HashSet;

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::use_auth;

/// Коды прав админки (как `admin_permissions` в auth-core).
pub mod perm {
    pub const USERS_VIEW: &str = "users.view";
    pub const USERS_MANAGE: &str = "users.manage";
    pub const ROLES_VIEW: &str = "roles.view";
    pub const ROLES_MANAGE: &str = "roles.manage";
    pub const ROLES_ASSIGN: &str = "roles.assign";
    pub const PERMISSIONS_VIEW: &str = "permissions.view";
    pub const SETTINGS_MANAGE: &str = "settings.manage";
    pub const AUDIT_VIEW: &str = "audit.view";
}

/// `None` — ещё загружаются: пока ничего не показываем, чтобы кнопки не мигали.
#[derive(Clone, Copy)]
pub struct Permissions(RwSignal<Option<HashSet<String>>>);

impl Permissions {
    /// Реактивно: можно прямо в `view!` — `<Show when=move || can.has(perm::USERS_MANAGE)>`.
    pub fn has(&self, code: &str) -> bool {
        self.0
            .with(|p| p.as_ref().is_some_and(|p| p.contains(code)))
    }

    pub fn loaded(&self) -> bool {
        self.0.with(Option::is_some)
    }
}

/// Загружает права и кладёт в контекст. Вызывается в `Layout`, то есть заново
/// при каждом входе.
///
/// Права проверяются глобально. Админ «области» (например, с `roles.assign`
/// только в `space:wiki`) кнопку назначения не увидит — такие назначения пока
/// делаются через API.
pub fn provide_permissions() {
    let auth = use_auth();
    let state = Permissions(RwSignal::new(None));
    spawn_local(async move {
        // при ошибке — пустой набор: кнопки скрыты, а сервер всё равно проверит сам
        let codes = auth.my_permissions().await.unwrap_or_default();
        state.0.set(Some(codes.into_iter().collect()));
    });
    provide_context(state);
}

pub fn use_permissions() -> Permissions {
    use_context::<Permissions>()
        .expect("Permissions не предоставлены — use_permissions() вызван вне Layout?")
}
