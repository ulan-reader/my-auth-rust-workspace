//! Реактивный признак «вошёл ли пользователь» для интерфейса.
//!
//! Сами токены хранит и обновляет `auth-client` (access — в localStorage,
//! refresh — в httpOnly-cookie). Клиент сообщает о входе/выходе через
//! `on_session_change`, а `api::provide_api` переводит это в сигнал ниже.

use leptos::prelude::*;

#[derive(Clone, Copy)]
pub struct SessionState(RwSignal<bool>);

impl SessionState {
    /// Реактивно: компонент перерисуется при входе/выходе.
    pub fn is_logged_in(&self) -> bool {
        self.0.get()
    }

    /// Вызывает только связка с клиентом в `api::provide_api`.
    pub(crate) fn set_logged_in(&self, logged_in: bool) {
        self.0.set(logged_in);
    }
}

pub fn provide_session() {
    provide_context(SessionState(RwSignal::new(false)));
}

pub fn use_session() -> SessionState {
    use_context::<SessionState>().expect("SessionState не предоставлен — забыли provide_session()?")
}
