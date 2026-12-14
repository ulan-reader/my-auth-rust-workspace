//! Сессия: access-токен в localStorage + реактивный сигнал для UI.
//!
//! Refresh-токена здесь нет: сервер кладёт его в httpOnly-cookie, которую
//! JavaScript страницы не видит. В localStorage — только access-токен на 15 минут:
//! он общий для вкладок, поэтому они не мешают друг другу обновлять токены.
//! Писать в сессию может только этот модуль — так storage и сигнал не разъедутся.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

const SESSION_KEY: &str = "auth_access";
/// Ключи старых версий. В `auth_session` лежал и refresh-токен — стираем обязательно.
const LEGACY_KEYS: &[&str] = &["auth_token", "auth_session"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub access_token: String,
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// Читает сессию прямо из localStorage, мимо сигнала: так видно,
/// что другая вкладка уже обновила токен или вышла.
pub fn load_session() -> Option<Session> {
    let raw = storage()?.get_item(SESSION_KEY).ok()??;
    serde_json::from_str(&raw).ok()
}

fn save_session(session: &Session) {
    if let (Some(s), Ok(raw)) = (storage(), serde_json::to_string(session)) {
        let _ = s.set_item(SESSION_KEY, &raw);
    }
}

fn clear_session() {
    if let Some(s) = storage() {
        let _ = s.remove_item(SESSION_KEY);
    }
}

/// Реактивное состояние сессии, доступное всему дереву через `use_session()`.
#[derive(Clone, Copy)]
pub struct SessionState(RwSignal<Option<Session>>);

impl SessionState {
    /// Реактивно: компонент перерисуется при входе/выходе.
    pub fn is_logged_in(&self) -> bool {
        self.0.with(Option::is_some)
    }

    /// Без подписки — для кода внутри запросов.
    pub fn get(&self) -> Option<Session> {
        self.0.get_untracked()
    }

    pub fn set(&self, session: Session) {
        save_session(&session);
        self.0.set(Some(session));
    }

    pub fn clear(&self) {
        clear_session();
        self.0.set(None);
    }
}

pub fn provide_session() {
    // удаляем ТОЛЬКО старые ключи; SESSION_KEY здесь трогать нельзя,
    // иначе после каждого F5 придётся входить заново
    if let Some(s) = storage() {
        for key in LEGACY_KEYS {
            let _ = s.remove_item(key);
        }
    }
    provide_context(SessionState(RwSignal::new(load_session())));
}

pub fn use_session() -> SessionState {
    use_context::<SessionState>().expect("SessionState не предоставлен — забыли provide_session()?")
}
