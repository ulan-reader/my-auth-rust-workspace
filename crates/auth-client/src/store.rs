//! Где лежит access-токен. Refresh-токен клиент не хранит вовсе — он в
//! httpOnly-cookie у браузера.

use std::sync::Mutex;

/// Хранилище access-токена (короткоживущего, 15 минут).
///
/// `Send + Sync` — чтобы клиент можно было положить в контекст фреймворков,
/// которые этого требуют (Leptos). В браузере всё и так однопоточное.
pub trait TokenStore: Send + Sync {
    fn load(&self) -> Option<String>;
    fn save(&self, access_token: &str);
    fn clear(&self);
}

/// localStorage браузера: токен общий для вкладок и переживает перезагрузку.
/// Вкладки видят обновления друг друга — на этом держится обработка их гонки.
#[derive(Debug, Clone)]
pub struct LocalStorageStore {
    key: String,
}

impl LocalStorageStore {
    pub const DEFAULT_KEY: &'static str = "auth_access_token";

    /// Свой ключ — если на одном домене несколько приложений с разными серверами.
    pub fn with_key(key: impl Into<String>) -> Self {
        Self { key: key.into() }
    }

    fn storage() -> Option<web_sys::Storage> {
        web_sys::window()?.local_storage().ok()?
    }
}

impl Default for LocalStorageStore {
    fn default() -> Self {
        Self::with_key(Self::DEFAULT_KEY)
    }
}

impl TokenStore for LocalStorageStore {
    fn load(&self) -> Option<String> {
        Self::storage()?
            .get_item(&self.key)
            .ok()?
            .filter(|t| !t.is_empty())
    }

    fn save(&self, access_token: &str) {
        if let Some(s) = Self::storage() {
            let _ = s.set_item(&self.key, access_token);
        }
    }

    fn clear(&self) {
        if let Some(s) = Self::storage() {
            let _ = s.remove_item(&self.key);
        }
    }
}

/// В памяти: токен живёт до перезагрузки страницы. Безопаснее localStorage
/// (XSS не прочитает его из хранилища), но вкладки не делят токен — каждая
/// обновляет свой, и после F5 нужен один refresh по cookie.
#[derive(Debug, Default)]
pub struct MemoryStore {
    token: Mutex<Option<String>>,
}

impl TokenStore for MemoryStore {
    fn load(&self) -> Option<String> {
        self.token.lock().ok()?.clone()
    }

    fn save(&self, access_token: &str) {
        if let Ok(mut t) = self.token.lock() {
            *t = Some(access_token.to_owned());
        }
    }

    fn clear(&self) {
        if let Ok(mut t) = self.token.lock() {
            *t = None;
        }
    }
}
