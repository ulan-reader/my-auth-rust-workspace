//! Связь с сервером авторизации — через библиотеку `auth-client`.
//!
//! Всё сложное (токены, refresh по 401, cookie, гонка вкладок) живёт в ней.
//! Здесь только обёртка `Api`, удобная для Leptos: она `Copy`, поэтому сервисы
//! разделов и замыкания носят её без клонирования.
//!
//! Адрес сервера задаётся при сборке:
//! `$env:AUTH_API_BASE="https://auth.example.com"; trunk build --release`.
//! Без переменной — `http://localhost:8080`.

use auth_client::AuthClient;
use leptos::prelude::*;
use serde::{de::DeserializeOwned, Serialize};

use crate::auth;

pub use auth_client::{query, ClientError as ApiError, LocalStorageStore, Method};
/// Страница списка — общий тип API (`PageDto` из auth-types).
pub use auth_types::PageDto as Page;

/// Адрес сервера, вшитый при сборке (`AUTH_API_BASE`).
pub fn api_base() -> &'static str {
    option_env!("AUTH_API_BASE").unwrap_or("http://localhost:8080")
}

/// Ключи старых версий админки в localStorage. В `auth_session` лежал и
/// refresh-токен — стираем обязательно; в `auth_access` — прошлый формат.
const LEGACY_KEYS: &[&str] = &["auth_token", "auth_session", "auth_access"];

/// Клиент API. `Copy`: внутри `StoredValue` — ссылка на `AuthClient` в арене Leptos.
#[derive(Clone, Copy)]
pub struct Api(StoredValue<AuthClient>);

/// Создаёт клиент, связывает его с сигналом сессии и кладёт в контекст.
/// Вызывать после `auth::provide_session()`.
pub fn provide_api() {
    remove_legacy_keys();

    let session = auth::use_session();
    let client = AuthClient::new(api_base(), LocalStorageStore::default());
    session.set_logged_in(client.is_logged_in());
    // вход/выход (в том числе выход из-за неудачного refresh) -> сигнал -> UI
    client.on_session_change(move |logged_in| session.set_logged_in(logged_in));

    provide_context(Api(StoredValue::new(client)));
}

pub fn use_api() -> Api {
    use_context::<Api>().expect("Api не предоставлен — забыли provide_api()?")
}

impl Api {
    /// Сам клиент — для входа, выхода, `me` (см. `auth::service`).
    pub fn client(&self) -> AuthClient {
        self.0.get_value()
    }

    /// GET с токеном.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.client().get(path).await
    }

    /// POST/PUT/PATCH с JSON-телом и токеном.
    pub async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        self.client().send(method, path, body).await
    }

    /// DELETE с токеном, без тела.
    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.client().delete(path).await
    }
}

fn remove_legacy_keys() {
    if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        for key in LEGACY_KEYS {
            let _ = s.remove_item(key);
        }
    }
}
