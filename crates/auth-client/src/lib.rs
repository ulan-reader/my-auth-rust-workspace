//! Клиент сервиса авторизации для браузерных (WASM) приложений на Rust.
//!
//! Подключил крейт — и не пишешь вход, выход и обновление токенов сам:
//!
//! ```ignore
//! use auth_client::{AuthClient, Method};
//!
//! let client = AuthClient::browser("https://auth.example.com");
//! client.on_session_change(|logged_in| { /* обновить UI */ });
//!
//! client.login("anna@example.com", "пароль").await?;
//! let me = client.me().await?;                      // auth_types::UserDto
//! let users: auth_types::PageDto<auth_types::UserDto> = client.get("/users").await?;
//! client.logout().await;
//! ```
//!
//! Что делает за тебя:
//! - **refresh-токен в httpOnly-cookie** (режим cookie сервера): JavaScript страницы
//!   его не видит, XSS не утащит;
//! - **access-токен** (15 минут) — в [`TokenStore`], по умолчанию в localStorage,
//!   общий для вкладок;
//! - **401 → обновить токен → повторить запрос**, один раз и незаметно для вызывающего;
//! - **single-flight**: сколько бы запросов ни получили 401 одновременно, обновление
//!   уйдёт одно (сервер считает повтор уже обменянного токена кражей);
//! - **гонка вкладок**: если соседняя вкладка обновила токен на долю секунды раньше,
//!   клиент подхватит её результат, а не выкинет пользователя.
//!
//! Ядро не зависит от UI-фреймворка: о входе/выходе сообщает
//! [`AuthClient::on_session_change`] — туда подключается Leptos-сигнал, Yew-стейт и т.п.
//!
//! Требования к серверу: адрес страницы — в `api.allowed_origins`, и страница с
//! сервером на одном сайте (cookie `SameSite=Strict`), например
//! `admin.example.com` и `auth.example.com`.

mod client;
mod error;
mod store;

/// Типы API (`UserDto`, `RoleDto`, `PageDto`, …) — чтобы не подключать `auth-types` отдельно.
pub use auth_types;
pub use client::{AuthClient, LoginStep, query};
pub use error::ClientError;
/// HTTP-метод для [`AuthClient::send`].
pub use gloo_net::http::Method;
pub use store::{LocalStorageStore, MemoryStore, TokenStore};
