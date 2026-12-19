//! Вход, выход, сессия и права текущего пользователя.
//!
//! Токены и запросы — в библиотеке `auth-client`; здесь Leptos-обвязка:
//! - `session` — реактивный сигнал «вошёл ли»;
//! - `service` — login, logout, me, my_permissions (через клиент);
//! - `permissions` — права текущего пользователя, чтобы прятать недоступные кнопки;
//! - `page` — страница входа; `reset` — «Забыли пароль?» и «Новый пароль».

pub mod page;
pub mod permissions;
pub mod reset;
mod service;
mod session;
pub mod verify;

pub use permissions::{perm, provide_permissions, use_permissions};
pub use service::use_auth;
pub use session::{provide_session, use_session, SessionState};
