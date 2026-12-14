//! Вход, выход, сессия и права текущего пользователя.
//!
//! - `session` — access-токен в localStorage + реактивный сигнал «вошёл ли»;
//!   refresh-токен — в httpOnly-cookie, его видит только браузер;
//! - `service` — запросы: login, logout, me, my_permissions;
//! - `permissions` — права текущего пользователя, чтобы прятать недоступные кнопки;
//! - `page` — страница входа.

pub mod page;
pub mod permissions;
mod service;
mod session;
pub mod types;

pub use permissions::{perm, provide_permissions, use_permissions};
pub use service::use_auth;
pub use session::{load_session, provide_session, use_session, Session, SessionState};
