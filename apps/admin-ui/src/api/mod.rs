//! Общее ядро HTTP: отправка запросов, токен, обновление сессии при 401.
//! Про конкретные разделы (пользователи, роли…) здесь ничего нет —
//! адреса и типы живут в сервисах разделов (`features/*/service.rs`).

mod client;
mod error;
mod types;

pub use client::{provide_api, query, use_api, Api};
pub use error::ApiError;
/// HTTP-метод для `Api::send`. Реэкспорт, чтобы сервисы не зависели от gloo-net напрямую.
pub use gloo_net::http::Method;
pub use types::Page;
