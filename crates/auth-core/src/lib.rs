//! auth-core — домен, порты и use-case'ы. Никакой инфраструктуры:
//! ни sqlx, ни axum, ни argon2, ни jwt.

pub mod domain;
pub mod error;
pub mod ports;
pub mod service;

/// In-memory фейки портов. Свои тесты ядра + HTTP-тесты `auth-api`
/// (через фичу `testing`). В обычной сборке их нет.
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use error::AuthError;

pub type Result<T, E = AuthError> = std::result::Result<T, E>;
