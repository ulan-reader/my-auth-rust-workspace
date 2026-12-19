use std::fmt;

/// Ошибка запроса к серверу авторизации.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Сессии нет или она умерла (выход, отзыв, неудачный refresh) — пора на вход.
    Unauthorized,
    /// Сервер ответил ошибкой. `message` — поле `error` из тела ответа.
    /// По `status` удобно отличать 404 «не найдено», 409 «уже существует» и т.п.
    Http { status: u16, message: String },
    /// Сеть, CORS, невалидный JSON.
    Network(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("Сессия истекла, войдите снова"),
            Self::Http { message, .. } => f.write_str(message),
            Self::Network(e) => write!(f, "Нет связи с сервером: {e}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<gloo_net::Error> for ClientError {
    fn from(e: gloo_net::Error) -> Self {
        Self::Network(e.to_string())
    }
}
