#[derive(Debug, Clone)]
pub enum ApiError {
    /// Сессии нет или она умерла — UI должен уйти на /login.
    Unauthorized,
    /// Сервер ответил ошибкой; `message` — поле `error` из тела.
    /// `status` пригодится страницам: 409 «уже существует», 404 и т.п.
    Http { status: u16, message: String },
    /// Сеть, CORS, невалидный JSON.
    Network(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("Сессия истекла, войдите снова"),
            Self::Http { message, .. } => f.write_str(message),
            Self::Network(e) => write!(f, "Нет связи с сервером: {e}"),
        }
    }
}

impl From<gloo_net::Error> for ApiError {
    fn from(e: gloo_net::Error) -> Self {
        Self::Network(e.to_string())
    }
}
