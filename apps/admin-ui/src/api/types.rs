use serde::Deserialize;

/// Страница списка — одинаковая у всех списков сервера (`PageDto` в auth-api).
#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Номер страницы, с 1.
    pub page: i64,
    /// Сколько всего записей (на всех страницах).
    pub total: i64,
    /// Всегда >= 1, даже для пустого списка.
    pub total_pages: i64,
}
