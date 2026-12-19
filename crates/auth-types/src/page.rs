use serde::{Deserialize, Serialize};

/// Страница списка — одинаковая у всех списков (`/users`, `/roles`, `/audit`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PageDto<T> {
    pub items: Vec<T>,
    /// Номер страницы, с 1.
    pub page: i64,
    pub per_page: i64,
    /// Сколько всего записей на всех страницах.
    pub total: i64,
    /// Всегда `>= 1`, даже для пустого списка.
    pub total_pages: i64,
}

/// `?page=&per_page=&search=` у списков. Все поля необязательны:
/// по умолчанию первая страница, 20 записей, без поиска (не больше 100 за раз).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageQuery {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub search: Option<String>,
}
