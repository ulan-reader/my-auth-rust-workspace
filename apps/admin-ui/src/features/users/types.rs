use serde::{Deserialize, Serialize};

/// Роль, выданная пользователю. `scope = None` — глобальная.
#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct RoleAssignmentDto {
    pub role_id: i64,
    pub role_code: String,
    pub role_name: String,
    pub scope: Option<String>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct UserDto {
    pub id: i64,
    pub email: String,
    pub first_name: String,
    pub second_name: String,
    pub is_active: bool,
    pub roles: Vec<RoleAssignmentDto>,
}

impl UserDto {
    /// «Имя Фамилия», а если оба пустые — email.
    pub fn display_name(&self) -> String {
        let name = format!("{} {}", self.first_name, self.second_name);
        let name = name.trim();
        if name.is_empty() {
            self.email.clone()
        } else {
            name.to_owned()
        }
    }

    /// Две буквы для аватара: из имени и фамилии, иначе из email.
    pub fn initials(&self) -> String {
        let first = |s: &str| s.chars().next();
        match (first(&self.first_name), first(&self.second_name)) {
            (Some(a), Some(b)) => format!("{a}{b}"),
            (Some(a), None) | (None, Some(a)) => a.to_string(),
            (None, None) => first(&self.email).map(String::from).unwrap_or_default(),
        }
        .to_uppercase()
    }
}

/// `POST /users`
#[derive(Serialize)]
pub struct CreateUser {
    pub email: String,
    pub password: String,
    pub first_name: String,
    pub second_name: String,
}

/// `PUT /users/{id}`
#[derive(Serialize)]
pub struct UpdateUser {
    pub email: String,
    pub first_name: String,
    pub second_name: String,
}

/// `POST /users/{id}/password`
#[derive(Serialize)]
pub struct SetPassword<'a> {
    pub password: &'a str,
}

/// `PATCH /users/{id}/active`
#[derive(Serialize)]
pub struct SetActive {
    pub is_active: bool,
}
