//! `/settings` — настройки, которые меняются без перезапуска сервера.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsDto {
    pub allow_self_registration: bool,
    pub email_verification: EmailVerificationMode,
}

/// Что делать с пользователем, который сам зарегистрировался и ещё не подтвердил email.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailVerificationMode {
    /// Не требовать.
    #[default]
    Off,
    /// Не пускать, пока не подтвердит.
    Block,
    /// Пускать, но роли не действуют, пока не подтвердит.
    Restrict,
}

/// `PUT /settings` — меняются только переданные поля.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettingsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_self_registration: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verification: Option<EmailVerificationMode>,
}
