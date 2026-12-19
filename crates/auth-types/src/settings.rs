//! `/settings` — настройки, которые меняются без перезапуска сервера.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsDto {
    pub allow_self_registration: bool,
}

/// `PUT /settings`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettingsRequest {
    pub allow_self_registration: bool,
}
