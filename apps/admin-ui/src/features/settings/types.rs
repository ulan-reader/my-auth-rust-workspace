use serde::{Deserialize, Serialize};

/// Настройки, которые меняются в рантайме (`GET/PUT /settings`).
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq)]
pub struct SettingsDto {
    pub allow_self_registration: bool,
}
