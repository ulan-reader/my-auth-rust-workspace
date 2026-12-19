use super::types::{SettingsDto, UpdateSettingsRequest};
use crate::api::{use_api, Api, ApiError, Method};

#[derive(Clone, Copy)]
pub struct SettingsService {
    api: Api,
}

/// Вызывать в начале компонента: `let settings = use_settings();`
pub fn use_settings() -> SettingsService {
    SettingsService { api: use_api() }
}

impl SettingsService {
    pub async fn get(&self) -> Result<SettingsDto, ApiError> {
        self.api.get("/settings").await
    }

    pub async fn update(&self, settings: &UpdateSettingsRequest) -> Result<SettingsDto, ApiError> {
        self.api.send(Method::PUT, "/settings", settings).await
    }
}
