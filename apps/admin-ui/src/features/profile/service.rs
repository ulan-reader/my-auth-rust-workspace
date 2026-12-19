//! Запросы раздела «Мой профиль» — всё про текущего пользователя (`/auth/me*`).

use auth_types::{
    BackupCodesDto, ChangePasswordRequest, ChangePasswordResponse, DisableTwoFactorRequest,
    SessionDto, TotpSetupDto, TwoFactorCodeRequest, TwoFactorStatusDto, UserDto,
};

use crate::api::{use_api, Api, ApiError, Method};

#[derive(Clone, Copy)]
pub struct ProfileService {
    api: Api,
}

/// Вызывать в начале компонента: `let profile = use_profile();`
pub fn use_profile() -> ProfileService {
    ProfileService { api: use_api() }
}

impl ProfileService {
    pub async fn me(&self) -> Result<UserDto, ApiError> {
        self.api.client().me().await
    }

    /// Без `scope` — глобальные права; с `scope` — плюс назначенные в этой области.
    pub async fn permissions(&self, scope: Option<&str>) -> Result<Vec<String>, ApiError> {
        self.api.client().my_permissions(scope).await
    }

    /// Смена своего пароля (нужен старый). Сервер отзывает остальные сессии,
    /// текущая остаётся. Возвращает, сколько чужих сессий отозвано.
    pub async fn change_password(&self, old: &str, new: &str) -> Result<u64, ApiError> {
        let body = ChangePasswordRequest {
            old_password: old.into(),
            new_password: new.into(),
        };
        let resp: ChangePasswordResponse = self
            .api
            .send(Method::POST, "/auth/me/password", &body)
            .await?;
        Ok(resp.other_sessions_revoked)
    }

    pub async fn two_factor(&self) -> Result<TwoFactorStatusDto, ApiError> {
        self.api.get("/auth/me/2fa").await
    }

    /// Новый секрет и QR-код. 2FA включится после `enable_two_factor` с первым кодом.
    pub async fn setup_two_factor(&self) -> Result<TotpSetupDto, ApiError> {
        self.api.send(Method::POST, "/auth/me/2fa/setup", &()).await
    }

    /// Возвращает резервные коды — показать один раз.
    pub async fn enable_two_factor(&self, code: &str) -> Result<Vec<String>, ApiError> {
        let body = TwoFactorCodeRequest { code: code.into() };
        let resp: BackupCodesDto = self
            .api
            .send(Method::POST, "/auth/me/2fa/enable", &body)
            .await?;
        Ok(resp.codes)
    }

    pub async fn disable_two_factor(&self, password: &str, code: &str) -> Result<(), ApiError> {
        let body = DisableTwoFactorRequest {
            password: password.into(),
            code: code.into(),
        };
        self.api
            .send(Method::POST, "/auth/me/2fa/disable", &body)
            .await
    }

    pub async fn new_backup_codes(&self, code: &str) -> Result<Vec<String>, ApiError> {
        let body = TwoFactorCodeRequest { code: code.into() };
        let resp: BackupCodesDto = self
            .api
            .send(Method::POST, "/auth/me/2fa/backup-codes", &body)
            .await?;
        Ok(resp.codes)
    }

    pub async fn sessions(&self) -> Result<Vec<SessionDto>, ApiError> {
        self.api.client().my_sessions().await
    }

    pub async fn revoke_session(&self, id: i64) -> Result<(), ApiError> {
        self.api.client().revoke_my_session(id).await
    }

    /// Выйти со всех устройств, включая это: сервер отзывает все сессии,
    /// затем локальный выход (клиент сотрёт токен, интерфейс уйдёт на вход).
    pub async fn logout_everywhere(&self) -> Result<(), ApiError> {
        self.api
            .send::<_, ()>(Method::POST, "/auth/logout-all", &())
            .await?;
        self.api.client().logout().await;
        Ok(())
    }
}
