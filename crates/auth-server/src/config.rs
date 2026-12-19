use std::net::SocketAddr;

use auth_core::{AuthError, service::AuthPolicy};
use auth_crypto::CryptoConfig;
use auth_postgres::PostgresConfig;
use auth_telemetry::TelemetryConfig;
use chrono::TimeDelta;
use secrecy::SecretString;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SetupConfig {
    /// Одноразовый секрет первоначальной настройки (`AUTH__SETUP__TOKEN`).
    /// Не задан — POST /setup выключен.
    pub token: Option<SecretString>,
}

/// Двухфакторная аутентификация (TOTP).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TwoFactorConfig {
    /// Ключ шифрования секретов TOTP в БД: base64 от 32 байт
    /// (`openssl rand -base64 32`, `AUTH__TWO_FACTOR__ENCRYPTION_KEY`).
    /// Не задан — включить 2FA нельзя. Сменить ключ = сломать уже включённые 2FA.
    pub encryption_key: Option<SecretString>,
    /// Название в приложении-аутентификаторе.
    pub issuer: String,
}

impl Default for TwoFactorConfig {
    fn default() -> Self {
        Self {
            encryption_key: None,
            issuer: "Auth".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub bind: SocketAddr,
}

fn default_access_ttl() -> i64 {
    900
}
fn default_refresh_ttl() -> i64 {
    2_592_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuthPolicyConfig {
    pub access_ttl_secs: i64,
    pub refresh_ttl_secs: i64,
    /// Неверных паролей подряд до временной блокировки аккаунта; 0 — не блокировать.
    pub lockout_threshold: u32,
}

impl Default for AuthPolicyConfig {
    fn default() -> Self {
        Self {
            access_ttl_secs: default_access_ttl(),
            refresh_ttl_secs: default_refresh_ttl(),
            lockout_threshold: 5,
        }
    }
}

impl AuthPolicyConfig {
    pub fn build(&self) -> Result<AuthPolicy, AuthError> {
        let access = TimeDelta::try_seconds(self.access_ttl_secs)
            .ok_or_else(|| AuthError::validation("access_ttl_secs вне диапазона"))?;
        let refresh = TimeDelta::try_seconds(self.refresh_ttl_secs)
            .ok_or_else(|| AuthError::validation("refresh_ttl_secs вне диапазона"))?;
        Ok(AuthPolicy::new(access, refresh)?.with_lockout_threshold(self.lockout_threshold))
    }
}

fn default_session_cleanup_interval_secs() -> u64 {
    60 * 60 // каждый час
}

fn default_session_retention_secs() -> u64 {
    60 * 60 * 24 * 90 // хранить 90 дней
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MaintenanceConfig {
    pub session_cleanup_interval_secs: u64,
    pub session_retention_secs: u64,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            session_cleanup_interval_secs: default_session_cleanup_interval_secs(),
            session_retention_secs: default_session_retention_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub api: auth_api::ApiConfig,
    pub postgres: PostgresConfig,
    #[serde(default)]
    pub auth: AuthPolicyConfig,
    pub crypto: CryptoConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub maintenance: MaintenanceConfig,
    #[serde(default)]
    pub setup: SetupConfig,
    /// Почта для сброса пароля/подтверждения email. Нет секции — выключено.
    #[serde(default)]
    pub mail: Option<auth_mail::MailConfig>,
    #[serde(default)]
    pub two_factor: TwoFactorConfig,
}
