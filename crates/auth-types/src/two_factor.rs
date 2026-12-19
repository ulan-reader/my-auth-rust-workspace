//! Двухфакторная аутентификация (TOTP): второй шаг входа и управление в профиле.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Secret;

/// Ответ `POST /auth/login` (статус `202`), когда пароль верный, но включена 2FA:
/// дальше `POST /auth/login/2fa` с `challenge` и кодом.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginChallengeDto {
    pub two_factor_required: bool,
    pub challenge: String,
    pub expires_at: DateTime<Utc>,
}

/// `POST /auth/login/2fa` — код из приложения (6 цифр) или резервный код.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginTwoFactorRequest {
    pub challenge: Secret,
    pub code: Secret,
}

/// `GET /auth/me/2fa`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorStatusDto {
    /// На сервере задан ключ шифрования — 2FA можно включить.
    pub available: bool,
    pub enabled: bool,
    pub backup_codes_left: u32,
}

/// `POST /auth/me/2fa/setup` — показать QR-код (или секрет для ручного ввода).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSetupDto {
    pub secret: String,
    pub otpauth_url: String,
    /// QR-код ссылки `otpauth_url` — готовый SVG.
    pub qr_svg: String,
}

/// `POST /auth/me/2fa/enable`, `POST /auth/me/2fa/backup-codes`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorCodeRequest {
    pub code: Secret,
}

/// `POST /auth/me/2fa/disable`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisableTwoFactorRequest {
    pub password: Secret,
    pub code: Secret,
}

/// Резервные коды — показываются один раз.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCodesDto {
    pub codes: Vec<String>,
}
