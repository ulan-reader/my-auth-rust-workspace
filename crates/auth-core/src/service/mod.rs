//! Use-case'ы: вся бизнес-логика. Зависят только от портов.

mod access;
mod audit;
mod auth;
mod email_verification;
mod password_reset;
mod roles;
mod settings;
mod setup;
mod two_factor;
mod users;

use std::sync::Arc;

use crate::ports::{
    AccessTokenCodec, AssignmentRepository, AuditRepository, Clock, EmailTokenRepository, Mailer,
    PasswordHasher, PermissionRepository, RefreshTokenProvider, RoleRepository, SessionRepository,
    SettingsRepository, SetupRepository, TotpCrypto, TwoFactorRepository, UnitOfWork,
    UserRepository,
};

pub use access::{AccessService, admin_permissions};
pub use audit::{AuditService, audit_actions};
pub use auth::{
    AuthContext, AuthPolicy, AuthService, LoginOutcome, LoginResult, RegisterInput, RegisterResult,
    TokenPair,
};
pub use email_verification::EmailVerificationService;
pub use password_reset::{EmailLinks, PasswordResetService};
pub use roles::{AssignRole, CreateRole, RoleService, UpdateRole};
pub use settings::SettingsService;
pub use setup::{SetupInput, SetupService};
pub use two_factor::{TotpSetup, TwoFactorService, TwoFactorStatus};
pub use users::{CreateUser, UpdateUser, UserService, UserWithRoles};

/// Все порты разом. Собирается один раз в composition root (auth-server)
/// и раздаётся сервисам через `Service::from_ports(&ports, ..)`.
#[derive(Clone)]
pub struct Ports {
    pub users: Arc<dyn UserRepository>,
    pub roles: Arc<dyn RoleRepository>,
    pub assignments: Arc<dyn AssignmentRepository>,
    pub permissions: Arc<dyn PermissionRepository>,
    pub sessions: Arc<dyn SessionRepository>,
    pub hasher: Arc<dyn PasswordHasher>,
    pub access_tokens: Arc<dyn AccessTokenCodec>,
    pub refresh_tokens: Arc<dyn RefreshTokenProvider>,
    pub clock: Arc<dyn Clock>,
    pub settings: Arc<dyn SettingsRepository>,
    pub setup: Arc<dyn SetupRepository>,
    pub uow: Arc<dyn UnitOfWork>,
    pub audit: Arc<dyn AuditRepository>,
    pub mailer: Arc<dyn Mailer>,
    pub email_tokens: Arc<dyn EmailTokenRepository>,
    pub two_factor: Arc<dyn TwoFactorRepository>,
    pub totp: Arc<dyn TotpCrypto>,
}
