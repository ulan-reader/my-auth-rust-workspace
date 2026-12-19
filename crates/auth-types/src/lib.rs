//! Типы HTTP API сервиса авторизации — общие для сервера и клиентов.
//!
//! Сервер (`auth-api`) отдаёт и принимает ровно эти структуры, клиенты
//! (`apps/admin-ui`, другие Rust/WASM-проекты) их же разбирают и отправляют.
//! Переименовали поле на сервере — клиент перестанет компилироваться, а не
//! сломается молча в браузере.
//!
//! Здесь только данные: serde + chrono, без axum, базы и логики. Поэтому крейт
//! собирается и для сервера, и для `wasm32-unknown-unknown`.
//!
//! Соглашения об именах:
//! - `*Dto` — то, что сервер **отдаёт**;
//! - `*Request` — тело, которое сервер **принимает**;
//! - `*Query` — параметры строки запроса.

mod audit;
mod auth;
mod page;
mod roles;
mod secret;
mod settings;
mod setup;
mod two_factor;
mod users;

pub use audit::{AuditDto, AuditQuery};
pub use auth::{
    COOKIE_MODE_HEADER, ChangePasswordRequest, ChangePasswordResponse, ForgotPasswordRequest,
    LoginRequest, MyPermissionsQuery, MyPermissionsResponse, RefreshRequest, RegisterRequest,
    ResendVerificationRequest, ResetPasswordRequest, TokenPairDto, VerifyEmailRequest,
};
pub use page::{PageDto, PageQuery};
pub use roles::{
    ADMIN_ROLE_CODE, CreateRoleRequest, PermissionDto, RoleDto, RoleScope, ScopeQuery,
    SetPermissionsRequest, UpdateRoleRequest,
};
pub use secret::Secret;
pub use settings::{EmailVerificationMode, SettingsDto, UpdateSettingsRequest};
pub use setup::{SetupRequest, SetupStatusDto};
pub use two_factor::{
    BackupCodesDto, DisableTwoFactorRequest, LoginChallengeDto, LoginTwoFactorRequest,
    TotpSetupDto, TwoFactorCodeRequest, TwoFactorStatusDto,
};
pub use users::{
    CreateUserRequest, RoleAssignmentDto, SessionDto, SetActiveRequest, SetPasswordRequest,
    UpdateUserRequest, UserDto,
};
