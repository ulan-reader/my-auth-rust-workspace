//! Доменные типы auth-core -> типы API из `auth-types`.
//!
//! Сами структуры API живут в `auth-types`, чтобы их делили сервер и клиенты.
//! Писать `impl From<доменный тип> for ApiDto` здесь нельзя — оба типа чужие для
//! этого крейта (orphan rule), поэтому преобразования — через свой трейт `ToDto`.

use auth_core::{
    domain::{Permission, Role, RoleAssignment, RoleScope, RuntimeSettings, Session, SessionId},
    ports::{AuditRecord, Page},
    service::{TokenPair, UserWithRoles},
};
use auth_types::{
    AuditDto, PageDto, PermissionDto, RoleAssignmentDto, RoleDto, SessionDto, SettingsDto,
    TokenPairDto, UserDto,
};
use secrecy::ExposeSecret;

/// Доменный тип -> то, что уходит клиенту.
pub trait ToDto {
    type Dto;
    fn to_dto(self) -> Self::Dto;
}

impl ToDto for RoleAssignment {
    type Dto = RoleAssignmentDto;
    fn to_dto(self) -> RoleAssignmentDto {
        RoleAssignmentDto {
            role_id: self.role.id.0,
            role_code: self.role.code.as_str().to_owned(),
            role_name: self.role.name,
            scope: self.scope.map(|s| s.as_str().to_owned()),
        }
    }
}

impl ToDto for UserWithRoles {
    type Dto = UserDto;
    fn to_dto(self) -> UserDto {
        UserDto {
            id: self.user.id.0,
            email: self.user.email.as_str().to_owned(),
            first_name: self.user.first_name,
            second_name: self.user.second_name,
            is_active: self.user.is_active,
            email_verified: self.user.email_verified,
            locked_until: self.user.locked_until,
            two_factor_enabled: self.user.two_factor_enabled,
            roles: self.roles.into_iter().map(ToDto::to_dto).collect(),
        }
    }
}

/// Доменный тип роли <-> тип API (одинаковые варианты, разные крейты).
pub fn role_scope_to_api(s: RoleScope) -> auth_types::RoleScope {
    match s {
        RoleScope::Global => auth_types::RoleScope::Global,
        RoleScope::Scoped => auth_types::RoleScope::Scoped,
    }
}

pub fn role_scope_from_api(s: auth_types::RoleScope) -> RoleScope {
    match s {
        auth_types::RoleScope::Global => RoleScope::Global,
        auth_types::RoleScope::Scoped => RoleScope::Scoped,
    }
}

impl ToDto for Role {
    type Dto = RoleDto;
    fn to_dto(self) -> RoleDto {
        RoleDto {
            id: self.id.0,
            code: self.code.as_str().to_owned(),
            name: self.name,
            scope: role_scope_to_api(self.scope),
        }
    }
}

impl ToDto for Permission {
    type Dto = PermissionDto;
    fn to_dto(self) -> PermissionDto {
        PermissionDto {
            id: self.id.0,
            code: self.code.as_str().to_owned(),
            description: self.description,
        }
    }
}

/// `current` — сессия, из которой пришёл запрос (отмечается «это устройство»).
pub fn session_dto(s: Session, current: Option<SessionId>) -> SessionDto {
    SessionDto {
        id: s.id.0,
        started_at: s.started_at,
        last_active_at: s.created_at,
        expires_at: s.expires_at,
        user_agent: s.user_agent,
        ip: s.ip,
        current: current == Some(s.id),
    }
}

impl ToDto for RuntimeSettings {
    type Dto = SettingsDto;
    fn to_dto(self) -> SettingsDto {
        SettingsDto {
            allow_self_registration: self.allow_self_registration,
            email_verification: self.email_verification.to_dto(),
        }
    }
}

impl ToDto for AuditRecord {
    type Dto = AuditDto;
    fn to_dto(self) -> AuditDto {
        AuditDto {
            id: self.id,
            at: self.at,
            actor_id: self.actor.map(|a| a.0),
            action: self.action,
            target_type: self.target_type,
            target_id: self.target_id,
            scope: self.scope.map(|s| s.as_str().to_owned()),
            details: self.details,
        }
    }
}

impl<T: ToDto> ToDto for Page<T> {
    type Dto = PageDto<T::Dto>;
    fn to_dto(self) -> PageDto<T::Dto> {
        let total_pages = self.total_pages();
        PageDto {
            items: self.items.into_iter().map(ToDto::to_dto).collect(),
            page: self.page,
            per_page: self.per_page,
            total: self.total,
            total_pages,
        }
    }
}

impl<T: ToDto> ToDto for Vec<T> {
    type Dto = Vec<T::Dto>;
    fn to_dto(self) -> Vec<T::Dto> {
        self.into_iter().map(ToDto::to_dto).collect()
    }
}

/// `expose_secret()` здесь единственный оправданный вызов во всём auth-api:
/// токен уходит клиенту ровно один раз, в теле HTTP-ответа.
impl ToDto for TokenPair {
    type Dto = TokenPairDto;
    fn to_dto(self) -> TokenPairDto {
        TokenPairDto {
            access_token: self.access_token.expose_secret().to_owned(),
            access_expires_at: self.access_expires_at,
            refresh_token: Some(self.refresh_token.expose_secret().to_owned()),
            refresh_expires_at: self.refresh_expires_at,
        }
    }
}

impl ToDto for auth_core::domain::EmailVerificationMode {
    type Dto = auth_types::EmailVerificationMode;
    fn to_dto(self) -> auth_types::EmailVerificationMode {
        use auth_core::domain::EmailVerificationMode as D;
        match self {
            D::Off => auth_types::EmailVerificationMode::Off,
            D::Block => auth_types::EmailVerificationMode::Block,
            D::Restrict => auth_types::EmailVerificationMode::Restrict,
        }
    }
}

pub fn email_verification_from_dto(
    m: auth_types::EmailVerificationMode,
) -> auth_core::domain::EmailVerificationMode {
    use auth_core::domain::EmailVerificationMode as D;
    match m {
        auth_types::EmailVerificationMode::Off => D::Off,
        auth_types::EmailVerificationMode::Block => D::Block,
        auth_types::EmailVerificationMode::Restrict => D::Restrict,
    }
}
