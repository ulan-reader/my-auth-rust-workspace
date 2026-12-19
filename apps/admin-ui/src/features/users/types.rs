//! Типы раздела «Пользователи» — из общего крейта `auth-types`
//! (те же структуры, что отдаёт и принимает сервер).

pub use auth_types::{
    CreateUserRequest, RoleAssignmentDto, SetActiveRequest, SetPasswordRequest, UpdateUserRequest,
    UserDto,
};
