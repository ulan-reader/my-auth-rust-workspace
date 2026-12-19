//! `/setup` — одноразовое создание первого администратора.

use serde::{Deserialize, Serialize};

use crate::Secret;

/// `GET /setup` — показывать ли экран первоначальной настройки.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStatusDto {
    pub required: bool,
}

/// `POST /setup` — первый админ. Работает один раз и только с `AUTH__SETUP__TOKEN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupRequest {
    pub setup_token: Secret,
    pub email: String,
    pub password: Secret,
    pub first_name: String,
    pub second_name: String,
}
