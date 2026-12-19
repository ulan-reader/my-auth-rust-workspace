use async_trait::async_trait;
use auth_core::{
    AuthError, Result,
    domain::{EmailVerificationMode, RuntimeSettings},
    ports::{SettingsRepository, Tx},
};
use sqlx::PgPool;
use tracing::instrument;

use crate::{error::map_db_error, tx::PgTx};

pub struct PgSettingsRepository {
    pool: PgPool,
}

impl PgSettingsRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SettingsRepository for PgSettingsRepository {
    #[instrument(skip(self), err)]
    async fn get(&self) -> Result<RuntimeSettings> {
        let (allow, mode): (bool, String) = sqlx::query_as(
            "select allow_self_registration, email_verification from app_settings where id = 1",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_error)?;
        let email_verification = EmailVerificationMode::parse(&mode).ok_or_else(|| {
            AuthError::internal(std::io::Error::other(format!(
                "app_settings.email_verification: неизвестный режим {mode}"
            )))
        })?;
        Ok(RuntimeSettings {
            allow_self_registration: allow,
            email_verification,
        })
    }

    #[instrument(skip(self, tx), err)]
    async fn set_allow_self_registration(&self, tx: &mut dyn Tx, allowed: bool) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query("update app_settings set allow_self_registration = $1 where id = 1")
            .bind(allowed)
            .execute(conn)
            .await
            .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx), err)]
    async fn set_email_verification(
        &self,
        tx: &mut dyn Tx,
        mode: EmailVerificationMode,
    ) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query("update app_settings set email_verification = $1 where id = 1")
            .bind(mode.as_str())
            .execute(conn)
            .await
            .map_err(map_db_error)?;
        Ok(())
    }
}
