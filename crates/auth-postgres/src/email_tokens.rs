use async_trait::async_trait;
use auth_core::{
    Result,
    domain::{TokenHash, UserId},
    ports::{EmailTokenPurpose, EmailTokenRepository, NewEmailToken, Tx},
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tracing::instrument;

use crate::{error::map_db_error, tx::PgTx};

/// Одноразовые токены: ссылки из писем и шаг входа с кодом 2FA. Изменения — внутри
/// транзакции use-case'а, проверка без погашения (`find_valid`) — через пул.
pub struct PgEmailTokenRepository {
    pool: PgPool,
}

impl PgEmailTokenRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl EmailTokenRepository for PgEmailTokenRepository {
    #[instrument(skip_all, err)]
    async fn create(&self, tx: &mut dyn Tx, new: &NewEmailToken) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query(
            r#"
            insert into email_tokens (user_id, purpose, token_hash, created_at, expires_at)
            values ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(new.user_id.0)
        .bind(new.purpose.as_str())
        .bind(new.token_hash.as_str())
        .bind(new.created_at)
        .bind(new.expires_at)
        .execute(conn)
        .await
        .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx), err)]
    async fn invalidate_for_user(
        &self,
        tx: &mut dyn Tx,
        user: UserId,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query(
            "update email_tokens set used_at = $1 where user_id = $2 and purpose = $3 and used_at is null",
        )
        .bind(now)
        .bind(user.0)
        .bind(purpose.as_str())
        .execute(conn)
        .await
        .map_err(map_db_error)?;
        Ok(())
    }

    /// Один `UPDATE ... RETURNING`: параллельные клики по одной ссылке не
    /// пройдут оба — второй уже увидит `used_at`.
    #[instrument(skip(self, hash), err)]
    async fn find_valid(
        &self,
        hash: &TokenHash,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>> {
        let user: Option<i64> = sqlx::query_scalar(
            r#"
            select user_id from email_tokens
            where token_hash = $1 and purpose = $2 and used_at is null and expires_at > $3
            "#,
        )
        .bind(hash.as_str())
        .bind(purpose.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_error)?;
        Ok(user.map(UserId))
    }

    #[instrument(skip(self, tx, hash), err)]
    async fn consume(
        &self,
        tx: &mut dyn Tx,
        hash: &TokenHash,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>> {
        let conn = PgTx::from_dyn(tx)?.conn();
        let user: Option<i64> = sqlx::query_scalar(
            r#"
            update email_tokens set used_at = $1
            where token_hash = $2 and purpose = $3 and used_at is null and expires_at > $1
            returning user_id
            "#,
        )
        .bind(now)
        .bind(hash.as_str())
        .bind(purpose.as_str())
        .fetch_optional(conn)
        .await
        .map_err(map_db_error)?;
        Ok(user.map(UserId))
    }
}
