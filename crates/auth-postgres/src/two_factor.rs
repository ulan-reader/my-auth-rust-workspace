use async_trait::async_trait;
use auth_core::{
    Result,
    domain::{TokenHash, UserId},
    ports::{TotpRecord, TwoFactorRepository, Tx},
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tracing::instrument;

use crate::{error::map_db_error, tx::PgTx};

pub struct PgTwoFactorRepository {
    pool: PgPool,
}

impl PgTwoFactorRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TwoFactorRepository for PgTwoFactorRepository {
    #[instrument(skip(self), err)]
    async fn find(&self, user: UserId) -> Result<Option<TotpRecord>> {
        let row: Option<(String, bool)> = sqlx::query_as(
            "select secret_encrypted, confirmed_at is not null from user_totp where user_id = $1",
        )
        .bind(user.0)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_error)?;
        Ok(row.map(|(secret_encrypted, confirmed)| TotpRecord {
            user_id: user,
            secret_encrypted,
            confirmed,
        }))
    }

    /// Подтверждённую запись не трогаем (`where confirmed_at is null`) — сервис
    /// проверяет это заранее, а условие страхует от гонки.
    #[instrument(skip(self, tx, secret_encrypted), err)]
    async fn save_pending(
        &self,
        tx: &mut dyn Tx,
        user: UserId,
        secret_encrypted: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query(
            r#"
            insert into user_totp (user_id, secret_encrypted, created_at)
            values ($1, $2, $3)
            on conflict (user_id) do update
                set secret_encrypted = excluded.secret_encrypted,
                    created_at = excluded.created_at,
                    last_step = null
                where user_totp.confirmed_at is null
            "#,
        )
        .bind(user.0)
        .bind(secret_encrypted)
        .bind(now)
        .execute(conn)
        .await
        .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx), err)]
    async fn confirm(
        &self,
        tx: &mut dyn Tx,
        user: UserId,
        step: i64,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query("update user_totp set confirmed_at = $1, last_step = $2 where user_id = $3")
            .bind(now)
            .bind(step)
            .bind(user.0)
            .execute(conn)
            .await
            .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx), err)]
    async fn advance_step(&self, tx: &mut dyn Tx, user: UserId, step: i64) -> Result<bool> {
        let conn = PgTx::from_dyn(tx)?.conn();
        let res = sqlx::query(
            r#"
            update user_totp set last_step = $1
            where user_id = $2 and (last_step is null or last_step < $1)
            "#,
        )
        .bind(step)
        .bind(user.0)
        .execute(conn)
        .await
        .map_err(map_db_error)?;
        Ok(res.rows_affected() == 1)
    }

    #[instrument(skip(self, tx), err)]
    async fn delete(&self, tx: &mut dyn Tx, user: UserId) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query("delete from user_backup_codes where user_id = $1")
            .bind(user.0)
            .execute(&mut *conn)
            .await
            .map_err(map_db_error)?;
        sqlx::query("delete from user_totp where user_id = $1")
            .bind(user.0)
            .execute(&mut *conn)
            .await
            .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx, hashes), err)]
    async fn replace_backup_codes(
        &self,
        tx: &mut dyn Tx,
        user: UserId,
        hashes: &[TokenHash],
    ) -> Result<()> {
        let conn = PgTx::from_dyn(tx)?.conn();
        sqlx::query("delete from user_backup_codes where user_id = $1")
            .bind(user.0)
            .execute(&mut *conn)
            .await
            .map_err(map_db_error)?;
        let hashes: Vec<&str> = hashes.iter().map(TokenHash::as_str).collect();
        sqlx::query(
            "insert into user_backup_codes (user_id, code_hash) select $1, unnest($2::text[])",
        )
        .bind(user.0)
        .bind(&hashes)
        .execute(&mut *conn)
        .await
        .map_err(map_db_error)?;
        Ok(())
    }

    #[instrument(skip(self, tx, hash), err)]
    async fn use_backup_code(
        &self,
        tx: &mut dyn Tx,
        user: UserId,
        hash: &TokenHash,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let conn = PgTx::from_dyn(tx)?.conn();
        // один код за раз: если вдруг хеши совпали, гасим только одну строку
        let res = sqlx::query(
            r#"
            update user_backup_codes set used_at = $1
            where id = (
                select id from user_backup_codes
                where user_id = $2 and code_hash = $3 and used_at is null
                limit 1
                for update
            )
            "#,
        )
        .bind(now)
        .bind(user.0)
        .bind(hash.as_str())
        .execute(conn)
        .await
        .map_err(map_db_error)?;
        Ok(res.rows_affected() == 1)
    }

    #[instrument(skip(self), err)]
    async fn backup_codes_left(&self, user: UserId) -> Result<u32> {
        let n: i64 = sqlx::query_scalar(
            "select count(*) from user_backup_codes where user_id = $1 and used_at is null",
        )
        .bind(user.0)
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_error)?;
        Ok(u32::try_from(n).unwrap_or(0))
    }
}
