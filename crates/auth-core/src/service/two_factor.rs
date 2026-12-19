//! Двухфакторная аутентификация: коды TOTP из приложения (Google Authenticator,
//! Aegis, 1Password...) и одноразовые резервные коды.
//!
//! Подключение: `setup` выдаёт секрет (QR-код), `enable` — первый верный код
//! включает 2FA и выдаёт 10 резервных кодов (показываются один раз, хранятся хешами).
//!
//! Вход: `AuthService::login_from` после верного пароля отдаёт `SecondFactor`,
//! `start_challenge` выдаёт короткоживущий токен шага, `verify_challenge` с кодом
//! выдаёт сессию. Неверные коды считаются вместе с неверными паролями — та же
//! временная блокировка аккаунта.
//!
//! Код каждого шага TOTP принимается один раз (`advance_step`): перехваченный код
//! повторно не сработает.

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use secrecy::{ExposeSecret, SecretString};
use tracing::{Level, instrument, warn};

use super::{
    AccessService, AuthContext, AuthService, LoginResult, Ports, admin_permissions as perm,
    audit::{audit_actions, audit_targets},
};
use crate::{
    AuthError, Result,
    domain::{TokenHash, User, UserId},
    ports::{
        AuditEvent, AuditRepository, ClientInfo, Clock, EmailTokenPurpose, EmailTokenRepository,
        NewEmailToken, PasswordHasher, RefreshTokenProvider, TotpCrypto, TotpRecord,
        TwoFactorRepository, Tx, UnitOfWork, UserRepository,
    },
};

/// Сколько живёт шаг «введите код» после верного пароля.
const CHALLENGE_TTL_MINUTES: i64 = 5;
const BACKUP_CODES: usize = 10;

/// Что показать пользователю при подключении: секрет (для ручного ввода) и
/// ссылку `otpauth://` (её кодируют в QR).
#[derive(Debug)]
pub struct TotpSetup {
    pub secret: SecretString,
    pub otpauth_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoFactorStatus {
    /// На сервере настроен ключ шифрования — 2FA можно включить.
    pub available: bool,
    pub enabled: bool,
    pub backup_codes_left: u32,
}

#[derive(Clone)]
pub struct TwoFactorService {
    users: Arc<dyn UserRepository>,
    repo: Arc<dyn TwoFactorRepository>,
    totp: Arc<dyn TotpCrypto>,
    email_tokens: Arc<dyn EmailTokenRepository>,
    /// Случайные токены и их SHA-256 (шаг входа, хеши резервных кодов).
    tokens: Arc<dyn RefreshTokenProvider>,
    hasher: Arc<dyn PasswordHasher>,
    uow: Arc<dyn UnitOfWork>,
    audit: Arc<dyn AuditRepository>,
    clock: Arc<dyn Clock>,
    access: AccessService,
    auth: AuthService,
    /// Название в приложении-аутентификаторе, например «Auth».
    issuer: String,
}

impl TwoFactorService {
    pub fn from_ports(ports: &Ports, auth: AuthService, issuer: impl Into<String>) -> Self {
        Self {
            users: ports.users.clone(),
            repo: ports.two_factor.clone(),
            totp: ports.totp.clone(),
            email_tokens: ports.email_tokens.clone(),
            tokens: ports.refresh_tokens.clone(),
            hasher: ports.hasher.clone(),
            uow: ports.uow.clone(),
            audit: ports.audit.clone(),
            clock: ports.clock.clone(),
            access: AccessService::from_ports(ports),
            auth,
            issuer: issuer.into(),
        }
    }

    /// Название в приложении-аутентификаторе (по умолчанию то, что передали в `from_ports`).
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }

    // ---------- вход ----------

    /// Пароль верный — выдаём токен шага «введите код» (прежние гаснут).
    pub async fn start_challenge(&self, user: &User) -> Result<(SecretString, DateTime<Utc>)> {
        let now = self.clock.now();
        let issued = self.tokens.issue()?;
        let expires_at = now + minutes(CHALLENGE_TTL_MINUTES);

        let mut tx = self.uow.begin().await?;
        self.email_tokens
            .invalidate_for_user(&mut *tx, user.id, EmailTokenPurpose::LoginChallenge, now)
            .await?;
        self.email_tokens
            .create(
                &mut *tx,
                &NewEmailToken {
                    user_id: user.id,
                    purpose: EmailTokenPurpose::LoginChallenge,
                    token_hash: issued.hash,
                    created_at: now,
                    expires_at,
                },
            )
            .await?;
        tx.commit().await?;
        Ok((issued.token, expires_at))
    }

    /// Второй шаг входа: код из приложения или резервный код.
    #[instrument(skip_all, fields(user_id = tracing::field::Empty), err(level = Level::WARN))]
    pub async fn verify_challenge(
        &self,
        challenge: &SecretString,
        code: &str,
        client: &ClientInfo,
    ) -> Result<LoginResult> {
        let now = self.clock.now();
        let challenge_hash = self.tokens.hash(challenge);
        let expired = || AuthError::validation("вход устарел — введите пароль ещё раз");
        let user_id = self
            .email_tokens
            .find_valid(&challenge_hash, EmailTokenPurpose::LoginChallenge, now)
            .await?
            .ok_or_else(expired)?;
        tracing::Span::current().record("user_id", user_id.0);

        let user = self.users.find_by_id(user_id).await?.ok_or_else(expired)?;
        if !user.is_active {
            return Err(AuthError::AccountDisabled);
        }
        if user.is_locked(now) {
            return Err(AuthError::validation(
                "слишком много неверных кодов — подождите несколько минут и войдите снова",
            ));
        }
        let record = self.confirmed(user_id).await?.ok_or_else(expired)?;

        let mut tx = self.uow.begin().await?;
        if !self.check_code(&mut *tx, &record, code, now).await? {
            drop(tx); // откат: резервный код не гасим
            self.auth.on_failed_login(&user, now).await?;
            return Err(AuthError::validation("неверный код"));
        }
        // двойная отправка формы: второй запрос токен шага уже не найдёт
        self.email_tokens
            .consume(
                &mut *tx,
                &challenge_hash,
                EmailTokenPurpose::LoginChallenge,
                now,
            )
            .await?
            .ok_or_else(expired)?;
        tx.commit().await?;

        self.auth.complete_login(user, client).await
    }

    // ---------- свой профиль ----------

    pub async fn status(&self, ctx: &AuthContext) -> Result<TwoFactorStatus> {
        let enabled = self.confirmed(ctx.user.id).await?.is_some();
        let backup_codes_left = if enabled {
            self.repo.backup_codes_left(ctx.user.id).await?
        } else {
            0
        };
        Ok(TwoFactorStatus {
            available: self.totp.is_available(),
            enabled,
            backup_codes_left,
        })
    }

    /// Начать подключение: новый секрет (пока не подтверждён кодом — не действует).
    #[instrument(skip_all, fields(user_id = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn setup(&self, ctx: &AuthContext) -> Result<TotpSetup> {
        if !self.totp.is_available() {
            return Err(AuthError::validation(
                "двухфакторная аутентификация не настроена на сервере (секция [two_factor])",
            ));
        }
        if self.confirmed(ctx.user.id).await?.is_some() {
            return Err(AuthError::validation(
                "2FA уже включена — чтобы сменить телефон, выключите её и подключите заново",
            ));
        }
        let secret = self.totp.generate_secret()?;
        let encrypted = self.totp.encrypt(&secret)?;

        let mut tx = self.uow.begin().await?;
        self.repo
            .save_pending(&mut *tx, ctx.user.id, &encrypted, self.clock.now())
            .await?;
        tx.commit().await?;

        let otpauth_url = otpauth_url(&self.issuer, ctx.user.email.as_str(), &secret);
        Ok(TotpSetup {
            secret,
            otpauth_url,
        })
    }

    /// Первый код из приложения: 2FA включена. Возвращает резервные коды —
    /// показать один раз, больше их не узнать.
    #[instrument(skip_all, fields(user_id = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn enable(&self, ctx: &AuthContext, code: &str) -> Result<Vec<SecretString>> {
        let record = self
            .repo
            .find(ctx.user.id)
            .await?
            .ok_or_else(|| AuthError::validation("сначала начните подключение 2FA"))?;
        if record.confirmed {
            return Err(AuthError::validation("2FA уже включена"));
        }
        let now = self.clock.now();
        let secret = self.totp.decrypt(&record.secret_encrypted)?;
        let step = self
            .totp
            .verify(&secret, &normalize(code), now)
            .ok_or_else(|| {
                AuthError::validation("неверный код — проверьте время на телефоне и введите новый")
            })?;
        let (codes, hashes) = self.new_backup_codes()?;

        let mut tx = self.uow.begin().await?;
        self.repo.confirm(&mut *tx, ctx.user.id, step, now).await?;
        self.repo
            .replace_backup_codes(&mut *tx, ctx.user.id, &hashes)
            .await?;
        self.record(&mut *tx, ctx, audit_actions::USER_2FA_ENABLE, ctx.user.id)
            .await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Выключить свою 2FA: нужны пароль и код (или резервный код).
    #[instrument(skip_all, fields(user_id = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn disable(
        &self,
        ctx: &AuthContext,
        password: &SecretString,
        code: &str,
    ) -> Result<()> {
        self.require_password(ctx, password).await?;
        let record = self
            .confirmed(ctx.user.id)
            .await?
            .ok_or_else(|| AuthError::validation("2FA не включена"))?;

        let mut tx = self.uow.begin().await?;
        if !self
            .check_code(&mut *tx, &record, code, self.clock.now())
            .await?
        {
            return Err(AuthError::validation("неверный код"));
        }
        self.repo.delete(&mut *tx, ctx.user.id).await?;
        self.record(&mut *tx, ctx, audit_actions::USER_2FA_DISABLE, ctx.user.id)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Новые резервные коды (старые перестают действовать). Нужен код.
    #[instrument(skip_all, fields(user_id = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn regenerate_backup_codes(
        &self,
        ctx: &AuthContext,
        code: &str,
    ) -> Result<Vec<SecretString>> {
        let record = self
            .confirmed(ctx.user.id)
            .await?
            .ok_or_else(|| AuthError::validation("2FA не включена"))?;
        let (codes, hashes) = self.new_backup_codes()?;

        let mut tx = self.uow.begin().await?;
        if !self
            .check_code(&mut *tx, &record, code, self.clock.now())
            .await?
        {
            return Err(AuthError::validation("неверный код"));
        }
        self.repo
            .replace_backup_codes(&mut *tx, ctx.user.id, &hashes)
            .await?;
        self.record(
            &mut *tx,
            ctx,
            audit_actions::USER_2FA_BACKUP_CODES,
            ctx.user.id,
        )
        .await?;
        tx.commit().await?;
        Ok(codes)
    }

    // ---------- админ ----------

    /// Сбросить 2FA пользователю (потерял телефон и резервные коды).
    #[instrument(skip_all, fields(actor = %actor.user_id(), target = %id), err(level = Level::WARN))]
    pub async fn admin_reset(&self, actor: &AuthContext, id: UserId) -> Result<()> {
        self.access
            .require_permission(actor, perm::USERS_MANAGE, None)
            .await?;
        self.access.require_covers_user(actor, id).await?;
        if self.users.find_by_id(id).await?.is_none() {
            return Err(AuthError::NotFound);
        }

        let mut tx = self.uow.begin().await?;
        self.repo.delete(&mut *tx, id).await?;
        self.record(&mut *tx, actor, audit_actions::USER_2FA_RESET, id)
            .await?;
        tx.commit().await?;
        warn!("2FA пользователя сброшена администратором");
        Ok(())
    }

    // ---------- внутреннее ----------

    async fn confirmed(&self, user: UserId) -> Result<Option<TotpRecord>> {
        Ok(self.repo.find(user).await?.filter(|r| r.confirmed))
    }

    /// Код из приложения (6 цифр) или резервный. Проверка и «погашение» — в `tx`.
    async fn check_code(
        &self,
        tx: &mut dyn Tx,
        record: &TotpRecord,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let code = normalize(code);
        if code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()) {
            let secret = self.totp.decrypt(&record.secret_encrypted)?;
            return match self.totp.verify(&secret, &code, now) {
                Some(step) => self.repo.advance_step(tx, record.user_id, step).await,
                None => Ok(false),
            };
        }
        if code.is_empty() {
            return Ok(false);
        }
        let hash = self.tokens.hash(&SecretString::from(code));
        self.repo
            .use_backup_code(tx, record.user_id, &hash, now)
            .await
    }

    fn new_backup_codes(&self) -> Result<(Vec<SecretString>, Vec<TokenHash>)> {
        let mut codes = Vec::with_capacity(BACKUP_CODES);
        let mut hashes = Vec::with_capacity(BACKUP_CODES);
        for _ in 0..BACKUP_CODES {
            let code = self.totp.backup_code()?;
            hashes.push(
                self.tokens
                    .hash(&SecretString::from(normalize(code.expose_secret()))),
            );
            codes.push(code);
        }
        Ok((codes, hashes))
    }

    async fn require_password(&self, ctx: &AuthContext, password: &SecretString) -> Result<()> {
        let creds = self
            .users
            .find_credentials_by_email(&ctx.user.email)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if self.hasher.verify(password, &creds.password_hash).await? {
            Ok(())
        } else {
            Err(AuthError::validation("неверный пароль"))
        }
    }

    async fn record(
        &self,
        tx: &mut dyn Tx,
        actor: &AuthContext,
        action: &'static str,
        target: UserId,
    ) -> Result<()> {
        let event = AuditEvent::new(
            Some(actor.user_id()),
            action,
            audit_targets::USER,
            Some(target.0),
        );
        self.audit.record(tx, &event).await
    }
}

fn minutes(m: i64) -> TimeDelta {
    TimeDelta::try_minutes(m).expect("минуты помещаются в TimeDelta")
}

/// Пробелы и дефисы не важны, регистр тоже: `ABCD-efgh` == `abcdefgh`.
fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// `otpauth://totp/Issuer:email?secret=...&issuer=Issuer` — формат, который
/// понимают все приложения-аутентификаторы (Key Uri Format).
fn otpauth_url(issuer: &str, email: &str, secret: &SecretString) -> String {
    let issuer = percent_encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{email}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
        email = percent_encode(email),
        secret = secret.expose_secret(),
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        service::LoginOutcome,
        testing::{FakeTotp, Harness},
    };

    const EMAIL: &str = "two@example.com";
    const PW: &str = "pw-long-enough";

    fn service(h: &Harness) -> TwoFactorService {
        TwoFactorService::from_ports(&h.ports(), h.auth.clone(), "Test")
    }

    async fn ctx(h: &Harness) -> AuthContext {
        let res = h.auth.login(EMAIL, &SecretString::from(PW)).await.unwrap();
        h.auth
            .authenticate(res.tokens.access_token.expose_secret())
            .await
            .unwrap()
    }

    fn code_now(h: &Harness) -> String {
        FakeTotp::code_at(h.clock.now())
    }

    /// Включает 2FA, возвращает резервные коды. Часы сдвигает на следующий шаг TOTP,
    /// чтобы следующий код не считался повтором.
    async fn enable(h: &Harness, svc: &TwoFactorService) -> Vec<SecretString> {
        let ctx = ctx(h).await;
        let setup = svc.setup(&ctx).await.unwrap();
        assert!(
            setup
                .otpauth_url
                .starts_with("otpauth://totp/Test:two%40example.com?secret=")
        );
        let codes = svc.enable(&ctx, &code_now(h)).await.unwrap();
        h.clock.advance(TimeDelta::try_seconds(30).unwrap());
        codes
    }

    async fn password_step(h: &Harness, svc: &TwoFactorService) -> SecretString {
        let outcome = h
            .auth
            .login_from(EMAIL, &SecretString::from(PW), &ClientInfo::default())
            .await
            .unwrap();
        let LoginOutcome::SecondFactor(user) = outcome else {
            panic!("ожидали шаг 2FA");
        };
        svc.start_challenge(&user).await.unwrap().0
    }

    #[tokio::test]
    async fn login_needs_code_and_code_works_once() {
        let h = Harness::new();
        h.users.seed(EMAIL, PW, true);
        let svc = service(&h);
        let backup = enable(&h, &svc).await;
        assert_eq!(backup.len(), BACKUP_CODES);

        // простой login() без второго шага не пускает
        let err = h
            .auth
            .login(EMAIL, &SecretString::from(PW))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::TwoFactorRequired));

        let challenge = password_step(&h, &svc).await;
        let wrong = svc
            .verify_challenge(&challenge, "000000", &ClientInfo::default())
            .await;
        assert!(wrong.is_err());
        let code = code_now(&h);
        svc.verify_challenge(&challenge, &code, &ClientInfo::default())
            .await
            .unwrap();

        // тот же код (тот же шаг TOTP) второй раз не сработает
        let challenge = password_step(&h, &svc).await;
        assert!(
            svc.verify_challenge(&challenge, &code, &ClientInfo::default())
                .await
                .is_err()
        );

        // резервный код — один раз, регистр и дефисы не важны
        let b = backup[0].expose_secret().to_uppercase();
        svc.verify_challenge(&challenge, &b, &ClientInfo::default())
            .await
            .unwrap();
        let challenge = password_step(&h, &svc).await;
        assert!(
            svc.verify_challenge(&challenge, &b, &ClientInfo::default())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn wrong_codes_lock_the_account() {
        let h = Harness::new();
        h.users.seed(EMAIL, PW, true);
        let svc = service(&h);
        enable(&h, &svc).await;

        let challenge = password_step(&h, &svc).await;
        for _ in 0..5 {
            let _ = svc
                .verify_challenge(&challenge, "000000", &ClientInfo::default())
                .await;
        }
        let err = svc
            .verify_challenge(&challenge, &code_now(&h), &ClientInfo::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("подождите"));
    }

    #[tokio::test]
    async fn disable_needs_password_and_code() {
        let h = Harness::new();
        h.users.seed(EMAIL, PW, true);
        let svc = service(&h);
        enable(&h, &svc).await;

        let challenge = password_step(&h, &svc).await;
        let res = svc
            .verify_challenge(&challenge, &code_now(&h), &ClientInfo::default())
            .await
            .unwrap();
        let ctx = h
            .auth
            .authenticate(res.tokens.access_token.expose_secret())
            .await
            .unwrap();
        h.clock.advance(TimeDelta::try_seconds(30).unwrap());

        let bad_pw = svc
            .disable(&ctx, &SecretString::from("nope"), &code_now(&h))
            .await;
        assert!(bad_pw.is_err());
        svc.disable(&ctx, &SecretString::from(PW), &code_now(&h))
            .await
            .unwrap();
        assert!(!svc.status(&ctx).await.unwrap().enabled);
        h.auth.login(EMAIL, &SecretString::from(PW)).await.unwrap();
    }

    #[test]
    fn normalize_and_encode() {
        assert_eq!(normalize(" AbCd-EfGh "), "abcdefgh");
        assert_eq!(percent_encode("a b@c"), "a%20b%40c");
    }
}
