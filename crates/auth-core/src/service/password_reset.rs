//! Сброс забытого пароля по одноразовой ссылке из письма.
//!
//! 1. `request(email)` — если такой активный пользователь есть, создаёт токен на
//!    `RESET_TTL` (прежние ссылки гаснут) и шлёт письмо со ссылкой. Ответ всегда
//!    одинаковый: по нему нельзя узнать, зарегистрирован ли адрес.
//! 2. `reset(token, new_password)` — гасит токен, ставит пароль и отзывает все
//!    сессии: кто бы ни был залогинен со старым паролем, он вылетит.
//!
//! Ссылка в письме строится по шаблону из конфига сервера (`EmailLinks`), а не
//! из запроса: иначе злоумышленник подставил бы свой адрес и получил бы токен.

use std::sync::Arc;

use chrono::TimeDelta;
use secrecy::{ExposeSecret, SecretString};
use tracing::{Level, instrument, warn};

use super::{
    Ports,
    audit::{audit_actions, audit_targets},
    users::validate_password,
};
use crate::{
    AuthError, Result,
    domain::Email,
    ports::{
        AuditEvent, AuditRepository, Clock, EmailTokenPurpose, EmailTokenRepository, Mailer,
        NewEmailToken, OutgoingMail, PasswordHasher, RefreshTokenProvider, SessionRepository,
        UnitOfWork, UserRepository,
    },
};

/// Сколько живёт ссылка сброса пароля.
const RESET_TTL_MINUTES: i64 = 60;

/// Шаблоны ссылок из писем. `{token}` заменяется на одноразовый токен, например
/// `https://admin.example.com/reset-password?token={token}`. Задаются конфигом
/// сервера — ссылки могут вести хоть в админку, хоть во фронт продукта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailLinks {
    reset_password: String,
    verify_email: String,
}

impl EmailLinks {
    pub fn new(reset_password: impl Into<String>, verify_email: impl Into<String>) -> Result<Self> {
        let links = Self {
            reset_password: reset_password.into(),
            verify_email: verify_email.into(),
        };
        for (name, template) in [
            ("reset_password", &links.reset_password),
            ("verify_email", &links.verify_email),
        ] {
            if !template.contains("{token}") {
                return Err(AuthError::validation(format!(
                    "ссылка {name}: в шаблоне нет {{token}}"
                )));
            }
        }
        Ok(links)
    }

    pub fn reset_password(&self, token: &str) -> String {
        self.reset_password.replace("{token}", token)
    }

    pub fn verify_email(&self, token: &str) -> String {
        self.verify_email.replace("{token}", token)
    }
}

#[derive(Clone)]
pub struct PasswordResetService {
    users: Arc<dyn UserRepository>,
    email_tokens: Arc<dyn EmailTokenRepository>,
    /// Случайный токен + его SHA-256 — тот же генератор, что у refresh-токенов.
    tokens: Arc<dyn RefreshTokenProvider>,
    mailer: Arc<dyn Mailer>,
    hasher: Arc<dyn PasswordHasher>,
    sessions: Arc<dyn SessionRepository>,
    uow: Arc<dyn UnitOfWork>,
    audit: Arc<dyn AuditRepository>,
    clock: Arc<dyn Clock>,
    /// `None` — почта не настроена, сброс пароля выключен (эндпоинты отвечают 404).
    links: Option<EmailLinks>,
}

impl PasswordResetService {
    pub fn from_ports(ports: &Ports, links: Option<EmailLinks>) -> Self {
        Self {
            users: ports.users.clone(),
            email_tokens: ports.email_tokens.clone(),
            tokens: ports.refresh_tokens.clone(),
            mailer: ports.mailer.clone(),
            hasher: ports.hasher.clone(),
            sessions: ports.sessions.clone(),
            uow: ports.uow.clone(),
            audit: ports.audit.clone(),
            clock: ports.clock.clone(),
            links,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.links.is_some()
    }

    /// Запрос ссылки. Для неизвестного, отключённого или кривого адреса — тоже `Ok`,
    /// просто без письма. Ошибку отправки письма только логируем: иначе ответ
    /// для существующих адресов отличался бы от несуществующих.
    #[instrument(skip_all, err(level = Level::WARN))]
    pub async fn request(&self, email: &str) -> Result<()> {
        let Some(links) = &self.links else {
            return Err(AuthError::NotFound);
        };
        let Ok(email) = Email::parse(email) else {
            return Ok(());
        };
        let Some(creds) = self.users.find_credentials_by_email(&email).await? else {
            return Ok(());
        };
        let user = creds.user;
        if !user.is_active {
            return Ok(());
        }

        let now = self.clock.now();
        let issued = self.tokens.issue()?;
        let ttl = TimeDelta::try_minutes(RESET_TTL_MINUTES).expect("минуты помещаются в TimeDelta");

        let mut tx = self.uow.begin().await?;
        self.email_tokens
            .invalidate_for_user(&mut *tx, user.id, EmailTokenPurpose::PasswordReset, now)
            .await?;
        self.email_tokens
            .create(
                &mut *tx,
                &NewEmailToken {
                    user_id: user.id,
                    purpose: EmailTokenPurpose::PasswordReset,
                    token_hash: issued.hash,
                    created_at: now,
                    expires_at: now + ttl,
                },
            )
            .await?;
        let event = AuditEvent::new(
            Some(user.id),
            audit_actions::USER_PASSWORD_RESET_REQUEST,
            audit_targets::USER,
            Some(user.id.0),
        );
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;

        let link = links.reset_password(issued.token.expose_secret());
        let mail = OutgoingMail {
            to: user.email.clone(),
            subject: "Сброс пароля".into(),
            text: format!(
                "Здравствуйте!\n\n\
                 Кто-то (надеемся, вы) запросил сброс пароля для {email}.\n\
                 Чтобы задать новый пароль, откройте ссылку:\n\n{link}\n\n\
                 Ссылка действует {RESET_TTL_MINUTES} минут и сработает один раз.\n\
                 Если вы ничего не запрашивали — просто удалите это письмо, пароль не изменится.",
                email = user.email.as_str(),
            ),
        };
        if let Err(e) = self.mailer.send(&mail).await {
            warn!(error = %e, user_id = user.id.0, "письмо сброса пароля не отправлено");
        }
        Ok(())
    }

    /// Новый пароль по токену из ссылки. Токен одноразовый; все сессии пользователя
    /// отзываются.
    #[instrument(skip_all, err(level = Level::WARN))]
    pub async fn reset(&self, token: &SecretString, new_password: &SecretString) -> Result<()> {
        if self.links.is_none() {
            return Err(AuthError::NotFound);
        }
        validate_password(new_password)?;
        let token_hash = self.tokens.hash(token);
        let new_hash = self.hasher.hash(new_password).await?;
        let now = self.clock.now();

        let mut tx = self.uow.begin().await?;
        let user_id = self
            .email_tokens
            .consume(&mut *tx, &token_hash, EmailTokenPurpose::PasswordReset, now)
            .await?
            .ok_or_else(|| {
                AuthError::validation(
                    "ссылка для сброса пароля недействительна или устарела — запросите новую",
                )
            })?;
        // отключили после того, как письмо ушло, — пароль не меняем
        match self.users.find_by_id(user_id).await? {
            Some(u) if u.is_active => {}
            Some(_) => return Err(AuthError::AccountDisabled),
            None => return Err(AuthError::NotFound),
        }
        self.users
            .set_password_hash(&mut *tx, user_id, &new_hash)
            .await?;
        // новый пароль задан владельцем почты — блокировку за перебор снимаем
        self.users.clear_login_failures(&mut *tx, user_id).await?;
        let revoked = self
            .sessions
            .revoke_all_for_user(&mut *tx, user_id, now)
            .await?;
        self.email_tokens
            .invalidate_for_user(&mut *tx, user_id, EmailTokenPurpose::PasswordReset, now)
            .await?;
        let event = AuditEvent::new(
            Some(user_id),
            audit_actions::USER_PASSWORD_RESET,
            audit_targets::USER,
            Some(user_id.0),
        )
        .detail("sessions_revoked", revoked.to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::*;
    use crate::testing::Harness;

    const LINK: &str = "http://app.test/reset-password?token={token}";

    fn service(h: &Harness) -> PasswordResetService {
        let links = EmailLinks::new(LINK, "http://app.test/verify-email?token={token}").unwrap();
        PasswordResetService::from_ports(&h.ports(), Some(links))
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from(s)
    }

    /// Токен из последнего письма (после `token=` до конца строки).
    fn token_from_last_mail(h: &Harness) -> SecretString {
        let mail = h.mailer.sent().pop().expect("письмо отправлено");
        let token = mail
            .text
            .split("token=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap();
        SecretString::from(token.to_owned())
    }

    #[test]
    fn link_template_must_contain_token_placeholder() {
        assert!(EmailLinks::new("http://x/reset", "http://x/verify?t={token}").is_err());
        let links = EmailLinks::new(LINK, "http://x/v?t={token}").unwrap();
        assert_eq!(
            links.reset_password("abc"),
            "http://app.test/reset-password?token=abc"
        );
    }

    #[tokio::test]
    async fn unknown_or_disabled_email_is_silent() {
        let h = Harness::new();
        h.users.seed("off@example.com", "old-password", false);
        let svc = service(&h);

        svc.request("nobody@example.com").await.unwrap();
        svc.request("off@example.com").await.unwrap();
        svc.request("not an email").await.unwrap();
        assert!(h.mailer.sent().is_empty());
    }

    #[tokio::test]
    async fn reset_sets_password_revokes_sessions_and_burns_the_link() {
        let h = Harness::new();
        h.users.seed("anna@example.com", "old-password", true);
        let old_session = h
            .auth
            .login("anna@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let svc = service(&h);

        svc.request("Anna@Example.com").await.unwrap();
        let mail = h.mailer.sent().pop().unwrap();
        assert_eq!(mail.to.as_str(), "anna@example.com");
        assert!(mail.text.contains("http://app.test/reset-password?token="));
        let token = token_from_last_mail(&h);

        svc.reset(&token, &pw("new-password-1")).await.unwrap();

        assert!(
            h.auth
                .login("anna@example.com", &pw("new-password-1"))
                .await
                .is_ok()
        );
        assert!(matches!(
            h.auth.login("anna@example.com", &pw("old-password")).await,
            Err(AuthError::InvalidCredentials)
        ));
        assert!(matches!(
            h.auth.refresh(&old_session.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
        // ссылка одноразовая
        assert!(matches!(
            svc.reset(&token, &pw("another-pass-2")).await,
            Err(AuthError::Validation(_))
        ));
        assert!(
            h.audit
                .actions()
                .contains(&audit_actions::USER_PASSWORD_RESET)
        );
    }

    #[tokio::test]
    async fn new_request_invalidates_previous_link() {
        let h = Harness::new();
        h.users.seed("anna@example.com", "old-password", true);
        let svc = service(&h);

        svc.request("anna@example.com").await.unwrap();
        let first = token_from_last_mail(&h);
        svc.request("anna@example.com").await.unwrap();
        let second = token_from_last_mail(&h);

        assert!(svc.reset(&first, &pw("new-password-1")).await.is_err());
        assert!(svc.reset(&second, &pw("new-password-1")).await.is_ok());
    }

    #[tokio::test]
    async fn expired_link_is_rejected() {
        let h = Harness::new();
        h.users.seed("anna@example.com", "old-password", true);
        let svc = service(&h);

        svc.request("anna@example.com").await.unwrap();
        let token = token_from_last_mail(&h);
        h.clock
            .advance(TimeDelta::try_minutes(RESET_TTL_MINUTES + 1).unwrap());

        assert!(svc.reset(&token, &pw("new-password-1")).await.is_err());
    }

    #[tokio::test]
    async fn disabled_without_mail_config() {
        let h = Harness::new();
        let svc = PasswordResetService::from_ports(&h.ports(), None);
        assert!(!svc.is_enabled());
        assert!(matches!(
            svc.request("anna@example.com").await,
            Err(AuthError::NotFound)
        ));
    }
}
