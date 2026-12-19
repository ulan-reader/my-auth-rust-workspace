//! Подтверждение email по одноразовой ссылке из письма.
//!
//! Режим — runtime-настройка (`EmailVerificationMode`):
//! - `Off` — писем нет, ничего не требуется;
//! - `Block` — после регистрации входа нет, пока не откроет ссылку;
//! - `Restrict` — вход есть, но роли не действуют, пока не откроет ссылку.
//!
//! Неподтверждённым считается только тот, кто зарегистрировался сам. Созданные
//! админом и первый админ подтверждены сразу.

use std::sync::Arc;

use chrono::TimeDelta;
use secrecy::{ExposeSecret, SecretString};
use tracing::{Level, instrument, warn};

use super::{
    EmailLinks, Ports,
    audit::{audit_actions, audit_targets},
};
use crate::{
    AuthError, Result,
    domain::{Email, EmailVerificationMode, User},
    ports::{
        AuditEvent, AuditRepository, Clock, EmailTokenPurpose, EmailTokenRepository, Mailer,
        NewEmailToken, OutgoingMail, RefreshTokenProvider, SettingsRepository, UnitOfWork,
        UserRepository,
    },
};

/// Сколько живёт ссылка подтверждения.
const VERIFY_TTL_HOURS: i64 = 24;

#[derive(Clone)]
pub struct EmailVerificationService {
    users: Arc<dyn UserRepository>,
    settings: Arc<dyn SettingsRepository>,
    email_tokens: Arc<dyn EmailTokenRepository>,
    tokens: Arc<dyn RefreshTokenProvider>,
    mailer: Arc<dyn Mailer>,
    uow: Arc<dyn UnitOfWork>,
    audit: Arc<dyn AuditRepository>,
    clock: Arc<dyn Clock>,
    /// `None` — почта не настроена: эндпоинты отвечают 404.
    links: Option<EmailLinks>,
}

impl EmailVerificationService {
    pub fn from_ports(ports: &Ports, links: Option<EmailLinks>) -> Self {
        Self {
            users: ports.users.clone(),
            settings: ports.settings.clone(),
            email_tokens: ports.email_tokens.clone(),
            tokens: ports.refresh_tokens.clone(),
            mailer: ports.mailer.clone(),
            uow: ports.uow.clone(),
            audit: ports.audit.clone(),
            clock: ports.clock.clone(),
            links,
        }
    }

    /// Сразу после регистрации: письмо со ссылкой, если подтверждение включено.
    pub async fn after_register(&self, user: &User) -> Result<()> {
        let Some(links) = &self.links else {
            return Ok(());
        };
        if self.settings.get().await?.email_verification == EmailVerificationMode::Off {
            return Ok(());
        }
        self.send_link(links, user).await
    }

    /// «Не пришло письмо»: для неизвестного, отключённого или уже подтверждённого
    /// адреса — тоже `Ok`, просто без письма (нельзя узнать, есть ли адрес).
    #[instrument(skip_all, err(level = Level::WARN))]
    pub async fn resend(&self, email: &str) -> Result<()> {
        let Some(links) = &self.links else {
            return Err(AuthError::NotFound);
        };
        if self.settings.get().await?.email_verification == EmailVerificationMode::Off {
            return Ok(());
        }
        let Ok(email) = Email::parse(email) else {
            return Ok(());
        };
        let Some(creds) = self.users.find_credentials_by_email(&email).await? else {
            return Ok(());
        };
        let user = creds.user;
        if !user.is_active || user.email_verified {
            return Ok(());
        }
        self.send_link(links, &user).await
    }

    /// Открыли ссылку из письма. Работает в любом режиме.
    #[instrument(skip_all, err(level = Level::WARN))]
    pub async fn verify(&self, token: &SecretString) -> Result<()> {
        if self.links.is_none() {
            return Err(AuthError::NotFound);
        }
        let token_hash = self.tokens.hash(token);
        let now = self.clock.now();

        let mut tx = self.uow.begin().await?;
        let user_id = self
            .email_tokens
            .consume(
                &mut *tx,
                &token_hash,
                EmailTokenPurpose::EmailVerification,
                now,
            )
            .await?
            .ok_or_else(|| {
                AuthError::validation(
                    "ссылка подтверждения недействительна или устарела — запросите новую",
                )
            })?;
        self.users
            .set_email_verified(&mut *tx, user_id, true)
            .await?;
        self.email_tokens
            .invalidate_for_user(&mut *tx, user_id, EmailTokenPurpose::EmailVerification, now)
            .await?;
        let event = AuditEvent::new(
            Some(user_id),
            audit_actions::USER_EMAIL_VERIFY,
            audit_targets::USER,
            Some(user_id.0),
        );
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Новый токен (прежние гаснут) и письмо. Ошибку отправки только логируем.
    async fn send_link(&self, links: &EmailLinks, user: &User) -> Result<()> {
        let now = self.clock.now();
        let issued = self.tokens.issue()?;
        let ttl = TimeDelta::try_hours(VERIFY_TTL_HOURS).expect("часы помещаются в TimeDelta");

        let mut tx = self.uow.begin().await?;
        self.email_tokens
            .invalidate_for_user(&mut *tx, user.id, EmailTokenPurpose::EmailVerification, now)
            .await?;
        self.email_tokens
            .create(
                &mut *tx,
                &NewEmailToken {
                    user_id: user.id,
                    purpose: EmailTokenPurpose::EmailVerification,
                    token_hash: issued.hash,
                    created_at: now,
                    expires_at: now + ttl,
                },
            )
            .await?;
        let event = AuditEvent::new(
            Some(user.id),
            audit_actions::USER_EMAIL_VERIFY_REQUEST,
            audit_targets::USER,
            Some(user.id.0),
        );
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;

        let link = links.verify_email(issued.token.expose_secret());
        let mail = OutgoingMail {
            to: user.email.clone(),
            subject: "Подтверждение email".into(),
            text: format!(
                "Здравствуйте!\n\n\
                 Подтвердите, что {email} — ваш адрес, открыв ссылку:\n\n{link}\n\n\
                 Ссылка действует {VERIFY_TTL_HOURS} часа и сработает один раз.\n\
                 Если вы не регистрировались — просто удалите это письмо.",
                email = user.email.as_str(),
            ),
        };
        if let Err(e) = self.mailer.send(&mail).await {
            warn!(error = %e, user_id = user.id.0, "письмо подтверждения не отправлено");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        service::{AccessService, RegisterInput},
        testing::Harness,
    };

    fn service(h: &Harness) -> EmailVerificationService {
        let links = EmailLinks::new(
            "http://app.test/reset?token={token}",
            "http://app.test/verify?token={token}",
        )
        .unwrap();
        EmailVerificationService::from_ports(&h.ports(), Some(links))
    }

    fn input() -> RegisterInput {
        RegisterInput {
            email: "new@example.com".into(),
            password: SecretString::from("long-enough-pw"),
            first_name: "N".into(),
            second_name: "U".into(),
        }
    }

    /// Токен из последнего письма (после `token=`).
    fn token_from_mail(h: &Harness) -> SecretString {
        let text = h.mailer.sent().last().unwrap().text.clone();
        let token = text.split("token=").nth(1).unwrap();
        SecretString::from(token.split_whitespace().next().unwrap().to_owned())
    }

    fn mode(h: &Harness, mode: EmailVerificationMode) {
        h.settings.set(|s| {
            s.allow_self_registration = true;
            s.email_verification = mode;
        });
    }

    #[tokio::test]
    async fn block_mode_no_login_until_verified() {
        let h = Harness::new();
        mode(&h, EmailVerificationMode::Block);
        let svc = service(&h);

        let res = h.auth.register(input()).await.unwrap();
        assert!(res.tokens.is_none(), "в режиме Block сессии нет");
        assert!(!res.user.email_verified);
        svc.after_register(&res.user).await.unwrap();
        assert_eq!(h.mailer.sent().len(), 1);

        let pw = SecretString::from("long-enough-pw");
        let err = h.auth.login("new@example.com", &pw).await.unwrap_err();
        assert!(matches!(err, AuthError::EmailNotVerified));

        let token = token_from_mail(&h);
        svc.verify(&token).await.unwrap();
        h.auth.login("new@example.com", &pw).await.unwrap();
        assert!(svc.verify(&token).await.is_err(), "ссылка одноразовая");
    }

    #[tokio::test]
    async fn restrict_mode_logs_in_without_permissions() {
        let h = Harness::new();
        mode(&h, EmailVerificationMode::Restrict);
        let svc = service(&h);

        let res = h.auth.register(input()).await.unwrap();
        let access = res
            .tokens
            .expect("в режиме Restrict вход есть")
            .access_token;
        let ctx = h.auth.authenticate(access.expose_secret()).await.unwrap();
        assert!(ctx.limited);
        // даже если роль выдали — пока email не подтверждён, прав нет
        h.permissions.grant(res.user.id, None, "users.read");
        let access_svc = AccessService::new(h.permissions.clone());
        assert!(
            !access_svc
                .has_permission(&ctx, "users.read", None)
                .await
                .unwrap()
        );

        svc.after_register(&res.user).await.unwrap();
        svc.verify(&token_from_mail(&h)).await.unwrap();
        let ctx = h.auth.authenticate(access.expose_secret()).await.unwrap();
        assert!(!ctx.limited);
        assert!(
            access_svc
                .has_permission(&ctx, "users.read", None)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn off_mode_sends_nothing_and_resend_is_silent() {
        let h = Harness::new();
        mode(&h, EmailVerificationMode::Off);
        let svc = service(&h);

        let res = h.auth.register(input()).await.unwrap();
        assert!(res.tokens.is_some());
        svc.after_register(&res.user).await.unwrap();
        svc.resend("new@example.com").await.unwrap();
        assert!(h.mailer.sent().is_empty());

        mode(&h, EmailVerificationMode::Block);
        svc.resend("nobody@example.com").await.unwrap();
        assert!(h.mailer.sent().is_empty(), "неизвестному адресу писем нет");
        svc.resend("new@example.com").await.unwrap();
        assert_eq!(h.mailer.sent().len(), 1);
    }
}
