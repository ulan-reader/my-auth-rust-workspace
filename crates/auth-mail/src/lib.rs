//! auth-mail — отправка писем через SMTP (порт `Mailer` из auth-core).
//!
//! Один и тот же адаптер для разработки и прода, разница только в конфиге:
//! - разработка: `smtp://mailpit:1025` — Mailpit ловит письма и показывает их на
//!   http://localhost:8025, никуда не доставляя;
//! - прод: настоящий SMTP, например `smtps://user:pass@smtp.example.com:465`
//!   или `smtp://user:pass@smtp.example.com:587?tls=required`.

use async_trait::async_trait;
use auth_core::{
    AuthError, Result,
    ports::{Mailer, OutgoingMail},
};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tracing::{info, instrument};

/// Секция `[mail]` конфига сервера. Нет секции — сброс пароля и подтверждение
/// email выключены.
#[derive(Debug, Clone, Deserialize)]
pub struct MailConfig {
    /// Адрес SMTP. Может содержать логин и пароль, поэтому секрет.
    pub smtp_url: SecretString,
    /// Отправитель: `Auth <no-reply@example.com>`.
    pub from: String,
    pub links: MailLinksConfig,
}

/// Шаблоны ссылок из писем; `{token}` заменяется на одноразовый токен.
/// Ведут туда, где есть страницы сброса/подтверждения: в админку или в фронт продукта.
#[derive(Debug, Clone, Deserialize)]
pub struct MailLinksConfig {
    pub reset_password: String,
    pub verify_email: String,
}

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    pub fn new(cfg: &MailConfig) -> Result<Self> {
        let transport =
            AsyncSmtpTransport::<Tokio1Executor>::from_url(cfg.smtp_url.expose_secret())
                .map_err(|e| AuthError::validation(format!("mail.smtp_url: {e}")))?
                .build();
        let from = cfg
            .from
            .parse::<Mailbox>()
            .map_err(|e| AuthError::validation(format!("mail.from: {e}")))?;
        Ok(Self { transport, from })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    #[instrument(skip_all, err)]
    async fn send(&self, mail: &OutgoingMail) -> Result<()> {
        let to = mail
            .to
            .as_str()
            .parse::<Mailbox>()
            .map_err(AuthError::internal)?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(&mail.subject)
            .header(ContentType::TEXT_PLAIN)
            .body(mail.text.clone())
            .map_err(AuthError::internal)?;
        self.transport
            .send(message)
            .await
            .map_err(AuthError::internal)?;
        info!(subject = %mail.subject, "письмо отправлено");
        Ok(())
    }
}

/// Почта не настроена: попытка отправить — ошибка. Сервисы, которым нужна
/// почта, при этом выключены и до отправки не доходят.
pub struct DisabledMailer;

#[async_trait]
impl Mailer for DisabledMailer {
    async fn send(&self, _mail: &OutgoingMail) -> Result<()> {
        Err(AuthError::validation(
            "почта не настроена (секция [mail] в конфиге)",
        ))
    }
}
