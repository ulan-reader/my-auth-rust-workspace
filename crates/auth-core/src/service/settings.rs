use std::sync::Arc;

use crate::{
    AuthError, Result,
    domain::{EmailVerificationMode, RuntimeSettings},
    ports::{AuditEvent, AuditRepository, SettingsRepository, UnitOfWork},
    service::{
        AccessService, AuthContext, Ports, admin_permissions as perm,
        audit::{audit_actions, audit_targets},
    },
};

#[derive(Clone)]
pub struct SettingsService {
    settings: Arc<dyn SettingsRepository>,
    access: AccessService,
    uow: Arc<dyn UnitOfWork>,
    audit: Arc<dyn AuditRepository>,
    /// Почта настроена (`[mail]`) — без неё включать подтверждение email бессмысленно.
    mail_enabled: bool,
}

impl SettingsService {
    pub fn new(
        settings: Arc<dyn SettingsRepository>,
        access: AccessService,
        uow: Arc<dyn UnitOfWork>,
        audit: Arc<dyn AuditRepository>,
    ) -> Self {
        Self {
            settings,
            access,
            uow,
            audit,
            mail_enabled: false,
        }
    }

    pub fn with_mail_enabled(mut self, enabled: bool) -> Self {
        self.mail_enabled = enabled;
        self
    }

    pub fn from_ports(ports: &Ports) -> Self {
        Self::new(
            ports.settings.clone(),
            AccessService::from_ports(ports),
            ports.uow.clone(),
            ports.audit.clone(),
        )
    }

    pub async fn get(&self, actor: &AuthContext) -> Result<RuntimeSettings> {
        self.access
            .require_permission(actor, perm::SETTINGS_MANAGE, None)
            .await?;
        self.settings.get().await
    }

    pub async fn set_allow_self_registration(
        &self,
        actor: &AuthContext,
        allowed: bool,
    ) -> Result<RuntimeSettings> {
        self.access
            .require_permission(actor, perm::SETTINGS_MANAGE, None)
            .await?;

        let mut tx = self.uow.begin().await?;
        self.settings
            .set_allow_self_registration(&mut *tx, allowed)
            .await?;
        let event = AuditEvent::new(
            Some(actor.user_id()),
            audit_actions::SETTINGS_UPDATE,
            audit_targets::SETTINGS,
            None,
        )
        .detail("allow_self_registration", allowed.to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;

        self.settings.get().await
    }

    pub async fn set_email_verification(
        &self,
        actor: &AuthContext,
        mode: EmailVerificationMode,
    ) -> Result<RuntimeSettings> {
        self.access
            .require_permission(actor, perm::SETTINGS_MANAGE, None)
            .await?;
        if mode != EmailVerificationMode::Off && !self.mail_enabled {
            return Err(AuthError::validation(
                "почта не настроена (секция [mail] в конфиге сервера) — письма с подтверждением не уйдут",
            ));
        }

        let mut tx = self.uow.begin().await?;
        self.settings.set_email_verification(&mut *tx, mode).await?;
        let event = AuditEvent::new(
            Some(actor.user_id()),
            audit_actions::SETTINGS_UPDATE,
            audit_targets::SETTINGS,
            None,
        )
        .detail("email_verification", mode.as_str());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;

        self.settings.get().await
    }
}
