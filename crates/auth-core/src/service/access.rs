//! Авторизация: есть ли у аутентифицированного пользователя нужное право.

use std::{collections::HashSet, sync::Arc};

use tracing::{Level, instrument};

use super::{AuthContext, Ports};
use crate::{
    AuthError, Result,
    domain::{PermissionCode, PermissionId, ScopeId, UserId},
    ports::PermissionRepository,
};

/// Права собственной админки auth-сервиса (как в старом admin.rs).
pub mod admin_permissions {
    pub const USERS_VIEW: &str = "users.view";
    pub const USERS_MANAGE: &str = "users.manage";
    pub const ROLES_VIEW: &str = "roles.view";
    pub const ROLES_MANAGE: &str = "roles.manage";
    pub const ROLES_ASSIGN: &str = "roles.assign";
    pub const PERMISSIONS_VIEW: &str = "permissions.view";
    pub const SETTINGS_MANAGE: &str = "settings.manage";
    pub const AUDIT_VIEW: &str = "audit.view";
}

#[derive(Clone)]
pub struct AccessService {
    permissions: Arc<dyn PermissionRepository>,
}

impl AccessService {
    pub fn new(permissions: Arc<dyn PermissionRepository>) -> Self {
        Self { permissions }
    }

    pub fn from_ports(ports: &Ports) -> Self {
        Self::new(ports.permissions.clone())
    }

    /// Все права `ctx` (глобальные, а для `Some(scope)` — плюс в этом scope).
    /// Нужен, когда проверять придётся внутри транзакции: читаем заранее, чтобы
    /// не держать транзакцию открытой и одновременно брать второе соединение из пула.
    pub async fn granted(
        &self,
        ctx: &AuthContext,
        scope: Option<&ScopeId>,
    ) -> Result<HashSet<PermissionCode>> {
        // email не подтверждён в режиме Restrict — роли не действуют
        if ctx.limited {
            return Ok(HashSet::new());
        }
        self.permissions
            .effective_for_user(ctx.user.id, scope)
            .await
    }

    /// Свои права — для клиента (вики решает, какие кнопки показать).
    /// Смотреть своё может каждый вошедший, отдельного права не нужно.
    /// `scope = None` — только глобальные; `Some(s)` — глобальные плюс в `s`.
    #[instrument(skip_all, fields(actor = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn my_permissions(
        &self,
        ctx: &AuthContext,
        scope: Option<&str>,
    ) -> Result<Vec<PermissionCode>> {
        let scope = scope.map(ScopeId::parse).transpose()?;
        let mut codes: Vec<_> = self
            .granted(ctx, scope.as_ref())
            .await?
            .into_iter()
            .collect();
        codes.sort();
        Ok(codes)
    }

    /// `scope = None` — считаются только глобальные роли. `Some(s)` — глобальные
    /// плюс роли, назначенные именно на `s`.
    ///
    /// Код права — строка; невалидный код это ошибка программиста, а не пользователя,
    /// поэтому результат `Internal`, а не `Validation`.
    #[instrument(skip(self, ctx), fields(user_id = %ctx.user.id), err(level = Level::WARN))]
    pub async fn has_permission(
        &self,
        ctx: &AuthContext,
        code: &str,
        scope: Option<&ScopeId>,
    ) -> Result<bool> {
        let code = PermissionCode::parse(code).map_err(AuthError::internal)?;
        Ok(self.granted(ctx, scope).await?.contains(&code))
    }

    /// То же, но нет права -> `Forbidden`.
    pub async fn require_permission(
        &self,
        ctx: &AuthContext,
        code: &str,
        scope: Option<&ScopeId>,
    ) -> Result<()> {
        if self.has_permission(ctx, code, scope).await? {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }

    /// Нельзя выдать больше, чем имеешь сам: у `ctx` должны быть все `codes`
    /// (глобально, а для `Some(scope)` — ещё и внутри этого scope). Иначе `Forbidden`.
    pub async fn require_all<'a>(
        &self,
        ctx: &AuthContext,
        codes: impl IntoIterator<Item = &'a PermissionCode>,
        scope: Option<&ScopeId>,
    ) -> Result<()> {
        require_subset(&self.granted(ctx, scope).await?, codes)
    }

    /// Коды прав по id. Неизвестные id пропускаются — их отвергнет адаптер (`Validation`).
    pub async fn codes_of(&self, ids: &[PermissionId]) -> Result<Vec<PermissionCode>> {
        Ok(self
            .permissions
            .list()
            .await?
            .into_iter()
            .filter(|p| ids.contains(&p.id))
            .map(|p| p.code)
            .collect())
    }

    /// `actor` может управлять `target`, только если у target нет глобальных прав,
    /// которых нет у actor. Иначе через сброс пароля можно войти под более сильным
    /// пользователем (например, админом).
    pub async fn require_covers_user(&self, actor: &AuthContext, target: UserId) -> Result<()> {
        if actor.user.id == target {
            return Ok(());
        }
        let target_perms = self.permissions.effective_for_user(target, None).await?;
        self.require_all(actor, &target_perms, None).await
    }
}

/// Все `codes` должны быть в `granted`, иначе `Forbidden`.
pub(crate) fn require_subset<'a>(
    granted: &HashSet<PermissionCode>,
    codes: impl IntoIterator<Item = &'a PermissionCode>,
) -> Result<()> {
    if codes.into_iter().all(|c| granted.contains(c)) {
        Ok(())
    } else {
        Err(AuthError::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::SessionId, testing::Harness};

    fn ctx_for(h: &Harness) -> AuthContext {
        let user = h.users.seed("klai@example.com", "pw", true);
        AuthContext {
            user,
            session_id: SessionId(1),
            limited: false,
        }
    }

    #[tokio::test]
    async fn global_permission_applies_everywhere_scoped_only_in_its_scope() {
        let h = Harness::new();
        let ctx = ctx_for(&h);
        h.permissions.grant(ctx.user_id(), None, "users.view");
        h.permissions
            .grant(ctx.user_id(), Some("department:1"), "roles.manage");

        let dept1 = ScopeId::parse("department:1").unwrap();
        let dept2 = ScopeId::parse("department:2").unwrap();

        assert!(
            h.access
                .has_permission(&ctx, "users.view", None)
                .await
                .unwrap()
        );
        assert!(
            h.access
                .has_permission(&ctx, "users.view", Some(&dept2))
                .await
                .unwrap()
        );
        assert!(
            h.access
                .has_permission(&ctx, "roles.manage", Some(&dept1))
                .await
                .unwrap()
        );
        assert!(
            !h.access
                .has_permission(&ctx, "roles.manage", Some(&dept2))
                .await
                .unwrap()
        );
        assert!(
            !h.access
                .has_permission(&ctx, "roles.manage", None)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn require_permission_returns_forbidden() {
        let h = Harness::new();
        let ctx = ctx_for(&h);

        let err = h
            .access
            .require_permission(&ctx, admin_permissions::USERS_MANAGE, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Forbidden));

        h.permissions
            .grant(ctx.user_id(), None, admin_permissions::USERS_MANAGE);
        h.access
            .require_permission(&ctx, admin_permissions::USERS_MANAGE, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn my_permissions_are_sorted_and_respect_scope() {
        let h = Harness::new();
        let ctx = ctx_for(&h);
        h.permissions
            .grant(ctx.user_id(), None, "wiki.comment.create");
        h.permissions
            .grant(ctx.user_id(), Some("space:wiki"), "wiki.article.delete");
        h.permissions
            .grant(ctx.user_id(), Some("space:hr"), "hr.view");

        let codes = |v: Vec<PermissionCode>| {
            v.into_iter()
                .map(|c| c.as_str().to_owned())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            codes(h.access.my_permissions(&ctx, None).await.unwrap()),
            ["wiki.comment.create"]
        );
        assert_eq!(
            codes(
                h.access
                    .my_permissions(&ctx, Some("space:wiki"))
                    .await
                    .unwrap()
            ),
            ["wiki.article.delete", "wiki.comment.create"]
        );
        assert!(matches!(
            h.access.my_permissions(&ctx, Some("bad scope!")).await,
            Err(AuthError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn malformed_code_is_a_programmer_error() {
        let h = Harness::new();
        let ctx = ctx_for(&h);

        let err = h
            .access
            .has_permission(&ctx, "Users View!", None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Internal(_)));
    }
}
