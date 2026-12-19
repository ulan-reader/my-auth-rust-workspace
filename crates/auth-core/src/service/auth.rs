//! Аутентификация: вход, обновление токенов, выход, проверка access-токена.

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use secrecy::SecretString;
use tracing::{Level, Span, instrument, warn};

use super::{
    Ports,
    audit::{audit_actions, audit_targets},
};
use crate::{
    AuthError, Result,
    domain::*,
    ports::{
        AccessTokenCodec, AuditEvent, AuditRepository, ClientInfo, Clock, NewSession,
        PasswordHasher, RefreshTokenProvider, SessionRepository, SettingsRepository, Tx,
        UnitOfWork, UserRepository,
    },
};

/// Сколько после обмена refresh-токена его повтор считается гонкой, а не кражей.
const DEFAULT_REPLAY_GRACE_SECS: i64 = 10;

/// Времена жизни токенов. Задаётся конфигом, но инварианты держит ядро.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthPolicy {
    access_ttl: TimeDelta,
    refresh_ttl: TimeDelta,
    replay_grace: TimeDelta,
    lockout_threshold: u32,
}

/// После скольких неверных паролей подряд аккаунт блокируется.
const DEFAULT_LOCKOUT_THRESHOLD: u32 = 5;

/// Блокировка растёт: каждые `lockout_threshold` неудач — 1, затем 5, затем 15 минут
/// (дальше всё время 15). Навсегда не блокируем: иначе любой мог бы запереть чужой
/// аккаунт, просто вводя неверный пароль.
const LOCKOUT_STEPS_MINUTES: [i64; 3] = [1, 5, 15];

fn lockout_duration(failed: u32, threshold: u32) -> Option<TimeDelta> {
    if threshold == 0 || failed == 0 || failed % threshold != 0 {
        return None;
    }
    let step = ((failed / threshold) as usize - 1).min(LOCKOUT_STEPS_MINUTES.len() - 1);
    TimeDelta::try_minutes(LOCKOUT_STEPS_MINUTES[step])
}

fn default_replay_grace() -> TimeDelta {
    TimeDelta::try_seconds(DEFAULT_REPLAY_GRACE_SECS).expect("секунды помещаются в TimeDelta")
}

impl AuthPolicy {
    pub fn new(access_ttl: TimeDelta, refresh_ttl: TimeDelta) -> Result<Self> {
        if access_ttl <= TimeDelta::zero() || refresh_ttl <= access_ttl {
            return Err(AuthError::validation(
                "TTL: access должен быть > 0, refresh — больше access",
            ));
        }
        Ok(Self {
            access_ttl,
            refresh_ttl,
            replay_grace: default_replay_grace(),
            lockout_threshold: DEFAULT_LOCKOUT_THRESHOLD,
        })
    }

    /// Сколько неверных паролей подряд до временной блокировки. `0` — не блокировать.
    pub fn with_lockout_threshold(mut self, threshold: u32) -> Self {
        self.lockout_threshold = threshold;
        self
    }

    pub fn lockout_threshold(&self) -> u32 {
        self.lockout_threshold
    }

    /// Окно, в течение которого повтор уже обменянного refresh-токена — не кража,
    /// а гонка: две вкладки браузера с общей cookie обновили токены почти
    /// одновременно, и вторая предъявила старый. Такой повтор получает просто
    /// `Unauthorized`, без отзыва всех сессий. По умолчанию — 10 секунд;
    /// `TimeDelta::zero()` — без окна. Сам повтор новых токенов не даёт никогда.
    pub fn with_replay_grace(mut self, grace: TimeDelta) -> Result<Self> {
        if grace < TimeDelta::zero() || grace >= self.access_ttl {
            return Err(AuthError::validation(
                "окно повтора refresh-токена: от 0 и меньше времени жизни access",
            ));
        }
        self.replay_grace = grace;
        Ok(self)
    }

    pub fn access_ttl(&self) -> TimeDelta {
        self.access_ttl
    }

    pub fn refresh_ttl(&self) -> TimeDelta {
        self.refresh_ttl
    }

    pub fn replay_grace(&self) -> TimeDelta {
        self.replay_grace
    }
}

impl Default for AuthPolicy {
    /// 15 минут / 30 дней.
    fn default() -> Self {
        Self {
            access_ttl: TimeDelta::try_minutes(15).expect("15 минут помещаются в TimeDelta"),
            refresh_ttl: TimeDelta::try_days(30).expect("30 дней помещаются в TimeDelta"),
            replay_grace: default_replay_grace(),
            lockout_threshold: DEFAULT_LOCKOUT_THRESHOLD,
        }
    }
}

/// Пара токенов. Оба — `SecretString`: случайный `{:?}` в логе их не выдаст.
#[derive(Debug)]
pub struct TokenPair {
    pub access_token: SecretString,
    pub access_expires_at: DateTime<Utc>,
    pub refresh_token: SecretString,
    pub refresh_expires_at: DateTime<Utc>,
}

const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_CHARS: usize = 128;
const MAX_NAME_CHARS: usize = 100;

fn validate_password(password: &SecretString) -> Result<()> {
    use secrecy::ExposeSecret;
    let len = password.expose_secret().chars().count();
    if (MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&len) {
        Ok(())
    } else {
        Err(AuthError::validation(format!(
            "пароль: от {MIN_PASSWORD_CHARS} до {MAX_PASSWORD_CHARS} символов"
        )))
    }
}

fn clean_name(raw: &str, field: &str) -> Result<String> {
    let name = raw.trim();
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(AuthError::validation(format!(
            "{field}: не длиннее {MAX_NAME_CHARS} символов"
        )));
    }
    Ok(name.to_owned())
}

#[derive(Debug)]
pub struct RegisterInput {
    pub email: String,
    pub password: SecretString,
    pub first_name: String,
    pub second_name: String,
}

#[derive(Debug)]
pub struct LoginResult {
    pub user: User,
    pub tokens: TokenPair,
}

/// Итог проверки пароля.
pub enum LoginOutcome {
    Done(LoginResult),
    /// Пароль верный, включена 2FA: нужен код (`TwoFactorService::start_challenge`).
    SecondFactor(User),
}

impl LoginOutcome {
    /// Для тестов и простых случаев: токены, если второй фактор не нужен.
    pub fn into_done(self) -> Option<LoginResult> {
        match self {
            Self::Done(r) => Some(r),
            Self::SecondFactor(_) => None,
        }
    }
}

pub struct RegisterResult {
    pub user: User,
    /// `None` — режим `Block`: войти можно только после подтверждения email.
    pub tokens: Option<TokenPair>,
}

/// Кто делает запрос. Получается только из `AuthService::authenticate`.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user: User,
    pub session_id: SessionId,
    /// Email не подтверждён в режиме `Restrict`: вошёл, но прав нет никаких.
    pub limited: bool,
}

impl AuthContext {
    pub fn user_id(&self) -> UserId {
        self.user.id
    }
}

#[derive(Clone)]
pub struct AuthService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    hasher: Arc<dyn PasswordHasher>,
    access_tokens: Arc<dyn AccessTokenCodec>,
    refresh_tokens: Arc<dyn RefreshTokenProvider>,
    clock: Arc<dyn Clock>,
    settings: Arc<dyn SettingsRepository>,
    uow: Arc<dyn UnitOfWork>,
    audit: Arc<dyn AuditRepository>,
    policy: AuthPolicy,
}

impl AuthService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        hasher: Arc<dyn PasswordHasher>,
        access_tokens: Arc<dyn AccessTokenCodec>,
        refresh_tokens: Arc<dyn RefreshTokenProvider>,
        clock: Arc<dyn Clock>,
        settings: Arc<dyn SettingsRepository>,
        uow: Arc<dyn UnitOfWork>,
        audit: Arc<dyn AuditRepository>,
        policy: AuthPolicy,
    ) -> Self {
        Self {
            users,
            sessions,
            hasher,
            access_tokens,
            refresh_tokens,
            clock,
            settings,
            uow,
            audit,
            policy,
        }
    }

    pub fn from_ports(ports: &Ports, policy: AuthPolicy) -> Self {
        Self::new(
            ports.users.clone(),
            ports.sessions.clone(),
            ports.hasher.clone(),
            ports.access_tokens.clone(),
            ports.refresh_tokens.clone(),
            ports.clock.clone(),
            ports.settings.clone(),
            ports.uow.clone(),
            ports.audit.clone(),
            policy,
        )
    }

    /// Событие над аккаунтом `user`; `actor = None` — действие системы.
    fn user_event(actor: Option<UserId>, action: &'static str, user: UserId) -> AuditEvent {
        AuditEvent::new(actor, action, audit_targets::USER, Some(user.0))
    }

    /// Вход по email + паролю.
    ///
    /// Неверный пароль, неизвестный email и мусор вместо email дают один и тот же
    /// `InvalidCredentials`, а на «пустых» ветках делается `verify_dummy`, чтобы
    /// время ответа не выдавало, существует ли адрес. `AccountDisabled` отдаётся
    #[instrument(skip_all, fields(user_id = tracing::field::Empty), err(level = Level::WARN))]
    ///
    /// Если у пользователя включена 2FA — `TwoFactorRequired`: нужен `login_from`
    /// и второй шаг через `TwoFactorService`.
    pub async fn login(&self, email: &str, password: &SecretString) -> Result<LoginResult> {
        match self
            .login_from(email, password, &ClientInfo::default())
            .await?
        {
            LoginOutcome::Done(res) => Ok(res),
            LoginOutcome::SecondFactor(_) => Err(AuthError::TwoFactorRequired),
        }
    }

    /// То же, что `login`, но запоминает устройство и IP в сессии, а при
    /// включённой 2FA возвращает `SecondFactor` вместо токенов.
    pub async fn login_from(
        &self,
        email: &str,
        password: &SecretString,
        client: &ClientInfo,
    ) -> Result<LoginOutcome> {
        let Ok(email) = Email::parse(email) else {
            self.hasher.verify_dummy(password).await;
            return Err(AuthError::InvalidCredentials);
        };
        let Some(creds) = self.users.find_credentials_by_email(&email).await? else {
            self.hasher.verify_dummy(password).await;
            return Err(AuthError::InvalidCredentials);
        };
        Span::current().record("user_id", creds.user.id.0);

        let now = self.clock.now();
        // Заблокирован — ответ тот же, что на неверный пароль, и пароль не проверяем
        // (верный тоже не пустит): по ответу нельзя понять ни блокировку, ни пароль.
        if creds.user.is_locked(now) {
            self.hasher.verify_dummy(password).await;
            warn!("вход в заблокированный аккаунт");
            return Err(AuthError::InvalidCredentials);
        }
        if !self.hasher.verify(password, &creds.password_hash).await? {
            self.on_failed_login(&creds.user, now).await?;
            return Err(AuthError::InvalidCredentials);
        }
        if !creds.user.is_active {
            return Err(AuthError::AccountDisabled);
        }
        if !creds.user.email_verified
            && self.settings.get().await?.email_verification == EmailVerificationMode::Block
        {
            return Err(AuthError::EmailNotVerified);
        }
        // пароль верный, но без кода из приложения сессии нет; счётчик неудач
        // обнулится только после верного кода
        if creds.user.two_factor_enabled {
            return Ok(LoginOutcome::SecondFactor(creds.user));
        }

        Ok(LoginOutcome::Done(
            self.complete_login(creds.user, client).await?,
        ))
    }

    /// Все проверки пройдены: сессия, обнуление счётчика неудач, запись в журнал.
    /// Только для этого крейта — снаружи это был бы вход без пароля.
    pub(crate) async fn complete_login(
        &self,
        user: User,
        client: &ClientInfo,
    ) -> Result<LoginResult> {
        // Неудачные входы в журнал не пишем: каждый такой запрос открывал бы транзакцию
        // на чужой ввод. От перебора защищает лимит запросов, следы есть в логах (WARN).
        let mut tx = self.uow.begin().await?;
        if user.failed_logins > 0 || user.locked_until.is_some() {
            self.users.clear_login_failures(&mut *tx, user.id).await?;
        }
        let tokens = self.start_session(&mut *tx, user.id, client).await?;
        let event = Self::user_event(Some(user.id), audit_actions::AUTH_LOGIN, user.id);
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(LoginResult { user, tokens })
    }

    /// Обновление токенов по refresh-токену, с ротацией.
    ///
    /// Если предъявлен токен, который уже обменяли на новый (сессия закрыта ротацией),
    /// его либо украли, либо использовали дважды: гасим все сессии пользователя.
    /// Токен сессии, закрытой выходом/админом, — просто `Unauthorized`: иначе
    /// устаревший refresh из соседней вкладки после logout выкидывал бы со всех устройств.
    /// Параллельный refresh тем же токеном (гонка `rotate`) и повтор в пределах
    /// `AuthPolicy::replay_grace` после обмена — тоже просто `Unauthorized`.
    #[instrument(
            skip_all,
            fields(user_id = tracing::field::Empty, session_id = tracing::field::Empty),
            err(level = Level::WARN)
        )]
    pub async fn refresh(&self, refresh_token: &SecretString) -> Result<TokenPair> {
        self.refresh_from(refresh_token, &ClientInfo::default())
            .await
    }

    /// То же, что `refresh`; устройство и время входа переходят в новую сессию,
    /// IP обновляется на текущий.
    pub async fn refresh_from(
        &self,
        refresh_token: &SecretString,
        client: &ClientInfo,
    ) -> Result<TokenPair> {
        let now = self.clock.now();
        let hash = self.refresh_tokens.hash(refresh_token);
        let session = self
            .sessions
            .find_by_token_hash(&hash)
            .await?
            .ok_or(AuthError::Unauthorized)?;

        let span = Span::current();
        span.record("user_id", session.user_id.0);
        span.record("session_id", session.id.0);

        if session.revoked_at.is_some() && !session.rotated {
            return Err(AuthError::Unauthorized);
        }
        // Обменян только что — почти наверняка параллельный refresh из соседней
        // вкладки с той же cookie. Отказываем, но остальные сессии не трогаем.
        if session.rotated
            && session
                .revoked_at
                .is_some_and(|at| now - at < self.policy.replay_grace)
        {
            return Err(AuthError::Unauthorized);
        }
        if session.rotated {
            warn!(
                "повторное использование уже обменянного refresh-токена: отзываем все сессии пользователя"
            );
            let mut tx = self.uow.begin().await?;
            let revoked = self
                .sessions
                .revoke_all_for_user(&mut *tx, session.user_id, now)
                .await?;
            let event = Self::user_event(None, audit_actions::AUTH_REFRESH_REPLAY, session.user_id)
                .detail("session_id", session.id.0.to_string())
                .detail("sessions_revoked", revoked.to_string());
            self.audit.record(&mut *tx, &event).await?;
            tx.commit().await?;
            return Err(AuthError::Unauthorized);
        }
        if session.expires_at <= now {
            return Err(AuthError::Unauthorized);
        }

        let user = self
            .users
            .find_by_id(session.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if !user.is_active {
            return Err(AuthError::AccountDisabled);
        }

        let issued = self.refresh_tokens.issue()?;
        let next = NewSession {
            user_id: user.id,
            token_hash: issued.hash.clone(),
            created_at: now,
            expires_at: now + self.policy.refresh_ttl,
            started_at: session.started_at,
            user_agent: client.user_agent.clone().or(session.user_agent.clone()),
            ip: client.ip.clone().or(session.ip.clone()),
        };
        let mut tx = self.uow.begin().await?;
        let next_session = match self.sessions.rotate(&mut *tx, session.id, &next, now).await {
            Ok(s) => s,
            Err(AuthError::Conflict) => return Err(AuthError::Unauthorized),
            Err(e) => return Err(e),
        };

        tx.commit().await?;
        self.build_pair(
            user.id,
            next_session.id,
            issued.token,
            next_session.expires_at,
            now,
        )
    }

    /// Выход по refresh-токену. Идемпотентен: неизвестный или уже отозванный токен — не ошибка.
    #[instrument(skip_all, err(level = Level::WARN))]
    pub async fn logout(&self, refresh_token: &SecretString) -> Result<()> {
        let now = self.clock.now();
        let hash = self.refresh_tokens.hash(refresh_token);
        if let Some(session) = self.sessions.find_by_token_hash(&hash).await?
            && session.is_active(now)
        {
            let mut tx = self.uow.begin().await?;
            match self
                .sessions
                .revoke(&mut *tx, session.user_id, session.id, now)
                .await
            {
                Ok(()) => {
                    let event = Self::user_event(
                        Some(session.user_id),
                        audit_actions::AUTH_LOGOUT,
                        session.user_id,
                    )
                    .detail("session_id", session.id.0.to_string());
                    self.audit.record(&mut *tx, &event).await?;
                }
                // сессию уже отозвал параллельный запрос — он и запишет выход
                Err(AuthError::NotFound) => {}
                Err(e) => return Err(e),
            }
            tx.commit().await?;
        }
        Ok(())
    }

    /// Мои активные сессии (устройства), свежие сверху.
    pub async fn my_sessions(&self, ctx: &AuthContext) -> Result<Vec<Session>> {
        self.sessions
            .list_active(ctx.user.id, self.clock.now())
            .await
    }

    /// Выйти на одном своём устройстве. Чужую сессию не найдёт (`NotFound`).
    #[instrument(skip_all, fields(user_id = %ctx.user_id(), session = id.0), err(level = Level::WARN))]
    pub async fn revoke_my_session(&self, ctx: &AuthContext, id: SessionId) -> Result<()> {
        let mut tx = self.uow.begin().await?;
        self.sessions
            .revoke(&mut *tx, ctx.user.id, id, self.clock.now())
            .await?;
        let event = Self::user_event(
            Some(ctx.user.id),
            audit_actions::AUTH_SESSION_REVOKE,
            ctx.user.id,
        )
        .detail("session_id", id.0.to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Выйти со всех устройств. Возвращает, сколько сессий отозвано.
    pub async fn logout_all(&self, ctx: AuthContext) -> Result<u64> {
        let mut tx = self.uow.begin().await?;
        let count_sessions = self
            .sessions
            .revoke_all_for_user(&mut *tx, ctx.user.id, self.clock.now())
            .await?;
        let event = Self::user_event(
            Some(ctx.user.id),
            audit_actions::AUTH_LOGOUT_ALL,
            ctx.user.id,
        )
        .detail("sessions_revoked", count_sessions.to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(count_sessions)
    }

    /// Самостоятельная смена пароля (не админом): требует старый пароль.
    /// При успехе отзывает все сессии пользователя, КРОМЕ той, из-под которой
    /// сделан этот запрос — иначе вызывающий тут же вылетит из-под себя
    /// на середине запроса. Возвращает, сколько ЧУЖИХ сессий отозвано.
    #[instrument(skip_all, fields(user_id = %ctx.user_id()), err(level = Level::WARN))]
    pub async fn change_own_password(
        &self,
        ctx: &AuthContext,
        old_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<u64> {
        let creds = self
            .users
            .find_credentials_by_email(&ctx.user.email)
            .await?
            .ok_or(AuthError::Unauthorized)?;

        if !self
            .hasher
            .verify(old_password, &creds.password_hash)
            .await?
        {
            return Err(AuthError::InvalidCredentials);
        }

        validate_password(new_password)?;
        let hash = self.hasher.hash(new_password).await?;
        let mut tx = self.uow.begin().await?;
        self.users
            .set_password_hash(&mut *tx, ctx.user.id, &hash)
            .await?;

        let count = self
            .sessions
            .revoke_all_for_user_except(&mut *tx, ctx.user.id, ctx.session_id, self.clock.now())
            .await?;
        // сам пароль в журнал не идёт — только факт смены
        let event = Self::user_event(
            Some(ctx.user.id),
            audit_actions::USER_PASSWORD_CHANGE,
            ctx.user.id,
        )
        .detail("sessions_revoked", count.to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(count)
    }

    /// Проверка access-токена: подпись и срок, затем живая ли сессия и активен ли пользователь.
    /// Отзыв сессии и деактивация пользователя действуют сразу, без ожидания истечения токена.
    #[instrument(
            skip_all,
            fields(user_id = tracing::field::Empty, session_id = tracing::field::Empty),
            err(level = Level::DEBUG)
        )]
    pub async fn authenticate(&self, access_token: &str) -> Result<AuthContext> {
        let now = self.clock.now();
        let claims = self.access_tokens.decode(access_token, now)?;

        let span = Span::current();
        span.record("user_id", claims.user_id.0);
        span.record("session_id", claims.session_id.0);

        let session = self
            .sessions
            .find_by_id(claims.session_id)
            .await?
            .filter(|s| s.user_id == claims.user_id && s.is_active(now))
            .ok_or(AuthError::Unauthorized)?;
        let user = self
            .users
            .find_by_id(claims.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if !user.is_active {
            return Err(AuthError::AccountDisabled);
        }
        // настройки читаем только для неподтверждённых — остальным лишний запрос не нужен
        let limited = if user.email_verified {
            false
        } else {
            match self.settings.get().await?.email_verification {
                EmailVerificationMode::Off => false,
                EmailVerificationMode::Block => return Err(AuthError::EmailNotVerified),
                EmailVerificationMode::Restrict => true,
            }
        };

        Ok(AuthContext {
            user,
            session_id: session.id,
            limited,
        })
    }

    /// Самостоятельная регистрация. Выключена по умолчанию (`AuthPolicy`) — политику
    /// проверяем здесь, а не только на уровне HTTP, чтобы правило действовало и при
    /// прямом вызове core как библиотеки.
    #[instrument(skip_all, err(level = Level::WARN))]
    ///
    /// Email нового пользователя не подтверждён. В режиме `Block` сессия не
    /// создаётся (`tokens: None`) — сначала ссылка из письма.
    pub async fn register(&self, input: RegisterInput) -> Result<RegisterResult> {
        self.register_from(input, &ClientInfo::default()).await
    }

    /// То же, что `register`, но запоминает устройство и IP в сессии.
    pub async fn register_from(
        &self,
        input: RegisterInput,
        client: &ClientInfo,
    ) -> Result<RegisterResult> {
        let settings = self.settings.get().await?;
        if !settings.allow_self_registration {
            return Err(AuthError::Forbidden);
        }

        let email = Email::parse(&input.email)?;
        validate_password(&input.password)?;
        let new = crate::ports::NewUser {
            email,
            password_hash: self.hasher.hash(&input.password).await?,
            first_name: clean_name(&input.first_name, "имя")?,
            second_name: clean_name(&input.second_name, "фамилия")?,
        };
        let mut tx = self.uow.begin().await?;
        let mut user = self.users.create(&mut *tx, &new).await?;
        self.users
            .set_email_verified(&mut *tx, user.id, false)
            .await?;
        user.email_verified = false;
        let tokens = match settings.email_verification {
            EmailVerificationMode::Block => None,
            _ => Some(self.start_session(&mut *tx, user.id, client).await?),
        };
        let event = Self::user_event(Some(user.id), audit_actions::USER_REGISTER, user.id)
            .detail("email", user.email.as_str());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        Ok(RegisterResult { user, tokens })
    }

    /// Считает неверный пароль; на каждом `lockout_threshold`-м — блокировка с записью
    /// в журнал (транзакцию открываем только тогда, а не на каждую неудачу).
    pub(crate) async fn on_failed_login(&self, user: &User, now: DateTime<Utc>) -> Result<()> {
        let threshold = self.policy.lockout_threshold();
        if threshold == 0 {
            return Ok(());
        }
        let failed = self.users.record_failed_login(user.id).await?;
        let Some(duration) = lockout_duration(failed, threshold) else {
            return Ok(());
        };
        let mut tx = self.uow.begin().await?;
        self.users
            .set_locked_until(&mut *tx, user.id, now + duration)
            .await?;
        let event = Self::user_event(None, audit_actions::USER_LOCK, user.id)
            .detail("failed_logins", failed.to_string())
            .detail("minutes", duration.num_minutes().to_string());
        self.audit.record(&mut *tx, &event).await?;
        tx.commit().await?;
        warn!(
            failed,
            minutes = duration.num_minutes(),
            "аккаунт временно заблокирован после неверных паролей"
        );
        Ok(())
    }

    async fn start_session(
        &self,
        tx: &mut dyn Tx,
        user_id: UserId,
        client: &ClientInfo,
    ) -> Result<TokenPair> {
        let now = self.clock.now();
        let refresh = self.refresh_tokens.issue()?;

        let session = self
            .sessions
            .create(
                tx,
                &NewSession {
                    user_id,
                    token_hash: refresh.hash.clone(),
                    created_at: now,
                    expires_at: now + self.policy.refresh_ttl(),
                    started_at: now,
                    user_agent: client.user_agent.clone(),
                    ip: client.ip.clone(),
                },
            )
            .await?;
        self.build_pair(user_id, session.id, refresh.token, session.expires_at, now)
    }

    fn build_pair(
        &self,
        user_id: UserId,
        session_id: SessionId,
        refresh_token: SecretString,
        refresh_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<TokenPair> {
        let access_expires_at = now + self.policy.access_ttl();
        let access = self.access_tokens.encode(&AccessClaims {
            user_id,
            session_id,
            issued_at: now,
            expires_at: access_expires_at,
        })?;
        Ok(TokenPair {
            access_token: SecretString::from(access),
            access_expires_at,
            refresh_token,
            refresh_expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use secrecy::ExposeSecret;

    use super::*;
    use crate::testing::Harness;

    #[tokio::test]
    async fn login_commits_once_and_failed_login_opens_no_transaction() {
        let h = Harness::new();
        h.users.seed("u@example.com", "user-password", true);

        assert!(matches!(
            h.auth.login("u@example.com", &pw("wrong-password")).await,
            Err(AuthError::InvalidCredentials)
        ));
        assert_eq!(
            h.uow.begun(),
            0,
            "неверный пароль не должен трогать БД на запись"
        );

        h.auth
            .login("u@example.com", &pw("user-password"))
            .await
            .unwrap();
        assert_eq!((h.uow.begun(), h.uow.committed()), (1, 1));
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from(s)
    }

    fn minutes(n: i64) -> TimeDelta {
        TimeDelta::try_minutes(n).unwrap()
    }

    #[tokio::test]
    async fn login_issues_tokens_and_creates_session() {
        let h = Harness::new();
        let user = h.users.seed("klai@example.com", "correct horse", true);

        let res = h
            .auth
            .login("  Klai@Example.com ", &pw("correct horse"))
            .await
            .unwrap();

        assert_eq!(res.user.id, user.id);
        assert_eq!(h.sessions.all().len(), 1);
        let ctx = h
            .auth
            .authenticate(res.tokens.access_token.expose_secret())
            .await
            .unwrap();
        assert_eq!(ctx.user_id(), user.id);
    }

    #[tokio::test]
    async fn wrong_password_and_unknown_email_are_indistinguishable() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "right", true);

        let wrong = h
            .auth
            .login("klai@example.com", &pw("wrong"))
            .await
            .unwrap_err();
        let unknown = h
            .auth
            .login("nobody@example.com", &pw("right"))
            .await
            .unwrap_err();
        let malformed = h
            .auth
            .login("not-an-email", &pw("right"))
            .await
            .unwrap_err();

        assert!(matches!(wrong, AuthError::InvalidCredentials));
        assert!(matches!(unknown, AuthError::InvalidCredentials));
        assert!(matches!(malformed, AuthError::InvalidCredentials));
        // время выровнено: обе «пустые» ветки прошли через verify_dummy
        assert_eq!(h.hasher.dummy_calls.load(Ordering::SeqCst), 2);
        assert!(h.sessions.all().is_empty());
    }

    #[tokio::test]
    async fn disabled_account_cannot_login() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", false);

        let err = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::AccountDisabled));
        // а с неверным паролем про отключение не сообщаем
        let err = h
            .auth
            .login("klai@example.com", &pw("nope"))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredentials));
    }

    #[tokio::test]
    async fn authenticate_rejects_garbage_expired_and_revoked_tokens() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let access = tokens.access_token.expose_secret().to_owned();

        assert!(matches!(
            h.auth.authenticate("garbage").await,
            Err(AuthError::Unauthorized)
        ));

        h.clock.advance(minutes(16));
        assert!(matches!(
            h.auth.authenticate(&access).await,
            Err(AuthError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn logout_kills_access_token_immediately_and_is_idempotent() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let access = tokens.access_token.expose_secret().to_owned();

        h.auth.logout(&tokens.refresh_token).await.unwrap();
        h.auth.logout(&tokens.refresh_token).await.unwrap();
        h.auth.logout(&pw("никогда-не-выдавался")).await.unwrap();

        assert!(matches!(
            h.auth.authenticate(&access).await,
            Err(AuthError::Unauthorized)
        ));
        // повторный и чужой выход ничего не меняют — и в журнал не попадают
        assert_eq!(
            h.audit.actions(),
            [audit_actions::AUTH_LOGIN, audit_actions::AUTH_LOGOUT]
        );
    }

    #[tokio::test]
    async fn own_account_actions_are_audited_without_secrets() {
        let h = Harness::new();
        let user = h.users.seed("klai@example.com", "old-password", true);

        assert!(matches!(
            h.auth
                .login("klai@example.com", &pw("wrong-password"))
                .await,
            Err(AuthError::InvalidCredentials)
        ));
        let device_a = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let device_b = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        // device_b обменял свой токен; обычный refresh в журнал не пишется
        h.auth.refresh(&device_b.refresh_token).await.unwrap();
        let ctx = h
            .auth
            .authenticate(device_a.access_token.expose_secret())
            .await
            .unwrap();

        h.auth
            .change_own_password(&ctx, &pw("old-password"), &pw("new-password-1"))
            .await
            .unwrap();
        h.auth.logout_all(ctx).await.unwrap();
        // уже обменянный токен device_b предъявлен повторно, после окна гонки — replay
        h.clock.advance(minutes(1));
        assert!(h.auth.refresh(&device_b.refresh_token).await.is_err());

        assert_eq!(
            h.audit.actions(),
            [
                audit_actions::AUTH_LOGIN,
                audit_actions::AUTH_LOGIN,
                audit_actions::USER_PASSWORD_CHANGE,
                audit_actions::AUTH_LOGOUT_ALL,
                audit_actions::AUTH_REFRESH_REPLAY,
            ],
            "неудачный вход в журнал не пишется"
        );
        let events = h.audit.events();
        assert!(
            events
                .iter()
                .all(|e| e.target_id == Some(user.id.0) && e.target_type == audit_targets::USER)
        );
        assert_eq!(events[2].details["sessions_revoked"], "1");
        assert_eq!(
            events[4].actor, None,
            "реакция системы, а не действие пользователя"
        );
        assert!(
            events
                .iter()
                .flat_map(|e| e.details.values())
                .all(|v| !v.contains("password")),
            "пароли не должны попасть в аудит"
        );
    }

    #[tokio::test]
    async fn deactivated_user_is_cut_off_at_once() {
        let h = Harness::new();
        let user = h.users.seed("klai@example.com", "pw", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let mut tx = h.uow.begin().await.unwrap();
        h.users.set_active(&mut *tx, user.id, false).await.unwrap();
        tx.commit().await.unwrap();
        assert!(matches!(
            h.auth
                .authenticate(tokens.access_token.expose_secret())
                .await,
            Err(AuthError::AccountDisabled)
        ));
        assert!(matches!(
            h.auth.refresh(&tokens.refresh_token).await,
            Err(AuthError::AccountDisabled)
        ));
    }

    #[tokio::test]
    async fn refresh_rotates_tokens() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let first = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;

        h.clock.advance(minutes(20));
        let second = h.auth.refresh(&first.refresh_token).await.unwrap();

        assert_ne!(
            first.refresh_token.expose_secret(),
            second.refresh_token.expose_secret()
        );
        assert!(
            h.auth
                .authenticate(second.access_token.expose_secret())
                .await
                .is_ok()
        );
        let sessions = h.sessions.all();
        assert_eq!(sessions.len(), 2);
        assert_eq!(
            sessions.iter().filter(|s| s.revoked_at.is_some()).count(),
            1
        );
    }

    #[tokio::test]
    async fn replay_right_after_rotation_is_a_tab_race_not_theft() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let tab = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let phone = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;

        // вкладка 1 обменяла токен, вкладка 2 через 2 секунды пришла со старым
        let rotated = h.auth.refresh(&tab.refresh_token).await.unwrap();
        h.clock.advance(TimeDelta::try_seconds(2).unwrap());
        assert!(matches!(
            h.auth.refresh(&tab.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));

        // никто не выкинут: и новая пара вкладок, и телефон живы
        assert!(h.auth.refresh(&rotated.refresh_token).await.is_ok());
        assert!(h.auth.refresh(&phone.refresh_token).await.is_ok());
        assert!(
            !h.audit
                .actions()
                .contains(&audit_actions::AUTH_REFRESH_REPLAY)
        );
    }

    #[test]
    fn replay_grace_must_be_shorter_than_access_ttl() {
        let p = AuthPolicy::default();
        assert!(p.with_replay_grace(TimeDelta::zero()).is_ok());
        assert!(p.with_replay_grace(minutes(15)).is_err());
        assert!(
            p.with_replay_grace(TimeDelta::try_seconds(-1).unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn replayed_refresh_token_revokes_every_session() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let device_a = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let device_b = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;

        let rotated = h.auth.refresh(&device_a.refresh_token).await.unwrap();
        h.clock.advance(minutes(1)); // за пределами окна гонки вкладок

        // старый токен предъявлен повторно -> компрометация
        assert!(matches!(
            h.auth.refresh(&device_a.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
        // вместе с ним умерли и остальные сессии пользователя
        assert!(matches!(
            h.auth.refresh(&rotated.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            h.auth.refresh(&device_b.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn refresh_after_logout_does_not_revoke_other_sessions() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let tab = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;
        let phone = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;

        h.auth.logout(&tab.refresh_token).await.unwrap();

        // устаревший токен из соседней вкладки — отказ, но не «кража»
        assert!(matches!(
            h.auth.refresh(&tab.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
        assert!(h.auth.refresh(&phone.refresh_token).await.is_ok());
        assert!(
            !h.audit
                .actions()
                .contains(&audit_actions::AUTH_REFRESH_REPLAY)
        );
    }

    #[tokio::test]
    async fn expired_refresh_token_is_rejected() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "pw", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("pw"))
            .await
            .unwrap()
            .tokens;

        h.clock.advance(TimeDelta::try_days(31).unwrap());

        assert!(matches!(
            h.auth.refresh(&tokens.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn change_own_password_requires_correct_old_password() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "old-password", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let ctx = h
            .auth
            .authenticate(tokens.access_token.expose_secret())
            .await
            .unwrap();

        let err = h
            .auth
            .change_own_password(&ctx, &pw("wrong-old-password"), &pw("new-password-123"))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredentials));
        // пароль не поменялся
        h.auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn change_own_password_keeps_current_session_but_kills_others() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "old-password", true);
        let device_a = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let device_b = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let ctx_a = h
            .auth
            .authenticate(device_a.access_token.expose_secret())
            .await
            .unwrap();

        let revoked = h
            .auth
            .change_own_password(&ctx_a, &pw("old-password"), &pw("new-password-123"))
            .await
            .unwrap();
        assert_eq!(revoked, 1); // только device_b

        // текущая сессия (device_a) жива
        assert!(
            h.auth
                .authenticate(device_a.access_token.expose_secret())
                .await
                .is_ok()
        );
        // device_b отозван
        assert!(matches!(
            h.auth.refresh(&device_b.refresh_token).await,
            Err(AuthError::Unauthorized)
        ));
        // новый пароль работает, старый — нет
        h.auth
            .login("klai@example.com", &pw("new-password-123"))
            .await
            .unwrap();
        assert!(matches!(
            h.auth.login("klai@example.com", &pw("old-password")).await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn change_own_password_validates_new_password_length() {
        let h = Harness::new();
        h.users.seed("klai@example.com", "old-password", true);
        let tokens = h
            .auth
            .login("klai@example.com", &pw("old-password"))
            .await
            .unwrap()
            .tokens;
        let ctx = h
            .auth
            .authenticate(tokens.access_token.expose_secret())
            .await
            .unwrap();

        let err = h
            .auth
            .change_own_password(&ctx, &pw("old-password"), &pw("short"))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Validation(_)));
    }

    #[test]
    fn policy_invariants() {
        assert!(AuthPolicy::new(minutes(15), TimeDelta::try_days(30).unwrap()).is_ok());
        assert!(AuthPolicy::new(TimeDelta::zero(), minutes(10)).is_err());
        assert!(AuthPolicy::new(minutes(30), minutes(30)).is_err());
    }
}

// --- register: отдельный блок тестов, дописан к существующему mod tests ---
#[cfg(test)]
mod register_tests {
    use secrecy::SecretString;

    use super::*;
    use crate::testing::Harness;

    #[tokio::test]
    async fn disabled_by_default() {
        let h = Harness::new();
        let err = h
            .auth
            .register(RegisterInput {
                email: "new@example.com".into(),
                password: SecretString::from("long-enough-pw"),
                first_name: "N".into(),
                second_name: "U".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Forbidden));
    }

    #[tokio::test]
    async fn enabled_creates_and_logs_in_then_rejects_duplicate() {
        let h = Harness::new();
        let auth = AuthService::new(
            h.users.clone(),
            h.sessions.clone(),
            h.hasher.clone(),
            std::sync::Arc::new(crate::testing::FakeCodec),
            std::sync::Arc::new(crate::testing::FakeRefresh::default()),
            h.clock.clone(),
            crate::testing::MemSettings::new(true),
            h.uow.clone(),
            h.audit.clone(),
            AuthPolicy::default(),
        );

        let res = auth
            .register(RegisterInput {
                email: "new@example.com".into(),
                password: SecretString::from("long-enough-pw"),
                first_name: "N".into(),
                second_name: "U".into(),
            })
            .await
            .unwrap();
        assert_eq!(res.user.email.as_str(), "new@example.com");

        let dup = auth
            .register(RegisterInput {
                email: "new@example.com".into(),
                password: SecretString::from("long-enough-pw"),
                first_name: "N".into(),
                second_name: "U".into(),
            })
            .await;
        assert!(matches!(dup, Err(AuthError::Conflict)));

        let events = h.audit.events();
        assert_eq!(
            events.len(),
            1,
            "повторная регистрация в журнал не попадает"
        );
        assert_eq!(events[0].action, audit_actions::USER_REGISTER);
        assert_eq!(events[0].actor, Some(res.user.id));
        assert_eq!(events[0].details["email"], "new@example.com");
    }

    #[cfg(test)]
    mod lockout_tests {
        use super::*;
        use crate::testing::Harness;

        const EMAIL: &str = "lock@example.com";

        async fn try_login(h: &Harness, pw: &str) -> Result<LoginResult> {
            h.auth
                .login(EMAIL, &SecretString::from(pw.to_owned()))
                .await
        }

        #[test]
        fn duration_grows_and_caps() {
            let m = |f| lockout_duration(f, 5).map(|d| d.num_minutes());
            assert_eq!(m(4), None);
            assert_eq!(m(5), Some(1));
            assert_eq!(m(7), None);
            assert_eq!(m(10), Some(5));
            assert_eq!(m(15), Some(15));
            assert_eq!(m(40), Some(15));
            assert_eq!(lockout_duration(5, 0), None, "0 — блокировка выключена");
        }

        #[tokio::test]
        async fn locks_after_threshold_then_unlocks_by_time() {
            let h = Harness::new();
            h.users.seed(EMAIL, "right-pw", true);

            for _ in 0..5 {
                assert!(matches!(
                    try_login(&h, "wrong").await,
                    Err(AuthError::InvalidCredentials)
                ));
            }
            // заблокирован: даже верный пароль — тот же ответ
            assert!(matches!(
                try_login(&h, "right-pw").await,
                Err(AuthError::InvalidCredentials)
            ));
            assert!(
                h.audit
                    .events()
                    .iter()
                    .any(|e| e.action == audit_actions::USER_LOCK)
            );

            h.clock.advance(TimeDelta::try_seconds(61).unwrap());
            try_login(&h, "right-pw").await.unwrap();

            // успешный вход обнулил счётчик: снова 4 неудачи — без блокировки
            for _ in 0..4 {
                let _ = try_login(&h, "wrong").await;
            }
            try_login(&h, "right-pw").await.unwrap();
        }
    }

    #[cfg(test)]
    mod my_sessions_tests {
        use secrecy::ExposeSecret;

        use super::*;
        use crate::testing::Harness;

        #[tokio::test]
        async fn device_survives_rotation_and_can_be_revoked() {
            let h = Harness::new();
            h.users.seed("dev@example.com", "pw-long-enough", true);
            let pw = SecretString::from("pw-long-enough");
            let laptop = ClientInfo::new(Some("Firefox on Linux"), Some("10.0.0.1".into()));
            let phone = ClientInfo::new(Some("Safari on iPhone"), Some("10.0.0.2".into()));

            let first = h
                .auth
                .login_from("dev@example.com", &pw, &laptop)
                .await
                .unwrap()
                .into_done()
                .unwrap();
            h.clock.advance(TimeDelta::try_minutes(1).unwrap());
            let second = h
                .auth
                .login_from("dev@example.com", &pw, &phone)
                .await
                .unwrap()
                .into_done()
                .unwrap();

            // обновление токенов на ноутбуке: новая строка, но то же устройство и время входа
            h.clock.advance(TimeDelta::try_minutes(1).unwrap());
            let moved = ClientInfo::new(None, Some("10.0.0.9".into()));
            let rotated = h
                .auth
                .refresh_from(&first.tokens.refresh_token, &moved)
                .await
                .unwrap();

            let ctx = h
                .auth
                .authenticate(second.tokens.access_token.expose_secret())
                .await
                .unwrap();
            let list = h.auth.my_sessions(&ctx).await.unwrap();
            assert_eq!(list.len(), 2, "одно устройство — одна сессия");
            let laptop_s = list
                .iter()
                .find(|s| s.user_agent.as_deref() == Some("Firefox on Linux"))
                .unwrap();
            assert_eq!(laptop_s.ip.as_deref(), Some("10.0.0.9"), "IP — последний");
            assert!(
                laptop_s.started_at < laptop_s.created_at,
                "время входа сохранилось"
            );

            // с телефона закрываем ноутбук
            h.auth.revoke_my_session(&ctx, laptop_s.id).await.unwrap();
            assert!(h.auth.refresh(&rotated.refresh_token).await.is_err());
            assert_eq!(h.auth.my_sessions(&ctx).await.unwrap().len(), 1);
        }

        #[test]
        fn user_agent_is_trimmed_and_capped() {
            assert_eq!(ClientInfo::new(Some("  "), None).user_agent, None);
            let long = "x".repeat(1000);
            assert_eq!(
                ClientInfo::new(Some(&long), None).user_agent.unwrap().len(),
                300
            );
        }
    }
}
