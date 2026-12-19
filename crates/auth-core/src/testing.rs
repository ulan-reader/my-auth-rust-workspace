//! In-memory заглушки портов для тестов use-case'ов (только `cfg(test)`).
//! Хеш пароля в заглушках — `hash:<пароль>`, токены — простые строки.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use secrecy::{ExposeSecret, SecretString};

use crate::{
    AuthError, Result,
    domain::*,
    ports::*,
    service::{AccessService, AuthPolicy, AuthService, Ports},
};

// ---------- транзакции ----------

/// Mem-репозитории пишут сразу, откатить их нельзя — атомарность проверяют
/// интеграционные тесты auth-postgres. Здесь только считаем begin/commit:
/// коммитит ли сервис и не открывает ли транзакцию, когда отказывает на проверках.
#[derive(Default)]
pub struct MemUnitOfWork {
    begun: AtomicU64,
    committed: Arc<AtomicU64>,
    fail_commit: AtomicBool,
}

impl MemUnitOfWork {
    pub fn begun(&self) -> u64 {
        self.begun.load(Ordering::SeqCst)
    }

    pub fn committed(&self) -> u64 {
        self.committed.load(Ordering::SeqCst)
    }

    /// Все следующие `commit` вернут `Internal` — как если бы БД упала на коммите.
    pub fn fail_commits(&self) {
        self.fail_commit.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl UnitOfWork for MemUnitOfWork {
    async fn begin(&self) -> Result<Box<dyn Tx>> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(MemTx {
            committed: self.committed.clone(),
            fail_commit: self.fail_commit.load(Ordering::SeqCst),
        }))
    }
}

pub struct MemTx {
    committed: Arc<AtomicU64>,
    fail_commit: bool,
}

#[async_trait]
impl Tx for MemTx {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn commit(self: Box<Self>) -> Result<()> {
        if self.fail_commit {
            return Err(AuthError::internal(std::io::Error::other(
                "commit отклонён заглушкой",
            )));
        }
        self.committed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

// ---------- часы ----------

pub struct FakeClock(Mutex<DateTime<Utc>>);

impl FakeClock {
    pub fn new() -> Arc<Self> {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
        Arc::new(Self(Mutex::new(start)))
    }

    pub fn advance(&self, by: TimeDelta) {
        let mut now = self.0.lock().unwrap();
        *now += by;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

// ---------- крипто ----------

#[derive(Default)]
pub struct FakeHasher {
    pub dummy_calls: AtomicU64,
}

#[async_trait]
impl PasswordHasher for FakeHasher {
    async fn hash(&self, password: &SecretString) -> Result<PasswordHash> {
        Ok(PasswordHash::new(format!(
            "hash:{}",
            password.expose_secret()
        )))
    }

    async fn verify(&self, password: &SecretString, hash: &PasswordHash) -> Result<bool> {
        Ok(hash.as_str() == format!("hash:{}", password.expose_secret()))
    }

    async fn verify_dummy(&self, _password: &SecretString) {
        self.dummy_calls.fetch_add(1, Ordering::SeqCst);
    }
}

/// Токен = `user:session:iat:exp`. Подписи нет, но срок и формат проверяются.
pub struct FakeCodec;

impl AccessTokenVerifier for FakeCodec {
    fn decode(&self, token: &str, now: DateTime<Utc>) -> Result<AccessClaims> {
        let parts: Vec<i64> = token
            .split(':')
            .map(str::parse::<i64>)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| AuthError::Unauthorized)?;
        let &[user, session, iat, exp] = parts.as_slice() else {
            return Err(AuthError::Unauthorized);
        };
        let issued_at = DateTime::from_timestamp(iat, 0).ok_or(AuthError::Unauthorized)?;
        let expires_at = DateTime::from_timestamp(exp, 0).ok_or(AuthError::Unauthorized)?;
        if expires_at <= now {
            return Err(AuthError::Unauthorized);
        }
        Ok(AccessClaims {
            user_id: UserId(user),
            session_id: SessionId(session),
            issued_at,
            expires_at,
        })
    }
}

impl AccessTokenCodec for FakeCodec {
    fn encode(&self, c: &AccessClaims) -> Result<String> {
        Ok(format!(
            "{}:{}:{}:{}",
            c.user_id.0,
            c.session_id.0,
            c.issued_at.timestamp(),
            c.expires_at.timestamp()
        ))
    }
}

#[derive(Default)]
pub struct FakeRefresh(AtomicU64);

impl RefreshTokenProvider for FakeRefresh {
    fn issue(&self) -> Result<IssuedRefreshToken> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("rt-{n}");
        Ok(IssuedRefreshToken {
            hash: TokenHash::new(format!("h({token})")),
            token: SecretString::from(token),
        })
    }

    fn hash(&self, token: &SecretString) -> TokenHash {
        TokenHash::new(format!("h({})", token.expose_secret()))
    }
}

// ---------- пользователи ----------

#[derive(Default)]
pub struct MemUsers {
    rows: Mutex<Vec<(User, PasswordHash)>>,
    next_id: AtomicI64,
}

impl MemUsers {
    /// Флаг 2FA у пользователя (в Postgres он вычисляется из таблицы TOTP).
    pub fn set_two_factor(&self, id: UserId, enabled: bool) {
        if let Some(row) = self
            .rows
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(u, _)| u.id == id)
        {
            row.0.two_factor_enabled = enabled;
        }
    }

    /// Добавляет пользователя; пароль хранится в формате, который понимает `FakeHasher`.
    pub fn seed(&self, email: &str, password: &str, is_active: bool) -> User {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let user = User {
            id: UserId(id),
            email: Email::parse(email).unwrap(),
            first_name: "Test".into(),
            second_name: "User".into(),
            is_active,
            email_verified: true,
            failed_logins: 0,
            locked_until: None,
            two_factor_enabled: false,
        };
        self.rows
            .lock()
            .unwrap()
            .push((user.clone(), PasswordHash::new(format!("hash:{password}"))));
        user
    }
}

#[async_trait]
impl UserRepository for MemUsers {
    async fn find_by_id(&self, id: UserId) -> Result<Option<User>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|(u, _)| u.id == id)
            .map(|(u, _)| u.clone()))
    }

    async fn find_credentials_by_email(&self, email: &Email) -> Result<Option<UserCredentials>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|(u, _)| &u.email == email)
            .map(|(u, h)| UserCredentials {
                user: u.clone(),
                password_hash: h.clone(),
            }))
    }

    async fn list(&self, req: &PageRequest) -> Result<Page<User>> {
        let rows = self.rows.lock().unwrap();
        let needle = req.search.as_deref().map(str::to_lowercase);
        let matched: Vec<User> = rows
            .iter()
            .map(|(u, _)| u)
            .filter(|u| match &needle {
                None => true,
                Some(n) => {
                    u.email.as_str().contains(n.as_str())
                        || u.first_name.to_lowercase().contains(n.as_str())
                        || u.second_name.to_lowercase().contains(n.as_str())
                }
            })
            .cloned()
            .collect();
        let total = matched.len() as i64;
        let items = matched
            .into_iter()
            .skip(req.offset() as usize)
            .take(req.per_page as usize)
            .collect();
        Ok(Page::new(items, req, total))
    }

    async fn create(&self, _tx: &mut dyn Tx, new: &NewUser) -> Result<User> {
        let mut rows = self.rows.lock().unwrap();
        if rows.iter().any(|(u, _)| u.email == new.email) {
            return Err(AuthError::Conflict);
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let user = User {
            id: UserId(id),
            email: new.email.clone(),
            first_name: new.first_name.clone(),
            second_name: new.second_name.clone(),
            is_active: true,
            email_verified: true,
            failed_logins: 0,
            locked_until: None,
            two_factor_enabled: false,
        };
        rows.push((user.clone(), new.password_hash.clone()));
        Ok(user)
    }

    async fn update(&self, _tx: &mut dyn Tx, id: UserId, upd: &UserUpdate) -> Result<User> {
        let mut rows = self.rows.lock().unwrap();
        // сначала существование (как WHERE id = $N в реальной БД), потом конфликт email —
        // иначе чужой email, случайно совпавший с переданным, маскирует NotFound
        if !rows.iter().any(|(u, _)| u.id == id) {
            return Err(AuthError::NotFound);
        }
        if rows.iter().any(|(u, _)| u.id != id && u.email == upd.email) {
            return Err(AuthError::Conflict);
        }
        let (user, _) = rows.iter_mut().find(|(u, _)| u.id == id).unwrap();
        user.email = upd.email.clone();
        user.first_name = upd.first_name.clone();
        user.second_name = upd.second_name.clone();
        Ok(user.clone())
    }

    async fn set_password_hash(
        &self,
        _tx: &mut dyn Tx,
        id: UserId,
        hash: &PasswordHash,
    ) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.1 = hash.clone();
        Ok(())
    }

    async fn set_active(&self, _tx: &mut dyn Tx, id: UserId, active: bool) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.0.is_active = active;
        Ok(())
    }

    async fn set_email_verified(&self, _tx: &mut dyn Tx, id: UserId, verified: bool) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.0.email_verified = verified;
        Ok(())
    }

    async fn record_failed_login(&self, id: UserId) -> Result<u32> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.0.failed_logins += 1;
        Ok(row.0.failed_logins)
    }

    async fn set_locked_until(
        &self,
        _tx: &mut dyn Tx,
        id: UserId,
        until: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.0.locked_until = Some(until);
        Ok(())
    }

    async fn clear_login_failures(&self, _tx: &mut dyn Tx, id: UserId) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(u, _)| u.id == id)
            .ok_or(AuthError::NotFound)?;
        row.0.failed_logins = 0;
        row.0.locked_until = None;
        Ok(())
    }

    async fn delete(&self, _tx: &mut dyn Tx, id: UserId) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(u, _)| u.id != id);
        if rows.len() == before {
            Err(AuthError::NotFound)
        } else {
            Ok(())
        }
    }
}

// ---------- сессии ----------

#[derive(Default)]
pub struct MemSessions {
    rows: Mutex<Vec<(Session, TokenHash)>>,
    next_id: AtomicI64,
}

impl MemSessions {
    pub fn all(&self) -> Vec<Session> {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .map(|(s, _)| s.clone())
            .collect()
    }
}

#[async_trait]
impl SessionRepository for MemSessions {
    async fn create(&self, _tx: &mut dyn Tx, new: &NewSession) -> Result<Session> {
        let id = SessionId(self.next_id.fetch_add(1, Ordering::SeqCst) + 1);
        let session = Session {
            id,
            user_id: new.user_id,
            created_at: new.created_at,
            expires_at: new.expires_at,
            started_at: new.started_at,
            user_agent: new.user_agent.clone(),
            ip: new.ip.clone(),
            revoked_at: None,
            rotated: false,
        };
        self.rows
            .lock()
            .unwrap()
            .push((session.clone(), new.token_hash.clone()));
        Ok(session)
    }

    async fn find_by_id(&self, id: SessionId) -> Result<Option<Session>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|(s, _)| s.id == id)
            .map(|(s, _)| s.clone()))
    }

    async fn find_by_token_hash(&self, hash: &TokenHash) -> Result<Option<Session>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows.iter().find(|(_, h)| h == hash).map(|(s, _)| s.clone()))
    }

    async fn list_active(&self, user: UserId, now: DateTime<Utc>) -> Result<Vec<Session>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .map(|(s, _)| s)
            .filter(|s| s.user_id == user && s.is_active(now))
            .cloned()
            .collect())
    }

    async fn rotate(
        &self,
        _tx: &mut dyn Tx,
        old: SessionId,
        next: &NewSession,
        now: DateTime<Utc>,
    ) -> Result<Session> {
        let mut rows = self.rows.lock().unwrap();
        let old_row = rows
            .iter_mut()
            .find(|(s, _)| s.id == old)
            .ok_or(AuthError::NotFound)?;
        if old_row.0.revoked_at.is_some() {
            return Err(AuthError::Conflict);
        }
        old_row.0.revoked_at = Some(now);
        old_row.0.rotated = true;

        let id = SessionId(self.next_id.fetch_add(1, Ordering::SeqCst) + 1);
        let session = Session {
            id,
            user_id: next.user_id,
            created_at: next.created_at,
            expires_at: next.expires_at,
            started_at: next.started_at,
            user_agent: next.user_agent.clone(),
            ip: next.ip.clone(),
            revoked_at: None,
            rotated: false,
        };
        rows.push((session.clone(), next.token_hash.clone()));
        Ok(session)
    }

    async fn revoke(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        session: SessionId,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|(s, _)| s.id == session && s.user_id == user)
            .ok_or(AuthError::NotFound)?;
        if row.0.revoked_at.is_none() {
            row.0.revoked_at = Some(now);
        }
        Ok(())
    }

    async fn revoke_all_for_user(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        now: DateTime<Utc>,
    ) -> Result<u64> {
        let mut rows = self.rows.lock().unwrap();
        let mut revoked = 0;
        for (s, _) in rows
            .iter_mut()
            .filter(|(s, _)| s.user_id == user && s.revoked_at.is_none())
        {
            s.revoked_at = Some(now);
            revoked += 1;
        }
        Ok(revoked)
    }

    async fn purge_stale(&self, _tx: &mut dyn Tx, before: DateTime<Utc>) -> Result<u64> {
        let mut rows = self.rows.lock().unwrap();
        let before_count = rows.len();
        rows.retain(|(s, _)| {
            let stale = s.expires_at < before || s.revoked_at.is_some_and(|r| r < before);
            !stale
        });
        Ok((before_count - rows.len()) as u64)
    }

    async fn revoke_all_for_user_except(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        except: SessionId,
        now: DateTime<Utc>,
    ) -> Result<u64> {
        let mut rows = self.rows.lock().unwrap();
        let mut revoked = 0;
        for (s, _) in rows
            .iter_mut()
            .filter(|(s, _)| s.user_id == user && s.id != except && s.revoked_at.is_none())
        {
            s.revoked_at = Some(now);
            revoked += 1;
        }
        Ok(revoked)
    }
}

// ---------- права ----------

type Grant = (UserId, Option<ScopeId>, PermissionCode);

#[derive(Default)]
pub struct MemPermissions {
    grants: Mutex<Vec<Grant>>,
}

impl MemPermissions {
    pub fn grant(&self, user: UserId, scope: Option<&str>, code: &str) {
        self.grants.lock().unwrap().push((
            user,
            scope.map(|s| ScopeId::parse(s).unwrap()),
            PermissionCode::parse(code).unwrap(),
        ));
    }
}

#[async_trait]
impl PermissionRepository for MemPermissions {
    async fn list(&self) -> Result<Vec<Permission>> {
        Ok(Vec::new())
    }

    async fn effective_for_user(
        &self,
        user: UserId,
        scope: Option<&ScopeId>,
    ) -> Result<std::collections::HashSet<PermissionCode>> {
        let grants = self.grants.lock().unwrap();
        Ok(grants
            .iter()
            .filter(|(u, s, _)| *u == user && (s.is_none() || s.as_ref() == scope))
            .map(|(_, _, c)| c.clone())
            .collect())
    }
}

// ---------- всё вместе ----------

pub struct Harness {
    pub clock: Arc<FakeClock>,
    pub users: Arc<MemUsers>,
    pub sessions: Arc<MemSessions>,
    pub hasher: Arc<FakeHasher>,
    pub permissions: Arc<MemPermissions>,
    pub auth: AuthService,
    pub access: AccessService,
    pub uow: Arc<MemUnitOfWork>,
    pub audit: Arc<MemAudit>,
    pub mailer: Arc<FakeMailer>,
    pub email_tokens: Arc<MemEmailTokens>,
    /// Общие для `auth` и `ports()`: поменял здесь — видно везде.
    pub settings: Arc<MemSettings>,
    pub two_factor: Arc<MemTwoFactor>,
    pub totp: Arc<FakeTotp>,
}

impl Harness {
    pub fn new() -> Self {
        let clock = FakeClock::new();
        let users = Arc::new(MemUsers::default());
        let sessions = Arc::new(MemSessions::default());
        let hasher = Arc::new(FakeHasher::default());
        let permissions = Arc::new(MemPermissions::default());
        let uow = Arc::new(MemUnitOfWork::default());
        let audit = Arc::new(MemAudit::default());
        let settings = MemSettings::new(false);
        let users_for_2fa = users.clone();

        let auth = AuthService::new(
            users.clone(),
            sessions.clone(),
            hasher.clone(),
            Arc::new(FakeCodec),
            Arc::new(FakeRefresh::default()),
            clock.clone(),
            settings.clone(),
            uow.clone(),
            audit.clone(),
            AuthPolicy::default(),
        );

        let access = AccessService::new(permissions.clone());

        Self {
            clock,
            users,
            sessions,
            hasher,
            permissions,
            auth,
            access,
            uow,
            audit,
            mailer: Arc::new(FakeMailer::default()),
            email_tokens: Arc::new(MemEmailTokens::default()),
            settings,
            two_factor: Arc::new(MemTwoFactor::new(users_for_2fa)),
            totp: Arc::new(FakeTotp::default()),
        }
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Harness {
    /// Порты для сборки всего приложения (например, `ApiState::from_ports` в
    /// HTTP-тестах). Пользователи, сессии, права, часы и журнал — общие с
    /// `Harness`: что засеяно через него, видно и через `Ports`.
    pub fn ports(&self) -> Ports {
        Ports {
            users: self.users.clone(),
            roles: Arc::new(MemRoles::default()),
            assignments: Arc::new(MemAssignments::default()),
            permissions: self.permissions.clone(),
            sessions: self.sessions.clone(),
            hasher: self.hasher.clone(),
            access_tokens: Arc::new(FakeCodec),
            refresh_tokens: Arc::new(FakeRefresh::default()),
            clock: self.clock.clone(),
            settings: self.settings.clone(),
            setup: Arc::new(MemSetup),
            uow: self.uow.clone(),
            audit: self.audit.clone(),
            mailer: self.mailer.clone(),
            email_tokens: self.email_tokens.clone(),
            two_factor: self.two_factor.clone(),
            totp: self.totp.clone(),
        }
    }
}

// ---------- почта и одноразовые ссылки ----------

/// Письма не уходят, а копятся — тест читает их через `sent()`.
#[derive(Default)]
pub struct FakeMailer {
    sent: Mutex<Vec<OutgoingMail>>,
}

impl FakeMailer {
    pub fn sent(&self) -> Vec<OutgoingMail> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl Mailer for FakeMailer {
    async fn send(&self, mail: &OutgoingMail) -> Result<()> {
        self.sent.lock().unwrap().push(mail.clone());
        Ok(())
    }
}

#[derive(Default)]
pub struct MemEmailTokens {
    /// (токен, когда использован)
    rows: Mutex<Vec<(NewEmailToken, Option<DateTime<Utc>>)>>,
}

#[async_trait]
impl EmailTokenRepository for MemEmailTokens {
    async fn create(&self, _tx: &mut dyn Tx, new: &NewEmailToken) -> Result<()> {
        self.rows.lock().unwrap().push((new.clone(), None));
        Ok(())
    }

    async fn invalidate_for_user(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<()> {
        for (t, used) in self.rows.lock().unwrap().iter_mut() {
            if t.user_id == user && t.purpose == purpose && used.is_none() {
                *used = Some(now);
            }
        }
        Ok(())
    }

    async fn find_valid(
        &self,
        hash: &TokenHash,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|(t, used)| {
                t.token_hash == *hash
                    && t.purpose == purpose
                    && used.is_none()
                    && t.expires_at > now
            })
            .map(|(t, _)| t.user_id))
    }

    async fn consume(
        &self,
        _tx: &mut dyn Tx,
        hash: &TokenHash,
        purpose: EmailTokenPurpose,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>> {
        let mut rows = self.rows.lock().unwrap();
        let found = rows.iter_mut().find(|(t, used)| {
            t.token_hash == *hash && t.purpose == purpose && used.is_none() && t.expires_at > now
        });
        Ok(found.map(|(t, used)| {
            *used = Some(now);
            t.user_id
        }))
    }
}

// ---------- 2FA ----------

/// TOTP без криптографии: код шага = номер шага (30 с) по модулю миллиона.
#[derive(Default)]
pub struct FakeTotp {
    issued: AtomicI64,
}

impl FakeTotp {
    /// Верный код для момента `now`.
    pub fn code_at(now: DateTime<Utc>) -> String {
        format!("{:06}", (now.timestamp() / 30).rem_euclid(1_000_000))
    }
}

impl TotpCrypto for FakeTotp {
    fn is_available(&self) -> bool {
        true
    }

    fn generate_secret(&self) -> Result<SecretString> {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(SecretString::from(format!("SECRET{n}")))
    }

    fn verify(&self, _secret: &SecretString, code: &str, now: DateTime<Utc>) -> Option<i64> {
        let step = now.timestamp() / 30;
        (step - 1..=step + 1).find(|s| format!("{:06}", s.rem_euclid(1_000_000)) == code)
    }

    fn encrypt(&self, secret: &SecretString) -> Result<String> {
        Ok(format!("enc:{}", secret.expose_secret()))
    }

    fn decrypt(&self, encrypted: &str) -> Result<SecretString> {
        encrypted
            .strip_prefix("enc:")
            .map(|s| SecretString::from(s.to_owned()))
            .ok_or(AuthError::Unauthorized)
    }

    fn backup_code(&self) -> Result<SecretString> {
        let n = self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(SecretString::from(format!("bk{n:02}-code")))
    }
}

/// Хранилище TOTP в памяти; флаг `two_factor_enabled` у `MemUsers` держит в
/// согласии само (как вычисляемое поле в Postgres).
pub struct MemTwoFactor {
    users: Arc<MemUsers>,
    /// user -> (зашифрованный секрет, подтверждён, последний шаг)
    totp: Mutex<HashMap<UserId, (String, bool, Option<i64>)>>,
    /// (user, хеш, использован)
    backup: Mutex<Vec<(UserId, TokenHash, bool)>>,
}

impl MemTwoFactor {
    pub fn new(users: Arc<MemUsers>) -> Self {
        Self {
            users,
            totp: Mutex::default(),
            backup: Mutex::default(),
        }
    }
}

#[async_trait]
impl TwoFactorRepository for MemTwoFactor {
    async fn find(&self, user: UserId) -> Result<Option<TotpRecord>> {
        Ok(self
            .totp
            .lock()
            .unwrap()
            .get(&user)
            .map(|(secret, confirmed, _)| TotpRecord {
                user_id: user,
                secret_encrypted: secret.clone(),
                confirmed: *confirmed,
            }))
    }

    async fn save_pending(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        secret_encrypted: &str,
        _now: DateTime<Utc>,
    ) -> Result<()> {
        let mut totp = self.totp.lock().unwrap();
        if totp.get(&user).is_some_and(|r| r.1) {
            return Err(AuthError::Conflict);
        }
        totp.insert(user, (secret_encrypted.to_owned(), false, None));
        Ok(())
    }

    async fn confirm(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        step: i64,
        _now: DateTime<Utc>,
    ) -> Result<()> {
        let mut totp = self.totp.lock().unwrap();
        let row = totp.get_mut(&user).ok_or(AuthError::NotFound)?;
        row.1 = true;
        row.2 = Some(step);
        self.users.set_two_factor(user, true);
        Ok(())
    }

    async fn advance_step(&self, _tx: &mut dyn Tx, user: UserId, step: i64) -> Result<bool> {
        let mut totp = self.totp.lock().unwrap();
        let row = totp.get_mut(&user).ok_or(AuthError::NotFound)?;
        if row.2.is_some_and(|last| last >= step) {
            return Ok(false);
        }
        row.2 = Some(step);
        Ok(true)
    }

    async fn delete(&self, _tx: &mut dyn Tx, user: UserId) -> Result<()> {
        self.totp.lock().unwrap().remove(&user);
        self.backup.lock().unwrap().retain(|(u, _, _)| *u != user);
        self.users.set_two_factor(user, false);
        Ok(())
    }

    async fn replace_backup_codes(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        hashes: &[TokenHash],
    ) -> Result<()> {
        let mut backup = self.backup.lock().unwrap();
        backup.retain(|(u, _, _)| *u != user);
        backup.extend(hashes.iter().map(|h| (user, h.clone(), false)));
        Ok(())
    }

    async fn use_backup_code(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        hash: &TokenHash,
        _now: DateTime<Utc>,
    ) -> Result<bool> {
        let mut backup = self.backup.lock().unwrap();
        match backup
            .iter_mut()
            .find(|(u, h, used)| *u == user && h == hash && !*used)
        {
            Some(row) => {
                row.2 = true;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn backup_codes_left(&self, user: UserId) -> Result<u32> {
        Ok(self
            .backup
            .lock()
            .unwrap()
            .iter()
            .filter(|(u, _, used)| *u == user && !*used)
            .count() as u32)
    }
}

// ---------- первоначальная настройка ----------

/// Настройка уже выполнена: `/setup` для HTTP-тестов «закрыт».
pub struct MemSetup;

#[async_trait]
impl SetupRepository for MemSetup {
    async fn is_completed(&self) -> Result<bool> {
        Ok(true)
    }

    async fn create_first_admin(&self, _new: &NewUser, _now: DateTime<Utc>) -> Result<User> {
        Err(AuthError::NotFound)
    }
}

// ---------- назначения ролей ----------

use std::collections::HashMap;

#[derive(Default)]
pub struct MemAssignments {
    rows: Mutex<Vec<(UserId, RoleAssignment)>>,
}

impl MemAssignments {
    /// Быстро выдаёт пользователю роль (подготовка тестов).
    pub fn seed(&self, user: UserId, role_code: &str, scope: Option<&str>) {
        let mut rows = self.rows.lock().unwrap();
        let role = Role {
            id: RoleId(rows.len() as i64 + 1),
            code: RoleCode::parse(role_code).unwrap(),
            name: role_code.to_owned(),
            scope: if scope.is_some() {
                RoleScope::Scoped
            } else {
                RoleScope::Global
            },
        };
        rows.push((
            user,
            RoleAssignment {
                role,
                scope: scope.map(|s| ScopeId::parse(s).unwrap()),
            },
        ));
    }
}

#[async_trait]
impl AssignmentRepository for MemAssignments {
    async fn for_users(&self, users: &[UserId]) -> Result<HashMap<UserId, Vec<RoleAssignment>>> {
        let rows = self.rows.lock().unwrap();
        let mut map: HashMap<UserId, Vec<RoleAssignment>> = HashMap::new();
        for (user, assignment) in rows.iter().filter(|(u, _)| users.contains(u)) {
            map.entry(*user).or_default().push(assignment.clone());
        }
        Ok(map)
    }

    async fn assign(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        role: RoleId,
        scope: Option<&ScopeId>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .iter()
            .any(|(u, a)| *u == user && a.role.id == role && a.scope.as_ref() == scope)
        {
            return Err(AuthError::Conflict);
        }
        let code = format!("role-{}", role.0);
        rows.push((
            user,
            RoleAssignment {
                role: Role {
                    id: role,
                    code: RoleCode::parse(&code).unwrap(),
                    name: code,
                    scope: if scope.is_some() {
                        RoleScope::Scoped
                    } else {
                        RoleScope::Global
                    },
                },
                scope: scope.cloned(),
            },
        ));
        Ok(())
    }

    async fn unassign(
        &self,
        _tx: &mut dyn Tx,
        user: UserId,
        role: RoleId,
        scope: Option<&ScopeId>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|(u, a)| !(*u == user && a.role.id == role && a.scope.as_ref() == scope));
        Ok(())
    }

    async fn revoke_all_in_scope(&self, _tx: &mut dyn Tx, scope: &ScopeId) -> Result<u64> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|(_, a)| a.scope.as_ref() != Some(scope));
        Ok((before - rows.len()) as u64)
    }
}

// ---------- роли ----------

#[derive(Default)]
pub struct MemRoles {
    rows: Mutex<Vec<Role>>,
    role_permissions: Mutex<Vec<(RoleId, Permission)>>,
    next_role_id: AtomicI64,
    next_perm_id: AtomicI64,
}

#[async_trait]
impl RoleRepository for MemRoles {
    async fn lock(&self, _tx: &mut dyn Tx, id: RoleId) -> Result<Option<LockedRole>> {
        let Some(role) = self.find_by_id(id).await? else {
            return Ok(None);
        };
        Ok(Some(LockedRole {
            role,
            permissions: self.permissions_of(id).await?,
        }))
    }

    async fn find_by_id(&self, id: RoleId) -> Result<Option<Role>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .cloned())
    }

    async fn list(&self, req: &PageRequest) -> Result<Page<Role>> {
        let rows = self.rows.lock().unwrap();
        let needle = req.search.as_deref().map(str::to_lowercase);
        let matched: Vec<Role> = rows
            .iter()
            .filter(|r| match &needle {
                None => true,
                Some(n) => {
                    r.code.as_str().contains(n.as_str())
                        || r.name.to_lowercase().contains(n.as_str())
                }
            })
            .cloned()
            .collect();
        let total = matched.len() as i64;
        let items = matched
            .into_iter()
            .skip(req.offset() as usize)
            .take(req.per_page as usize)
            .collect();
        Ok(Page::new(items, req, total))
    }

    async fn create(&self, _tx: &mut dyn Tx, new: &NewRole) -> Result<Role> {
        let mut rows = self.rows.lock().unwrap();
        if rows.iter().any(|r| r.code == new.code) {
            return Err(AuthError::Conflict);
        }
        let id = RoleId(self.next_role_id.fetch_add(1, Ordering::SeqCst) + 1);
        let role = Role {
            id,
            code: new.code.clone(),
            name: new.name.clone(),
            scope: new.scope,
        };
        rows.push(role.clone());
        Ok(role)
    }

    async fn update(&self, _tx: &mut dyn Tx, id: RoleId, upd: &RoleUpdate) -> Result<Role> {
        let mut rows = self.rows.lock().unwrap();
        if rows.iter().any(|r| r.id != id && r.code == upd.code) {
            return Err(AuthError::Conflict);
        }
        let role = rows
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(AuthError::NotFound)?;
        role.code = upd.code.clone();
        role.name = upd.name.clone();
        Ok(role.clone())
    }

    async fn delete(&self, _tx: &mut dyn Tx, id: RoleId) -> Result<()> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|r| r.id != id);
        if rows.len() == before {
            return Err(AuthError::NotFound);
        }
        self.role_permissions
            .lock()
            .unwrap()
            .retain(|(r, _)| *r != id);
        Ok(())
    }

    async fn permissions_of(&self, role: RoleId) -> Result<Vec<Permission>> {
        Ok(self
            .role_permissions
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| *r == role)
            .map(|(_, p)| p.clone())
            .collect())
    }

    async fn set_permissions(
        &self,
        _tx: &mut dyn Tx,
        role: RoleId,
        permission_ids: &[PermissionId],
    ) -> Result<Vec<Permission>> {
        // упрощённая заглушка: считаем описание неизвестным; в auth-postgres
        // это реальный join с таблицей permissions
        let mut rp = self.role_permissions.lock().unwrap();
        rp.retain(|(r, _)| *r != role);
        let mut result = Vec::new();
        for id in permission_ids {
            let perm = Permission {
                id: *id,
                code: PermissionCode::parse(&format!("perm-{}", id.0)).unwrap(),
                description: String::new(),
            };
            rp.push((role, perm.clone()));
            result.push(perm);
        }
        let _ = self.next_perm_id.load(Ordering::SeqCst); // зарезервировано на будущее
        Ok(result)
    }
}

// ---------- настройки ----------

pub struct MemSettings(Mutex<RuntimeSettings>);

impl MemSettings {
    pub fn new(allow_self_registration: bool) -> Arc<Self> {
        Arc::new(Self(Mutex::new(RuntimeSettings {
            allow_self_registration,
            email_verification: EmailVerificationMode::Off,
        })))
    }

    /// Для тестов: поменять настройки без транзакции и прав.
    pub fn set(&self, f: impl FnOnce(&mut RuntimeSettings)) {
        f(&mut self.0.lock().unwrap());
    }
}

#[async_trait]
impl SettingsRepository for MemSettings {
    async fn get(&self) -> Result<RuntimeSettings> {
        Ok(*self.0.lock().unwrap())
    }

    async fn set_allow_self_registration(&self, _tx: &mut dyn Tx, allowed: bool) -> Result<()> {
        self.0.lock().unwrap().allow_self_registration = allowed;
        Ok(())
    }

    async fn set_email_verification(
        &self,
        _tx: &mut dyn Tx,
        mode: EmailVerificationMode,
    ) -> Result<()> {
        self.0.lock().unwrap().email_verification = mode;
        Ok(())
    }
}

// ---------- аудит ----------

/// Заглушка не откатывает записи вместе с `MemTx`: проверять откат — дело
/// интеграционных тестов на Postgres.
#[derive(Default)]
pub struct MemAudit {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemAudit {
    /// Все записанные события, в порядке записи.
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn actions(&self) -> Vec<&'static str> {
        self.events().iter().map(|e| e.action).collect()
    }
}

#[async_trait]
impl AuditRepository for MemAudit {
    async fn record(&self, _tx: &mut dyn Tx, event: &AuditEvent) -> Result<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }

    async fn list(&self, filter: &AuditFilter, req: &PageRequest) -> Result<Page<AuditRecord>> {
        let events = self.events.lock().unwrap();
        let matching: Vec<AuditRecord> = events
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, e)| {
                filter.actor.is_none_or(|a| e.actor == Some(a))
                    && filter.action.as_deref().is_none_or(|a| e.action == a)
                    && filter
                        .target_type
                        .as_deref()
                        .is_none_or(|t| e.target_type == t)
                    && filter.target_id.is_none_or(|t| e.target_id == Some(t))
            })
            .map(|(i, e)| AuditRecord {
                id: i as i64 + 1,
                at: Utc::now(),
                actor: e.actor,
                action: e.action.to_owned(),
                target_type: e.target_type.to_owned(),
                target_id: e.target_id,
                scope: e.scope.clone(),
                details: e.details.clone(),
            })
            .collect();
        let total = matching.len() as i64;
        let items = matching
            .into_iter()
            .skip(req.offset() as usize)
            .take(req.per_page as usize)
            .collect();
        Ok(Page::new(items, req, total))
    }
}
