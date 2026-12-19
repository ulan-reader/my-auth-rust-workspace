use std::{
    cell::RefCell,
    collections::HashMap,
    sync::{Arc, Mutex},
};

use auth_types::{
    COOKIE_MODE_HEADER, ForgotPasswordRequest, LoginChallengeDto, LoginRequest,
    LoginTwoFactorRequest, MyPermissionsResponse, ResendVerificationRequest, ResetPasswordRequest,
    Secret, SessionDto, TokenPairDto, UserDto, VerifyEmailRequest,
};
use futures::future::{FutureExt, LocalBoxFuture, Shared};
use gloo_net::http::{Method, Request, RequestBuilder, Response};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_bindgen::JsValue;
use web_sys::RequestCredentials;

use crate::{ClientError, LocalStorageStore, TokenStore};

/// Сколько ждать, прежде чем решить, что refresh действительно не удался:
/// за это время соседняя вкладка, выигравшая гонку, успевает сохранить новый токен.
const TAB_RACE_WAIT_MS: i32 = 500;

type Listener = Box<dyn Fn(bool) + Send + Sync>;

struct Inner {
    base_url: String,
    store: Box<dyn TokenStore>,
    listeners: Mutex<Vec<Listener>>,
}

/// Итог `AuthClient::login`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginStep {
    /// Вошли, токен сохранён.
    Done,
    /// Пароль верный, нужен код 2FA: `login_two_factor(challenge, code)`.
    TwoFactor { challenge: String },
}

/// `/auth/login` отвечает либо токенами, либо (2FA) токеном шага.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum LoginResponse {
    Tokens(TokenPairDto),
    Challenge(LoginChallengeDto),
}

/// Клиент сервиса авторизации. Дешёвый `Clone` (внутри `Arc`), `Send + Sync`.
#[derive(Clone)]
pub struct AuthClient(Arc<Inner>);

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

// ---------- создание и состояние ----------

impl AuthClient {
    /// `base_url` — адрес сервера без завершающего `/`, например `https://auth.example.com`.
    pub fn new(base_url: impl Into<String>, store: impl TokenStore + 'static) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        Self(Arc::new(Inner {
            base_url,
            store: Box::new(store),
            listeners: Mutex::new(Vec::new()),
        }))
    }

    /// Для браузера: access-токен в localStorage (общий для вкладок).
    pub fn browser(base_url: impl Into<String>) -> Self {
        Self::new(base_url, LocalStorageStore::default())
    }

    pub fn base_url(&self) -> &str {
        &self.0.base_url
    }

    /// Есть ли сохранённый access-токен. Он может быть уже просрочен — это не
    /// страшно: первый же запрос обновит его по refresh-cookie или вернёт
    /// [`ClientError::Unauthorized`].
    pub fn is_logged_in(&self) -> bool {
        self.0.store.load().is_some()
    }

    /// Подписка на вход (`true`) и выход (`false`), в том числе на выход из-за
    /// неудачного обновления токена. Сюда подключают реактивность UI.
    pub fn on_session_change(&self, listener: impl Fn(bool) + Send + Sync + 'static) {
        if let Ok(mut l) = self.0.listeners.lock() {
            l.push(Box::new(listener));
        }
    }

    fn notify(&self, logged_in: bool) {
        if let Ok(listeners) = self.0.listeners.lock() {
            for l in listeners.iter() {
                l(logged_in);
            }
        }
    }

    fn set_token(&self, access_token: &str) {
        self.0.store.save(access_token);
        self.notify(true);
    }

    fn clear_session(&self) {
        self.0.store.clear();
        self.notify(false);
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.0.base_url)
    }
}

// ---------- вход, выход, профиль ----------

impl AuthClient {
    /// Вход. Access-токен сохраняется в хранилище, refresh — в httpOnly-cookie.
    ///
    /// Если у пользователя включена 2FA, сессии ещё нет: вернётся
    /// `LoginStep::TwoFactor` — спросите код и вызовите `login_two_factor`.
    pub async fn login(&self, email: &str, password: &str) -> Result<LoginStep, ClientError> {
        let body = LoginRequest {
            email: email.to_owned(),
            password: Secret::new(password),
        };
        match self.post_auth("/auth/login", Some(&body)).await? {
            LoginResponse::Tokens(pair) => {
                self.set_token(&pair.access_token);
                Ok(LoginStep::Done)
            }
            LoginResponse::Challenge(c) => Ok(LoginStep::TwoFactor {
                challenge: c.challenge,
            }),
        }
    }

    /// Второй шаг входа: код из приложения-аутентификатора или резервный код.
    pub async fn login_two_factor(&self, challenge: &str, code: &str) -> Result<(), ClientError> {
        let body = LoginTwoFactorRequest {
            challenge: Secret::new(challenge),
            code: Secret::new(code),
        };
        let pair: TokenPairDto = self.post_auth("/auth/login/2fa", Some(&body)).await?;
        self.set_token(&pair.access_token);
        Ok(())
    }

    /// Выход: гасит сессию на сервере (он же стирает cookie) и локально.
    /// Ошибку сервера не возвращает — локально выход случается в любом случае.
    pub async fn logout(&self) {
        let _ = self.post_auth::<(), ()>("/auth/logout", None).await;
        self.clear_session();
    }

    /// «Забыли пароль?»: сервер пришлёт письмо со ссылкой, если адрес
    /// зарегистрирован. Ответ одинаковый для любого адреса.
    pub async fn forgot_password(&self, email: &str) -> Result<(), ClientError> {
        let body = ForgotPasswordRequest {
            email: email.to_owned(),
        };
        self.post_public("/auth/password/forgot", &body).await
    }

    /// Новый пароль по токену из ссылки в письме. После этого все сессии
    /// пользователя закрыты — нужно войти с новым паролем.
    pub async fn reset_password(&self, token: &str, new_password: &str) -> Result<(), ClientError> {
        let body = ResetPasswordRequest {
            token: Secret::new(token),
            new_password: Secret::new(new_password),
        };
        self.post_public("/auth/password/reset", &body).await
    }

    /// Подтверждение email по токену из ссылки в письме.
    pub async fn verify_email(&self, token: &str) -> Result<(), ClientError> {
        let body = VerifyEmailRequest {
            token: Secret::new(token),
        };
        self.post_public("/auth/email/verify", &body).await
    }

    /// Прислать письмо подтверждения ещё раз. Ответ одинаковый для любого адреса.
    pub async fn resend_verification(&self, email: &str) -> Result<(), ClientError> {
        let body = ResendVerificationRequest {
            email: email.to_owned(),
        };
        self.post_public("/auth/email/resend", &body).await
    }

    /// Текущий пользователь с его ролями.
    pub async fn me(&self) -> Result<UserDto, ClientError> {
        self.get("/auth/me").await
    }

    /// Мои устройства: активные сессии, текущая отмечена `current`.
    pub async fn my_sessions(&self) -> Result<Vec<SessionDto>, ClientError> {
        self.get("/auth/me/sessions").await
    }

    /// Выйти на одном своём устройстве.
    pub async fn revoke_my_session(&self, id: i64) -> Result<(), ClientError> {
        self.delete(&format!("/auth/me/sessions/{id}")).await
    }

    /// Права текущего пользователя: без `scope` — только глобальные,
    /// с `scope` — глобальные плюс назначенные в этой области.
    pub async fn my_permissions(&self, scope: Option<&str>) -> Result<Vec<String>, ClientError> {
        let q = query(&[("scope", scope.unwrap_or(""))]);
        let path = if q.is_empty() {
            "/auth/me/permissions".to_owned()
        } else {
            format!("/auth/me/permissions?{q}")
        };
        let dto: MyPermissionsResponse = self.get(&path).await?;
        Ok(dto.permissions)
    }
}

// ---------- запросы с токеном ----------

impl AuthClient {
    /// GET с access-токеном. `path` — от корня сервера: `/users?page=2`.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.request(Method::GET, path, None).await
    }

    /// POST/PUT/PATCH с JSON-телом и access-токеном.
    pub async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T, ClientError> {
        self.request(method, path, Some(to_json(body)?)).await
    }

    /// DELETE с access-токеном, без тела.
    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.request(Method::DELETE, path, None).await
    }

    /// Запрос с access-токеном; на 401 — обновление токена и один повтор.
    /// Для ответа без тела бери `T = ()`.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, ClientError> {
        let token = self.0.store.load().ok_or(ClientError::Unauthorized)?;
        let resp = self
            .build(method.clone(), path, Some(&token), body.as_ref())?
            .send()
            .await?;
        if resp.status() != 401 {
            return parse(check(resp).await?).await;
        }

        let fresh = self.refresh(&token).await?;
        let resp = self
            .build(method, path, Some(&fresh), body.as_ref())?
            .send()
            .await?;
        if resp.status() == 401 {
            // свежий токен тоже отвергнут: сессию отозвали или аккаунт отключили
            self.clear_session();
            return Err(ClientError::Unauthorized);
        }
        parse(check(resp).await?).await
    }

    fn build(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Result<Request, ClientError> {
        let mut builder = RequestBuilder::new(&self.url(path)).method(method);
        if let Some(token) = token {
            builder = builder.header("Authorization", &format!("Bearer {token}"));
        }
        finish(builder, body)
    }

    /// POST без токена и без cookie — для эндпоинтов, где пользователь ещё не вошёл.
    async fn post_public<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ClientError> {
        let body = to_json(body)?;
        let builder = RequestBuilder::new(&self.url(path)).method(Method::POST);
        let resp = finish(builder, Some(&body))?.send().await?;
        parse(check(resp).await?).await
    }

    /// POST к `/auth/*` в режиме cookie: браузер приложит и примет refresh-cookie.
    /// `credentials: include` — потому что страница и сервер обычно на разных
    /// портах/поддоменах.
    async fn post_auth<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, ClientError> {
        let body = body.map(to_json).transpose()?;
        let builder = RequestBuilder::new(&self.url(path))
            .method(Method::POST)
            .header(COOKIE_MODE_HEADER, "1")
            .credentials(RequestCredentials::Include);
        let resp = finish(builder, body.as_ref())?.send().await?;
        parse(check(resp).await?).await
    }
}

// ---------- обновление токена ----------

type RefreshFuture = Shared<LocalBoxFuture<'static, Result<String, ClientError>>>;

thread_local! {
    /// Идущие сейчас обновления токена, по адресу сервера. В браузере код
    /// выполняется в одном потоке, поэтому хватает RefCell (Mutex не нужен).
    static REFRESH: RefCell<HashMap<String, RefreshFuture>> = RefCell::new(HashMap::new());
}

impl AuthClient {
    /// `stale` — access-токен, с которым запрос получил 401. Возвращает новый.
    async fn refresh(&self, stale: &str) -> Result<String, ClientError> {
        // Хранилище общее для вкладок: если токен там уже другой, его обновил
        // параллельный запрос или другая вкладка — берём готовый, без запроса.
        match self.0.store.load() {
            None => {
                // другая вкладка вышла
                self.clear_session();
                return Err(ClientError::Unauthorized);
            }
            Some(current) if current != stale => return Ok(current),
            Some(_) => {}
        }

        let key = self.0.base_url.clone();
        let fut = REFRESH.with(|slot| {
            slot.borrow_mut()
                .entry(key.clone())
                .or_insert_with(|| {
                    let client = self.clone();
                    let stale = stale.to_owned();
                    async move {
                        let mut result = client.refresh_request().await;
                        if matches!(result, Err(ClientError::Http { status: 401, .. })) {
                            // Возможно, соседняя вкладка обновила токен чуть раньше и
                            // сервер счёл наш запрос гонкой. Даём ей сохранить результат.
                            sleep_ms(TAB_RACE_WAIT_MS).await;
                            if let Some(newer) = client.0.store.load().filter(|t| *t != stale) {
                                result = Ok(newer);
                            }
                        }
                        match &result {
                            Ok(fresh) => client.set_token(fresh),
                            // сеть упала — сессию не трогаем, можно повторить позже
                            Err(ClientError::Network(_)) => {}
                            // сервер отверг refresh-cookie — выходим
                            Err(_) => client.clear_session(),
                        }
                        REFRESH.with(|slot| slot.borrow_mut().remove(&key));
                        result
                    }
                    .boxed_local()
                    .shared()
                })
                .clone()
        });
        match fut.await {
            Ok(fresh) => Ok(fresh),
            Err(ClientError::Network(e)) => Err(ClientError::Network(e)),
            Err(_) => Err(ClientError::Unauthorized),
        }
    }

    async fn refresh_request(&self) -> Result<String, ClientError> {
        let pair: TokenPairDto = self.post_auth::<(), _>("/auth/refresh", None).await?;
        Ok(pair.access_token)
    }
}

// ---------- мелочи ----------

/// Не-2xx -> `ClientError::Http` с сообщением сервера.
async fn check(resp: Response) -> Result<Response, ClientError> {
    if resp.ok() {
        return Ok(resp);
    }
    let status = resp.status();
    let message = resp
        .json::<ErrorBody>()
        .await
        .map(|b| b.error)
        .unwrap_or_else(|_| format!("HTTP {status}"));
    Err(ClientError::Http { status, message })
}

/// Пустое тело читается как `null`, поэтому `T = ()` работает для ответов без тела.
async fn parse<T: DeserializeOwned>(resp: Response) -> Result<T, ClientError> {
    let text = resp.text().await?;
    let text = if text.is_empty() { "null" } else { &text };
    serde_json::from_str(text).map_err(|e| ClientError::Network(e.to_string()))
}

fn finish(
    builder: RequestBuilder,
    body: Option<&serde_json::Value>,
) -> Result<Request, ClientError> {
    Ok(match body {
        Some(b) => builder.json(b)?,
        None => builder.build()?,
    })
}

fn to_json<B: Serialize>(body: &B) -> Result<serde_json::Value, ClientError> {
    serde_json::to_value(body).map_err(|e| ClientError::Network(e.to_string()))
}

/// Пауза на таймере браузера (`setTimeout`), без блокировки потока.
async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let scheduled = web_sys::window().is_some_and(|w| {
            w.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms)
                .is_ok()
        });
        if !scheduled {
            // нет window (не браузер) — не ждём
            let _ = resolve.call0(&JsValue::NULL);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// Строка запроса из пар «ключ=значение»; пустые значения пропускаются.
/// `query(&[("page", "2"), ("search", "анна")])` -> `"page=2&search=%D0%B0..."`.
pub fn query(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encoding (RFC 3986): всё, кроме `A-Z a-z 0-9 - _ . ~`, — в `%XX`.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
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

    #[test]
    fn query_skips_empty_and_encodes_unicode() {
        assert_eq!(query(&[("page", "2"), ("search", "")]), "page=2");
        assert_eq!(
            query(&[("scope", "space:wiki"), ("q", "ан")]),
            "scope=space%3Awiki&q=%D0%B0%D0%BD"
        );
    }
}
