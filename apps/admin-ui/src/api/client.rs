//! Клиент к auth-server.
//!
//! Все запросы с токеном идут через `Api::request`: на 401 он один раз
//! обновляет access-токен через `/auth/refresh` и повторяет запрос.
//!
//! Refresh-токен живёт в httpOnly-cookie (режим cookie сервера, заголовок
//! `X-Auth-Cookie: 1`): JavaScript его не видит, браузер сам прикладывает его к
//! `/auth/*`. Обновление single-flight внутри вкладки, а между вкладками
//! выручает общий access-токен в localStorage и окно гонки на сервере.

use std::{cell::RefCell, time::Duration};

use futures::future::{FutureExt, LocalBoxFuture, Shared};
use gloo_net::http::{Method, Request, RequestBuilder, Response};
use leptos::prelude::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use web_sys::RequestCredentials;

use super::ApiError;
use crate::auth::{self, types::TokenPairDto, Session, SessionState};

pub const API_BASE: &str = "http://localhost:8080";

/// Заголовок, включающий на сервере режим cookie для refresh-токена.
const COOKIE_MODE_HEADER: &str = "X-Auth-Cookie";

/// Сколько ждать, прежде чем решить, что refresh действительно не удался:
/// за это время соседняя вкладка, выигравшая гонку, успевает сохранить новый токен.
const TAB_RACE_WAIT: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

// ---------- низкий уровень ----------

fn url(path: &str) -> String {
    format!("{API_BASE}{path}")
}

/// Не-2xx -> `ApiError::Http` с сообщением сервера.
async fn check(resp: Response) -> Result<Response, ApiError> {
    if resp.ok() {
        return Ok(resp);
    }
    let status = resp.status();
    let message = resp
        .json::<ErrorBody>()
        .await
        .map(|b| b.error)
        .unwrap_or_else(|_| format!("HTTP {status}"));
    Err(ApiError::Http { status, message })
}

/// Пустое тело читается как `null`, поэтому `T = ()` работает для ответов без тела.
async fn parse<T: DeserializeOwned>(resp: Response) -> Result<T, ApiError> {
    let text = resp.text().await?;
    let text = if text.is_empty() { "null" } else { &text };
    serde_json::from_str(text).map_err(|e| ApiError::Network(e.to_string()))
}

fn build(
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> Result<Request, ApiError> {
    let mut builder = RequestBuilder::new(&url(path)).method(method);
    if let Some(token) = token {
        builder = builder.header("Authorization", &format!("Bearer {token}"));
    }
    finish(builder, body)
}

/// Запрос к `/auth/*` в режиме cookie: браузер приложит и примет refresh-cookie.
/// `credentials: include` нужен, потому что админка и сервер на разных портах.
fn build_auth(path: &str, body: Option<&serde_json::Value>) -> Result<Request, ApiError> {
    let builder = RequestBuilder::new(&url(path))
        .method(Method::POST)
        .header(COOKIE_MODE_HEADER, "1")
        .credentials(RequestCredentials::Include);
    finish(builder, body)
}

fn finish(builder: RequestBuilder, body: Option<&serde_json::Value>) -> Result<Request, ApiError> {
    Ok(match body {
        Some(b) => builder.json(b)?,
        None => builder.build()?,
    })
}

fn to_json<B: Serialize>(body: &B) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(body).map_err(|e| ApiError::Network(e.to_string()))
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

/// Пауза без блокировки: таймер браузера + oneshot-канал.
async fn sleep(duration: Duration) {
    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    set_timeout(
        move || {
            let _ = tx.send(());
        },
        duration,
    );
    let _ = rx.await;
}

// ---------- single-flight refresh ----------

type RefreshFuture = Shared<LocalBoxFuture<'static, Result<Session, ApiError>>>;

thread_local! {
    /// Текущий запрос на обновление токенов, если он идёт. В браузере код
    /// выполняется в одном потоке, поэтому хватает RefCell (Mutex не нужен).
    static REFRESH: RefCell<Option<RefreshFuture>> = const { RefCell::new(None) };
}

async fn refresh_request() -> Result<Session, ApiError> {
    let resp = build_auth("/auth/refresh", None)?.send().await?;
    let pair: TokenPairDto = parse(check(resp).await?).await?;
    Ok(pair.into())
}

/// Токен в localStorage, если он отличается от `stale` — значит, его уже
/// обновила другая вкладка.
fn newer_in_storage(stale: &str) -> Option<Session> {
    auth::load_session().filter(|s| s.access_token != stale)
}

// ---------- клиент ----------

/// Клиент API. `Copy`, поэтому его можно спокойно передавать в замыкания и `spawn_local`.
#[derive(Clone, Copy)]
pub struct Api {
    session: SessionState,
}

pub fn provide_api() {
    provide_context(Api {
        session: auth::use_session(),
    });
}

pub fn use_api() -> Api {
    use_context::<Api>().expect("Api не предоставлен — забыли provide_api()?")
}

impl Api {
    /// Запрос с access-токеном; на 401 — refresh и один повтор.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, ApiError> {
        let session = self.session.get().ok_or(ApiError::Unauthorized)?;
        let resp = build(
            method.clone(),
            path,
            Some(&session.access_token),
            body.as_ref(),
        )?
        .send()
        .await?;
        if resp.status() != 401 {
            return parse(check(resp).await?).await;
        }

        let fresh = self.refresh(&session).await?;
        let resp = build(method, path, Some(&fresh.access_token), body.as_ref())?
            .send()
            .await?;
        if resp.status() == 401 {
            // свежий токен тоже отвергнут: сессию отозвали или аккаунт отключили
            self.session.clear();
            return Err(ApiError::Unauthorized);
        }
        parse(check(resp).await?).await
    }

    /// GET с токеном.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.request(Method::GET, path, None).await
    }

    /// POST/PUT/PATCH с JSON-телом и токеном.
    pub async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        self.request(method, path, Some(to_json(body)?)).await
    }

    /// DELETE с токеном, без тела.
    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        self.request(Method::DELETE, path, None).await
    }

    /// POST к `/auth/*` в режиме cookie (вход, выход): без access-токена,
    /// refresh-cookie браузер ставит и прикладывает сам.
    pub async fn post_auth<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, ApiError> {
        let body = body.map(to_json).transpose()?;
        let resp = build_auth(path, body.as_ref())?.send().await?;
        parse(check(resp).await?).await
    }

    /// `stale` — сессия, с которой запрос получил 401.
    async fn refresh(&self, stale: &Session) -> Result<Session, ApiError> {
        // localStorage общий для вкладок: если токен там уже другой, его обновил
        // параллельный запрос или другая вкладка — берём готовый, без запроса.
        match auth::load_session() {
            None => {
                // другая вкладка вышла
                self.session.clear();
                return Err(ApiError::Unauthorized);
            }
            Some(current) if current.access_token != stale.access_token => {
                self.session.set(current.clone());
                return Ok(current);
            }
            Some(_) => {}
        }

        let session = self.session;
        let stale_access = stale.access_token.clone();
        let fut = REFRESH.with(|slot| {
            slot.borrow_mut()
                .get_or_insert_with(|| {
                    async move {
                        let mut result = refresh_request().await;
                        if matches!(result, Err(ApiError::Http { status: 401, .. })) {
                            // Возможно, соседняя вкладка обновила токен на долю секунды
                            // раньше, и сервер счёл наш запрос гонкой. Даём ей сохранить
                            // результат и проверяем localStorage, прежде чем выходить.
                            sleep(TAB_RACE_WAIT).await;
                            if let Some(newer) = newer_in_storage(&stale_access) {
                                result = Ok(newer);
                            }
                        }
                        match &result {
                            Ok(fresh) => session.set(fresh.clone()),
                            // сеть упала — сессию не трогаем, можно повторить позже
                            Err(ApiError::Network(_)) => {}
                            // сервер отверг refresh-cookie — выходим
                            Err(_) => session.clear(),
                        }
                        REFRESH.with(|slot| slot.borrow_mut().take());
                        result
                    }
                    .boxed_local()
                    .shared()
                })
                .clone()
        });
        match fut.await {
            Ok(fresh) => Ok(fresh),
            Err(ApiError::Network(e)) => Err(ApiError::Network(e)),
            Err(_) => Err(ApiError::Unauthorized),
        }
    }
}
