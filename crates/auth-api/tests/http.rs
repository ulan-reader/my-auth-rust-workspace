//! HTTP-тесты роутера целиком: настоящие маршруты, экстракторы, коды ошибок,
//! cookie-режим и CORS — поверх in-memory фейков ядра (`auth_core::testing`),
//! без базы и без сети. Запросы прогоняются через `tower::ServiceExt::oneshot`.

use std::net::SocketAddr;

use auth_api::{ApiConfig, ApiState, rate_limit::RateLimitConfig, router};
use auth_core::{
    service::{AuthPolicy, EmailLinks},
    testing::Harness,
};
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:3000";
const EMAIL: &str = "anna@example.com";
const PASSWORD: &str = "correct-horse";

fn app(h: &Harness) -> Router {
    let links = EmailLinks::new(
        "http://app.test/reset-password?token={token}",
        "http://app.test/verify-email?token={token}",
    )
    .unwrap();
    let state = ApiState::from_ports(&h.ports(), AuthPolicy::default(), None, Some(links));
    let cfg = ApiConfig {
        allowed_origins: vec![ORIGIN.into()],
        // тесты шлют много запросов с одного «IP» — лимит не должен мешать
        rate_limit: RateLimitConfig {
            per_second: 1,
            burst_size: 1000,
            trusted_proxies: Vec::new(),
        },
        ..ApiConfig::default()
    };
    router(state, &cfg).expect("роутер собирается")
}

fn request(
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = match body {
        Some(j) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(j.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    // rate limit берёт IP из ConnectInfo — его кладёт axum::serve, в тестах — мы
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    req
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, body)
}

fn login_body() -> Value {
    json!({ "email": EMAIL, "password": PASSWORD })
}

/// Значение `refresh_token=...` из Set-Cookie (и вся строка cookie целиком).
fn refresh_cookie(headers: &HeaderMap) -> (String, String) {
    let line = headers
        .get(header::SET_COOKIE)
        .expect("есть Set-Cookie")
        .to_str()
        .unwrap()
        .to_owned();
    let value = line
        .strip_prefix("refresh_token=")
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_owned();
    (value, line)
}

const COOKIE_MODE: (&str, &str) = ("x-auth-cookie", "1");

#[tokio::test]
async fn login_json_mode_returns_refresh_token_in_body() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);

    let (status, headers, body) = send(
        &app,
        request(Method::POST, "/auth/login", &[], Some(login_body())),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());
    assert!(headers.get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn login_cookie_mode_sets_httponly_cookie_and_hides_token() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);

    let (status, headers, body) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[COOKIE_MODE],
            Some(login_body()),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert!(body["access_token"].is_string());
    assert!(
        body.get("refresh_token").is_none(),
        "в теле токена быть не должно"
    );
    let (value, line) = refresh_cookie(&headers);
    assert!(!value.is_empty());
    for attr in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/auth"] {
        assert!(line.contains(attr), "{attr} в {line}");
    }
}

#[tokio::test]
async fn refresh_reads_cookie_only_with_consent_header() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let (_, headers, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[COOKIE_MODE],
            Some(login_body()),
        ),
    )
    .await;
    let (token, _) = refresh_cookie(&headers);
    let cookie = format!("refresh_token={token}");

    // без заголовка cookie игнорируется (защита от CSRF)
    let (status, _, _) = send(
        &app,
        request(Method::POST, "/auth/refresh", &[("cookie", &cookie)], None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // с заголовком — новая пара, новая cookie
    let (status, headers, body) = send(
        &app,
        request(
            Method::POST,
            "/auth/refresh",
            &[COOKIE_MODE, ("cookie", &cookie)],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["access_token"].is_string());
    let (next, _) = refresh_cookie(&headers);
    assert_ne!(next, token);
}

#[tokio::test]
async fn logout_in_cookie_mode_clears_cookie() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let (_, headers, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[COOKIE_MODE],
            Some(login_body()),
        ),
    )
    .await;
    let (token, _) = refresh_cookie(&headers);
    let cookie = format!("refresh_token={token}");

    let (status, headers, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/logout",
            &[COOKIE_MODE, ("cookie", &cookie)],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (value, line) = refresh_cookie(&headers);
    assert!(value.is_empty());
    assert!(line.contains("Max-Age=0"));

    // токен вышедшей сессии больше не обновляется
    let (status, _, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/refresh",
            &[COOKIE_MODE, ("cookie", &cookie)],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_password_is_401_with_json_error() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);

    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[],
            Some(json!({ "email": EMAIL, "password": "wrong-password" })),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        body["error"].is_string(),
        "ошибка — JSON вида {{\"error\": ...}}"
    );
}

#[tokio::test]
async fn me_requires_bearer_token() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);

    let (status, _, _) = send(&app, request(Method::GET, "/auth/me", &[], None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, _, login) = send(
        &app,
        request(Method::POST, "/auth/login", &[], Some(login_body())),
    )
    .await;
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let (status, _, me) = send(
        &app,
        request(Method::GET, "/auth/me", &[("authorization", &bearer)], None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["email"], EMAIL);
    assert!(me["roles"].is_array());
}

#[tokio::test]
async fn admin_routes_check_permissions() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let (_, _, login) = send(
        &app,
        request(Method::POST, "/auth/login", &[], Some(login_body())),
    )
    .await;
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());

    // вошёл, но прав на список пользователей нет
    let (status, _, _) = send(
        &app,
        request(Method::GET, "/users", &[("authorization", &bearer)], None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cors_allows_credentials_only_for_configured_origin() {
    let h = Harness::new();
    let app = app(&h);
    let preflight = |origin: &str| {
        request(
            Method::OPTIONS,
            "/auth/refresh",
            &[
                ("origin", origin),
                ("access-control-request-method", "POST"),
                ("access-control-request-headers", "x-auth-cookie"),
            ],
            None,
        )
    };

    let (_, headers, _) = send(&app, preflight(ORIGIN)).await;
    assert_eq!(headers["access-control-allow-origin"], ORIGIN);
    assert_eq!(headers["access-control-allow-credentials"], "true");
    assert!(
        headers["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .contains("x-auth-cookie")
    );

    let (_, headers, _) = send(&app, preflight("https://evil.example")).await;
    assert!(headers.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn forgot_password_answers_the_same_for_any_email() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let forgot = |email: &str| {
        request(
            Method::POST,
            "/auth/password/forgot",
            &[],
            Some(json!({ "email": email })),
        )
    };

    let (known, _, _) = send(&app, forgot(EMAIL)).await;
    let (unknown, _, _) = send(&app, forgot("nobody@example.com")).await;
    assert_eq!(known, StatusCode::ACCEPTED);
    assert_eq!(unknown, StatusCode::ACCEPTED);
    assert_eq!(
        h.mailer.sent().len(),
        1,
        "письмо — только существующему адресу"
    );
}

#[tokio::test]
async fn reset_password_with_bad_token_is_400() {
    let h = Harness::new();
    let app = app(&h);
    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/auth/password/reset",
            &[],
            Some(json!({ "token": "nope", "new_password": "new-password-1" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].is_string());
}

#[tokio::test]
async fn register_in_block_mode_needs_email_verification() {
    let h = Harness::new();
    h.settings.set(|s| {
        s.allow_self_registration = true;
        s.email_verification = auth_core::domain::EmailVerificationMode::Block;
    });
    let app = app(&h);
    let (status, _, body) = send(
        &app,
        request(
            Method::POST,
            "/auth/register",
            &[],
            Some(json!({
                "email": "new@example.com",
                "password": "long-enough-pw",
                "first_name": "N",
                "second_name": "U",
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["email_verification_required"], true);
    assert_eq!(h.mailer.sent().len(), 1, "письмо подтверждения ушло");

    let (status, _, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[],
            Some(json!({ "email": "new@example.com", "password": "long-enough-pw" })),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "без подтверждения не пускаем"
    );
}

#[tokio::test]
async fn my_sessions_show_device_and_ip() {
    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36";
    let (_, _, login) = send(
        &app,
        request(
            Method::POST,
            "/auth/login",
            &[("user-agent", ua)],
            Some(login_body()),
        ),
    )
    .await;
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());

    let (status, _, list) = send(
        &app,
        request(
            Method::GET,
            "/auth/me/sessions",
            &[("authorization", &bearer)],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["user_agent"], ua);
    assert_eq!(list[0]["ip"], "127.0.0.1");
    assert_eq!(list[0]["current"], true);

    let id = list[0]["id"].as_i64().unwrap();
    let (status, _, _) = send(
        &app,
        request(
            Method::DELETE,
            &format!("/auth/me/sessions/{id}"),
            &[("authorization", &bearer)],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &app,
        request(Method::GET, "/auth/me", &[("authorization", &bearer)], None),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "сессия закрыта — токен больше не работает"
    );
}

#[tokio::test]
async fn two_factor_login_in_two_steps() {
    use auth_core::{ports::Clock as _, testing::FakeTotp};

    let h = Harness::new();
    h.users.seed(EMAIL, PASSWORD, true);
    let app = app(&h);
    let (_, _, login) = send(
        &app,
        request(Method::POST, "/auth/login", &[], Some(login_body())),
    )
    .await;
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let auth = [("authorization", bearer.as_str())];

    let (status, _, setup) = send(
        &app,
        request(Method::POST, "/auth/me/2fa/setup", &auth, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(setup["qr_svg"].as_str().unwrap().contains("<svg"));

    let code = FakeTotp::code_at(h.clock.now());
    let (status, _, codes) = send(
        &app,
        request(
            Method::POST,
            "/auth/me/2fa/enable",
            &auth,
            Some(json!({ "code": code })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(codes["codes"].as_array().unwrap().len(), 10);
    h.clock.advance(chrono::TimeDelta::try_seconds(30).unwrap());

    // пароль верный — но токенов нет, только шаг «введите код»
    let (status, _, step) = send(
        &app,
        request(Method::POST, "/auth/login", &[], Some(login_body())),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(step["two_factor_required"], true);
    assert!(step.get("access_token").is_none());
    let challenge = step["challenge"].as_str().unwrap().to_owned();

    let (status, _, _) = send(
        &app,
        request(
            Method::POST,
            "/auth/login/2fa",
            &[],
            Some(json!({ "challenge": challenge, "code": "000000" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, tokens) = send(
        &app,
        request(
            Method::POST,
            "/auth/login/2fa",
            &[],
            Some(json!({ "challenge": challenge, "code": FakeTotp::code_at(h.clock.now()) })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(tokens["access_token"].is_string());
}
