[English](README.md) | **Русский** | [Қазақша](README.kk.md)

# auth-client

Клиент сервиса авторизации для браузерных (WASM) приложений. Подключил крейт —
и не пишешь вход, выход и обновление токенов сам.

```rust
use auth_client::{AuthClient, Method, auth_types::{PageDto, UserDto}};

let client = AuthClient::browser("https://auth.example.com");
client.on_session_change(|logged_in| { /* обновить интерфейс */ });

client.login("anna@example.com", "пароль").await?;
let me: UserDto = client.me().await?;
let users: PageDto<UserDto> = client.get("/users?page=1").await?;
client.logout().await;
```

Что делает за тебя:

- **refresh-токен — в httpOnly-cookie** (режим cookie сервера): JavaScript
  страницы его не видит;
- **access-токен** (15 минут) — в `TokenStore`: по умолчанию `localStorage`
  (общий для вкладок), можно `MemoryStore` или своё;
- **401 → обновить токен → повторить** — один раз и незаметно для вызывающего;
- **single-flight**: одновременные 401 запускают одно обновление;
- **гонка вкладок**: если соседняя вкладка обновила токен чуть раньше, берётся её
  токен, а не выход из системы.

Ядро ничего не знает об UI-фреймворках: в `on_session_change` подключается
Leptos-сигнал, Yew-стейт и т.п. Пример на Leptos — `apps/admin-ui`.

## Требования к серверу

- адрес страницы — в `api.allowed_origins`;
- страница и сервер на одном сайте (cookie `SameSite=Strict`), например
  `admin.example.com` и `auth.example.com`;
- в проде — HTTPS (cookie `Secure`; по http браузеры пускают её только на `localhost`).

Ошибки — `ClientError`: `Unauthorized` (пора на вход), `Http { status, message }`
(сообщение сервера) и `Network`.
