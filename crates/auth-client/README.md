**English** | [Русский](README.ru.md) | [Қазақша](README.kk.md)

# auth-client

Browser (WASM) client for the auth server. Add the crate and you don't write
login, logout and token refresh yourself.

```rust
use auth_client::{AuthClient, Method, auth_types::{PageDto, UserDto}};

let client = AuthClient::browser("https://auth.example.com");
client.on_session_change(|logged_in| { /* update your UI */ });

client.login("anna@example.com", "password").await?;
let me: UserDto = client.me().await?;
let users: PageDto<UserDto> = client.get("/users?page=1").await?;
client.logout().await;
```

What it does for you:

- the **refresh token lives in an httpOnly cookie** (the server's cookie mode):
  page JavaScript cannot read it;
- the **access token** (15 minutes) is kept in a `TokenStore` — `localStorage` by
  default (shared by tabs), or `MemoryStore`, or your own;
- **401 → refresh → retry** once, invisibly to the caller;
- **single-flight**: concurrent 401s trigger one refresh;
- **tab race**: if another tab refreshed a moment earlier, its token is reused
  instead of logging the user out.

The core knows nothing about UI frameworks: `on_session_change` is where you
plug a Leptos signal, Yew state and so on. `apps/admin-ui` is an example (Leptos).

## Server requirements

- the page origin is listed in `api.allowed_origins`;
- the page and the server are on the same site (the cookie is
  `SameSite=Strict`), e.g. `admin.example.com` and `auth.example.com`;
- HTTPS in production (the cookie is `Secure`; browsers allow it on
  `http://localhost` only).

Errors are `ClientError`: `Unauthorized` (go to login), `Http { status, message }`
(the server's message) and `Network`.
