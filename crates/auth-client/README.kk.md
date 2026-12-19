[English](README.md) | [Русский](README.ru.md) | **Қазақша**

# auth-client

Браузерлік (WASM) қосымшаларға арналған авторизация сервисінің клиенті. Крейтті
қоссаңыз болды — кіруді, шығуды және токендерді жаңартуды өзіңіз жазбайсыз.

```rust
use auth_client::{AuthClient, Method, auth_types::{PageDto, UserDto}};

let client = AuthClient::browser("https://auth.example.com");
client.on_session_change(|logged_in| { /* интерфейсті жаңарту */ });

client.login("anna@example.com", "құпиясөз").await?;
let me: UserDto = client.me().await?;
let users: PageDto<UserDto> = client.get("/users?page=1").await?;
client.logout().await;
```

Сіз үшін не істейді:

- **refresh-токен httpOnly-cookie ішінде** (сервердің cookie режимі): бет
  JavaScript-і оны көрмейді;
- **access-токен** (15 минут) `TokenStore` ішінде: әдепкі бойынша `localStorage`
  (қойындыларға ортақ), `MemoryStore` немесе өзіңіздікі;
- **401 → жаңарту → қайталау** — бір рет, шақырушыға байқатпай;
- **single-flight**: бір мезгілдегі 401-лер бір ғана жаңартуды іске қосады;
- **қойындылар жарысы**: көрші қойынды токенді сәл ертерек жаңартса, жүйеден
  шығарудың орнына соның токені алынады.

Ядро UI-фреймворктер туралы ештеңе білмейді: `on_session_change` ішіне Leptos
сигналы, Yew күйі т.б. қосылады. Leptos мысалы — `apps/admin-ui`.

## Серверге қойылатын талаптар

- бет мекенжайы `api.allowed_origins` ішінде;
- бет пен сервер бір сайтта (cookie `SameSite=Strict`), мысалы
  `admin.example.com` және `auth.example.com`;
- продта HTTPS (cookie `Secure`; http арқылы браузерлер оны тек `localhost`-та жібереді).

Қателер — `ClientError`: `Unauthorized` (кіру керек), `Http { status, message }`
(сервер хабары) және `Network`.
