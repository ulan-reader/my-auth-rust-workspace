**English** | [Русский](README.ru.md) | [Қазақша](README.kk.md)

# auth-types

Wire types of the auth HTTP API: the request and response bodies of `/auth`,
`/users`, `/roles`, `/permissions`, `/audit`, `/settings` and `/setup`.

The server (`auth-api`) serializes exactly these structs, and clients
(`apps/admin-ui`, other Rust/WASM projects) deserialize them. Rename a field on
the server and the client stops compiling instead of breaking at runtime.

Only data lives here — `serde` and `chrono`, no axum, database or business
logic — so the crate builds both for the server and for `wasm32-unknown-unknown`.

## Naming

- `*Dto` — what the server returns;
- `*Request` — a body the server accepts;
- `*Query` — query-string parameters.

## Secrets

Passwords and tokens in requests are `Secret`: a plain string in JSON whose
`Debug` prints `Secret([скрыто])`. `secrecy::SecretString` cannot be serialized,
and clients must send passwords. With the `secrecy` feature (enabled by the
server) `Secret` converts into `SecretString`.

```toml
# client
auth-types = { path = "../../crates/auth-types" }
# server
auth-types = { workspace = true, features = ["secrecy"] }
```
