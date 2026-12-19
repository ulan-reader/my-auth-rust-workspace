**English** | [Русский](CHANGELOG.ru.md) | [Қазақша](CHANGELOG.kk.md)

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow
[Semantic Versioning](https://semver.org/). Before 1.0 a breaking change bumps
the minor version.

## [0.2.0] - Unreleased

### Added

- **Two-factor authentication (TOTP).** Codes from any authenticator app (RFC 6238)
  plus 10 one-time backup codes (stored hashed). Setup via QR code (`POST /auth/me/2fa/setup`,
  `/enable`), `GET /auth/me/2fa`, `/disable` (password + code), `/backup-codes`. Login with
  2FA: `POST /auth/login` answers `202 {two_factor_required, challenge}`, then
  `POST /auth/login/2fa`. Each TOTP step is accepted once; wrong codes count towards the
  account lockout. Secrets are encrypted with AES-256-GCM using
  `two_factor.encryption_key` from config (not stored in the DB). Admins: `DELETE /users/{id}/2fa`.
  `UserDto.two_factor_enabled`; `auth-client` `login` returns `LoginStep`, plus
  `login_two_factor`. Admin UI: second login step, 2FA card in «My profile», badge and reset.

- **«My devices».** Sessions remember the login time, User-Agent and IP; on refresh
  rotation they carry over, so one device stays one row. `GET /auth/me/sessions`
  (current one marked), `DELETE /auth/me/sessions/{id}`; admins: `GET /users/{id}/sessions`,
  `DELETE /users/{id}/sessions/{session_id}`. `SessionDto` reworked (`started_at`,
  `last_active_at`, `user_agent`, `ip`, `current`, `device()`). Core: `login_from`,
  `refresh_from`, `register_from` with `ClientInfo`. Admin UI: devices table in «My
  profile» and a sessions dialog per user. Audit `auth.session.revoke`.

- **Per-account brute-force protection.** After `auth.lockout_threshold` (default 5)
  wrong passwords in a row the account is locked for 1, then 5, then 15 minutes (never
  permanently, so nobody can lock someone else out for good). While locked, login
  answers like a wrong password. A successful login and a password reset by email
  clear the counter; admins can unlock via `POST /users/{id}/unlock`. `UserDto.locked_until`;
  audit `user.lock` / `user.unlock`. Admin UI: lock badge and «Unlock» button.

- **Email verification.** Runtime setting `email_verification`: `off` (default),
  `block` (no login until the link is opened) or `restrict` (login allowed, but
  roles don't apply). Only self-registered users start unverified; existing users,
  admin-created users and the first admin are verified. `POST /auth/email/verify`,
  `POST /auth/email/resend` (always `202`); in `block` mode `POST /auth/register`
  answers `202 {"email_verification_required": true}` without tokens.
  `UserDto.email_verified`; `PUT /settings` now updates only the fields sent.
  Admin UI: mode selector in settings, `/verify-email` page, badge in «My profile».

- **Password reset by email.** `POST /auth/password/forgot` (always `202`, no email
  enumeration) and `POST /auth/password/reset` (one-time token, revokes all
  sessions). New ports `Mailer` and `EmailTokenRepository` (hashed one-time
  tokens, migration `email_tokens`), `PasswordResetService`, new crate `auth-mail`
  (SMTP via lettre/rustls+ring). Optional `[mail]` config section with link
  templates (`{token}`); without it the feature is off. Mailpit in docker-compose
  for development (http://localhost:8025). Admin UI: «Forgot password?» and «New
  password» pages; `auth-client`: `forgot_password`, `reset_password`.

- **HTTP tests for `auth-api`** (`crates/auth-api/tests/http.rs`): the whole router
  over in-memory fakes — JSON and cookie login, refresh only with the consent
  header, logout clearing the cookie, JSON errors, bearer auth, permission checks,
  CORS. `auth-core` exposes its fakes behind the `testing` feature.
- **Admin UI: «My profile»** — own data and roles, change own password, own
  permissions (optionally in a scope), log out of all devices.

- **`auth-client` crate.** Browser (WASM) client for the server, extracted from
  the admin UI: login, logout, `me`, permissions, authenticated requests with
  refresh-on-401 (single-flight, browser-tab race handled), refresh token in the
  httpOnly cookie, pluggable `TokenStore` (`LocalStorageStore`, `MemoryStore`),
  UI-agnostic `on_session_change`. The admin UI is its first user; its server
  address is now set at build time via `AUTH_API_BASE`.

- **`auth-types` crate.** All request/response types of the HTTP API moved out of
  `auth-api` into a serde-only crate shared by the server and `apps/admin-ui`, so a
  field rename breaks the client build instead of the browser. Role type is now a
  `RoleScope` enum on the wire (`"global"`/`"scoped"`, unchanged JSON); passwords
  and tokens in requests are `Secret` (hidden in `Debug`). `auth-api` converts
  domain types with its `ToDto` trait.

- **Refresh token in an httpOnly cookie (opt-in).** A client that sends
  `X-Auth-Cookie: 1` to `/auth/login`, `/auth/register`, `/auth/refresh` and
  `/auth/logout` gets the refresh token in a `HttpOnly; Secure; SameSite=Strict;
  Path=/auth` cookie instead of the JSON body, and `refresh`/`logout` read it from
  there when the body is empty. The cookie is read only together with that header,
  so a cross-site request cannot use it (the custom header forces a CORS preflight).
  Without the header nothing changes. CORS now allows credentials and the header.
- **Replay grace window.** A refresh token presented again within
  `AuthPolicy::replay_grace` (10 s by default) after it was rotated is treated as
  a race between browser tabs sharing a cookie: plain `Unauthorized`, no mass
  revocation. `AuthPolicy::with_replay_grace` changes it.
- **Admin UI** (`apps/admin-ui`): users, roles and role assignment, permissions,
  audit log and settings pages; refresh token kept in the httpOnly cookie; menu
  items and buttons the user lacks permissions for are hidden.

- **Transactions (Unit of Work).** New ports `UnitOfWork` and `Tx`: every use
  case runs in one transaction and rolls back on drop if it is not committed.
  `auth-postgres` implements them with `PgUnitOfWork` / `PgTx`.
- **Role lock.** `RoleRepository::lock` (`SELECT ... FOR UPDATE`) returns a
  `LockedRole` with its permissions read under the lock; checks on a role are now
  made inside the transaction, so concurrent edits of one role are serialized.
- **Scoped administration.** `roles.assign` is checked in the scope being
  assigned to: a scope admin hands out roles only in their own scope.
- **Own permissions.** `GET /auth/me/permissions?scope=...` and
  `AccessService::my_permissions` — no permission required.
- **Audit log.** Table `audit_events` (append-only), port `AuditRepository`,
  `PgAuditRepository`, `AuditService`, `GET /audit` with filters and paging,
  permission `audit.view`. Every change of access and the user's own actions are
  recorded in the same transaction as the change; action codes are in
  `service::audit_actions`.
- **`admin` always has every permission**, including ones added later (trigger
  `permissions_grant_admin`).
- **`register_permission(code, description)`** SQL function for consuming
  services to add their permissions from migrations; validates the code and is
  idempotent.
- English README for the workspace and every crate, Russian (`README.ru.md`)
  and Kazakh (`README.kk.md`) versions next to it; this changelog in the same
  three languages.

### Changed

- **Breaking:** writing repository methods take `&mut dyn Tx` and no longer
  commit by themselves.
- **Breaking:** `SettingsRepository::set_allow_self_registration` takes a `Tx`.
- **Breaking:** `Ports` has a new `audit` field; `AuthService::new`,
  `UserService::new`, `RoleService::new` and `SettingsService::new` take an
  `Arc<dyn AuditRepository>`.
- **Breaking:** `RoleRepository` has a new required method `lock`; adapters of
  your own must implement it together with `AuditRepository`.
- `assign` with an invalid scope string now returns `Validation` before checking
  whether the role exists.
- `logout` opens a transaction only when there is a session to revoke.
- The session cleanup worker logs a failed run as an error instead of dropping it.

### Fixed

- **Refresh after logout no longer logs out every device.** Sessions now carry a
  `rotated` flag (migration `20261205120000_session_rotated`). Only a refresh token
  that was already exchanged for a new one counts as a replay and revokes all
  sessions; a token revoked by logout, logout-all or a password change is simply
  rejected with `Unauthorized`. `Session` gained a public `rotated` field.

- `set_permissions` returned the permission set read through the pool, which did
  not see the uncommitted change; it now reads inside the transaction.
- A race between permission checks made before the transaction and the write
  (time-of-check/time-of-use) on role update, delete, permission change and
  (un)assignment.

### Migrations

- `20261029120000_admin_all_permissions.sql` — trigger and `register_permission`.
- `20261030120000_audit.sql` — `audit_events`, its triggers, permission `audit.view`.

## [0.1.0] - 2026-10-24

First public release.

- Hexagonal workspace: `auth-core`, `auth-postgres`, `auth-crypto`,
  `auth-telemetry`, `auth-api`, `auth-server`.
- Users, global and scoped roles, permissions, escalation protection, the
  untouchable last administrator.
- Sessions with refresh-token rotation and reuse detection; Argon2id; JWT
  (EdDSA/Ed25519) with JWKS and key rotation.
- Runtime settings (`allow_self_registration`), one-time initial setup
  (`POST /setup`).
- Rate limit, CORS, OpenTelemetry tracing, Docker images, CI.

[0.2.0]: https://github.com/ulan-reader/my-auth-rust-workspace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ulan-reader/my-auth-rust-workspace/releases/tag/v0.1.0
