[English](CHANGELOG.md) | **Русский** | [Қазақша](CHANGELOG.kk.md)

# Журнал изменений

Здесь перечислены все заметные изменения проекта. Формат —
[Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии — по
[семантическому версионированию](https://semver.org/lang/ru/). До 1.0
несовместимое изменение поднимает минорную версию.

## [0.2.0] - Не выпущено

### Добавлено

- **Двухфакторная аутентификация (TOTP).** Коды из любого приложения-аутентификатора
  (RFC 6238) и 10 одноразовых резервных кодов (хранятся хешами). Подключение по QR-коду
  (`POST /auth/me/2fa/setup`, `/enable`), `GET /auth/me/2fa`, `/disable` (пароль + код),
  `/backup-codes`. Вход с 2FA: `POST /auth/login` отвечает `202 {two_factor_required, challenge}`,
  затем `POST /auth/login/2fa`. Код каждого шага TOTP принимается один раз; неверные коды
  считаются в блокировку за перебор. Секреты зашифрованы AES-256-GCM ключом
  `two_factor.encryption_key` из конфига (не из БД). Админ: `DELETE /users/{id}/2fa`.
  `UserDto.two_factor_enabled`; в `auth-client` `login` возвращает `LoginStep`, есть
  `login_two_factor`. Админка: второй шаг входа, карточка 2FA в «Моём профиле», отметка и сброс.

- **«Мои устройства».** Сессия помнит время входа, User-Agent и IP; при ротации
  refresh-токена они переходят в новую сессию — одно устройство остаётся одной строкой.
  `GET /auth/me/sessions` (текущая отмечена), `DELETE /auth/me/sessions/{id}`; для админа —
  `GET /users/{id}/sessions`, `DELETE /users/{id}/sessions/{session_id}`. `SessionDto`
  переделан (`started_at`, `last_active_at`, `user_agent`, `ip`, `current`, `device()`).
  Ядро: `login_from`, `refresh_from`, `register_from` с `ClientInfo`. Админка: таблица
  устройств в «Моём профиле» и окно сессий у пользователя. Журнал `auth.session.revoke`.

- **Защита аккаунта от перебора пароля.** После `auth.lockout_threshold` (по умолчанию 5)
  неверных паролей подряд вход блокируется на 1, затем 5, затем 15 минут (навсегда —
  никогда, чтобы нельзя было запереть чужой аккаунт). Пока заблокирован, ответ как на
  неверный пароль. Успешный вход и сброс пароля по email обнуляют счётчик; админ снимает
  блокировку через `POST /users/{id}/unlock`. `UserDto.locked_until`; журнал `user.lock` /
  `user.unlock`. Админка: отметка блокировки и кнопка «Разблокировать вход».

- **Подтверждение email.** Runtime-настройка `email_verification`: `off` (по
  умолчанию), `block` (не пускать, пока не откроет ссылку) или `restrict` (пускать,
  но роли не действуют). Неподтверждёнными становятся только те, кто
  зарегистрировался сам; прежние пользователи, созданные админом и первый админ —
  подтверждены. `POST /auth/email/verify`, `POST /auth/email/resend` (всегда `202`);
  в режиме `block` `POST /auth/register` отвечает `202 {"email_verification_required": true}`
  без токенов. `UserDto.email_verified`; `PUT /settings` меняет только переданные поля.
  Админка: выбор режима в настройках, страница `/verify-email`, отметка в «Моём профиле».

- **Сброс пароля по email.** `POST /auth/password/forgot` (всегда `202`, нельзя
  узнать, есть ли адрес) и `POST /auth/password/reset` (одноразовый токен, все
  сессии отзываются). Новые порты `Mailer` и `EmailTokenRepository` (одноразовые
  токены хранятся хешем, миграция `email_tokens`), `PasswordResetService`, новый
  крейт `auth-mail` (SMTP на lettre/rustls+ring). Необязательная секция `[mail]`
  с шаблонами ссылок (`{token}`); без неё функция выключена. Mailpit в
  docker-compose для разработки (http://localhost:8025). Админка: страницы
  «Забыли пароль?» и «Новый пароль»; `auth-client`: `forgot_password`, `reset_password`.

- **HTTP-тесты `auth-api`** (`crates/auth-api/tests/http.rs`): весь роутер поверх
  in-memory фейков — вход в JSON- и cookie-режиме, refresh только с
  заголовком-согласием, выход со стиранием cookie, JSON-ошибки, Bearer, проверка
  прав, CORS. `auth-core` открывает фейки за фичей `testing`.
- **Админка: «Мой профиль»** — свои данные и роли, смена своего пароля, свои права
  (в том числе в области), выход со всех устройств.

- **Крейт `auth-client`.** Клиент сервера для браузера (WASM), вынесенный из
  админки: вход, выход, `me`, права, запросы с токеном и обновлением по 401
  (single-flight, гонка вкладок обработана), refresh-токен в httpOnly-cookie,
  сменное хранилище `TokenStore` (`LocalStorageStore`, `MemoryStore`),
  независимый от UI `on_session_change`. Админка — первый пользователь; адрес её
  сервера теперь задаётся при сборке через `AUTH_API_BASE`.

- **Крейт `auth-types`.** Все типы запросов и ответов HTTP API вынесены из
  `auth-api` в отдельный крейт только с serde, общий для сервера и
  `apps/admin-ui`: переименование поля ломает сборку клиента, а не работу в браузере.
  Тип роли в API теперь enum `RoleScope` (`"global"`/`"scoped"`, JSON тот же);
  пароли и токены в запросах — `Secret` (скрыт в `Debug`). `auth-api` переводит
  доменные типы в DTO своим трейтом `ToDto`.

- **Refresh-токен в httpOnly-cookie (по желанию клиента).** Клиент, который шлёт
  `X-Auth-Cookie: 1` на `/auth/login`, `/auth/register`, `/auth/refresh` и
  `/auth/logout`, получает refresh-токен в cookie `HttpOnly; Secure;
  SameSite=Strict; Path=/auth` вместо тела ответа, а `refresh`/`logout` читают его
  оттуда, если тело пустое. Cookie читается только вместе с этим заголовком, поэтому
  чужой сайт не сможет ею воспользоваться (нестандартный заголовок вызывает CORS
  preflight). Без заголовка всё как раньше. CORS теперь разрешает credentials и этот заголовок.
- **Окно повтора refresh-токена.** Токен, предъявленный повторно в течение
  `AuthPolicy::replay_grace` (по умолчанию 10 с) после обмена, считается гонкой
  вкладок браузера с общей cookie: просто `Unauthorized`, без массового отзыва.
  Меняется через `AuthPolicy::with_replay_grace`.
- **Админка** (`apps/admin-ui`): пользователи, роли и их назначение, справочник
  прав, журнал аудита, настройки; refresh-токен в httpOnly-cookie; пункты меню и
  кнопки, на которые у пользователя нет прав, скрыты.

- **Транзакции (Unit of Work).** Новые порты `UnitOfWork` и `Tx`: каждый
  use-case выполняется в одной транзакции и откатывается при drop, если не был
  закоммичен. В `auth-postgres` — `PgUnitOfWork` / `PgTx`.
- **Блокировка роли.** `RoleRepository::lock` (`SELECT ... FOR UPDATE`)
  возвращает `LockedRole` с правами, прочитанными под блокировкой; проверки над
  ролью теперь идут внутри транзакции, поэтому параллельные правки одной роли
  выполняются по очереди.
- **Администрирование в scope.** `roles.assign` проверяется в том scope, куда
  назначают: админ раздела раздаёт роли только у себя.
- **Свои права.** `GET /auth/me/permissions?scope=...` и
  `AccessService::my_permissions` — никакого права не требуется.
- **Журнал аудита.** Таблица `audit_events` (только дописывается), порт
  `AuditRepository`, `PgAuditRepository`, `AuditService`, `GET /audit` с
  фильтрами и страницами, право `audit.view`. Каждое изменение доступа и действия
  самого пользователя пишутся в той же транзакции, что и изменение; коды
  действий — в `service::audit_actions`.
- **У `admin` всегда все права**, в том числе добавленные позже (триггер
  `permissions_grant_admin`).
- **SQL-функция `register_permission(code, description)`**, через которую
  сервисы-потребители добавляют свои права из миграций; проверяет код и
  идемпотентна.
- README на английском для workspace и каждого крейта, русские и казахские
  версии рядом; этот журнал изменений на трёх языках.

### Изменено

- **Несовместимо:** пишущие методы репозиториев принимают `&mut dyn Tx` и
  больше сами не коммитят.
- **Несовместимо:** `SettingsRepository::set_allow_self_registration`
  принимает `Tx`.
- **Несовместимо:** в `Ports` новое поле `audit`; `AuthService::new`,
  `UserService::new`, `RoleService::new` и `SettingsService::new` принимают
  `Arc<dyn AuditRepository>`.
- **Несовместимо:** в `RoleRepository` новый обязательный метод `lock`; свои
  адаптеры должны реализовать его вместе с `AuditRepository`.
- `assign` с невалидной строкой scope теперь возвращает `Validation` раньше
  проверки, существует ли роль.
- `logout` открывает транзакцию, только если есть сессия для отзыва.
- Воркер очистки сессий пишет неудачный проход в лог как ошибку, а не
  молча его теряет.

### Исправлено

- **Refresh после выхода больше не выкидывает со всех устройств.** У сессии
  появился флаг `rotated` (миграция `20261205120000_session_rotated`). Массовый
  отзыв срабатывает только на токен, который уже обменяли на новый; токен,
  отозванный выходом, выходом со всех устройств или сменой пароля, просто
  получает `Unauthorized`. В `Session` добавлено публичное поле `rotated`.

- `set_permissions` возвращал набор прав, прочитанный через пул, который не
  видел незакоммиченное изменение; теперь читает внутри транзакции.
- Гонка между проверкой прав до транзакции и записью (time-of-check/time-of-use)
  при изменении, удалении роли, смене её прав, назначении и снятии.

### Миграции

- `20261029120000_admin_all_permissions.sql` — триггер и `register_permission`.
- `20261030120000_audit.sql` — `audit_events`, её триггеры, право `audit.view`.

## [0.1.0] - 2026-10-24

Первый публичный релиз.

- Гексагональный workspace: `auth-core`, `auth-postgres`, `auth-crypto`,
  `auth-telemetry`, `auth-api`, `auth-server`.
- Пользователи, глобальные роли и роли со scope, права, защита от эскалации,
  неприкосновенный последний администратор.
- Сессии с ротацией refresh-токенов и обнаружением повторного использования;
  Argon2id; JWT (EdDSA/Ed25519) с JWKS и ротацией ключей.
- Runtime-настройки (`allow_self_registration`), одноразовая первоначальная
  настройка (`POST /setup`).
- Rate-limit, CORS, трассировка OpenTelemetry, Docker-образы, CI.

[0.2.0]: https://github.com/ulan-reader/my-auth-rust-workspace/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ulan-reader/my-auth-rust-workspace/releases/tag/v0.1.0
