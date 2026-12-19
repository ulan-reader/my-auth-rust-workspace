-- Двухфакторная аутентификация (TOTP).

-- Шаг входа «введите код» хранится как одноразовый токен с коротким сроком.
alter table email_tokens drop constraint email_tokens_purpose_check;
alter table email_tokens add constraint email_tokens_purpose_check
    check (purpose in ('password_reset', 'email_verification', 'login_2fa'));

-- Секрет зашифрован ключом из конфига сервера (не из БД).
-- confirmed_at null — подключение начато, но первый код ещё не введён.
-- last_step — шаг TOTP последнего принятого кода: повтор того же кода отвергается.
create table user_totp (
    user_id          bigint      primary key references users(id) on delete cascade,
    secret_encrypted text        not null,
    confirmed_at     timestamptz,
    last_step        bigint,
    created_at       timestamptz not null
);

-- Резервные коды: только SHA-256, каждый — один раз.
create table user_backup_codes (
    id        bigserial   primary key,
    user_id   bigint      not null references users(id) on delete cascade,
    code_hash text        not null,
    used_at   timestamptz
);
create index user_backup_codes_user_idx on user_backup_codes (user_id) where used_at is null;
