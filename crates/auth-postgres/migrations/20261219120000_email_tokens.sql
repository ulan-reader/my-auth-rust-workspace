-- Одноразовые ссылки из писем: сброс пароля, подтверждение email.
-- Хранится только SHA-256 токена — утечка таблицы не даёт готовых ссылок.
-- used_at ставится при использовании и при выдаче новой ссылки того же назначения
-- (действует только последняя).
create table email_tokens (
    id         bigserial   primary key,
    user_id    bigint      not null references users(id) on delete cascade,
    purpose    text        not null check (purpose in ('password_reset', 'email_verification')),
    token_hash text        not null unique,
    created_at timestamptz not null,
    expires_at timestamptz not null,
    used_at    timestamptz
);
create index email_tokens_user_idx on email_tokens (user_id, purpose) where used_at is null;
