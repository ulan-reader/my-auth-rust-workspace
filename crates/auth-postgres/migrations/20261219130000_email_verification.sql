-- Подтверждение email. По умолчанию — подтверждён (now()): так все прежние
-- пользователи, созданные админом и первый админ подтверждены сразу.
-- Самостоятельная регистрация сбрасывает в null, ссылка из письма ставит.
alter table users add column email_verified_at timestamptz default now();

-- off | block (не пускать) | restrict (пускать без прав)
alter table app_settings
    add column email_verification text not null default 'off'
    check (email_verification in ('off', 'block', 'restrict'));
