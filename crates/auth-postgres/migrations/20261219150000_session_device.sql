-- «Мои устройства»: время входа (переходит при ротации), User-Agent и IP.
alter table sessions
    add column started_at timestamptz,
    add column user_agent text,
    add column ip         text;
update sessions set started_at = created_at;
alter table sessions alter column started_at set not null;
