use leptos::prelude::*;
use leptos::task::spawn_local;

use super::service::use_profile;
use auth_types::{SessionDto, TotpSetupDto, TwoFactorStatusDto};

use crate::{
    components::{alert::ErrorAlert, sessions::SessionsTable},
    features::{roles::types::permission_group_label, users::types::UserDto},
};

/// Сервер принимает пароль от 8 до 128 символов.
const MIN_PASSWORD: usize = 8;

#[component]
pub fn ProfilePage() -> impl IntoView {
    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Мой профиль"</h1>
                    <p class="muted">"Ваши данные, пароль, права и сессии"</p>
                </div>
            </div>
            <AboutMe />
            <ChangePassword />
            <TwoFactor />
            <MyPermissions />
            <Sessions />
        </div>
    }
}

/// Кто я: имя, email, роли.
#[component]
fn AboutMe() -> impl IntoView {
    let profile = use_profile();
    let me = RwSignal::new(Option::<UserDto>::None);
    let error = RwSignal::new(Option::<String>::None);
    spawn_local(async move {
        match profile.me().await {
            Ok(u) => me.set(Some(u)),
            Err(e) => error.set(Some(e.to_string())),
        }
    });

    view! {
        <div class="card">
            <ErrorAlert message=error />
            {move || {
                me.get()
                    .map(|u| {
                        let roles = u.roles.clone();
                        view! {
                            <div class="profile-head">
                                <div class="avatar">{u.initials()}</div>
                                <div>
                                    <h2>{u.display_name()}</h2>
                                    <div class="muted">
                                        {u.email.clone()}
                                        {(!u.email_verified)
                                            .then(|| {
                                                view! {
                                                    " "
                                                    <span class="badge badge--danger">"email не подтверждён"</span>
                                                    <a href="/verify-email" class="hint">"Прислать письмо ещё раз"</a>
                                                }
                                            })}
                                    </div>
                                    <div>
                                        {if roles.is_empty() {
                                            view! { <span class="hint">"Ролей нет"</span> }.into_any()
                                        } else {
                                            roles
                                                .into_iter()
                                                .map(|r| {
                                                    let text = match r.scope {
                                                        Some(s) => format!("{} · {s}", r.role_code),
                                                        None => r.role_code,
                                                    };
                                                    view! { <span class="badge" title=r.role_name>{text}</span> }
                                                })
                                                .collect_view()
                                                .into_any()
                                        }}
                                    </div>
                                </div>
                            </div>
                        }
                    })
            }}
        </div>
    }
}

/// Смена своего пароля: нужен старый; остальные сессии сервер завершит.
#[component]
fn ChangePassword() -> impl IntoView {
    let profile = use_profile();
    let old = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let done = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        done.set(None);
        let (old_v, new_v) = (old.get(), new.get());
        if new_v.chars().count() < MIN_PASSWORD {
            error.set(Some(format!(
                "Новый пароль — минимум {MIN_PASSWORD} символов"
            )));
            return;
        }
        if new_v != repeat.get() {
            error.set(Some("Пароли не совпадают".into()));
            return;
        }
        pending.set(true);
        spawn_local(async move {
            let result = profile.change_password(&old_v, &new_v).await;
            pending.set(false);
            match result {
                Ok(revoked) => {
                    for f in [old, new, repeat] {
                        f.set(String::new());
                    }
                    done.set(Some(format!(
                        "Пароль изменён. Завершено сессий на других устройствах: {revoked}."
                    )));
                }
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    let field = move |label: &'static str, sig: RwSignal<String>, autocomplete: &'static str| {
        view! {
            <label class="field">
                {label}
                <input
                    type="password"
                    required
                    autocomplete=autocomplete
                    prop:value=move || sig.get()
                    on:input:target=move |ev| sig.set(ev.target().value())
                />
            </label>
        }
    };

    view! {
        <div class="card">
            <h2>"Смена пароля"</h2>
            <form class="form" on:submit=on_submit>
                {field("Текущий пароль", old, "current-password")}
                <div class="form__row">
                    {field("Новый пароль", new, "new-password")}
                    {field("Повторите новый", repeat, "new-password")}
                </div>
                <ErrorAlert message=error />
                {move || done.get().map(|msg| view! { <p class="alert alert--success">{msg}</p> })}
                <div class="form__actions">
                    <button type="submit" class="btn btn--primary" disabled=move || pending.get()>
                        {move || if pending.get() { "Сохраняем..." } else { "Сменить пароль" }}
                    </button>
                </div>
            </form>
        </div>
    }
}

/// Мои права: глобальные, а с указанной областью — плюс права в ней.
#[component]
fn MyPermissions() -> impl IntoView {
    let profile = use_profile();
    let scope_input = RwSignal::new(String::new());
    let codes = RwSignal::new(Option::<Vec<String>>::None);
    let error = RwSignal::new(Option::<String>::None);

    let load = move || {
        let scope = scope_input.get_untracked().trim().to_owned();
        error.set(None);
        spawn_local(async move {
            let scope = (!scope.is_empty()).then_some(scope);
            match profile.permissions(scope.as_deref()).await {
                Ok(mut list) => {
                    list.sort();
                    codes.set(Some(list));
                }
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };
    load();

    view! {
        <div class="card">
            <h2>"Мои права"</h2>
            <form
                class="toolbar"
                on:submit=move |ev: leptos::ev::SubmitEvent| {
                    ev.prevent_default();
                    load();
                }
            >
                <div class="search">
                    <i class="ti ti-map-pin" aria-hidden="true"></i>
                    <input
                        type="text"
                        class="input--code"
                        placeholder="Область, например space:wiki — пусто: только глобальные"
                        prop:value=move || scope_input.get()
                        on:input:target=move |ev| scope_input.set(ev.target().value())
                    />
                </div>
                <button type="submit" class="btn">"Показать"</button>
            </form>
            <ErrorAlert message=error />
            {move || {
                codes
                    .get()
                    .map(|list| {
                        if list.is_empty() {
                            return view! { <p class="hint">"Прав нет"</p> }.into_any();
                        }
                        view! {
                            <div class="form">
                                {list
                                    .into_iter()
                                    .map(|code| {
                                        let group = permission_group_label(
                                            code.split('.').next().unwrap_or(&code),
                                        );
                                        view! {
                                            <div>
                                                <code class="code">{code}</code>
                                                " "
                                                <span class="hint">{group}</span>
                                            </div>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                        }
                            .into_any()
                    })
            }}
        </div>
    }
}

/// Выход со всех устройств — с подтверждением в один лишний клик.
#[component]
fn Sessions() -> impl IntoView {
    let profile = use_profile();
    let confirming = RwSignal::new(false);
    let pending = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let sessions = RwSignal::new(Vec::<SessionDto>::new());
    let revoking = RwSignal::new(Option::<i64>::None);

    let load = move || {
        spawn_local(async move {
            match profile.sessions().await {
                Ok(list) => sessions.set(list),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };
    load();

    let revoke = Callback::new(move |id: i64| {
        revoking.set(Some(id));
        error.set(None);
        spawn_local(async move {
            if let Err(e) = profile.revoke_session(id).await {
                error.set(Some(e.to_string()));
            }
            revoking.set(None);
            load();
        });
    });

    let logout_all = move |_| {
        pending.set(true);
        error.set(None);
        spawn_local(async move {
            if let Err(e) = profile.logout_everywhere().await {
                pending.set(false);
                error.set(Some(e.to_string()));
            }
            // при успехе клиент уже вышел — интерфейс сам уйдёт на страницу входа
        });
    };

    view! {
        <div class="card">
            <h2>"Мои устройства"</h2>
            <p class="hint">
                "Где сейчас выполнен вход. Незнакомое устройство — завершите его сессию и смените пароль."
            </p>
            <SessionsTable sessions=sessions on_revoke=revoke pending=revoking />
            <div class="card__row">
                <div>
                    <div>"Выйти со всех устройств"</div>
                    <p class="hint">
                        "Завершит все ваши сессии, включая эту. Пригодится, если забыли выйти на чужом компьютере."
                    </p>
                </div>
                {move || {
                    if confirming.get() {
                        view! {
                            <div class="form__actions">
                                <button type="button" class="btn" on:click=move |_| confirming.set(false)>
                                    "Отмена"
                                </button>
                                <button
                                    type="button"
                                    class="btn btn--danger-solid"
                                    disabled=move || pending.get()
                                    on:click=logout_all
                                >
                                    {move || if pending.get() { "Выходим..." } else { "Да, выйти везде" }}
                                </button>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <button type="button" class="btn btn--danger" on:click=move |_| confirming.set(true)>
                                "Выйти везде"
                            </button>
                        }
                            .into_any()
                    }
                }}
            </div>
            <ErrorAlert message=error />
        </div>
    }
}

/// Двухфакторная аутентификация: подключение по QR-коду, резервные коды, выключение.
#[component]
fn TwoFactor() -> impl IntoView {
    let profile = use_profile();
    let status = RwSignal::new(Option::<TwoFactorStatusDto>::None);
    let setup = RwSignal::new(Option::<TotpSetupDto>::None);
    // резервные коды показываем один раз — сразу после выдачи
    let codes = RwSignal::new(Option::<Vec<String>>::None);
    let code = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let reload = move || {
        spawn_local(async move {
            match profile.two_factor().await {
                Ok(s) => status.set(Some(s)),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };
    reload();

    // общий обёртчик: pending, сброс ошибки, перезагрузка статуса после
    let run =
        move |fut: std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>>>>| {
            if pending.get_untracked() {
                return;
            }
            pending.set(true);
            error.set(None);
            spawn_local(async move {
                if let Err(e) = fut.await {
                    error.set(Some(e));
                }
                pending.set(false);
                code.set(String::new());
                password.set(String::new());
                reload();
            });
        };

    let start = move |_| {
        run(Box::pin(async move {
            let s = profile
                .setup_two_factor()
                .await
                .map_err(|e| e.to_string())?;
            setup.set(Some(s));
            Ok(())
        }))
    };
    let confirm = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let c = code.get();
        run(Box::pin(async move {
            let list = profile
                .enable_two_factor(&c)
                .await
                .map_err(|e| e.to_string())?;
            setup.set(None);
            codes.set(Some(list));
            Ok(())
        }))
    };
    let regenerate = move |_| {
        let c = code.get();
        run(Box::pin(async move {
            let list = profile
                .new_backup_codes(&c)
                .await
                .map_err(|e| e.to_string())?;
            codes.set(Some(list));
            Ok(())
        }))
    };
    let disable = move |_| {
        let (c, pw) = (code.get(), password.get());
        run(Box::pin(async move {
            profile
                .disable_two_factor(&pw, &c)
                .await
                .map_err(|e| e.to_string())
        }))
    };

    let code_input = move || {
        view! {
            <label class="field">
                "Код из приложения"
                <input
                    type="text"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    placeholder="123456"
                    prop:value=move || code.get()
                    on:input:target=move |ev| code.set(ev.target().value())
                />
            </label>
        }
    };

    view! {
        <div class="card">
            <h2>"Двухфакторная аутентификация"</h2>
            <ErrorAlert message=error />
            {move || {
                codes
                    .get()
                    .map(|list| {
                        view! {
                            <div class="alert alert--success">
                                <p>
                                    <strong>"Резервные коды."</strong>
                                    " Сохраните их в надёжном месте — больше их не покажем. Каждый код срабатывает один раз, если телефона нет под рукой."
                                </p>
                                <pre>{list.join("\n")}</pre>
                                <button type="button" class="btn" on:click=move |_| codes.set(None)>
                                    "Я сохранил коды"
                                </button>
                            </div>
                        }
                    })
            }}
            {move || match (status.get(), setup.get()) {
                (None, _) => view! { <p class="muted">"Загрузка..."</p> }.into_any(),
                (Some(s), _) if !s.available => {
                    view! {
                        <p class="hint">
                            "На сервере не задан ключ шифрования (two_factor.encryption_key) — включить 2FA нельзя."
                        </p>
                    }
                        .into_any()
                }
                (Some(s), None) if !s.enabled => {
                    view! {
                        <div class="card__row">
                            <div>
                                <div>"Выключена"</div>
                                <p class="hint">
                                    "При входе кроме пароля понадобится код из приложения (Google Authenticator, Aegis, 1Password и др.)."
                                </p>
                            </div>
                            <button
                                type="button"
                                class="btn btn--primary"
                                disabled=move || pending.get()
                                on:click=start
                            >
                                "Включить"
                            </button>
                        </div>
                    }
                        .into_any()
                }
                (Some(_), Some(st)) => {
                    view! {
                        <form class="form" on:submit=confirm>
                            <p>"1. Отсканируйте QR-код в приложении-аутентификаторе:"</p>
                            <div class="qr" inner_html=st.qr_svg.clone()></div>
                            <p class="hint">
                                "Не сканируется? Введите ключ вручную: " <code>{st.secret.clone()}</code>
                            </p>
                            <p>"2. Введите код, который показало приложение:"</p>
                            {code_input()}
                            <div class="form__actions">
                                <button type="button" class="btn" on:click=move |_| setup.set(None)>
                                    "Отмена"
                                </button>
                                <button type="submit" class="btn btn--primary" disabled=move || pending.get()>
                                    "Подтвердить и включить"
                                </button>
                            </div>
                        </form>
                    }
                        .into_any()
                }
                (Some(s), None) => {
                    view! {
                        <p>
                            <span class="badge badge--accent">"Включена"</span>
                            " Осталось резервных кодов: " {s.backup_codes_left}
                        </p>
                        {code_input()}
                        <label class="field">
                            "Пароль (только чтобы выключить)"
                            <input
                                type="password"
                                autocomplete="current-password"
                                prop:value=move || password.get()
                                on:input:target=move |ev| password.set(ev.target().value())
                            />
                        </label>
                        <div class="form__actions">
                            <button
                                type="button"
                                class="btn"
                                disabled=move || pending.get()
                                on:click=regenerate
                            >
                                "Новые резервные коды"
                            </button>
                            <button
                                type="button"
                                class="btn btn--danger"
                                disabled=move || pending.get()
                                on:click=disable
                            >
                                "Выключить 2FA"
                            </button>
                        </div>
                    }
                        .into_any()
                }
            }}
        </div>
    }
}
