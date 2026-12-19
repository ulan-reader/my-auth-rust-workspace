//! «Забыли пароль?» и «Новый пароль» — публичные страницы, без входа.
//! Ссылка из письма ведёт на `/reset-password?token=...` (шаблон — в конфиге
//! сервера, `[mail.links]`).

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;

use crate::{auth, components::alert::ErrorAlert};

/// Сервер принимает пароль от 8 до 128 символов.
const MIN_PASSWORD: usize = 8;

/// Просим ссылку на почту. Ответ сервера одинаковый для любого адреса,
/// поэтому и сообщение одно: «если адрес зарегистрирован — письмо придёт».
#[component]
pub fn ForgotPasswordPage() -> impl IntoView {
    let auth = auth::use_auth();
    let email = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let sent = RwSignal::new(false);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);
        let email_v = email.get().trim().to_owned();
        spawn_local(async move {
            match auth.forgot_password(&email_v).await {
                Ok(()) => sent.set(true),
                Err(e) => error.set(Some(e.to_string())),
            }
            pending.set(false);
        });
    };

    view! {
        <div class="login-page">
            <form class="login-card" on:submit=on_submit>
                <div class="login-card__brand">
                    <i class="ti ti-shield-lock" aria-hidden="true"></i>
                    "Auth admin"
                </div>
                <h1>"Сброс пароля"</h1>
                {move || {
                    if sent.get() {
                        view! {
                            <p class="alert alert--success">
                                "Если этот адрес зарегистрирован, на него придёт письмо со ссылкой. Ссылка действует час."
                            </p>
                        }
                            .into_any()
                    } else {
                        view! {
                            <p class="muted">"Пришлём ссылку для задания нового пароля."</p>
                            <label class="field">
                                "Email"
                                <input
                                    type="email"
                                    required
                                    autocomplete="username"
                                    placeholder="admin@example.com"
                                    prop:value=move || email.get()
                                    on:input:target=move |ev| email.set(ev.target().value())
                                />
                            </label>
                            <ErrorAlert message=error />
                            <button
                                type="submit"
                                class="btn btn--primary btn--block"
                                disabled=move || pending.get()
                            >
                                {move || if pending.get() { "Отправляем..." } else { "Прислать ссылку" }}
                            </button>
                        }
                            .into_any()
                    }
                }}
                <a href="/login" class="hint">"← Вернуться ко входу"</a>
            </form>
        </div>
    }
}

/// Новый пароль по ссылке из письма (`?token=...`).
#[component]
pub fn ResetPasswordPage() -> impl IntoView {
    let auth = auth::use_auth();
    let query = use_query_map();
    let token = move || query.with(|q| q.get("token").unwrap_or_default());

    let password = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let done = RwSignal::new(false);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        let pw = password.get();
        if pw.chars().count() < MIN_PASSWORD {
            error.set(Some(format!("Пароль — минимум {MIN_PASSWORD} символов")));
            return;
        }
        if pw != repeat.get() {
            error.set(Some("Пароли не совпадают".into()));
            return;
        }
        error.set(None);
        pending.set(true);
        let token_v = token();
        spawn_local(async move {
            match auth.reset_password(&token_v, &pw).await {
                Ok(()) => done.set(true),
                Err(e) => error.set(Some(e.to_string())),
            }
            pending.set(false);
        });
    };

    view! {
        <div class="login-page">
            <form class="login-card" on:submit=on_submit>
                <div class="login-card__brand">
                    <i class="ti ti-shield-lock" aria-hidden="true"></i>
                    "Auth admin"
                </div>
                <h1>"Новый пароль"</h1>
                {move || {
                    if done.get() {
                        view! {
                            <p class="alert alert--success">
                                "Пароль изменён. Все прежние сессии завершены — войдите с новым паролем."
                            </p>
                            <a href="/login" class="btn btn--primary btn--block">"Войти"</a>
                        }
                            .into_any()
                    } else if token().is_empty() {
                        view! {
                            <p class="alert alert--error">
                                "В ссылке нет токена. Откройте ссылку из письма целиком или запросите новую."
                            </p>
                            <a href="/forgot-password" class="hint">"Запросить новую ссылку"</a>
                        }
                            .into_any()
                    } else {
                        view! {
                            <label class="field">
                                "Новый пароль"
                                <input
                                    type="password"
                                    required
                                    autocomplete="new-password"
                                    prop:value=move || password.get()
                                    on:input:target=move |ev| password.set(ev.target().value())
                                />
                            </label>
                            <label class="field">
                                "Повторите пароль"
                                <input
                                    type="password"
                                    required
                                    autocomplete="new-password"
                                    prop:value=move || repeat.get()
                                    on:input:target=move |ev| repeat.set(ev.target().value())
                                />
                            </label>
                            <ErrorAlert message=error />
                            <button
                                type="submit"
                                class="btn btn--primary btn--block"
                                disabled=move || pending.get()
                            >
                                {move || if pending.get() { "Сохраняем..." } else { "Задать пароль" }}
                            </button>
                            <a href="/forgot-password" class="hint">"Ссылка устарела? Запросить новую"</a>
                        }
                            .into_any()
                    }
                }}
            </form>
        </div>
    }
}
