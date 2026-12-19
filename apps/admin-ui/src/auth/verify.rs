//! `/verify-email` — публичная страница.
//! - `?token=...` (ссылка из письма) — подтверждаем сразу при открытии;
//! - без токена — форма «прислать письмо ещё раз».

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;

use crate::{auth, components::alert::ErrorAlert};

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Checking,
    Verified,
    Failed,
}

#[component]
pub fn VerifyEmailPage() -> impl IntoView {
    let query = use_query_map();
    let token = query.with_untracked(|q| q.get("token").unwrap_or_default());

    view! {
        <div class="login-page">
            <div class="login-card">
                <div class="login-card__brand">
                    <i class="ti ti-shield-lock" aria-hidden="true"></i>
                    "Auth admin"
                </div>
                <h1>"Подтверждение email"</h1>
                {if token.is_empty() {
                    view! { <ResendForm /> }.into_any()
                } else {
                    view! { <Verify token=token /> }.into_any()
                }}
                <a href="/login" class="hint">"← Ко входу"</a>
            </div>
        </div>
    }
}

/// Открыли ссылку из письма — сразу отправляем токен.
#[component]
fn Verify(token: String) -> impl IntoView {
    let auth = auth::use_auth();
    let status = RwSignal::new(Status::Checking);
    let error = RwSignal::new(Option::<String>::None);

    spawn_local(async move {
        match auth.verify_email(&token).await {
            Ok(()) => status.set(Status::Verified),
            Err(e) => {
                error.set(Some(e.to_string()));
                status.set(Status::Failed);
            }
        }
    });

    view! {
        {move || match status.get() {
            Status::Checking => view! { <p class="muted">"Проверяем ссылку..."</p> }.into_any(),
            Status::Verified => {
                view! {
                    <p class="alert alert--success">"Email подтверждён. Теперь можно войти."</p>
                    <a href="/login" class="btn btn--primary btn--block">"Войти"</a>
                }
                    .into_any()
            }
            Status::Failed => {
                view! {
                    <ErrorAlert message=error />
                    <a href="/verify-email" class="hint">"Запросить новую ссылку"</a>
                }
                    .into_any()
            }
        }}
    }
}

/// Письмо не пришло или ссылка устарела — прислать новую.
#[component]
fn ResendForm() -> impl IntoView {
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
            match auth.resend_verification(&email_v).await {
                Ok(()) => sent.set(true),
                Err(e) => error.set(Some(e.to_string())),
            }
            pending.set(false);
        });
    };

    view! {
        <form on:submit=on_submit>
            {move || {
                if sent.get() {
                    view! {
                        <p class="alert alert--success">
                            "Если этот адрес зарегистрирован и ещё не подтверждён, на него придёт письмо. Ссылка действует сутки."
                        </p>
                    }
                        .into_any()
                } else {
                    view! {
                        <p class="muted">"Пришлём новую ссылку для подтверждения."</p>
                        <label class="field">
                            "Email"
                            <input
                                type="email"
                                required
                                autocomplete="username"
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
                            {move || if pending.get() { "Отправляем..." } else { "Прислать письмо" }}
                        </button>
                    }
                        .into_any()
                }
            }}
        </form>
    }
}
