use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;

use crate::{auth, components::alert::ErrorAlert};

#[component]
pub fn LoginPage() -> impl IntoView {
    let auth = auth::use_auth();
    let session = auth::use_session();
    let navigate = use_navigate();

    // Уже вошёл (открыл /login руками или вкладку восстановили) — сразу в админку.
    // Этот же Effect уводит в админку после успешного входа: login
    // сохраняет сессию, is_logged_in() становится true.
    Effect::new(move |_| {
        if session.is_logged_in() {
            navigate("/", Default::default());
        }
    });

    let email = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);

        let email_v = email.get();
        let password_v = password.get();

        spawn_local(async move {
            if let Err(e) = auth.login(&email_v, &password_v).await {
                error.set(Some(e.to_string()));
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
                <h1>"Вход"</h1>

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
                <label class="field">
                    "Пароль"
                    <input
                        type="password"
                        required
                        autocomplete="current-password"
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                </label>

                <ErrorAlert message=error />

                <button
                    type="submit"
                    class="btn btn--primary btn--block"
                    disabled=move || pending.get()
                >
                    {move || if pending.get() { "Входим..." } else { "Войти" }}
                </button>
                <a href="/forgot-password" class="hint">"Забыли пароль?"</a>
                <a href="/verify-email" class="hint">"Не пришло письмо подтверждения email?"</a>
            </form>
        </div>
    }
}
