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
    // Some — пароль верный, ждём код 2FA (второй шаг)
    let challenge = RwSignal::new(Option::<String>::None);
    let code = RwSignal::new(String::new());

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);

        if let Some(ch) = challenge.get() {
            let code_v = code.get();
            spawn_local(async move {
                if let Err(e) = auth.login_two_factor(&ch, &code_v).await {
                    // шаг устарел (5 минут) — назад к паролю
                    if e.to_string().contains("введите пароль") {
                        challenge.set(None);
                        password.set(String::new());
                    }
                    error.set(Some(e.to_string()));
                }
                pending.set(false);
            });
            return;
        }

        let email_v = email.get();
        let password_v = password.get();
        spawn_local(async move {
            match auth.login(&email_v, &password_v).await {
                Ok(Some(ch)) => {
                    code.set(String::new());
                    challenge.set(Some(ch));
                }
                Ok(None) => {}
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
                <h1>"Вход"</h1>

                <Show when=move || challenge.get().is_some()>
                    <p class="muted">
                        "Введите код из приложения-аутентификатора или один из резервных кодов."
                    </p>
                    <label class="field">
                        "Код"
                        <input
                            type="text"
                            required
                            autofocus
                            inputmode="numeric"
                            autocomplete="one-time-code"
                            placeholder="123456"
                            prop:value=move || code.get()
                            on:input:target=move |ev| code.set(ev.target().value())
                        />
                    </label>
                </Show>

                <div hidden=move || challenge.get().is_some()>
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
                </div>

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
