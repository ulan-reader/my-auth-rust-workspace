use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_settings,
    types::{EmailVerificationMode, SettingsDto, UpdateSettingsRequest},
};
use crate::components::alert::ErrorAlert;

#[component]
pub fn SettingsPage() -> impl IntoView {
    let service = use_settings();

    let settings = RwSignal::new(Option::<SettingsDto>::None);
    let error = RwSignal::new(Option::<String>::None);
    let saving = RwSignal::new(false);

    spawn_local(async move {
        match service.get().await {
            Ok(s) => settings.set(Some(s)),
            Err(e) => error.set(Some(e.to_string())),
        }
    });

    let save = move |next: UpdateSettingsRequest| {
        if saving.get() {
            return;
        }
        saving.set(true);
        error.set(None);
        spawn_local(async move {
            match service.update(&next).await {
                Ok(s) => settings.set(Some(s)),
                Err(e) => error.set(Some(e.to_string())),
            }
            saving.set(false);
        });
    };

    let toggle = move |_| {
        let Some(current) = settings.get() else {
            return;
        };
        save(UpdateSettingsRequest {
            allow_self_registration: Some(!current.allow_self_registration),
            ..Default::default()
        });
    };

    let set_mode = move |value: String| {
        let mode = match value.as_str() {
            "block" => EmailVerificationMode::Block,
            "restrict" => EmailVerificationMode::Restrict,
            _ => EmailVerificationMode::Off,
        };
        save(UpdateSettingsRequest {
            email_verification: Some(mode),
            ..Default::default()
        });
    };

    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Настройки"</h1>
                    <p class="muted">"Меняются сразу, без перезапуска сервера"</p>
                </div>
            </div>

            <ErrorAlert message=error />

            <div class="card">
                {move || match settings.get() {
                    // загрузка не удалась — ошибка уже показана выше
                    None if error.get().is_some() => ().into_any(),
                    None => view! { <p class="muted">"Загрузка..."</p> }.into_any(),
                    Some(s) => {
                        view! {
                            <label class="card__row">
                                <div>
                                    <div>"Самостоятельная регистрация"</div>
                                    <p class="hint">
                                        "Разрешить пользователям создавать аккаунт через POST /auth/register"
                                    </p>
                                </div>
                                <input
                                    type="checkbox"
                                    class="switch"
                                    prop:checked=s.allow_self_registration
                                    disabled=move || saving.get()
                                    on:change=toggle
                                />
                            </label>
                            <label class="card__row">
                                <div>
                                    <div>"Подтверждение email"</div>
                                    <p class="hint">
                                        "Для тех, кто зарегистрировался сам. Нужна настроенная почта ([mail] в конфиге сервера)."
                                    </p>
                                </div>
                                <select
                                    prop:value=mode_value(s.email_verification)
                                    disabled=move || saving.get()
                                    on:change:target=move |ev| set_mode(ev.target().value())
                                >
                                    <option value="off">"Не требовать"</option>
                                    <option value="block">"Не пускать без подтверждения"</option>
                                    <option value="restrict">"Пускать, но без прав"</option>
                                </select>
                            </label>
                        }
                            .into_any()
                    }
                }}
            </div>
        </div>
    }
}

fn mode_value(mode: EmailVerificationMode) -> &'static str {
    match mode {
        EmailVerificationMode::Off => "off",
        EmailVerificationMode::Block => "block",
        EmailVerificationMode::Restrict => "restrict",
    }
}
