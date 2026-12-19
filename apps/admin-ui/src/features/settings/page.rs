use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_settings,
    types::{SettingsDto, UpdateSettingsRequest},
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

    let toggle = move |_| {
        let Some(current) = settings.get() else {
            return;
        };
        if saving.get() {
            return;
        }
        saving.set(true);
        error.set(None);

        let next = UpdateSettingsRequest {
            allow_self_registration: !current.allow_self_registration,
        };
        spawn_local(async move {
            match service.update(&next).await {
                Ok(s) => settings.set(Some(s)),
                Err(e) => error.set(Some(e.to_string())),
            }
            saving.set(false);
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
                        }
                            .into_any()
                    }
                }}
            </div>
        </div>
    }
}
