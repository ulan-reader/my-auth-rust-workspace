use leptos::prelude::*;

/// Красный блок с ошибкой; при `None` ничего не рисует.
/// Использование: `<ErrorAlert message=error />`, где `error: RwSignal<Option<String>>`.
#[component]
pub fn ErrorAlert(#[prop(into)] message: Signal<Option<String>>) -> impl IntoView {
    move || {
        message.get().map(|msg| {
            view! {
                <p class="alert alert--error" role="alert">
                    <i class="ti ti-alert-circle" aria-hidden="true"></i>
                    {msg}
                </p>
            }
        })
    }
}
