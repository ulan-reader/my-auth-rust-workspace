use leptos::{ev, prelude::*};

/// Модальное окно: затемнённый фон + карточка с заголовком и крестиком.
/// Закрывается крестиком, кликом по фону и клавишей Esc.
/// `wide=true` — широкое окно для больших форм (роль с правами, пользователь с ролями).
///
/// ```ignore
/// <Dialog title="Новый пользователь" on_close=move |_| open.set(false)>
///     <form>...</form>
/// </Dialog>
/// ```
#[component]
pub fn Dialog(
    title: &'static str,
    #[prop(into)] on_close: Callback<()>,
    #[prop(optional)] wide: bool,
    children: Children,
) -> impl IntoView {
    // Esc закрывает окно. Слушатель снимаем, когда окно исчезает.
    let esc = window_event_listener(ev::keydown, move |e| {
        if e.key() == "Escape" {
            on_close.run(());
        }
    });
    on_cleanup(move || esc.remove());

    view! {
        <div
            class="dialog-backdrop"
            // только клик по самому фону: клик внутри карточки до фона «всплывает»,
            // но target у него — элемент внутри, а не фон
            on:click=move |e| {
                if e.target() == e.current_target() {
                    on_close.run(());
                }
            }
        >
            <div
                class=if wide { "dialog dialog--wide" } else { "dialog" }
                role="dialog"
                aria-modal="true"
                aria-label=title
            >
                <div class="dialog__header">
                    <h2>{title}</h2>
                    <button
                        type="button"
                        class="btn btn--ghost btn--icon"
                        aria-label="Закрыть"
                        on:click=move |_| on_close.run(())
                    >
                        <i class="ti ti-x" aria-hidden="true"></i>
                    </button>
                </div>
                {children()}
            </div>
        </div>
    }
}
