use leptos::prelude::*;

/// «Стр. 2 из 13  ‹ ›». Меняет `page` сам; страница списка подписана
/// на `page` и перезагружает данные.
#[component]
pub fn Pagination(page: RwSignal<i64>, #[prop(into)] total_pages: Signal<i64>) -> impl IntoView {
    let can_prev = move || page.get() > 1;
    let can_next = move || page.get() < total_pages.get();

    view! {
        <div class="pagination">
            <span>{move || format!("Стр. {} из {}", page.get(), total_pages.get())}</span>
            <div class="pagination__buttons">
                <button
                    class="btn btn--icon"
                    aria-label="Предыдущая страница"
                    disabled=move || !can_prev()
                    on:click=move |_| page.update(|p| *p -= 1)
                >
                    <i class="ti ti-chevron-left" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--icon"
                    aria-label="Следующая страница"
                    disabled=move || !can_next()
                    on:click=move |_| page.update(|p| *p += 1)
                >
                    <i class="ti ti-chevron-right" aria-hidden="true"></i>
                </button>
            </div>
        </div>
    }
}
