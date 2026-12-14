//! Временная страница для разделов, которые ещё не написаны.

use leptos::prelude::*;

#[component]
pub fn ComingSoon(title: &'static str) -> impl IntoView {
    view! {
        <div class="page">
            <div class="page-header">
                <h1>{title}</h1>
            </div>
            <div class="empty">
                <i class="ti ti-tool" aria-hidden="true"></i>
                <p>"Раздел в разработке"</p>
            </div>
        </div>
    }
}
