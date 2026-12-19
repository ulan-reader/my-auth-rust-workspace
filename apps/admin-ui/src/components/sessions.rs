//! Таблица активных сессий (устройств) — в «Моём профиле» и в окне админа.

use auth_types::SessionDto;
use leptos::prelude::*;

/// «5 мин назад» — по часам браузера.
fn ago(millis: i64) -> String {
    let secs = ((js_sys::Date::now() - millis as f64) / 1000.0).max(0.0) as i64;
    match secs {
        0..60 => "только что".into(),
        60..3600 => format!("{} мин назад", secs / 60),
        3600..86400 => format!("{} ч назад", secs / 3600),
        _ => format!("{} дн назад", secs / 86400),
    }
}

/// Кнопка «Завершить» у текущей сессии не показывается: для неё есть обычный выход.
#[component]
pub fn SessionsTable(
    #[prop(into)] sessions: Signal<Vec<SessionDto>>,
    #[prop(into)] on_revoke: Callback<i64>,
    /// id сессии, которую сейчас завершаем (кнопка неактивна).
    #[prop(into)]
    pending: Signal<Option<i64>>,
) -> impl IntoView {
    view! {
        {move || {
            let list = sessions.get();
            if list.is_empty() {
                return view! { <p class="hint">"Активных сессий нет"</p> }.into_any();
            }
            view! {
                <div class="table-wrap">
                    <table class="table">
                        <thead>
                            <tr>
                                <th>"Устройство"</th>
                                <th>"IP"</th>
                                <th>"Вход"</th>
                                <th>"Активность"</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                            {list
                                .into_iter()
                                .map(|s| {
                                    let id = s.id;
                                    view! {
                                        <tr>
                                            <td title=s.user_agent.clone().unwrap_or_default()>
                                                {s.device()}
                                                {s
                                                    .current
                                                    .then(|| {
                                                        view! {
                                                            " "
                                                            <span class="badge badge--accent">"это устройство"</span>
                                                        }
                                                    })}
                                            </td>
                                            <td class="hint">{s.ip.clone().unwrap_or_else(|| "—".into())}</td>
                                            <td class="hint">{ago(s.started_at.timestamp_millis())}</td>
                                            <td class="hint">{ago(s.last_active_at.timestamp_millis())}</td>
                                            <td class="table__actions">
                                                <button
                                                    class="btn btn--ghost btn--icon btn--danger-icon"
                                                    title="Завершить сессию"
                                                    aria-label="Завершить сессию"
                                                    hidden=s.current
                                                    disabled=move || pending.get() == Some(id)
                                                    on:click=move |_| on_revoke.run(id)
                                                >
                                                    <i class="ti ti-logout" aria-hidden="true"></i>
                                                </button>
                                            </td>
                                        </tr>
                                    }
                                })
                                .collect_view()}
                        </tbody>
                    </table>
                </div>
            }
                .into_any()
        }}
    }
}
