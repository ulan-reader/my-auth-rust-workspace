//! Страница «Журнал»: кто, когда и что менял. Фильтры по действию и типу объекта,
//! а клик по имени в таблице оставляет только записи этого человека / объекта.

use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::JsValue;

use super::{
    service::use_audit,
    types::{action_label, is_alarming, target_label, AuditDto, AuditFilter, ACTIONS, TARGETS},
};
use crate::{
    api::Page,
    components::{alert::ErrorAlert, pagination::Pagination},
};

/// Имена пользователей по id: `Some(имя)` или `None`, если пользователь удалён.
type Names = HashMap<i64, Option<String>>;

#[component]
pub fn AuditPage() -> impl IntoView {
    let audit = use_audit();

    let page = RwSignal::new(1_i64);
    let filter = RwSignal::new(AuditFilter::default());
    let data = RwSignal::new(Option::<Page<AuditDto>>::None);
    let error = RwSignal::new(Option::<String>::None);
    let names = RwSignal::new(Names::new());

    let request_no = StoredValue::new(0_u32);

    Effect::new(move |_| {
        let p = page.get();
        let f = filter.get();
        request_no.update_value(|n| *n += 1);
        let my_no = request_no.get_value();

        spawn_local(async move {
            let result = audit.list(p, &f).await;
            if request_no.get_value() != my_no {
                return;
            }
            match result {
                Ok(list) => {
                    error.set(None);
                    // имена тех, кого ещё не знаем: авторы и пользователи-объекты
                    let missing: HashSet<i64> = list
                        .items
                        .iter()
                        .flat_map(|e| {
                            let target = (e.target_type == "user").then_some(e.target_id).flatten();
                            [e.actor_id, target]
                        })
                        .flatten()
                        .filter(|id| names.with_untracked(|n| !n.contains_key(id)))
                        .collect();
                    data.set(Some(list));
                    // все запросы имён — параллельно
                    let found = futures::future::join_all(
                        missing
                            .into_iter()
                            .map(|id| async move { (id, audit.user(id).await) }),
                    )
                    .await;
                    names.update(|n| {
                        for (id, user) in found {
                            // ошибку сети не запоминаем — попробуем в следующий раз
                            if let Ok(user) = user {
                                n.insert(id, user.map(|u| u.display_name()));
                            }
                        }
                    });
                }
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    });

    let total_pages =
        Signal::derive(move || data.with(|d| d.as_ref().map_or(1, |d| d.total_pages)));

    // Любое изменение фильтра — снова с первой страницы.
    let set_filter = move |change: &dyn Fn(&mut AuditFilter)| {
        page.set(1);
        filter.update(|f| change(f));
    };

    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Журнал"</h1>
                    <p class="muted">
                        {move || {
                            data.with(|d| d.as_ref().map(|d| format!("Записей: {}", d.total)))
                        }}
                    </p>
                </div>
            </div>

            <div class="toolbar toolbar--wrap">
                <select
                    class="select--auto"
                    aria-label="Действие"
                    on:change:target=move |ev| {
                        let v = ev.target().value();
                        set_filter(&|f| f.action = v.clone());
                    }
                >
                    <option value="" selected=move || filter.with(|f| f.action.is_empty())>
                        "Все действия"
                    </option>
                    {ACTIONS
                        .iter()
                        .map(|&(code, label)| {
                            view! {
                                <option value=code selected=move || filter.with(|f| f.action == code)>
                                    {label}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>

                <select
                    class="select--auto"
                    aria-label="Тип объекта"
                    on:change:target=move |ev| {
                        let v = ev.target().value();
                        // id объекта без типа не имеет смысла — сбрасываем вместе
                        set_filter(&|f| {
                            f.target_type = v.clone();
                            f.target_id = None;
                        });
                    }
                >
                    <option value="" selected=move || filter.with(|f| f.target_type.is_empty())>
                        "Все объекты"
                    </option>
                    {TARGETS
                        .iter()
                        .map(|&(code, label)| {
                            view! {
                                <option
                                    value=code
                                    selected=move || filter.with(|f| f.target_type == code)
                                >
                                    {label}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>

                // фильтры, поставленные кликом по имени, — «фишки» с крестиком
                {move || {
                    filter
                        .with(|f| f.actor_id)
                        .map(|id| {
                            view! {
                                <span class="chip">
                                    "Кто: "{move || person_name(names, id)}
                                    <button
                                        type="button"
                                        aria-label="Убрать фильтр"
                                        on:click=move |_| set_filter(&|f| f.actor_id = None)
                                    >
                                        <i class="ti ti-x" aria-hidden="true"></i>
                                    </button>
                                </span>
                            }
                        })
                }}
                {move || {
                    filter
                        .with(|f| f.target_id.map(|id| (id, f.target_type.clone())))
                        .map(|(id, kind)| {
                            view! {
                                <span class="chip">
                                    "Объект: "
                                    {move || {
                                        if kind == "user" {
                                            person_name(names, id)
                                        } else {
                                            format!("{} #{id}", target_label(&kind))
                                        }
                                    }}
                                    <button
                                        type="button"
                                        aria-label="Убрать фильтр"
                                        on:click=move |_| set_filter(&|f| f.target_id = None)
                                    >
                                        <i class="ti ti-x" aria-hidden="true"></i>
                                    </button>
                                </span>
                            }
                        })
                }}
                <Show when=move || filter.with(|f| *f != AuditFilter::default())>
                    <button
                        type="button"
                        class="btn btn--ghost"
                        on:click=move |_| set_filter(&|f| *f = AuditFilter::default())
                    >
                        "Сбросить всё"
                    </button>
                </Show>
            </div>

            <ErrorAlert message=error />

            {move || match data.get() {
                None if error.get().is_some() => ().into_any(),
                None => view! { <p class="muted">"Загрузка..."</p> }.into_any(),
                Some(list) if list.items.is_empty() => {
                    view! {
                        <div class="empty">
                            <i class="ti ti-history" aria-hidden="true"></i>
                            <p>"Записей нет"</p>
                        </div>
                    }
                        .into_any()
                }
                Some(list) => {
                    view! {
                        <div class="table-wrap">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th>"Когда"</th>
                                        <th>"Кто"</th>
                                        <th>"Действие"</th>
                                        <th>"Объект"</th>
                                        <th>"Подробности"</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {list
                                        .items
                                        .into_iter()
                                        .map(|e| view! { <AuditRow entry=e names=names filter=filter page=page /> })
                                        .collect_view()}
                                </tbody>
                            </table>
                        </div>
                    }
                        .into_any()
                }
            }}

            <Show when=move || { total_pages.get() > 1 }>
                <Pagination page=page total_pages=total_pages />
            </Show>
        </div>
    }
}

#[component]
fn AuditRow(
    entry: AuditDto,
    names: RwSignal<Names>,
    filter: RwSignal<AuditFilter>,
    page: RwSignal<i64>,
) -> impl IntoView {
    let AuditDto {
        at,
        actor_id,
        action,
        target_type,
        target_id,
        scope,
        details,
        ..
    } = entry;

    let action_class = if is_alarming(&action) {
        "badge badge--danger"
    } else {
        "badge"
    };

    // «Кто»: кликабельное имя или «Система»
    let actor = match actor_id {
        Some(id) => view! {
            <button
                type="button"
                class="link-button"
                title="Показать только этого пользователя"
                on:click=move |_| {
                    page.set(1);
                    filter.update(|f| f.actor_id = Some(id));
                }
            >
                {move || person_name(names, id)}
            </button>
        }
        .into_any(),
        None => view! { <span class="muted">"Система"</span> }.into_any(),
    };

    // «Объект»: тип + имя/номер, тоже кликабельно
    let object = match target_id {
        Some(id) => {
            let kind = target_type.clone();
            let label_kind = target_type.clone();
            view! {
                <span class="hint">{target_label(&target_type)}" "</span>
                <button
                    type="button"
                    class="link-button"
                    title="Показать только этот объект"
                    on:click=move |_| {
                        let kind = kind.clone();
                        page.set(1);
                        filter.update(|f| {
                            f.target_type = kind;
                            f.target_id = Some(id);
                        });
                    }
                >
                    {move || {
                        if label_kind == "user" {
                            person_name(names, id)
                        } else {
                            format!("#{id}")
                        }
                    }}
                </button>
            }
            .into_any()
        }
        None => view! { <span class="hint">{target_label(&target_type)}</span> }.into_any(),
    };

    view! {
        <tr>
            <td class="nowrap">{local_time(&at.to_rfc3339())}</td>
            <td>{actor}</td>
            <td>
                <span class=action_class title=action.clone()>
                    {action_label(&action)}
                </span>
            </td>
            <td class="nowrap">
                {object}
                {scope.map(|s| view! { " "<span class="badge badge--info">{s}</span> })}
            </td>
            <td class="details">
                {details
                    .into_iter()
                    .map(|(k, v)| {
                        view! {
                            <div>
                                <span class="hint">{k}": "</span>
                                {v}
                            </div>
                        }
                    })
                    .collect_view()}
            </td>
        </tr>
    }
}

/// Имя из кэша; пока не загрузилось — номер, если удалён — «#id (удалён)».
fn person_name(names: RwSignal<Names>, id: i64) -> String {
    names.with(|n| match n.get(&id) {
        Some(Some(name)) => name.clone(),
        Some(None) => format!("#{id} (удалён)"),
        None => format!("#{id}"),
    })
}

/// RFC 3339 из сервера -> местное время браузера, например «14.12.2026, 10:43:12».
fn local_time(rfc3339: &str) -> String {
    let date = js_sys::Date::new(&JsValue::from_str(rfc3339));
    if date.get_time().is_nan() {
        return rfc3339.to_owned();
    }
    date.to_locale_string("ru-RU", &JsValue::UNDEFINED).into()
}
