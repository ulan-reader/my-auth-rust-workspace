//! Страница «Права»: справочник всех прав, сгруппированный по разделам,
//! с поиском прямо в браузере (прав немного, сервер отдаёт их одним списком).

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::service::use_permissions;
use crate::{
    components::alert::ErrorAlert,
    features::roles::types::{permission_group_label, PermissionDto},
};

#[component]
pub fn PermissionsPage() -> impl IntoView {
    let service = use_permissions();

    let all = RwSignal::new(Option::<Vec<PermissionDto>>::None);
    let error = RwSignal::new(Option::<String>::None);
    let search = RwSignal::new(String::new());

    spawn_local(async move {
        match service.list().await {
            Ok(mut list) => {
                list.sort_by(|a, b| a.code.cmp(&b.code));
                all.set(Some(list));
            }
            Err(e) => error.set(Some(e.to_string())),
        }
    });

    // Группы после фильтра: [(группа, права)]. Пересчитывается при вводе в поиск.
    let groups = Memo::new(move |_| {
        let q = search.get().trim().to_lowercase();
        let mut groups: Vec<(String, Vec<PermissionDto>)> = Vec::new();
        all.with(|all| {
            for p in all.iter().flatten() {
                let matches = q.is_empty()
                    || p.code.to_lowercase().contains(&q)
                    || p.description.to_lowercase().contains(&q);
                if !matches {
                    continue;
                }
                let group = p.group().to_owned();
                match groups.last_mut() {
                    Some((last, items)) if *last == group => items.push(p.clone()),
                    _ => groups.push((group, vec![p.clone()])),
                }
            }
        });
        groups
    });

    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Права"</h1>
                    <p class="muted">
                        "Справочник прав. Их раздают ролям в разделе «Роли», а роли — пользователям."
                    </p>
                </div>
            </div>

            <div class="toolbar">
                <div class="search">
                    <i class="ti ti-search" aria-hidden="true"></i>
                    <input
                        type="search"
                        placeholder="Поиск по коду или описанию"
                        prop:value=move || search.get()
                        on:input:target=move |ev| search.set(ev.target().value())
                    />
                </div>
            </div>

            <ErrorAlert message=error />

            {move || {
                if all.with(Option::is_none) {
                    return if error.with(Option::is_some) {
                        ().into_any()
                    } else {
                        view! { <p class="muted">"Загрузка..."</p> }.into_any()
                    };
                }
                let groups = groups.get();
                if groups.is_empty() {
                    return view! {
                        <div class="empty">
                            <i class="ti ti-key" aria-hidden="true"></i>
                            <p>"Ничего не нашли"</p>
                        </div>
                    }
                        .into_any();
                }
                view! {
                    <div class="table-wrap">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>"Код"</th>
                                    <th>"Описание"</th>
                                </tr>
                            </thead>
                            {groups
                                .into_iter()
                                .map(|(group, perms)| {
                                    view! {
                                        <tbody>
                                            <tr class="table__group">
                                                <td colspan="2">{permission_group_label(&group)}</td>
                                            </tr>
                                            {perms
                                                .into_iter()
                                                .map(|p| {
                                                    view! {
                                                        <tr>
                                                            <td>
                                                                <code class="code">{p.code}</code>
                                                            </td>
                                                            <td>{p.description}</td>
                                                        </tr>
                                                    }
                                                })
                                                .collect_view()}
                                        </tbody>
                                    }
                                })
                                .collect_view()}
                        </table>
                    </div>
                }
                    .into_any()
            }}

            <p class="hint">
                "Новое право добавляется на сервере миграцией: "
                <code class="code">"select register_permission('wiki.edit', 'Редактирование статей');"</code>
                " — после этого оно появится здесь и в окне «Права роли»."
            </p>
        </div>
    }
}
