//! Страница «Роли»: поиск, таблица, пагинация; создание, правка, права и удаление.
//! Устроена так же, как страница пользователей: сигналы `page`, `search`,
//! `reload` и один Effect, который перезагружает список при их изменении.

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    dialogs::{DeleteRoleDialog, PermissionsDialog, RoleFormDialog},
    service::use_roles,
    types::{RoleDto, RoleScope},
};
use crate::{
    api::Page,
    auth::{perm, use_permissions},
    components::{alert::ErrorAlert, pagination::Pagination},
};

/// Какое окно сейчас открыто. Одновременно — не больше одного.
#[derive(Clone)]
enum Modal {
    None,
    Create,
    Edit(RoleDto),
    Permissions(RoleDto),
    Delete(RoleDto),
}

#[component]
pub fn RolesPage() -> impl IntoView {
    let roles = use_roles();
    let can = use_permissions();

    let page = RwSignal::new(1_i64);
    let search_input = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let reload = RwSignal::new(0_u32);

    let data = RwSignal::new(Option::<Page<RoleDto>>::None);
    let error = RwSignal::new(Option::<String>::None);
    let modal = RwSignal::new(Modal::None);

    // Номер последнего запроса: старый ответ не должен затереть новый.
    let request_no = StoredValue::new(0_u32);

    Effect::new(move |_| {
        let p = page.get();
        let s = search.get();
        reload.track();

        request_no.update_value(|n| *n += 1);
        let my_no = request_no.get_value();

        spawn_local(async move {
            let result = roles.list(p, &s).await;
            if request_no.get_value() != my_no {
                return;
            }
            match result {
                // удалили последнюю роль на последней странице — уходим на ту, что осталась
                Ok(list) if list.items.is_empty() && p > list.total_pages => {
                    page.set(list.total_pages);
                }
                Ok(list) => {
                    error.set(None);
                    data.set(Some(list));
                }
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    });

    let total_pages =
        Signal::derive(move || data.with(|d| d.as_ref().map_or(1, |d| d.total_pages)));

    let on_search = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        page.set(1);
        search.set(search_input.get_untracked().trim().to_owned());
    };

    let clear_search = move |_| {
        search_input.set(String::new());
        page.set(1);
        search.set(String::new());
    };

    let close = Callback::new(move |_| modal.set(Modal::None));
    let saved = Callback::new(move |_| {
        modal.set(Modal::None);
        reload.update(|n| *n += 1);
    });

    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Роли"</h1>
                    <p class="muted">"Роль — именованный набор прав. Её назначают пользователям."</p>
                </div>
                <button
                    class="btn btn--primary"
                    hidden=move || !can.has(perm::ROLES_MANAGE)
                    on:click=move |_| modal.set(Modal::Create)
                >
                    <i class="ti ti-plus" aria-hidden="true"></i>
                    "Создать"
                </button>
            </div>

            <form class="toolbar" on:submit=on_search>
                <div class="search">
                    <i class="ti ti-search" aria-hidden="true"></i>
                    <input
                        type="search"
                        placeholder="Поиск по коду или названию"
                        prop:value=move || search_input.get()
                        on:input:target=move |ev| search_input.set(ev.target().value())
                    />
                </div>
                <button type="submit" class="btn">"Найти"</button>
                <Show when=move || !search.get().is_empty()>
                    <button type="button" class="btn btn--ghost" on:click=clear_search>
                        "Сбросить"
                    </button>
                </Show>
            </form>

            <ErrorAlert message=error />

            {move || match data.get() {
                None if error.get().is_some() => ().into_any(),
                None => view! { <p class="muted">"Загрузка..."</p> }.into_any(),
                Some(list) if list.items.is_empty() => {
                    view! {
                        <div class="empty">
                            <i class="ti ti-id-badge-2" aria-hidden="true"></i>
                            <p>"Ничего не нашли"</p>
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
                                        <th>"Роль"</th>
                                        <th>"Тип"</th>
                                        <th class="table__actions">
                                            <span class="sr-only">"Действия"</span>
                                        </th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {list
                                        .items
                                        .into_iter()
                                        .map(|role| view! { <RoleRow role=role modal=modal /> })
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

            {move || match modal.get() {
                Modal::None => ().into_any(),
                Modal::Create => {
                    view! { <RoleFormDialog role=None on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Edit(role) => {
                    view! { <RoleFormDialog role=Some(role) on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Permissions(role) => {
                    view! { <PermissionsDialog role=role on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Delete(role) => {
                    view! { <DeleteRoleDialog role=role on_close=close on_saved=saved /> }
                        .into_any()
                }
            }}
        </div>
    }
}

/// Одна строка таблицы. У системной роли admin кнопки прав и удаления выключены:
/// сервер всё равно откажет, а так сразу видно почему (подсказка при наведении).
#[component]
fn RoleRow(role: RoleDto, modal: RwSignal<Modal>) -> impl IntoView {
    let can = use_permissions();
    let no_manage = move || !can.has(perm::ROLES_MANAGE);
    let is_system = role.is_system();
    let (r_edit, r_perm, r_del) = (role.clone(), role.clone(), role.clone());

    let scope_class = match role.scope {
        RoleScope::Global => "badge",
        RoleScope::Scoped => "badge badge--info",
    };
    let perm_title = if is_system {
        "У admin всегда все права"
    } else {
        "Права роли"
    };
    let delete_title = if is_system {
        "Системную роль нельзя удалить"
    } else {
        "Удалить"
    };

    view! {
        <tr>
            <td>
                <div class="role-cell">
                    <div>
                        {role.name.clone()}
                        <Show when=move || is_system>
                            <span class="badge badge--accent role-cell__system">"системная"</span>
                        </Show>
                    </div>
                    <code class="code">{role.code.clone()}</code>
                </div>
            </td>
            <td>
                <span class=scope_class>{role.scope.label()}</span>
            </td>
            <td class="table__actions">
                <button
                    class="btn btn--ghost btn--icon"
                    title="Изменить"
                    aria-label="Изменить"
                    hidden=no_manage
                    on:click=move |_| modal.set(Modal::Edit(r_edit.clone()))
                >
                    <i class="ti ti-edit" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title=perm_title
                    aria-label=perm_title
                    hidden=no_manage
                    disabled=is_system
                    on:click=move |_| modal.set(Modal::Permissions(r_perm.clone()))
                >
                    <i class="ti ti-key" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon btn--danger-icon"
                    title=delete_title
                    aria-label=delete_title
                    hidden=no_manage
                    disabled=is_system
                    on:click=move |_| modal.set(Modal::Delete(r_del.clone()))
                >
                    <i class="ti ti-trash" aria-hidden="true"></i>
                </button>
            </td>
        </tr>
    }
}
