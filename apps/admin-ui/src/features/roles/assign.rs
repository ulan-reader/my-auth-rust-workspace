//! Окно «Роли пользователя»: какие роли назначены, снять, назначить новую.
//! Живёт в разделе ролей (запросы — `/roles/{user_id}/{role_id}`),
//! а страница пользователей просто открывает его как готовый компонент.

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_roles,
    types::{RoleDto, RoleScope},
};
use crate::{
    components::{alert::ErrorAlert, dialog::Dialog},
    features::users::types::{RoleAssignmentDto, UserDto},
};

/// `on_close` вызывается при любом закрытии; страница по нему перезагружает
/// список пользователей, чтобы бейджи ролей в таблице обновились.
#[component]
pub fn AssignRolesDialog(user: UserDto, on_close: Callback<()>) -> impl IntoView {
    let roles = use_roles();
    let user_id = user.id;

    // Назначенные роли ведём локально: после assign/unassign правим список сразу,
    // не перезапрашивая пользователя.
    let assigned = RwSignal::new(user.roles.clone());
    let all_roles = RwSignal::new(Option::<Vec<RoleDto>>::None);
    let selected_id = RwSignal::new(Option::<i64>::None);
    let scope_input = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    spawn_local(async move {
        match roles.list_all().await {
            // ничего не выбираем заранее: первой в списке может оказаться admin,
            // и одно случайное «Назначить» сделало бы человека администратором
            Ok(list) => all_roles.set(Some(list)),
            Err(e) => error.set(Some(e.to_string())),
        }
    });

    // Выбранная в списке роль целиком — нужна, чтобы знать её тип (scope).
    let selected_role = Memo::new(move |_| {
        let id = selected_id.get()?;
        all_roles.with(|all| all.as_ref()?.iter().find(|r| r.id == id).cloned())
    });
    let needs_scope =
        move || selected_role.with(|r| r.as_ref().is_some_and(|r| r.scope == RoleScope::Scoped));

    let unassign = move |a: RoleAssignmentDto| {
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);
        spawn_local(async move {
            let result = roles.unassign(user_id, a.role_id, a.scope.as_deref()).await;
            pending.set(false);
            match result {
                Ok(()) => assigned.update(|list| list.retain(|x| *x != a)),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    let on_assign = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        let Some(role) = selected_role.get() else {
            return;
        };
        let scope = if role.scope == RoleScope::Scoped {
            let s = scope_input.get().trim().to_owned();
            if s.is_empty() {
                error.set(Some(
                    "Для этой роли укажите область, например space:wiki".into(),
                ));
                return;
            }
            Some(s)
        } else {
            None
        };
        error.set(None);
        pending.set(true);
        spawn_local(async move {
            let result = roles.assign(user_id, role.id, scope.as_deref()).await;
            pending.set(false);
            match result {
                Ok(()) => {
                    assigned.update(|list| {
                        list.push(RoleAssignmentDto {
                            role_id: role.id,
                            role_code: role.code.clone(),
                            role_name: role.name.clone(),
                            scope,
                        })
                    });
                    scope_input.set(String::new());
                }
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title="Роли пользователя" on_close=on_close>
            <div class="form">
                <p class="muted">
                    <strong>{user.display_name()}</strong>" · "{user.email.clone()}
                </p>

                // ---- назначенные ----
                {move || {
                    let list = assigned.get();
                    if list.is_empty() {
                        view! { <p class="hint">"Ролей пока нет"</p> }.into_any()
                    } else {
                        view! {
                            <div class="table-wrap">
                                <table class="table">
                                    <tbody>
                                        {list
                                            .into_iter()
                                            .map(|a| {
                                                let for_click = a.clone();
                                                view! {
                                                    <tr>
                                                        <td>
                                                            <div class="role-cell">
                                                                <div>{a.role_name.clone()}</div>
                                                                <code class="code">{a.role_code.clone()}</code>
                                                            </div>
                                                        </td>
                                                        <td>
                                                            {match a.scope.clone() {
                                                                Some(s) => {
                                                                    view! { <span class="badge badge--info">{s}</span> }
                                                                        .into_any()
                                                                }
                                                                None => {
                                                                    view! { <span class="hint">"вся система"</span> }
                                                                        .into_any()
                                                                }
                                                            }}
                                                        </td>
                                                        <td class="table__actions">
                                                            <button
                                                                type="button"
                                                                class="btn btn--ghost btn--icon btn--danger-icon"
                                                                title="Снять роль"
                                                                aria-label="Снять роль"
                                                                disabled=move || pending.get()
                                                                on:click=move |_| unassign(for_click.clone())
                                                            >
                                                                <i class="ti ti-x" aria-hidden="true"></i>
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
                    }
                }}

                // ---- назначить новую ----
                <form class="form" on:submit=on_assign>
                    {move || match all_roles.get() {
                        None => view! { <p class="hint">"Загружаем роли..."</p> }.into_any(),
                        Some(list) if list.is_empty() => {
                            view! { <p class="hint">"Ролей нет — сначала создайте их в разделе «Роли»"</p> }
                                .into_any()
                        }
                        Some(list) => {
                            view! {
                                <label class="field">
                                    "Назначить роль"
                                    <select on:change:target=move |ev| {
                                        // у подсказки value="" -> parse не удастся -> None
                                        selected_id.set(ev.target().value().parse().ok());
                                    }>
                                        <option value="" selected=move || selected_id.get().is_none()>
                                            "— выберите роль —"
                                        </option>
                                        {list
                                            .into_iter()
                                            .map(|r| {
                                                let id = r.id;
                                                view! {
                                                    <option
                                                        value=id.to_string()
                                                        selected=move || selected_id.get() == Some(id)
                                                    >
                                                        {format!("{} ({}) — {}", r.name, r.code, r.scope.label())}
                                                    </option>
                                                }
                                            })
                                            .collect_view()}
                                    </select>
                                </label>
                            }
                                .into_any()
                        }
                    }}

                    <Show when=needs_scope>
                        <label class="field">
                            "Область (scope)"
                            <input
                                type="text"
                                class="input--code"
                                maxlength="128"
                                placeholder="space:wiki"
                                prop:value=move || scope_input.get()
                                on:input:target=move |ev| scope_input.set(ev.target().value())
                            />
                            <span class="hint">"Латиница, цифры и : . _ - — например project:42"</span>
                        </label>
                    </Show>

                    <ErrorAlert message=error />

                    <div class="form__actions">
                        <button type="button" class="btn" on:click=move |_| on_close.run(())>
                            "Готово"
                        </button>
                        <button
                            type="submit"
                            class="btn btn--primary"
                            disabled=move || pending.get() || selected_role.with(Option::is_none)
                        >
                            {move || if pending.get() { "Сохраняем..." } else { "Назначить" }}
                        </button>
                    </div>
                </form>
            </div>
        </Dialog>
    }
}
