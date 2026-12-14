//! Окна раздела «Роли». Каждое само делает свой запрос и по успеху
//! вызывает `on_saved` — страница закроет окно и перезагрузит список.

use std::collections::HashSet;

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_roles,
    types::{permission_group_label, CreateRole, PermissionDto, RoleDto, RoleScope, UpdateRole},
};
use crate::components::{alert::ErrorAlert, dialog::Dialog};

/// Создание (`role = None`) или правка (`role = Some`).
/// Тип роли выбирается только при создании — сервер не даёт его менять.
/// У системной роли admin код заблокирован, менять можно только название.
#[component]
pub fn RoleFormDialog(
    role: Option<RoleDto>,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let roles = use_roles();
    let editing_id = role.as_ref().map(|r| r.id);
    let is_create = editing_id.is_none();
    let is_system = role.as_ref().is_some_and(RoleDto::is_system);

    let code = RwSignal::new(role.as_ref().map(|r| r.code.clone()).unwrap_or_default());
    let name = RwSignal::new(role.as_ref().map(|r| r.name.clone()).unwrap_or_default());
    let scope = RwSignal::new(role.as_ref().map_or(RoleScope::Global, |r| r.scope));
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);

        // код сервер сам обрежет и проверит; приводим к нижнему регистру, чтобы
        // «Editor» не превращался в ошибку валидации из-за одной заглавной буквы
        let code_v = code.get().trim().to_lowercase();
        let name_v = name.get().trim().to_owned();
        let scope_v = scope.get();

        spawn_local(async move {
            let result = match editing_id {
                None => {
                    let input = CreateRole {
                        code: code_v,
                        name: name_v,
                        scope: scope_v,
                    };
                    roles.create(&input).await.map(|_| ())
                }
                Some(id) => {
                    let input = UpdateRole {
                        code: code_v,
                        name: name_v,
                    };
                    roles.update(id, &input).await.map(|_| ())
                }
            };
            pending.set(false);
            match result {
                Ok(()) => on_saved.run(()),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    let title = if is_create {
        "Новая роль"
    } else {
        "Редактирование роли"
    };

    view! {
        <Dialog title=title on_close=on_close>
            <form class="form" on:submit=on_submit>
                <label class="field">
                    "Название"
                    <input
                        type="text"
                        required
                        maxlength="100"
                        placeholder="Редактор"
                        prop:value=move || name.get()
                        on:input:target=move |ev| name.set(ev.target().value())
                    />
                </label>

                <label class="field">
                    "Код"
                    <input
                        type="text"
                        required
                        maxlength="64"
                        placeholder="editor"
                        class="input--code"
                        readonly=is_system
                        prop:value=move || code.get()
                        on:input:target=move |ev| code.set(ev.target().value())
                    />
                    <span class="hint">
                        {if is_system {
                            "Код системной роли менять нельзя"
                        } else {
                            "Латиница в нижнем регистре, цифры и . _ - ; начинается с буквы. По коду роль ищут в коде приложений."
                        }}
                    </span>
                </label>

                {move || {
                    if is_create {
                        view! {
                            <fieldset class="field radio-group">
                                <legend>"Тип"</legend>
                                <ScopeOption scope=scope value=RoleScope::Global
                                    hint="Действует во всей системе" />
                                <ScopeOption scope=scope value=RoleScope::Scoped
                                    hint="Назначается внутри области: space:wiki, project:42 и т.п." />
                            </fieldset>
                        }
                            .into_any()
                    } else {
                        view! {
                            <div class="field">
                                "Тип"
                                <div>
                                    <span class="badge">{scope.get().label()}</span>
                                    <span class="hint">" — после создания не меняется"</span>
                                </div>
                            </div>
                        }
                            .into_any()
                    }
                }}

                <ErrorAlert message=error />

                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Отмена"
                    </button>
                    <button type="submit" class="btn btn--primary" disabled=move || pending.get()>
                        {move || match (pending.get(), is_create) {
                            (true, _) => "Сохраняем...",
                            (false, true) => "Создать",
                            (false, false) => "Сохранить",
                        }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}

/// Один вариант выбора типа роли (радиокнопка с подсказкой).
#[component]
fn ScopeOption(scope: RwSignal<RoleScope>, value: RoleScope, hint: &'static str) -> impl IntoView {
    view! {
        <label class="radio">
            <input
                type="radio"
                name="role-scope"
                prop:checked=move || scope.get() == value
                on:change=move |_| scope.set(value)
            />
            <span>
                <span class="radio__label">{value.label()}</span>
                <span class="hint">{hint}</span>
            </span>
        </label>
    }
}

/// Галочки прав роли. Загружает справочник и текущие права параллельно,
/// сохраняет весь набор целиком.
#[component]
pub fn PermissionsDialog(
    role: RoleDto,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let roles = use_roles();
    let role_id = role.id;

    let all = RwSignal::new(Option::<Vec<PermissionDto>>::None);
    let selected = RwSignal::new(HashSet::<i64>::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    spawn_local(async move {
        // оба запроса уходят одновременно, ждём оба
        let (catalog, current) =
            futures::future::join(roles.all_permissions(), roles.permissions_of(role_id)).await;
        match (catalog, current) {
            (Ok(mut catalog), Ok(current)) => {
                catalog.sort_by(|a, b| a.code.cmp(&b.code));
                selected.set(current.into_iter().map(|p| p.id).collect());
                all.set(Some(catalog));
            }
            (Err(e), _) | (_, Err(e)) => error.set(Some(e.to_string())),
        }
    });

    let toggle = move |id: i64| {
        selected.update(|s| {
            if !s.remove(&id) {
                s.insert(id);
            }
        });
    };

    let save = move |_| {
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);
        let mut ids: Vec<i64> = selected.get().into_iter().collect();
        ids.sort_unstable(); // порядок серверу не важен, но так стабильнее в логах
        spawn_local(async move {
            let result = roles.set_permissions(role_id, &ids).await;
            pending.set(false);
            match result {
                Ok(_) => on_saved.run(()),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title="Права роли" on_close=on_close>
            <div class="form">
                <p class="muted">
                    <strong>{role.name.clone()}</strong>" "<code class="code">{role.code.clone()}</code>
                </p>

                {move || match all.get() {
                    None if error.get().is_some() => ().into_any(),
                    None => view! { <p class="muted">"Загрузка..."</p> }.into_any(),
                    Some(catalog) => {
                        let total = catalog.len();
                        view! {
                            <div class="perm-list">
                                {group_by_prefix(catalog)
                                    .into_iter()
                                    .map(|(group, perms)| {
                                        view! {
                                            <fieldset class="perm-group">
                                                <legend>{permission_group_label(&group)}</legend>
                                                {perms
                                                    .into_iter()
                                                    .map(|p| {
                                                        let id = p.id;
                                                        view! {
                                                            <label class="check">
                                                                <input
                                                                    type="checkbox"
                                                                    prop:checked=move || selected.with(|s| s.contains(&id))
                                                                    on:change=move |_| toggle(id)
                                                                />
                                                                <span>
                                                                    <code class="code">{p.code}</code>
                                                                    <span class="hint">{p.description}</span>
                                                                </span>
                                                            </label>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </fieldset>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                            <p class="hint">
                                {move || format!("Выбрано {} из {}", selected.with(HashSet::len), total)}
                            </p>
                        }
                            .into_any()
                    }
                }}

                <ErrorAlert message=error />

                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Отмена"
                    </button>
                    <button
                        type="button"
                        class="btn btn--primary"
                        disabled=move || pending.get() || all.with(Option::is_none)
                        on:click=save
                    >
                        {move || if pending.get() { "Сохраняем..." } else { "Сохранить" }}
                    </button>
                </div>
            </div>
        </Dialog>
    }
}

/// Режет отсортированный по коду список на группы по префиксу (`users`, `roles`…).
fn group_by_prefix(perms: Vec<PermissionDto>) -> Vec<(String, Vec<PermissionDto>)> {
    let mut groups: Vec<(String, Vec<PermissionDto>)> = Vec::new();
    for p in perms {
        let group = p.group().to_owned();
        match groups.last_mut() {
            Some((last, items)) if *last == group => items.push(p),
            _ => groups.push((group, vec![p])),
        }
    }
    groups
}

/// Подтверждение удаления роли.
#[component]
pub fn DeleteRoleDialog(
    role: RoleDto,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let roles = use_roles();
    let id = role.id;
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let confirm = move |_| {
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);
        spawn_local(async move {
            let result = roles.delete(id).await;
            pending.set(false);
            match result {
                Ok(()) => on_saved.run(()),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title="Удалить роль?" on_close=on_close>
            <div class="form">
                <p>
                    "Роль "<strong>{role.name.clone()}</strong>" ("<code class="code">{role.code.clone()}</code>
                    ") будет удалена. Все, кому она назначена, сразу потеряют её права. Отменить это нельзя."
                </p>

                <ErrorAlert message=error />

                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Отмена"
                    </button>
                    <button
                        type="button"
                        class="btn btn--danger-solid"
                        disabled=move || pending.get()
                        on:click=confirm
                    >
                        {move || if pending.get() { "Удаляем..." } else { "Удалить" }}
                    </button>
                </div>
            </div>
        </Dialog>
    }
}
