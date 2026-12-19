//! Окна раздела «Роли». Каждое само делает свои запросы и по успеху
//! вызывает `on_saved` — страница закроет окно и перезагрузит список.

use std::collections::HashSet;

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_roles,
    types::{
        permission_group_label, CreateRoleRequest, PermissionDto, RoleDto, RoleScope,
        RoleScopeLabel, UpdateRoleRequest,
    },
};
use crate::components::{alert::ErrorAlert, dialog::Dialog};

/// Роль целиком в одном окне: название, код, тип и права.
/// `role = None` — создание, `Some` — правка.
///
/// Сервер хранит роль и её права раздельно, поэтому «Сохранить» — это два запроса:
/// сама роль, затем права. Если роль создалась, а права нет, окно переходит
/// в режим правки уже созданной роли и показывает ошибку — «Сохранить» ещё раз
/// допишет права, дубля роли не будет.
#[component]
pub fn RoleFormDialog(
    role: Option<RoleDto>,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let roles = use_roles();
    let is_system = role.as_ref().is_some_and(RoleDto::is_system);
    let title = if role.is_none() {
        "Новая роль"
    } else {
        "Редактирование роли"
    };

    // id сигналом: после создания роли окно «превращается» в правку этой роли
    let editing_id = RwSignal::new(role.as_ref().map(|r| r.id));
    let is_create = move || editing_id.get().is_none();

    let code = RwSignal::new(role.as_ref().map(|r| r.code.clone()).unwrap_or_default());
    let name = RwSignal::new(role.as_ref().map(|r| r.name.clone()).unwrap_or_default());
    let scope = RwSignal::new(role.as_ref().map_or(RoleScope::Global, |r| r.scope));

    let catalog = RwSignal::new(Option::<Vec<PermissionDto>>::None);
    let selected = RwSignal::new(HashSet::<i64>::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    // Справочник прав и (при правке) текущие права роли — параллельно.
    // У admin прав не трогаем: у системной роли всегда все.
    if !is_system {
        let role_id = role.as_ref().map(|r| r.id);
        spawn_local(async move {
            let current = async {
                match role_id {
                    Some(id) => roles.permissions_of(id).await,
                    None => Ok(Vec::new()),
                }
            };
            let (all, current) = futures::future::join(roles.all_permissions(), current).await;
            match (all, current) {
                (Ok(mut all), Ok(current)) => {
                    all.sort_by(|a, b| a.code.cmp(&b.code));
                    selected.set(current.into_iter().map(|p| p.id).collect());
                    catalog.set(Some(all));
                }
                (Err(e), _) | (_, Err(e)) => error.set(Some(e.to_string())),
            }
        });
    }

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);

        // приводим к нижнему регистру, чтобы «Editor» не был ошибкой из-за одной буквы
        let code_v = code.get().trim().to_lowercase();
        let name_v = name.get().trim().to_owned();
        let scope_v = scope.get();
        let mut ids: Vec<i64> = selected.get().into_iter().collect();
        ids.sort_unstable();
        let id_before = editing_id.get();

        spawn_local(async move {
            // 1) сама роль
            let saved = match id_before {
                None => {
                    let input = CreateRoleRequest {
                        code: code_v,
                        name: name_v,
                        scope: scope_v,
                    };
                    roles.create(&input).await
                }
                Some(id) => {
                    let input = UpdateRoleRequest {
                        code: code_v,
                        name: name_v,
                    };
                    roles.update(id, &input).await
                }
            };
            let saved = match saved {
                Ok(r) => r,
                Err(e) => {
                    pending.set(false);
                    error.set(Some(e.to_string()));
                    return;
                }
            };
            editing_id.set(Some(saved.id));

            // 2) права (у admin их не трогаем; у новой роли без галочек — нечего слать)
            let perms_result = if is_system || (id_before.is_none() && ids.is_empty()) {
                Ok(())
            } else {
                roles.set_permissions(saved.id, &ids).await.map(|_| ())
            };
            pending.set(false);
            match perms_result {
                Ok(()) => on_saved.run(()),
                Err(e) if id_before.is_none() => error.set(Some(format!(
                    "Роль создана, но права не сохранились: {e}. Нажмите «Сохранить» ещё раз."
                ))),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title=title on_close=on_close wide=true>
            <form class="form" on:submit=on_submit>
                <div class="form__row">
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
                    </label>
                </div>
                <span class="hint">
                    {if is_system {
                        "Код системной роли менять нельзя"
                    } else {
                        "Код: латиница в нижнем регистре, цифры и . _ - ; начинается с буквы"
                    }}
                </span>

                {move || {
                    if is_create() {
                        view! {
                            <fieldset class="field radio-group">
                                <legend>"Тип"</legend>
                                <ScopeOption
                                    scope=scope
                                    value=RoleScope::Global
                                    hint="Действует во всей системе, в том числе в этой админке"
                                />
                                <ScopeOption
                                    scope=scope
                                    value=RoleScope::Scoped
                                    hint="Назначается внутри области (space:wiki, project:42) — для прав ваших приложений"
                                />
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

                <div class="field">
                    "Права"
                    {if is_system {
                        view! {
                            <p class="hint">"У системной роли admin всегда все права."</p>
                        }
                            .into_any()
                    } else {
                        view! { <PermissionChecklist catalog=catalog selected=selected /> }
                            .into_any()
                    }}
                </div>

                <ErrorAlert message=error />

                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Отмена"
                    </button>
                    <button type="submit" class="btn btn--primary" disabled=move || pending.get()>
                        {move || match (pending.get(), is_create()) {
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

/// Галочки прав, сгруппированные по разделам, со счётчиком «Выбрано N из M».
#[component]
fn PermissionChecklist(
    catalog: RwSignal<Option<Vec<PermissionDto>>>,
    selected: RwSignal<HashSet<i64>>,
) -> impl IntoView {
    let toggle = move |id: i64| {
        selected.update(|s| {
            if !s.remove(&id) {
                s.insert(id);
            }
        });
    };

    move || match catalog.get() {
        None => view! { <p class="hint">"Загружаем права..."</p> }.into_any(),
        Some(all) => {
            let total = all.len();
            view! {
                <div class="perm-list">
                    {group_by_prefix(all)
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
