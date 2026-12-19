//! Выбор ролей пользователя прямо в форме пользователя.
//!
//! Глобальные роли — галочки. Роли «в области» — поле, куда области пишутся через
//! запятую: `space:wiki, space:docs` значит «эта роль в двух областях».
//! При сохранении считается разница с тем, что было: недостающее назначается,
//! лишнее снимается (`POST`/`DELETE /roles/{user_id}/{role_id}`).
//!
//! Живёт в разделе ролей: форма пользователя берёт готовые `use_role_picker` и
//! `<RolePickerField>`, не зная адресов API ролей.

use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::{use_roles, RolesService},
    types::{RoleDto, RoleScope},
};
use crate::features::users::types::RoleAssignmentDto;

/// Одно назначение: роль + область (`None` — глобально).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Assignment {
    role_id: i64,
    scope: Option<String>,
}

/// Состояние выбора. `Copy` — свободно передаётся в замыкания и `spawn_local`.
#[derive(Clone, Copy)]
pub struct RolePicker {
    roles: RolesService,
    /// Все роли; `None` — ещё грузятся.
    all: RwSignal<Option<Vec<RoleDto>>>,
    load_failed: RwSignal<bool>,
    /// Отмеченные глобальные роли.
    global: RwSignal<HashSet<i64>>,
    /// Роль «в области» -> текст поля («space:wiki, space:docs»).
    scoped: RwSignal<HashMap<i64, String>>,
    /// Что назначено на сервере сейчас — с чем сравниваем при сохранении.
    saved: StoredValue<HashSet<Assignment>>,
}

/// Создать выбор, заполненный текущими ролями пользователя (`&[]` для нового).
/// Вызывать в начале компонента формы.
pub fn use_role_picker(current: &[RoleAssignmentDto]) -> RolePicker {
    let saved: HashSet<Assignment> = current
        .iter()
        .map(|a| Assignment {
            role_id: a.role_id,
            scope: a.scope.clone(),
        })
        .collect();

    let global = saved
        .iter()
        .filter(|a| a.scope.is_none())
        .map(|a| a.role_id)
        .collect();
    let mut scoped: HashMap<i64, Vec<String>> = HashMap::new();
    for a in &saved {
        if let Some(s) = &a.scope {
            scoped.entry(a.role_id).or_default().push(s.clone());
        }
    }
    let scoped = scoped
        .into_iter()
        .map(|(id, mut list)| {
            list.sort();
            (id, list.join(", "))
        })
        .collect();

    let picker = RolePicker {
        roles: use_roles(),
        all: RwSignal::new(None),
        load_failed: RwSignal::new(false),
        global: RwSignal::new(global),
        scoped: RwSignal::new(scoped),
        saved: StoredValue::new(saved),
    };

    spawn_local(async move {
        match picker.roles.list_all().await {
            Ok(list) => picker.all.set(Some(list)),
            Err(_) => {
                picker.load_failed.set(true);
                picker.all.set(Some(Vec::new()));
            }
        }
    });
    picker
}

impl RolePicker {
    /// Что должно быть назначено по текущему состоянию формы.
    fn desired(&self) -> HashSet<Assignment> {
        let mut out: HashSet<Assignment> = self
            .global
            .get_untracked()
            .into_iter()
            .map(|role_id| Assignment {
                role_id,
                scope: None,
            })
            .collect();
        for (role_id, text) in self.scoped.get_untracked() {
            for scope in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                out.insert(Assignment {
                    role_id,
                    scope: Some(scope.to_owned()),
                });
            }
        }
        out
    }

    /// Подпись назначения для сообщений об ошибке: «editor @ space:wiki».
    fn label(&self, a: &Assignment) -> String {
        let code = self
            .all
            .with_untracked(|all| {
                all.iter()
                    .flatten()
                    .find(|r| r.id == a.role_id)
                    .map(|r| r.code.clone())
            })
            .unwrap_or_else(|| format!("#{}", a.role_id));
        match &a.scope {
            Some(s) => format!("{code} @ {s}"),
            None => code,
        }
    }

    /// Привести роли пользователя к выбранным: сначала назначаем новое, потом
    /// снимаем лишнее (так, правя себя, не останешься без прав посередине).
    /// Удачные шаги запоминаются: повторный вызов после ошибки не задвоит роли.
    /// `Err` — список того, что не получилось, одной строкой.
    pub async fn apply(&self, user_id: i64) -> Result<(), String> {
        let desired = self.desired();
        let saved = self.saved.get_value();
        let mut errors = Vec::new();

        for a in desired.difference(&saved) {
            match self
                .roles
                .assign(user_id, a.role_id, a.scope.as_deref())
                .await
            {
                Ok(()) => self.saved.update_value(|s| {
                    s.insert(a.clone());
                }),
                Err(e) => errors.push(format!("{}: {e}", self.label(a))),
            }
        }
        for a in saved.difference(&desired) {
            match self
                .roles
                .unassign(user_id, a.role_id, a.scope.as_deref())
                .await
            {
                Ok(()) => self.saved.update_value(|s| {
                    s.remove(a);
                }),
                Err(e) => errors.push(format!("снять {}: {e}", self.label(a))),
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

/// Блок «Роли» в форме пользователя. Фильтр по типу только прячет строки:
/// отмеченное в скрытых строках остаётся отмеченным и сохраняется.
#[component]
pub fn RolePickerField(picker: RolePicker) -> impl IntoView {
    let RolePicker {
        all,
        load_failed,
        global,
        scoped,
        ..
    } = picker;
    // None — все типы
    let type_filter = RwSignal::new(Option::<RoleScope>::None);
    let count =
        move |t: RoleScope| all.with(|all| all.iter().flatten().filter(|r| r.scope == t).count());

    view! {
        <div class="field">
            <div class="field__header">
                "Роли"
                <select
                    class="select--auto select--sm"
                    aria-label="Тип ролей"
                    on:change:target=move |ev| {
                        type_filter
                            .set(
                                match ev.target().value().as_str() {
                                    "global" => Some(RoleScope::Global),
                                    "scoped" => Some(RoleScope::Scoped),
                                    _ => None,
                                },
                            )
                    }
                >
                    <option value="">"Все типы"</option>
                    <option value="global">
                        {move || format!("Глобальные ({})", count(RoleScope::Global))}
                    </option>
                    <option value="scoped">
                        {move || format!("В области ({})", count(RoleScope::Scoped))}
                    </option>
                </select>
            </div>
            {move || match all.get() {
                None => view! { <p class="hint">"Загружаем роли..."</p> }.into_any(),
                Some(_) if load_failed.get() => {
                    view! { <p class="hint">"Не удалось загрузить список ролей"</p> }.into_any()
                }
                Some(list) if list.is_empty() => {
                    view! { <p class="hint">"Ролей пока нет — создайте их в разделе «Роли»"</p> }
                        .into_any()
                }
                Some(list) => {
                    // сначала глобальные (в том числе роли этой админки), потом «в области»
                    let (globals, scopeds): (Vec<RoleDto>, Vec<RoleDto>) =
                        list.into_iter().partition(|r| r.scope == RoleScope::Global);
                    // флаги заранее: замыкание `when` не должно забирать сами списки
                    let (has_globals, has_scopeds) = (!globals.is_empty(), !scopeds.is_empty());
                    let shown = move |t: RoleScope| type_filter.get().is_none_or(|f| f == t);
                    view! {
                        <div class="perm-list">
                            <Show when=move || has_globals && shown(RoleScope::Global)>
                                <fieldset class="perm-group">
                                    <legend>"Глобальные — действуют во всей системе"</legend>
                                    {globals
                                        .iter()
                                        .cloned()
                                        .map(|role| global_row(role, global))
                                        .collect_view()}
                                </fieldset>
                            </Show>
                            <Show when=move || has_scopeds && shown(RoleScope::Scoped)>
                                <fieldset class="perm-group">
                                    <legend>
                                        "В области — впишите области через запятую; пусто — не назначена"
                                    </legend>
                                    {scopeds
                                        .iter()
                                        .cloned()
                                        .map(|role| scoped_row(role, scoped))
                                        .collect_view()}
                                </fieldset>
                            </Show>
                        </div>
                    }
                        .into_any()
                }
            }}
        </div>
    }
}

/// Глобальная роль — галочка.
fn global_row(role: RoleDto, global: RwSignal<HashSet<i64>>) -> impl IntoView {
    let id = role.id;
    view! {
        <label class="check">
            <input
                type="checkbox"
                prop:checked=move || global.with(|g| g.contains(&id))
                on:change=move |_| {
                    global.update(|g| {
                        if !g.remove(&id) {
                            g.insert(id);
                        }
                    })
                }
            />
            <span>
                <span>{role.name}</span>
                <code class="code">{role.code}</code>
            </span>
        </label>
    }
}

/// Роль «в области» — поле, куда области пишутся через запятую.
fn scoped_row(role: RoleDto, scoped: RwSignal<HashMap<i64, String>>) -> impl IntoView {
    let id = role.id;
    view! {
        <div class="check check--scoped">
            <span>
                <span>{role.name}</span>
                <code class="code">{role.code}</code>
            </span>
            <input
                type="text"
                class="input--code"
                placeholder="space:wiki, space:docs"
                aria-label="Области через запятую"
                prop:value=move || scoped.with(|m| m.get(&id).cloned().unwrap_or_default())
                on:input:target=move |ev| {
                    let v = ev.target().value();
                    scoped.update(|m| {
                        m.insert(id, v);
                    })
                }
            />
        </div>
    }
}
