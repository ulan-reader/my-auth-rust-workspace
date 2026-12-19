//! Страница «Пользователи»: поиск, таблица, пагинация и действия над пользователем.
//!
//! Как устроена загрузка: есть три сигнала — `page`, `search` и `reload`.
//! Effect подписан на все три; меняется любой — список запрашивается заново.
//! После создания/изменения пользователя достаточно сделать `reload += 1`.

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    dialogs::{DeleteDialog, PasswordDialog, SessionsDialog, UserFormDialog},
    service::use_users,
    types::{RoleAssignmentDto, UserDto},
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
    Edit(UserDto),
    Password(UserDto),
    Delete(UserDto),
    Sessions(UserDto),
}

#[component]
pub fn UsersPage() -> impl IntoView {
    let users = use_users();
    let can = use_permissions();

    let page = RwSignal::new(1_i64);
    let search_input = RwSignal::new(String::new()); // то, что в поле ввода
    let search = RwSignal::new(String::new()); // то, по чему реально ищем
    let reload = RwSignal::new(0_u32);

    let data = RwSignal::new(Option::<Page<UserDto>>::None);
    let error = RwSignal::new(Option::<String>::None);
    let modal = RwSignal::new(Modal::None);

    // Номер последнего запроса: если ответы пришли не по порядку (быстро листали),
    // старый ответ не должен затереть новый.
    let request_no = StoredValue::new(0_u32);

    Effect::new(move |_| {
        let p = page.get();
        let s = search.get();
        reload.track();

        request_no.update_value(|n| *n += 1);
        let my_no = request_no.get_value();

        spawn_local(async move {
            let result = users.list(p, &s).await;
            if request_no.get_value() != my_no {
                return; // пока ждали, ушёл более свежий запрос
            }
            match result {
                // удалили последнего на последней странице — уходим на ту, что осталась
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

    // Включить/выключить — без окна: действие обратимое.
    let toggle_active = move |user: UserDto| {
        error.set(None);
        spawn_local(async move {
            match users.set_active(user.id, !user.is_active).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    let reset_2fa = move |user: UserDto| {
        let question = format!(
            "Сбросить двухфакторную аутентификацию у {}? Войти можно будет по одному паролю, пока пользователь не подключит 2FA заново.",
            user.email
        );
        let confirmed = web_sys::window()
            .and_then(|w| w.confirm_with_message(&question).ok())
            .unwrap_or(false);
        if !confirmed {
            return;
        }
        error.set(None);
        spawn_local(async move {
            match users.reset_two_factor(user.id).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    let unlock = move |user: UserDto| {
        error.set(None);
        spawn_local(async move {
            match users.unlock(user.id).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    // Окна вызывают это после успешного сохранения.
    let close = Callback::new(move |_| modal.set(Modal::None));
    let saved = Callback::new(move |_| {
        modal.set(Modal::None);
        reload.update(|n| *n += 1);
    });

    view! {
        <div class="page">
            <div class="page-header">
                <div>
                    <h1>"Пользователи"</h1>
                    <p class="muted">
                        {move || {
                            data.with(|d| {
                                d.as_ref().map(|d| format!("Всего: {}", d.total))
                            })
                        }}
                    </p>
                </div>
                <button
                    class="btn btn--primary"
                    hidden=move || !can.has(perm::USERS_MANAGE)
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
                        placeholder="Поиск по email или имени"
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
                            <i class="ti ti-users" aria-hidden="true"></i>
                            <p>"Никого не нашли"</p>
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
                                        <th>"Пользователь"</th>
                                        <th>"Роли"</th>
                                        <th>"Статус"</th>
                                        <th class="table__actions">
                                            <span class="sr-only">"Действия"</span>
                                        </th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {list
                                        .items
                                        .into_iter()
                                        .map(|user| {
                                            view! {
                                                <UserRow
                                                    user=user
                                                    modal=modal
                                                    on_toggle_active=toggle_active
                                                    on_unlock=unlock
                                                    on_reset_2fa=reset_2fa
                                                />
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

            <Show when=move || { total_pages.get() > 1 }>
                <Pagination page=page total_pages=total_pages />
            </Show>

            {move || match modal.get() {
                Modal::None => ().into_any(),
                Modal::Create => {
                    view! { <UserFormDialog user=None on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Edit(user) => {
                    view! { <UserFormDialog user=Some(user) on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Password(user) => {
                    view! { <PasswordDialog user=user on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Delete(user) => {
                    view! { <DeleteDialog user=user on_close=close on_saved=saved /> }
                        .into_any()
                }
                Modal::Sessions(user) => {
                    view! { <SessionsDialog user=user on_close=close /> }.into_any()
                }
            }}
        </div>
    }
}

/// Одна строка таблицы.
#[component]
fn UserRow(
    user: UserDto,
    modal: RwSignal<Modal>,
    on_toggle_active: impl Fn(UserDto) + Copy + 'static,
    on_unlock: impl Fn(UserDto) + Copy + 'static,
    on_reset_2fa: impl Fn(UserDto) + Copy + 'static,
) -> impl IntoView {
    let has_2fa = user.two_factor_enabled;
    let u_2fa = user.clone();
    // Сколько минут ещё заблокирован вход (перебор пароля); None — не заблокирован.
    let locked_minutes = user.locked_until.and_then(|t| {
        let left_ms = t.timestamp_millis() as f64 - js_sys::Date::now();
        (left_ms > 0.0).then(|| (left_ms / 60_000.0).ceil() as i64)
    });
    let u_unlock = user.clone();
    let u_sessions = user.clone();
    // Кнопки без нужного права скрыты (атрибут hidden реагирует на загрузку прав).
    let can = use_permissions();
    let no_manage = move || !can.has(perm::USERS_MANAGE);
    // Каждой кнопке — своя копия пользователя: замыкание забирает её через move.
    let (u_edit, u_pw, u_toggle, u_del) = (user.clone(), user.clone(), user.clone(), user.clone());
    let (status_class, status_text) = if user.is_active {
        ("status status--active", "Активен")
    } else {
        ("status status--inactive", "Отключён")
    };
    let toggle_title = if user.is_active {
        "Отключить"
    } else {
        "Включить"
    };
    let toggle_icon = if user.is_active {
        "ti ti-user-off"
    } else {
        "ti ti-user-check"
    };

    view! {
        <tr>
            <td>
                <div class="user-cell">
                    <div class="avatar">{user.initials()}</div>
                    <div class="user-cell__text">
                        <div>{user.display_name()}</div>
                        <div class="hint">{user.email.clone()}</div>
                    </div>
                </div>
            </td>
            <td>
                {user.roles.iter().map(role_badge).collect_view()}
                {has_2fa
                    .then(|| {
                        view! {
                            <span class="badge badge--info" title="Включена двухфакторная аутентификация">
                                "2FA"
                            </span>
                        }
                    })}
            </td>
            <td>
                <span class=status_class>{status_text}</span>
                {locked_minutes
                    .map(|m| {
                        view! {
                            " "
                            <span
                                class="badge badge--danger"
                                title="Слишком много неверных паролей подряд"
                            >
                                {format!("Вход заблокирован ещё {m} мин")}
                            </span>
                        }
                    })}
            </td>
            <td class="table__actions">
                <button
                    class="btn btn--ghost btn--icon"
                    title="Изменить данные и роли"
                    aria-label="Изменить"
                    hidden=no_manage
                    on:click=move |_| modal.set(Modal::Edit(u_edit.clone()))
                >
                    <i class="ti ti-edit" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title="Задать пароль"
                    aria-label="Задать пароль"
                    hidden=no_manage
                    on:click=move |_| modal.set(Modal::Password(u_pw.clone()))
                >
                    <i class="ti ti-key" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title="Сбросить 2FA"
                    aria-label="Сбросить 2FA"
                    hidden=move || no_manage() || !has_2fa
                    on:click=move |_| on_reset_2fa(u_2fa.clone())
                >
                    <i class="ti ti-shield-off" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title="Устройства и сессии"
                    aria-label="Устройства и сессии"
                    hidden=no_manage
                    on:click=move |_| modal.set(Modal::Sessions(u_sessions.clone()))
                >
                    <i class="ti ti-devices" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title="Разблокировать вход"
                    aria-label="Разблокировать вход"
                    hidden=move || no_manage() || locked_minutes.is_none()
                    on:click=move |_| on_unlock(u_unlock.clone())
                >
                    <i class="ti ti-lock-open" aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon"
                    title=toggle_title
                    aria-label=toggle_title
                    hidden=no_manage
                    on:click=move |_| on_toggle_active(u_toggle.clone())
                >
                    <i class=toggle_icon aria-hidden="true"></i>
                </button>
                <button
                    class="btn btn--ghost btn--icon btn--danger-icon"
                    title="Удалить"
                    aria-label="Удалить"
                    hidden=no_manage
                    on:click=move |_| modal.set(Modal::Delete(u_del.clone()))
                >
                    <i class="ti ti-trash" aria-hidden="true"></i>
                </button>
            </td>
        </tr>
    }
}

/// admin — фиолетовый, роль в scope — бирюзовая «код · scope», остальные — серые.
fn role_badge(role: &RoleAssignmentDto) -> impl IntoView {
    let (class, text) = match &role.scope {
        Some(scope) => (
            "badge badge--info",
            format!("{} · {}", role.role_code, scope),
        ),
        None if role.role_code == "admin" => ("badge badge--accent", role.role_code.clone()),
        None => ("badge", role.role_code.clone()),
    };
    view! {
        <span class=class title=role.role_name.clone()>
            {text}
        </span>
    }
}
