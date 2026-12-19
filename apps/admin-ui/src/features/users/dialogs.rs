//! Окна раздела «Пользователи». Каждое само делает свой запрос и по успеху
//! вызывает `on_saved` — страница закроет окно и перезагрузит список.

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{
    service::use_users,
    types::{CreateUserRequest, UpdateUserRequest, UserDto},
};
use crate::{
    auth::{perm, use_permissions},
    components::{alert::ErrorAlert, dialog::Dialog, sessions::SessionsTable},
    // готовый выбор ролей из раздела ролей
    features::roles::picker::{use_role_picker, RolePickerField},
};

/// Сервер принимает пароль от 8 до 128 символов; проверяем заранее,
/// чтобы не гонять заведомо плохой запрос. Окончательно решает всё равно сервер.
const MIN_PASSWORD: usize = 8;

/// Пользователь целиком в одном окне: данные, пароль (при создании) и роли.
/// `user = None` — создание, `Some` — правка. Для смены пароля есть отдельное окно.
///
/// Сервер хранит пользователя и его роли раздельно, поэтому «Сохранить» — несколько
/// запросов: сам пользователь, затем назначение/снятие ролей. Если пользователь
/// создался, а какая-то роль нет, окно переходит в режим правки уже созданного
/// пользователя и показывает, что не получилось, — повторное «Сохранить» дотянет роли.
#[component]
pub fn UserFormDialog(
    user: Option<UserDto>,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let users = use_users();
    let can = use_permissions();
    // роли в форме — только у кого есть право их раздавать
    let with_roles = move || can.has(perm::ROLES_ASSIGN);
    let picker = use_role_picker(user.as_ref().map_or(&[][..], |u| &u.roles));
    let title = if user.is_none() {
        "Новый пользователь"
    } else {
        "Редактирование пользователя"
    };

    // id сигналом: после создания окно «превращается» в правку этого пользователя
    let editing_id = RwSignal::new(user.as_ref().map(|u| u.id));
    let is_create = move || editing_id.get().is_none();

    let email = RwSignal::new(user.as_ref().map(|u| u.email.clone()).unwrap_or_default());
    let first_name = RwSignal::new(
        user.as_ref()
            .map(|u| u.first_name.clone())
            .unwrap_or_default(),
    );
    let second_name = RwSignal::new(
        user.as_ref()
            .map(|u| u.second_name.clone())
            .unwrap_or_default(),
    );
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        if is_create() && password.get().chars().count() < MIN_PASSWORD {
            error.set(Some(format!("Пароль — минимум {MIN_PASSWORD} символов")));
            return;
        }
        error.set(None);
        pending.set(true);

        let email_v = email.get().trim().to_owned();
        let first_v = first_name.get().trim().to_owned();
        let second_v = second_name.get().trim().to_owned();
        let password_v = password.get();
        let id_before = editing_id.get();
        let apply_roles = with_roles();

        spawn_local(async move {
            // 1) сам пользователь
            let result = match id_before {
                None => {
                    let input = CreateUserRequest {
                        email: email_v,
                        password: password_v.into(),
                        first_name: first_v,
                        second_name: second_v,
                    };
                    users.create(&input).await.map(|u| u.id)
                }
                Some(id) => {
                    let input = UpdateUserRequest {
                        email: email_v,
                        first_name: first_v,
                        second_name: second_v,
                    };
                    users.update(id, &input).await.map(|_| id)
                }
            };
            let user_id = match result {
                Ok(id) => id,
                Err(e) => {
                    pending.set(false);
                    error.set(Some(e.to_string()));
                    return;
                }
            };
            editing_id.set(Some(user_id));

            // 2) роли: назначить отмеченные, снять снятые
            let roles_result = if apply_roles {
                picker.apply(user_id).await
            } else {
                Ok(())
            };
            pending.set(false);
            match roles_result {
                Ok(()) => on_saved.run(()),
                Err(e) if id_before.is_none() => error.set(Some(format!(
                    "Пользователь создан, но не все роли назначены — {e}. Исправьте и нажмите «Сохранить»."
                ))),
                Err(e) => error.set(Some(format!("Не все роли сохранены — {e}"))),
            }
        });
    };

    view! {
        <Dialog title=title on_close=on_close wide=true>
            <form class="form" on:submit=on_submit>
                <label class="field">
                    "Email"
                    <input
                        type="email"
                        required
                        autocomplete="off"
                        prop:value=move || email.get()
                        on:input:target=move |ev| email.set(ev.target().value())
                    />
                </label>
                <div class="form__row">
                    <label class="field">
                        "Имя"
                        <input
                            type="text"
                            maxlength="100"
                            prop:value=move || first_name.get()
                            on:input:target=move |ev| first_name.set(ev.target().value())
                        />
                    </label>
                    <label class="field">
                        "Фамилия"
                        <input
                            type="text"
                            maxlength="100"
                            prop:value=move || second_name.get()
                            on:input:target=move |ev| second_name.set(ev.target().value())
                        />
                    </label>
                </div>
                <Show when=is_create>
                    <label class="field">
                        "Пароль"
                        <input
                            type="password"
                            required
                            autocomplete="new-password"
                            prop:value=move || password.get()
                            on:input:target=move |ev| password.set(ev.target().value())
                        />
                        <span class="hint">{format!("От {MIN_PASSWORD} символов")}</span>
                    </label>
                </Show>

                <Show when=with_roles>
                    <RolePickerField picker=picker />
                </Show>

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

/// Новый пароль от админа (старый не нужен). Поле повтора — от опечаток.
#[component]
pub fn PasswordDialog(
    user: UserDto,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let users = use_users();
    let id = user.id;

    let password = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if pending.get() {
            return;
        }
        let pw = password.get();
        if pw.chars().count() < MIN_PASSWORD {
            error.set(Some(format!("Пароль — минимум {MIN_PASSWORD} символов")));
            return;
        }
        if pw != repeat.get() {
            error.set(Some("Пароли не совпадают".into()));
            return;
        }
        error.set(None);
        pending.set(true);

        spawn_local(async move {
            let result = users.set_password(id, &pw).await;
            pending.set(false);
            match result {
                Ok(()) => on_saved.run(()),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title="Новый пароль" on_close=on_close>
            <form class="form" on:submit=on_submit>
                <p class="muted">
                    "Для "<strong>{user.display_name()}</strong>
                    ". Все сессии пользователя будут завершены — войти придётся заново."
                </p>
                <label class="field">
                    "Пароль"
                    <input
                        type="password"
                        required
                        autocomplete="new-password"
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                </label>
                <label class="field">
                    "Повторите пароль"
                    <input
                        type="password"
                        required
                        autocomplete="new-password"
                        prop:value=move || repeat.get()
                        on:input:target=move |ev| repeat.set(ev.target().value())
                    />
                </label>

                <ErrorAlert message=error />

                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Отмена"
                    </button>
                    <button type="submit" class="btn btn--primary" disabled=move || pending.get()>
                        {move || if pending.get() { "Сохраняем..." } else { "Задать пароль" }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}

/// Подтверждение удаления.
#[component]
pub fn DeleteDialog(
    user: UserDto,
    on_close: Callback<()>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let users = use_users();
    let id = user.id;
    let error = RwSignal::new(Option::<String>::None);
    let pending = RwSignal::new(false);

    let confirm = move |_| {
        if pending.get() {
            return;
        }
        error.set(None);
        pending.set(true);
        spawn_local(async move {
            let result = users.delete(id).await;
            pending.set(false);
            match result {
                Ok(()) => on_saved.run(()),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };

    view! {
        <Dialog title="Удалить пользователя?" on_close=on_close>
            <div class="form">
                <p>
                    <strong>{user.display_name()}</strong>" ("{user.email.clone()}
                    ") будет удалён вместе с ролями и сессиями. Отменить это нельзя."
                </p>
                <p class="hint">
                    "Если нужно только закрыть доступ — лучше отключить пользователя."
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

/// Активные сессии пользователя: где он сейчас вошёл, с возможностью завершить любую.
#[component]
pub fn SessionsDialog(user: UserDto, on_close: Callback<()>) -> impl IntoView {
    let users = use_users();
    let id = user.id;
    let sessions = RwSignal::new(Vec::<auth_types::SessionDto>::new());
    let error = RwSignal::new(Option::<String>::None);
    let revoking = RwSignal::new(Option::<i64>::None);

    let load = move || {
        spawn_local(async move {
            match users.sessions(id).await {
                Ok(list) => sessions.set(list),
                Err(e) => error.set(Some(e.to_string())),
            }
        });
    };
    load();

    let revoke = Callback::new(move |session_id: i64| {
        revoking.set(Some(session_id));
        error.set(None);
        spawn_local(async move {
            if let Err(e) = users.revoke_session(id, session_id).await {
                error.set(Some(e.to_string()));
            }
            revoking.set(None);
            load();
        });
    });

    view! {
        <Dialog title="Устройства и сессии" on_close=on_close wide=true>
            <div class="form">
                <p>
                    <strong>{user.display_name()}</strong>" ("{user.email.clone()}")"
                </p>
                <SessionsTable
                    sessions=sessions
                    on_revoke=revoke
                    pending=revoking
                />
                <ErrorAlert message=error />
                <div class="form__actions">
                    <button type="button" class="btn" on:click=move |_| on_close.run(())>
                        "Закрыть"
                    </button>
                </div>
            </div>
        </Dialog>
    }
}
