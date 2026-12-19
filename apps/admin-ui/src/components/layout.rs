//! Каркас админки: боковое меню слева, текущая страница справа.
//! Заодно охранник: без сессии сюда не попасть — уводим на /login.
//! Здесь же загружаются права текущего пользователя: меню и кнопки
//! показывают только то, что ему доступно.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::{
    components::{Outlet, A},
    hooks::use_navigate,
};

use crate::{
    auth::{self, perm},
    features::users::types::UserDto,
};

/// Пункты меню: адрес, иконка (https://tabler.io/icons), подпись, нужное право.
const NAV: &[(&str, &str, &str, &str)] = &[
    ("/users", "ti-users", "Пользователи", perm::USERS_VIEW),
    ("/roles", "ti-id-badge-2", "Роли", perm::ROLES_VIEW),
    ("/permissions", "ti-key", "Права", perm::PERMISSIONS_VIEW),
    ("/audit", "ti-history", "Журнал", perm::AUDIT_VIEW),
    (
        "/settings",
        "ti-settings",
        "Настройки",
        perm::SETTINGS_MANAGE,
    ),
];

#[component]
pub fn Layout() -> impl IntoView {
    let session = auth::use_session();
    let auth = auth::use_auth();
    let navigate = use_navigate();

    // Сессии нет (не входил, вышел, refresh не удался) — на страницу входа.
    Effect::new(move |_| {
        if !session.is_logged_in() {
            navigate("/login", Default::default());
        }
    });

    auth::provide_permissions();

    // Кто вошёл — для блока внизу меню. Ошибку не показываем: меню работает и без имени.
    let me = RwSignal::new(Option::<UserDto>::None);
    spawn_local(async move {
        if let Ok(user) = auth.me().await {
            me.set(Some(user));
        }
    });

    move || {
        session.is_logged_in().then(|| {
            view! {
                <div class="app">
                    <Sidebar me=me.read_only() />
                    <main class="main">
                        // сюда роутер подставляет текущую страницу
                        <Outlet />
                    </main>
                </div>
            }
        })
    }
}

/// Стартовая страница `/`: уводит в первый раздел, к которому есть доступ.
#[component]
pub fn StartPage() -> impl IntoView {
    let can = auth::use_permissions();
    let navigate = use_navigate();

    let first_allowed = move || {
        NAV.iter()
            .find(|(.., code)| can.has(code))
            .map(|(href, ..)| *href)
    };

    Effect::new(move |_| {
        if let Some(href) = first_allowed() {
            navigate(href, Default::default());
        }
    });

    move || {
        if !can.loaded() {
            view! { <p class="muted">"Загрузка..."</p> }.into_any()
        } else if first_allowed().is_none() {
            view! {
                <div class="empty">
                    <i class="ti ti-lock" aria-hidden="true"></i>
                    <p>"Нет доступа ни к одному разделу админки"</p>
                    <p class="hint">"Попросите администратора выдать вам роль с нужными правами."</p>
                </div>
            }
                .into_any()
        } else {
            ().into_any()
        }
    }
}

#[component]
fn Sidebar(me: ReadSignal<Option<UserDto>>) -> impl IntoView {
    let auth = auth::use_auth();
    let can = auth::use_permissions();
    let logout = move |_| spawn_local(async move { auth.logout().await });

    view! {
        <aside class="sidebar">
            <div class="sidebar__brand">
                <i class="ti ti-shield-lock" aria-hidden="true"></i>
                "Auth admin"
            </div>

            <nav class="nav">
                {NAV
                    .iter()
                    .map(|&(href, icon, label, code)| {
                        view! {
                            <Show when=move || can.has(code)>
                                <A href=href>
                                    <i class=format!("ti {icon}") aria-hidden="true"></i>
                                    {label}
                                </A>
                            </Show>
                        }
                    })
                    .collect_view()}
            </nav>

            <div class="sidebar__user">
                // аватар и имя ведут в «Мой профиль» — он доступен любому вошедшему
                <a href="/profile" class="sidebar__profile" title="Мой профиль">
                <div class="avatar">
                    {move || me.with(|u| u.as_ref().map(UserDto::initials))}
                </div>
                <div class="sidebar__user-info">
                    <div class="sidebar__user-name">
                        {move || me.with(|u| u.as_ref().map(UserDto::display_name))}
                    </div>
                    <div class="sidebar__user-role">
                        {move || {
                            me.with(|u| {
                                u.as_ref()
                                    .and_then(|u| u.roles.first())
                                    .map(|r| r.role_code.clone())
                            })
                        }}
                    </div>
                </div>
                </a>
                <button
                    class="btn btn--ghost btn--icon"
                    title="Выйти"
                    aria-label="Выйти"
                    on:click=logout
                >
                    <i class="ti ti-logout" aria-hidden="true"></i>
                </button>
            </div>
        </aside>
    }
}
