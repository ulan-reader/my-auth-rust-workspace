use leptos::prelude::*;
use leptos_router::{
    components::{ParentRoute, Route, Router, Routes},
    path,
};

use crate::{
    api,
    auth::{
        self,
        page::LoginPage,
        reset::{ForgotPasswordPage, ResetPasswordPage},
        verify::VerifyEmailPage,
    },
    components::{
        layout::{Layout, StartPage},
        placeholder::ComingSoon,
    },
    features::{
        audit::page::AuditPage, permissions::page::PermissionsPage, profile::page::ProfilePage,
        roles::page::RolesPage, settings::page::SettingsPage, users::page::UsersPage,
    },
};

#[component]
pub fn App() -> impl IntoView {
    // порядок важен: Api берёт сессию из контекста
    auth::provide_session();
    api::provide_api();

    view! {
        <Router>
            <Routes fallback=|| view! { <ComingSoon title="Страница не найдена" /> }>
                <Route path=path!("/login") view=LoginPage />
                // публичные: сброс пароля по ссылке из письма
                <Route path=path!("/forgot-password") view=ForgotPasswordPage />
                <Route path=path!("/reset-password") view=ResetPasswordPage />
                <Route path=path!("/verify-email") view=VerifyEmailPage />

                // Всё внутри ParentRoute рисуется в Layout (меню + <Outlet/>)
                // и доступно только после входа.
                <ParentRoute path=path!("") view=Layout>
                    <Route path=path!("") view=StartPage />
                    <Route path=path!("users") view=UsersPage />
                    <Route path=path!("roles") view=RolesPage  />
                    <Route path=path!("permissions") view=PermissionsPage />
                    <Route path=path!("audit") view=AuditPage />
                    <Route path=path!("settings") view=SettingsPage />
                    <Route path=path!("profile") view=ProfilePage />
                </ParentRoute>
            </Routes>
        </Router>
    }
}
