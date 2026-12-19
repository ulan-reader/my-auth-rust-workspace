use auth_core::{
    domain::UserId,
    ports::{AuditFilter, PageRequest},
};
use auth_types::{AuditDto, AuditQuery, PageDto};
use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};

use crate::{ApiState, dto::ToDto, error::ApiError, extract::AuthCtx};

/// `GET /audit?actor_id=&action=&target_type=&target_id=&page=&per_page=` — новые сверху.
async fn list(
    State(state): State<ApiState>,
    AuthCtx(ctx): AuthCtx,
    Query(q): Query<AuditQuery>,
) -> Result<Json<PageDto<AuditDto>>, ApiError> {
    let filter = AuditFilter {
        actor: q.actor_id.map(UserId),
        action: q.action,
        target_type: q.target_type,
        target_id: q.target_id,
    };
    let req = PageRequest::new(q.page, q.per_page, None);
    let page = state.audit.list(&ctx, &filter, &req).await?;
    Ok(Json(page.to_dto()))
}

pub fn router() -> Router<ApiState> {
    Router::new().route("/", get(list))
}
