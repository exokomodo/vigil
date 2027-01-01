//! Relays compiled lists of sites from a moderator to the devices of a user.
//!
//! The list can also be one that the server [fetched](crate::list_fetch). A device uses a list only if its digest is the
//! one in the policy that the moderator signed.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use vigil_core::{BlocklistRef, validate_sha256_hex};

use crate::AppState;
use crate::api::{
    ApiError, authenticate_device_request, authenticate_moderator, ensure_may_still_act,
    ensure_moderator_signing_role,
};

/// Largest list that can be uploaded (64 MiB).
pub const CATEGORY_LIST_LIMIT: usize = 64 * 1024 * 1024;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/users/{user_id}/category-lists",
            post(mod_upload_category_list),
        )
        .route("/api/v1/category-lists/{sha256}", get(device_category_list))
        .route(
            "/api/v1/device/category-lists/{sha256}",
            get(device_category_list),
        )
}

/// What the server found in an uploaded list.
#[derive(Debug, Serialize)]
struct UploadCategoryListResp {
    /// What `categories.list_bundle_sha256` has to be in a policy that uses the list, or `unlisted_sites.list_sha256`
    /// or `safesearch.known_sites_sha256` for a list of known sites.
    payload_sha256: String,
    entry_count: usize,
    categories: Vec<String>,
}

async fn mod_upload_category_list(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<UploadCategoryListResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    // Read only now, so that a stranger cannot make the server hold a large body.
    let body = to_bytes(body, CATEGORY_LIST_LIMIT).await.map_err(|_| {
        ApiError::BadRequest(format!(
            "the list could not be read, or is larger than {CATEGORY_LIST_LIMIT} bytes"
        ))
    })?;
    let list = BlocklistRef::parse(&body)
        .and_then(|list| list.check_names().map(|()| list))
        .map_err(|e| ApiError::BadRequest(format!("this is not a compiled list: {e}")))?;
    let answer = UploadCategoryListResp {
        payload_sha256: list.payload_sha256_hex(),
        entry_count: list.entry_count(),
        categories: list.categories().iter().map(|&c| c.to_owned()).collect(),
    };

    let now = state.clock.now_unix_ts();
    let is_new = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &user_id)?;
        let sha256 = &answer.payload_sha256;
        let list = (&body[..], answer.entry_count);
        if !tx.insert_category_list(&user_id, sha256, list, &moderator.id, now)? {
            return Ok(false);
        }
        tx.remove_old_category_lists(&user_id)?;
        tx.append_audit_log(
            "moderator",
            &moderator.id,
            "CATEGORY_LIST_UPLOADED",
            Some(&user_id),
            &serde_json::json!({
                "sha256": sha256,
                "entries": answer.entry_count,
            }),
            now,
        )?;
        Ok::<_, ApiError>(true)
    })?;
    // A policy may have waited for this list, and the DNS profiles of devices use it too.
    crate::gateway_profiles::resync(&state);
    let status = if is_new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(answer)))
}

async fn device_category_list(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<impl IntoResponse, ApiError> {
    let device = authenticate_device_request(&state, &headers, "GET", uri.path(), &[])?;
    validate_sha256_hex(&sha256).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let sha256 = sha256.to_ascii_lowercase();
    let list = match state.db.category_list(&device.user_id, &sha256)? {
        Some(uploaded) => Some(uploaded),
        // The same for everybody, so it says nothing about another user.
        None => state.db.fetched_list_bytes(&sha256)?,
    };
    let list = list.ok_or_else(|| {
        ApiError::NotFound("this server has no list with this digest for the device".to_owned())
    })?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], list))
}
