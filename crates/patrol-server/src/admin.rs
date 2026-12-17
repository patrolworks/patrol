//! Admin wire verification: `X-Patrol-Admin-Key: <64 hex>` + a single Bearer admin PAT via
//! `AuthService::authenticate_admin_wire` (which delegates to `authenticate_admin_cli` and is the
//! only place an `AdminProof` can be issued). No business admin routes exist in R1.6.1; this
//! verifier is ready for R1.6.3 and is exercised directly by tests.

use hyper::HeaderMap;
use patrol_auth::{
    validate_cli_bearer_headers, AuthError, AuthService, Principal, ADMIN_KEY_HEADER,
};
use patrol_store::Store;

use crate::wire::{as_strs, header_values, parse_bearer};

fn validate_admin_wire_headers(
    headers: &HeaderMap,
    port: u16,
) -> Result<(Vec<String>, String), AuthError> {
    let hosts = header_values(headers, "host")?;
    let origins = header_values(headers, "origin")?;
    let content_types = header_values(headers, "content-type")?;
    let cookies = header_values(headers, "cookie")?;
    let authorizations = header_values(headers, "authorization")?;
    let host_refs = as_strs(&hosts);
    let origin_refs = as_strs(&origins);
    let ct_refs = as_strs(&content_types);
    let cookie_refs = as_strs(&cookies);
    validate_cli_bearer_headers(&host_refs, &origin_refs, &ct_refs, &cookie_refs, port)?;
    // Extra audience markers never elevate; reject any non-admin-wire auth combination.
    if authorizations.len() != 1 || !cookies.is_empty() {
        return Err(AuthError::Forbidden);
    }
    let admin_key_values = header_values(headers, ADMIN_KEY_HEADER)?;
    let raw_pat = match parse_bearer(&authorizations) {
        Ok(token) => token,
        Err(_) => {
            return Err(AuthError::Forbidden);
        }
    };
    Ok((admin_key_values, raw_pat))
}

/// Verify admin wire headers against the current daemon admin key generation and store.
/// Requires exactly one canonical Host, JSON Content-Type, no Origin, no Cookie and exactly one
/// `Authorization: Bearer <patrol_pat_...>` plus exactly one `X-Patrol-Admin-Key: <64 hex>`.
/// Header-shape failures are aggregated-audited as `auth.admin_cli`/`invalid_admin_headers`
/// before returning `Forbidden`; service key/PAT failures are aggregated-audited by the service
/// as `invalid_admin_key`/`invalid_admin_pat`. Never stores raw headers, key or PAT material.
pub fn verify_admin_headers(
    store: &Store,
    auth: &AuthService,
    headers: &HeaderMap,
    port: u16,
    now: i64,
) -> Result<Principal, AuthError> {
    let (admin_key_values, raw_pat) = match validate_admin_wire_headers(headers, port) {
        Ok(parsed) => parsed,
        Err(error) => {
            if matches!(error, AuthError::Forbidden) {
                auth.audit_admin_wire_rejection(store, "invalid_admin_headers", now)?;
            }
            return Err(error);
        }
    };
    let admin_key_refs = as_strs(&admin_key_values);
    auth.authenticate_admin_wire(store, &admin_key_refs, &raw_pat, now)
}
