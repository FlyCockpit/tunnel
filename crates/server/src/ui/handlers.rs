//! `/ui/api/*` handlers. Request checks run before routing (see `ui::check_request`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::Engine;
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunnel_protocol::CloseReason;

use super::checks::{
    CredentialKind, INVITE_PREFIX, audit, bad_sign_in, busy, changed_meanwhile, check_password, check_second_factor,
    invalid_invite, invite_token_hash, keys, require_credential_auth, require_fresh_auth, too_many, totp_aad,
};
use super::email::{self, notify};
use super::{AdminSigned, Ctx, REAUTH_S, Signed, clear_cookie, session_cookie, totp};
use crate::accounts::{AcceptError, Acceptance, InviteKind, NewUser, RenameError, ResetLinkError, User, UserPatch};
use crate::api::device::normalize_user_code;
use crate::api::{self, ApiError, ApiJson, ApiResult, CreateAccessLinkRequest};
use crate::clients;
use crate::db::{DeleteOutcome, NewClientError, TunnelRow};
use crate::device_logins::DecideError;
use crate::mail::Notice;
use crate::password::{self, Verdict};
use crate::role::Role;
use crate::services::{self, ServiceActor, ServiceTarget};
use crate::state::AppState;
use crate::tokens::{self, now};

const MIN_ACCOUNT_PASSWORD: usize = 10;
const MAX_USERNAME: usize = 32;
const RECOVERY_CODES: usize = 10;
/// Invites last this long unless the admin picks another lifetime (1 h ..= 30 d).
const INVITE_TTL_S: i64 = 7 * 86_400;
pub const OWNER_LINK_TTL_S: i64 = 15 * 60;
/// Sign-in reset links last this long unless another lifetime is picked (15 min ..= 24 h).
pub const RESET_LINK_TTL_S: i64 = 3600;
pub const RESET_LINK_TTL_RANGE: std::ops::RangeInclusive<i64> = 15 * 60..=86_400;
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ui/api/session", get(session))
        .route("/ui/api/login", post(login))
        .route("/ui/api/login/totp", post(login_totp))
        .route("/ui/api/logout", post(logout))
        .route("/ui/api/invite/info", post(invite_info))
        .route("/ui/api/invite/accept", post(invite_accept))
        .route("/ui/api/cli", get(cli_info))
        .route("/ui/api/account/password", post(change_password))
        .route("/ui/api/account/settings", post(super::settings::update))
        .route("/ui/api/account/totp/setup", post(totp_setup))
        .route("/ui/api/account/totp/enable", post(totp_enable))
        .route("/ui/api/account/totp/disable", post(totp_disable))
        .route("/ui/api/account/sessions", get(list_sessions))
        .route("/ui/api/account/sessions/revoke", post(revoke_session))
        .route("/ui/api/machines", get(list_machines).post(add_machine))
        .route("/ui/api/machines/{name}", delete(delete_machine).patch(rename_machine))
        .route("/ui/api/tunnels", get(list_tunnels))
        .route("/ui/api/tunnels/{id}", delete(delete_tunnel).patch(rename_tunnel))
        .route("/ui/api/tunnels/{id}/open", post(open_tunnel))
        .route("/ui/api/tunnels/{id}/links", get(list_links).post(create_link))
        .route("/ui/api/links/{id}", delete(revoke_link))
        .route("/ui/api/device/lookup", post(device_lookup))
        .route("/ui/api/device/decide", post(device_decide))
        .route("/ui/api/users", get(list_users))
        .route("/ui/api/users/{id}", patch(update_user))
        .route("/ui/api/users/{id}/traffic/reset", post(reset_user_traffic))
        .route("/ui/api/users/{id}/reset", post(create_reset_link))
        .route("/ui/api/invites", get(list_invites).post(create_invite))
        .route("/ui/api/invites/{id}", delete(delete_invite))
        .route("/ui/api/services", get(list_services).post(add_service))
        .route("/ui/api/services/{id}/token", post(rotate_service))
        .route("/ui/api/services/{id}", delete(delete_service))
        .route("/ui/api/audit", get(audit_log))
        .route("/ui/api/status", get(status))
        .route("/ui/api/password/forgot", post(email::forgot_password))
        .route("/ui/api/account/email", post(email::set_email))
        .route("/ui/api/account/email/remove", post(email::remove_email))
        .route("/ui/api/email/verify", post(email::verify_email))
        .fallback(|| async { ApiError::not_found("route") })
}

fn with_cookie(cookie: String, body: Value) -> Response {
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).expect("cookie is ASCII"));
    resp
}

pub fn validate_username(name: &str) -> ApiResult<String> {
    let name = name.trim().to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= MAX_USERNAME
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(name)
    } else {
        Err(ApiError::validation(format!(
            "Username: 1..={MAX_USERNAME} characters: letters, digits, '.', '_', '-', starting with a letter or digit"
        )))
    }
}

fn validate_password(password: &str) -> ApiResult<()> {
    let n = password.chars().count();
    if (MIN_ACCOUNT_PASSWORD..=password::MAX_PASSWORD_LEN).contains(&n) {
        Ok(())
    } else {
        Err(ApiError::validation(format!(
            "Password must be {MIN_ACCOUNT_PASSWORD}..={} characters",
            password::MAX_PASSWORD_LEN
        )))
    }
}

/// A fresh signed-in session for `user_id`; returns the cookie and CSRF token.
/// A fresh session for `user_id`, issued only while the user's auth epoch is
/// still `epoch` (see `Db::create_ui_session`); `replace` is a pending
/// session to swap out. Returns the cookie and CSRF token.
async fn start_session(
    state: &AppState,
    user_id: &str,
    pending: bool,
    epoch: i64,
    replace: Option<String>,
    ctx: &Ctx,
) -> ApiResult<(String, String)> {
    let id = tokens::random_secret();
    let issued = state
        .db
        .create_ui_session(
            tokens::hash_token(&id),
            user_id.to_string(),
            pending,
            epoch,
            replace,
            ctx.ip_string(),
            ctx.user_agent.clone(),
        )
        .await?;
    if !issued {
        // The password, second factor, role or status changed meanwhile.
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "signed_out",
            "Your sign-in changed meanwhile; sign in again",
        ));
    }
    let max_age = if pending { crate::accounts::PENDING_TTL_S } else { crate::accounts::SESSION_MAX_S };
    Ok((session_cookie(&id, max_age), keys(state)?.csrf_token(&id)))
}

// ------------------------------------------------------------------ session

#[derive(Serialize)]
struct ServerSummary {
    version: &'static str,
    ui_origin: String,
    api_origin: String,
    preview_zone: String,
    /// Previews share the UI's registrable domain (see the README).
    same_site: bool,
    abuse_contact: Option<String>,
    /// The server sends mail (invites, password resets, notices).
    mail: bool,
}

fn server_summary(state: &AppState) -> ServerSummary {
    let cfg = &state.config;
    ServerSummary {
        version: env!("CARGO_PKG_VERSION"),
        ui_origin: format!("https://{}", cfg.ui_host.as_deref().unwrap_or_default()),
        api_origin: format!("https://{}", cfg.api_host),
        preview_zone: cfg.preview_zone.clone(),
        same_site: cfg.ui_same_site_as_previews(),
        abuse_contact: cfg.abuse_contact.clone(),
        mail: state.ui.mail.as_ref().is_some(),
    }
}

/// A user for the UI API, with their limits: per limit the setting, the
/// server default for the role and the limit in force (`null`: unlimited).
fn user_json(state: &AppState, user: &User) -> Value {
    let mut v = serde_json::to_value(user).unwrap_or_default();
    v["limits"] = state.db.limit_defaults().view(user.role, &user.limits);
    v
}

/// What the user uses of their tunnel and machine limits.
async fn usage_json(state: &AppState, user_id: &str) -> ApiResult<Value> {
    let (machines, tunnels) = state.db.user_usage(user_id.to_string()).await?;
    Ok(json!({ "tunnels": tunnels, "machines": machines }))
}

async fn session(State(state): State<Arc<AppState>>, ctx: Ctx) -> ApiResult<Json<Value>> {
    let session_hash = ctx.session.as_ref().map(|(id, _)| tokens::hash_token(id));
    state.ui.session_lookup.answer(ctx.ip, session_hash).map_err(super::session_checks_limited)?;
    // An owner someone can sign in as: one created for machines before anyone
    // signed up has no password yet, and the sign-in page should say how to claim it.
    let owner_exists = state.db.owner_exists().await? && !state.db.owner_without_password().await?;
    let server = server_summary(&state);
    Ok(Json(match &ctx.session {
        Some((id, s)) if !s.pending => {
            let mut user = user_json(&state, &s.user);
            user["recovery_codes_left"] =
                json!(if s.user.totp { state.db.recovery_codes_left(s.user.id.clone()).await? } else { 0 });
            json!({
                "user": user, "pending": false, "csrf": keys(&state)?.csrf_token(id),
                "owner_exists": owner_exists, "server": server,
                "traffic": state.traffic.view(&state.db, &s.user.id).await?,
                "usage": usage_json(&state, &s.user.id).await?,
                "email_pending": email::pending(&state, &s.user.id).await?,
                "gate_owner_link": s.user.gate_owner_link,
                "gate_owner_link_available": state.config.gate_owner_link && state.config.ui_host.is_some(),
            })
        }
        Some((_, s)) => {
            json!({ "user": null, "pending": true, "pending_user": s.user.username, "csrf": null, "owner_exists": owner_exists, "server": server })
        }
        None => json!({ "user": null, "pending": false, "csrf": null, "owner_exists": owner_exists, "server": server }),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    ApiJson(req): ApiJson<LoginRequest>,
) -> ApiResult<Response> {
    // Limits come first, so a flood never reaches Argon2.
    if ctx.ip.is_some_and(|ip| !state.ui.login_ip.check(ip)) {
        return Err(too_many());
    }
    let username = req.username.trim().to_ascii_lowercase();
    if username.is_empty() || username.len() > MAX_USERNAME || req.password.chars().count() > password::MAX_PASSWORD_LEN
    {
        return Err(bad_sign_in(&state));
    }
    if !state.ui.login_user.check_key(username.clone()) {
        return Err(too_many());
    }
    let creds = state.db.credentials(Some(username.clone()), None).await?.filter(|c| c.user.username == username);
    let (stored, known) = match &creds {
        Some(c) if !c.user.disabled => (c.password_hash.clone(), true),
        _ => (String::new(), false),
    };
    match password::verify_password(
        state.pepper.clone(),
        stored,
        crate::pepper::Purpose::User,
        creds.as_ref().map(|c| c.user.id.clone()).unwrap_or_default(),
        req.password,
    )
    .await
    {
        Verdict::Busy => return Err(busy()),
        Verdict::Match if known => {}
        _ => {
            audit(&state, creds.as_ref().map(|c| c.user.id.as_str()), "login_failed", Some(username), &ctx).await;
            return Err(bad_sign_in(&state));
        }
    }
    let creds = creds.expect("known user");
    if let Some((old, _)) = &ctx.session {
        state.db.delete_ui_session(tokens::hash_token(old)).await?;
    }
    let pending = creds.totp_sealed.is_some();
    // Issued only if nothing changed while Argon2 ran (a reset, TOTP turned on).
    let (cookie, csrf) = start_session(&state, &creds.user.id, pending, creds.auth_epoch, None, &ctx).await?;
    if pending {
        return Ok(with_cookie(cookie, json!({ "status": "totp_required" })));
    }
    audit(&state, Some(&creds.user.id), "login", None, &ctx).await;
    Ok(with_cookie(cookie, json!({ "status": "ok", "csrf": csrf })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeRequest {
    code: String,
}

/// Second step: the pending session plus a TOTP or recovery code gives a new
/// (rotated) signed-in session.
async fn login_totp(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    ApiJson(req): ApiJson<CodeRequest>,
) -> ApiResult<Response> {
    let Some((id, s)) = ctx.session.as_ref().filter(|(_, s)| s.pending) else {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "signed_out", "Sign in with your password first"));
    };
    let user_id = s.user.id.clone();
    let recovery_code = match check_second_factor(&state, &state.ui.login_factor, &user_id, &req.code).await {
        Ok(recovery_code) => recovery_code,
        Err(e) => {
            audit(&state, Some(&user_id), "login_failed", Some("second factor".into()), &ctx).await;
            return Err(e);
        }
    };
    // Swaps the pending session for a full one only if it still exists and
    // the user's sign-in has not changed since the password was checked.
    let (cookie, csrf) =
        start_session(&state, &user_id, false, s.auth_epoch, Some(tokens::hash_token(id)), &ctx).await?;
    audit(&state, Some(&user_id), "login", None, &ctx).await;
    let left = state.db.recovery_codes_left(user_id).await?;
    Ok(with_cookie(
        cookie,
        json!({ "status": "ok", "csrf": csrf, "recovery_codes_left": left, "recovery_code": recovery_code }),
    ))
}

async fn logout(State(state): State<Arc<AppState>>, ctx: Ctx) -> ApiResult<Response> {
    // A pending session may sign out too; writes in a full session need the CSRF token.
    if let Some((id, s)) = &ctx.session {
        if !s.pending {
            let expected = keys(&state)?.csrf_token(id);
            if !ctx.csrf_header.as_deref().is_some_and(|got| tokens::hashes_equal(got, &expected)) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "csrf",
                    "Missing or stale CSRF token; reload the page",
                ));
            }
        }
        state.db.delete_ui_session(tokens::hash_token(id)).await?;
        audit(&state, Some(&s.user.id), "logout", None, &ctx).await;
    }
    Ok(with_cookie(clear_cookie(), json!({ "status": "ok" })))
}

// ------------------------------------------------------------------ invites

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    token: String,
}

async fn invite_info(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    ApiJson(req): ApiJson<TokenRequest>,
) -> ApiResult<Json<Value>> {
    if ctx.ip.is_some_and(|ip| !state.ui.login_ip.check(ip)) {
        return Err(too_many());
    }
    let invite = state.db.invite_by_token(invite_token_hash(&req.token)?).await?.ok_or_else(invalid_invite)?;
    // A mailed password reset keeps two-factor sign-in: the page asks for a code.
    let needs_code = match invite.kind {
        InviteKind::PasswordReset => {
            let hash = invite_token_hash(&req.token)?;
            state.db.password_reset_target(hash).await?.ok_or_else(invalid_invite)?.1
        }
        _ => false,
    };
    // An address confirmation the sign-in has since voided says nothing either.
    if invite.kind == InviteKind::EmailVerify && !state.db.email_verify_valid(invite_token_hash(&req.token)?).await? {
        return Err(invalid_invite());
    }
    Ok(Json(json!({
        "kind": invite.kind, "role": invite.role, "expires_at": invite.expires_at,
        "invited_by": invite.created_by, "username": invite.user, "email": invite.email, "needs_code": needs_code,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptRequest {
    token: String,
    /// Ignored for a reset (the account keeps its name).
    #[serde(default)]
    username: Option<String>,
    password: String,
    /// Mailed password resets of accounts with two-factor sign-in: a TOTP or recovery code.
    #[serde(default)]
    code: Option<String>,
}

async fn invite_accept(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    ApiJson(req): ApiJson<AcceptRequest>,
) -> ApiResult<Response> {
    if ctx.ip.is_some_and(|ip| !state.ui.login_ip.check(ip)) {
        return Err(too_many());
    }
    let hash = invite_token_hash(&req.token)?;
    let invite = state.db.invite_by_token(hash.clone()).await?.ok_or_else(invalid_invite)?;
    if invite.kind == InviteKind::EmailVerify {
        return Err(invalid_invite());
    }
    validate_password(&req.password)?;
    // Hashed first: a busy server must not cost a second factor (a recovery code is single use).
    let password_hash = password::hash(req.password).await.map_err(|_| busy())?;
    let mut recovery_code = false;
    if invite.kind == InviteKind::PasswordReset {
        // An address is never a second factor: with TOTP on, a code is due
        // (the same lockout as at sign-in), and the reset keeps TOTP on.
        // Only a link that may still reset the account gets to try codes.
        let (user_id, totp) = state.db.password_reset_target(hash.clone()).await?.ok_or_else(invalid_invite)?;
        if totp {
            let code = req.code.as_deref().filter(|c| !c.trim().is_empty()).ok_or_else(|| {
                ApiError::new(StatusCode::UNAUTHORIZED, "code_required", "Enter a code from your authenticator app")
            })?;
            recovery_code = match check_second_factor(&state, &state.ui.login_factor, &user_id, code).await {
                Ok(used) => used,
                Err(e) => {
                    audit(&state, Some(&user_id), "login_failed", Some("password reset code".into()), &ctx).await;
                    return Err(e);
                }
            };
        }
    }
    let acceptance =
        if matches!(invite.kind, InviteKind::OwnerReset | InviteKind::AccountReset | InviteKind::PasswordReset) {
            Acceptance::Reset { password_hash }
        } else {
            let username = validate_username(req.username.as_deref().unwrap_or_default())?;
            // New users start on the server defaults for their role.
            Acceptance::NewUser(NewUser {
                id: format!("us{}", tokens::random_tunnel_id()),
                username,
                password_hash,
                can_public: false,
            })
        };
    let accepted = state
        .revoke_tunnels(move |state| async move {
            Ok(match state.db.accept_invite(hash, acceptance, state.pepper.clone()).await? {
                Ok((user_id, epoch, tunnels)) => (Ok((user_id, epoch)), tunnels),
                Err(error) => (Err(error), Vec::new()),
            })
        })
        .await?;
    let (user_id, epoch) = match accepted {
        Ok(found) => found,
        Err(AcceptError::UsernameTaken) => {
            return Err(ApiError::new(StatusCode::CONFLICT, "username_taken", "That username is taken"));
        }
        Err(AcceptError::Invalid | AcceptError::OwnerState) => return Err(invalid_invite()),
    };
    let (action, notice) = match invite.kind {
        InviteKind::Invite => ("user_created", None),
        InviteKind::OwnerSetup => ("owner_created", None),
        InviteKind::OwnerReset => ("owner_reset", Some(Notice::SignInReset)),
        InviteKind::AccountReset => ("account_reset", Some(Notice::SignInReset)),
        InviteKind::PasswordReset => ("password_reset", Some(Notice::PasswordReset)),
        InviteKind::EmailVerify => ("email_verified", None),
    };
    audit(&state, Some(&user_id), action, Some(invite.id), &ctx).await;
    if let Some(n) = notice {
        notify(&state, &user_id, n, &ctx).await;
    }
    if let Some((old, _)) = &ctx.session {
        state.db.delete_ui_session(tokens::hash_token(old)).await?;
    }
    let (cookie, csrf) = start_session(&state, &user_id, false, epoch, None, &ctx).await?;
    let left = state.db.recovery_codes_left(user_id).await?;
    Ok(with_cookie(
        cookie,
        json!({ "status": "ok", "csrf": csrf, "recovery_codes_left": left, "recovery_code": recovery_code }),
    ))
}

async fn cli_info(State(state): State<Arc<AppState>>) -> Json<Value> {
    let ui = state.config.ui_host.clone().unwrap_or_default();
    let version = env!("CARGO_PKG_VERSION");
    Json(json!({
        "version": version,
        "ui_origin": format!("https://{ui}"),
        "repository": "FlyCockpit/tunnel",
        "release_url": format!("https://github.com/FlyCockpit/tunnel/releases/tag/v{version}"),
        "install_sh": format!("curl -fsSL https://{ui}/install.sh | sh"),
        "install_ps1": format!("irm https://{ui}/install.ps1 | iex"),
        "brew": "brew install FlyCockpit/tap/tunnel",
        "login": format!("tunnel login https://{ui}"),
    }))
}

// ------------------------------------------------------------------ account

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current: String,
    new: String,
}

/// New password: every session ends, including this one, which is replaced.
async fn change_password(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<PasswordChange>,
) -> ApiResult<Response> {
    validate_password(&req.new)?;
    let user_id = s.user().id.clone();
    let checked_at = check_password(&state, &user_id, &req.current).await?;
    let hash = password::hash(req.new).await.map_err(|_| busy())?;
    // One transaction: the new hash and the end of every session.
    let epoch = state
        .db
        .set_password(user_id.clone(), hash, checked_at, s.session.id_hash.clone(), state.pepper.clone())
        .await?
        .ok_or_else(changed_meanwhile)?;
    audit(&state, Some(&user_id), "password_changed", None, &s.ctx).await;
    notify(&state, &user_id, Notice::PasswordChanged, &s.ctx).await;
    let (cookie, csrf) = start_session(&state, &user_id, false, epoch, None, &s.ctx).await?;
    Ok(with_cookie(cookie, json!({ "status": "ok", "csrf": csrf })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordConfirm {
    password: String,
}

async fn totp_setup(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<PasswordConfirm>,
) -> ApiResult<Json<Value>> {
    let user = s.user().clone();
    if user.totp {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "totp_enabled",
            "Two-factor sign-in is already on; turn it off first",
        ));
    }
    check_password(&state, &user.id, &req.password).await?;
    let mut secret = [0u8; totp::SECRET_LEN];
    {
        use rand::TryRng;
        rand::rngs::SysRng.try_fill_bytes(&mut secret).expect("OS random source failed");
    }
    let sealed = keys(&state)?.seal(&secret, &totp_aad(&user.id));
    if !state.db.set_totp_pending(user.id.clone(), sealed, s.session.id_hash.clone()).await? {
        return Err(changed_meanwhile());
    }
    let issuer = format!("Tunnel {}", state.config.ui_host.as_deref().unwrap_or_default());
    let uri = totp::otpauth_uri(&issuer, &user.username, &secret);
    let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(|e| ApiError::internal(anyhow::anyhow!("qr: {e}")))?;
    let svg = qr.render::<qrcode::render::svg::Color<'_>>().min_dimensions(200, 200).quiet_zone(true).build();
    let data_uri =
        format!("data:image/svg+xml;base64,{}", base64::engine::general_purpose::STANDARD.encode(svg.as_bytes()));
    Ok(Json(json!({ "secret": totp::base32(&secret), "otpauth_uri": uri, "qr": data_uri })))
}

/// The codes to show once, and raw hashes sealed by the account write.
fn new_recovery_codes() -> (Vec<String>, Vec<String>) {
    use rand::TryRng;
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut shown = Vec::new();
    let mut hashes = Vec::new();
    for _ in 0..RECOVERY_CODES {
        let mut bytes = [0u8; 10];
        rand::rngs::SysRng.try_fill_bytes(&mut bytes).expect("OS random source failed");
        let code: String = bytes.iter().map(|b| ALPHABET[(b & 31) as usize] as char).collect();
        hashes.push(tokens::hash_token(&code));
        shown.push(format!("{}-{}", &code[..5], &code[5..]));
    }
    (shown, hashes)
}

async fn totp_enable(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<CodeRequest>,
) -> ApiResult<Json<Value>> {
    let user_id = s.user().id.clone();
    if !state.ui.reauth.check_key(user_id.clone()) {
        return Err(too_many());
    }
    let creds = state.db.credentials(None, Some(user_id.clone())).await?.ok_or_else(|| ApiError::not_found("user"))?;
    let sealed = creds
        .totp_pending_sealed
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "no_setup", "Start two-factor setup first"))?;
    let secret = keys(&state)?
        .open(&sealed, &totp_aad(&user_id))
        .ok_or_else(|| ApiError::internal(anyhow::anyhow!("pending TOTP secret does not open")))?;
    let step = totp::verify(&secret, &req.code, now(), None).ok_or_else(|| {
        ApiError::new(StatusCode::UNAUTHORIZED, "invalid_code", "Wrong code; check the time on your device")
    })?;
    let (shown, recovery_hashes) = new_recovery_codes();
    let setup = crate::accounts::TotpSetup { sealed, step, recovery_hashes };
    if !state
        .db
        .enable_totp(user_id.clone(), setup, creds.auth_epoch, s.session.id_hash.clone(), state.pepper.clone())
        .await?
    {
        return Err(ApiError::new(StatusCode::CONFLICT, "no_setup", "Setup was restarted; scan the new code"));
    }
    audit(&state, Some(&user_id), "totp_enabled", None, &s.ctx).await;
    notify(&state, &user_id, Notice::TotpEnabled, &s.ctx).await;
    Ok(Json(json!({ "recovery_codes": shown })))
}

async fn totp_disable(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<PasswordConfirm>,
) -> ApiResult<Json<Value>> {
    let user_id = s.user().id.clone();
    let checked_at = check_password(&state, &user_id, &req.password).await?;
    if !state.db.disable_totp(user_id.clone(), checked_at, s.session.id_hash.clone()).await? {
        return Err(changed_meanwhile());
    }
    audit(&state, Some(&user_id), "totp_disabled", None, &s.ctx).await;
    notify(&state, &user_id, Notice::TotpDisabled, &s.ctx).await;
    Ok(Json(json!({ "status": "ok" })))
}

async fn list_sessions(State(state): State<Arc<AppState>>, s: Signed) -> ApiResult<Json<Value>> {
    let sessions = state.db.list_user_sessions(s.user().id.clone(), s.session.id_hash.clone()).await?;
    Ok(Json(json!({ "sessions": sessions })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeSession {
    /// A session id from the list, or `others` for every other session.
    id: String,
}

async fn revoke_session(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<RevokeSession>,
) -> ApiResult<Json<Value>> {
    let user_id = s.user().id.clone();
    let prefix = (req.id != "others").then(|| req.id.clone());
    let n = state
        .db
        .revoke_own_sessions(user_id.clone(), s.session.id_hash.clone(), prefix.clone())
        .await?
        .ok_or_else(changed_meanwhile)?;
    if prefix.is_some() && n == 0 {
        return Err(ApiError::not_found("session"));
    }
    let target = prefix.unwrap_or_else(|| format!("{n} others"));
    audit(&state, Some(&user_id), "sessions_revoked", Some(target), &s.ctx).await;
    Ok(Json(json!({ "revoked": n })))
}

// ----------------------------------------------------------------- machines

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AllQuery {
    #[serde(default)]
    all: Option<bool>,
}

/// `?all=true` (admins): everyone's.
fn scope(s: &Signed, q: &AllQuery) -> ApiResult<Option<String>> {
    match q.all {
        Some(true) if s.user().role.is_admin() => Ok(None),
        Some(true) => Err(ApiError::new(StatusCode::FORBIDDEN, "admin_only", "Only admins can list everyone's")),
        _ => Ok(Some(s.user().id.clone())),
    }
}

async fn list_machines(State(state): State<Arc<AppState>>, s: Signed, q: Query<AllQuery>) -> ApiResult<Json<Value>> {
    let machines = state.db.list_machines(scope(&s, &q)?).await?;
    Ok(Json(json!({ "machines": machines })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewMachine {
    name: String,
    /// TOTP or recovery code when the session's last check is stale (as for approval).
    #[serde(default)]
    code: Option<String>,
    /// Current password for stale sessions without two-factor sign-in.
    #[serde(default)]
    password: Option<String>,
}

/// A login code for a machine without a browser (`tunnel login <code>`).
async fn add_machine(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<NewMachine>,
) -> ApiResult<Json<Value>> {
    let user_id = s.user().id.clone();
    require_credential_auth(&state, &s, req.code.as_deref(), req.password.as_deref(), CredentialKind::Machine).await?;
    match clients::add(&state.db, &state.config, &req.name, &user_id, Some(s.session.id_hash.clone())).await {
        Ok(e) => {
            audit(&state, Some(&user_id), "machine_added", Some(e.name.clone()), &s.ctx).await;
            notify(&state, &user_id, Notice::MachineAdded(e.name.clone()), &s.ctx).await;
            Ok(Json(json!({ "name": e.name, "login_code": e.login_code, "expires_at": e.expires_at })))
        }
        Err(clients::AddError::Invalid(m)) => Err(ApiError::validation(m)),
        Err(clients::AddError::Taken) => {
            Err(ApiError::new(StatusCode::CONFLICT, "client_exists", "A machine with this name exists; pick another"))
        }
        Err(clients::AddError::Quota { limit, role }) => Err(client_quota(limit, role)),
        Err(clients::AddError::NoUser) => Err(ApiError::new(StatusCode::FORBIDDEN, "disabled", "Account disabled")),
        Err(clients::AddError::Other(e)) => Err(e.into()),
    }
}

fn client_quota(limit: u64, role: Role) -> ApiError {
    ApiError::new(StatusCode::TOO_MANY_REQUESTS, "client_quota", crate::limits::machine_limit_message(limit, role))
}

/// May `actor` act on what `target_user_id` owns? Their own things, admins
/// on members', the owner on everyone's.
async fn may_manage(state: &AppState, actor: &User, target_user_id: &str) -> ApiResult<bool> {
    if actor.id == target_user_id || actor.role == Role::Owner {
        return Ok(true);
    }
    if actor.role != Role::Admin {
        return Ok(false);
    }
    let target = state.db.credentials(None, Some(target_user_id.to_string())).await?;
    Ok(target.is_some_and(|t| t.user.role == Role::Member))
}

async fn delete_machine(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    let (deleted, actor) = (name.clone(), s.user().id.clone());
    state
        .revoke_tunnels(move |state| async move {
            let tunnels = state.db.delete_client_for(deleted, actor).await?;
            Ok((tunnels.is_some().then_some(()), tunnels.unwrap_or_default()))
        })
        .await?
        .ok_or_else(|| ApiError::not_found("machine"))?;
    audit(&state, Some(&s.user().id), "machine_deleted", Some(name), &s.ctx).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameMachine {
    name: String,
}

/// Rename a machine: one's own, admins also members', the owner anyone's.
async fn rename_machine(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(name): Path<String>,
    ApiJson(req): ApiJson<RenameMachine>,
) -> ApiResult<Json<Value>> {
    clients::validate_new_name(&req.name).map_err(ApiError::validation)?;
    let actor = Some((s.user().id.clone(), s.session.id_hash.clone()));
    match state.db.rename_client(name.clone(), req.name.clone(), actor).await? {
        Ok(()) => {}
        Err(RenameError::NotFound) => return Err(ApiError::not_found("machine")),
        Err(RenameError::Taken) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "client_exists",
                "A machine with this name exists; pick another",
            ));
        }
        Err(RenameError::SignedOut) => return Err(changed_meanwhile()),
    }
    if name != req.name {
        audit(&state, Some(&s.user().id), "machine_renamed", Some(format!("{name} -> {}", req.name)), &s.ctx).await;
    }
    Ok(Json(json!({ "name": req.name })))
}

// ------------------------------------------------------------------ tunnels

#[derive(Serialize)]
struct UiTunnel {
    #[serde(flatten)]
    view: api::TunnelView,
    /// The machine (or service) that created it.
    owner: Option<String>,
    user: Option<String>,
    /// One of the signed-in user's own machines created it: Open signs them
    /// in without the visitor prompt.
    mine: bool,
}

async fn list_tunnels(State(state): State<Arc<AppState>>, s: Signed, q: Query<AllQuery>) -> ApiResult<Json<Value>> {
    // Stored bytes and unflushed ones from the same side of any flush.
    let _reading = state.traffic.reading().await;
    let rows = state.db.list_user_tunnels(scope(&s, &q)?).await?;
    let me = &s.user().id;
    let tunnels: Vec<UiTunnel> = rows
        .into_iter()
        .map(|(row, owner, user)| UiTunnel {
            mine: row.user_id.as_ref() == Some(me),
            view: api::tunnel_view(&state, &row),
            owner,
            user,
        })
        .collect();
    Ok(Json(json!({ "tunnels": tunnels })))
}

/// A tunnel the signed-in user may manage; anything else is "not found".
async fn ui_tunnel(state: &AppState, s: &Signed, id: &str) -> ApiResult<TunnelRow> {
    if !tokens::is_valid_tunnel_id(id) {
        return Err(ApiError::not_found("tunnel"));
    }
    let row = state.db.get_tunnel(id.to_string()).await?.ok_or_else(|| ApiError::not_found("tunnel"))?;
    let allowed = match state.db.tunnel_user(id.to_string()).await? {
        Some(owner) => may_manage(state, s.user(), &owner).await?,
        // Service and admin-token tunnels: admins only.
        None => s.user().role.is_admin(),
    };
    if !allowed {
        return Err(ApiError::not_found("tunnel"));
    }
    Ok(row)
}

async fn delete_tunnel(State(state): State<Arc<AppState>>, s: Signed, Path(id): Path<String>) -> ApiResult<StatusCode> {
    ui_tunnel(&state, &s, &id).await?;
    match state.delete_tunnel(&id, CloseReason::Deleted).await? {
        DeleteOutcome::Deleted | DeleteOutcome::AlreadyTombstoned => {
            audit(&state, Some(&s.user().id), "tunnel_deleted", Some(id), &s.ctx).await;
            Ok(StatusCode::NO_CONTENT)
        }
        DeleteOutcome::NotFound => Err(ApiError::not_found("tunnel")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameTunnel {
    /// `""` removes the name.
    name: String,
}

/// Rename a tunnel (whoever may manage it, checked again in the write's
/// transaction). The name is a label only: the tunnel's URLs and links stay
/// as they are.
async fn rename_tunnel(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<RenameTunnel>,
) -> ApiResult<Json<Value>> {
    let name = api::tunnel_name(&req.name)?;
    if !tokens::is_valid_tunnel_id(&id) {
        return Err(ApiError::not_found("tunnel"));
    }
    let old = state
        .db
        .rename_tunnel_for(id.clone(), name.clone(), s.user().id.clone(), s.session.id_hash.clone())
        .await?
        .ok_or_else(|| ApiError::not_found("tunnel"))?;
    state.invalidate_tunnel(&id);
    if old != name {
        let shown = |n: &Option<String>| n.clone().unwrap_or_else(|| "(no name)".into());
        let target = format!("{id}: {} -> {}", shown(&old), shown(&name));
        audit(&state, Some(&s.user().id), "tunnel_renamed", Some(target), &s.ctx).await;
    }
    Ok(Json(json!({ "id": id, "name": name })))
}

/// Label, longest lifetime and the shortest acceptable lifetime of the
/// links Open mints (a link may not outlive its tunnel).
const OPEN_LABEL: &str = "Opened from the dashboard";
const OPEN_TTL_S: i64 = 60;
const OPEN_MIN_TTL_S: i64 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenTunnel {
    port: u16,
}

/// Open: a single-use owner link for one connected port of the signed-in
/// user's own tunnel. The browser goes through it to the preview and gets
/// the normal gate session, so the tunnel's own visitor sign-in (password
/// or access link) is skipped for its owner. Nobody else, admins included,
/// can mint one: they make an ordinary access link under Links instead.
async fn open_tunnel(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<OpenTunnel>,
) -> ApiResult<(StatusCode, Json<api::AccessLinkResponse>)> {
    let row = ui_tunnel(&state, &s, &id).await?;
    if row.user_id.as_ref() != Some(&s.user().id) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "not_owner",
            "Only the tunnel's owner can open it without signing in; make an access link under Links instead",
        ));
    }
    if row.is_expired() {
        return Err(ApiError::expired());
    }
    let connected = state.registry.get(&id).is_some_and(|l| l.ports().contains(&req.port));
    if !connected {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "port_not_connected",
            "This port is not connected: start the app and the tunnel on its machine",
        ));
    }
    let ttl = OPEN_TTL_S.min(row.expires_at - crate::tokens::now() - 5);
    if ttl < OPEN_MIN_TTL_S {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "tunnel_ending",
            "This tunnel ends in less than a minute; it can no longer be opened",
        ));
    }
    let ui = (s.user().id.clone(), s.session.id_hash.clone());
    let link = api::mint_owner_link(&state, &row, req.port, ttl as u64, OPEN_LABEL, ui).await?;
    let target = format!("{} {} port {}", row.id, link.id, req.port);
    audit(&state, Some(&s.user().id), "tunnel_opened", Some(target), &s.ctx).await;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn list_links(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(id): Path<String>,
) -> ApiResult<Json<api::AccessLinkList>> {
    let row = ui_tunnel(&state, &s, &id).await?;
    Ok(Json(api::access_link_list(&state, &row.id).await?))
}

async fn create_link(
    State(state): State<Arc<AppState>>,
    s: Signed,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<CreateAccessLinkRequest>,
) -> ApiResult<(StatusCode, Json<api::AccessLinkResponse>)> {
    let row = ui_tunnel(&state, &s, &id).await?;
    if row.is_expired() {
        return Err(ApiError::expired());
    }
    let ui = Some((s.user().id.clone(), s.session.id_hash.clone()));
    let link = api::mint_access_link(&state, &row, req, ui).await?;
    audit(&state, Some(&s.user().id), "link_created", Some(format!("{} {}", row.id, link.id)), &s.ctx).await;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn revoke_link(State(state): State<Arc<AppState>>, s: Signed, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let tunnel = state.db.access_link_tunnel(id.clone()).await?.ok_or_else(|| ApiError::not_found("access link"))?;
    if ui_tunnel(&state, &s, &tunnel).await.is_err() {
        return Err(ApiError::not_found("access link"));
    }
    api::revoke_access_link(&state, &id, &tunnel).await?;
    audit(&state, Some(&s.user().id), "link_revoked", Some(format!("{tunnel} {id}")), &s.ctx).await;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------- device

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserCode {
    user_code: String,
}

fn unknown_code() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "unknown_code", "No pending login with this code; check it, or start again")
}

async fn device_lookup(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<UserCode>,
) -> ApiResult<Json<Value>> {
    if !state.ui.device_lookup.check_key(s.user().id.clone()) {
        return Err(too_many());
    }
    let code = normalize_user_code(&req.user_code).ok_or_else(unknown_code)?;
    let found = state.db.device_request(code).await?.ok_or_else(unknown_code)?;
    let needs_code = s.user().totp && now() - s.session.auth_at > REAUTH_S;
    let needs_password = !s.user().totp && now() - s.session.auth_at > REAUTH_S;
    Ok(Json(json!({ "request": found, "needs_code": needs_code, "needs_password": needs_password })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    user_code: String,
    approve: bool,
    /// TOTP or recovery code, required to approve when the session's last
    /// check is older than ten minutes and the user has two-factor sign-in.
    #[serde(default)]
    code: Option<String>,
    /// Current password for stale sessions without two-factor sign-in.
    #[serde(default)]
    password: Option<String>,
}

async fn device_decide(
    State(state): State<Arc<AppState>>,
    s: Signed,
    ApiJson(req): ApiJson<Decide>,
) -> ApiResult<Json<Value>> {
    if !state.ui.device_lookup.check_key(s.user().id.clone()) {
        return Err(too_many());
    }
    let user_id = s.user().id.clone();
    let code = normalize_user_code(&req.user_code).ok_or_else(unknown_code)?;
    if req.approve {
        require_credential_auth(&state, &s, req.code.as_deref(), req.password.as_deref(), CredentialKind::Machine)
            .await?;
    }
    match state.db.decide_device(code, user_id.clone(), req.approve, s.session.id_hash.clone()).await? {
        Ok(name) => {
            let action = if req.approve { "device_approved" } else { "device_denied" };
            audit(&state, Some(&user_id), action, Some(name.clone()), &s.ctx).await;
            if req.approve {
                notify(&state, &user_id, Notice::MachineApproved(name.clone()), &s.ctx).await;
            }
            Ok(Json(json!({ "status": if req.approve { "approved" } else { "denied" }, "client_name": name })))
        }
        Err(DecideError::NotFound) => Err(unknown_code()),
        Err(DecideError::Client(NewClientError::Quota { limit, role })) => Err(client_quota(limit, role)),
        Err(DecideError::Client(NewClientError::NoUser)) => {
            Err(ApiError::new(StatusCode::FORBIDDEN, "disabled", "Account disabled"))
        }
        Err(DecideError::Client(NewClientError::NameTaken)) => {
            Err(ApiError::new(StatusCode::CONFLICT, "client_exists", "No free machine name"))
        }
    }
}

// -------------------------------------------------------------------- admin

async fn list_users(State(state): State<Arc<AppState>>, _a: AdminSigned) -> ApiResult<Json<Value>> {
    let mut users = state.db.list_users(state.traffic.month()).await?;
    for u in &mut users {
        u.traffic_bytes = state.traffic.used_or(&u.user.id, u.traffic_bytes);
    }
    let users: Vec<Value> = users
        .iter()
        .map(|u| {
            let mut v = serde_json::to_value(u).unwrap_or_default();
            v["limits"] = user_json(&state, &u.user)["limits"].take();
            v
        })
        .collect();
    Ok(Json(json!({ "users": users, "month": crate::traffic::month_label(state.traffic.month()) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserUpdate {
    #[serde(default)]
    role: Option<Role>,
    #[serde(default)]
    can_public: Option<bool>,
    /// Any of `tunnels`, `machines`, `tunnel_ttl_s` (seconds) and
    /// `traffic_bytes` (per month): `"default"`, `"unlimited"` or a number.
    #[serde(default)]
    limits: Option<crate::limits::SettingsPatch>,
    #[serde(default)]
    disabled: Option<bool>,
}

async fn update_user(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<UserUpdate>,
) -> ApiResult<Json<Value>> {
    let actor = s.user().clone();
    let target = state.db.credentials(None, Some(id.clone())).await?.ok_or_else(|| ApiError::not_found("user"))?.user;
    if target.role == Role::Owner || target.id == actor.id {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "You cannot change the owner or yourself here"));
    }
    if !may_manage(&state, &actor, &target.id).await? {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Only the owner can change admins"));
    }
    if req.role.is_some() && actor.role != Role::Owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Only the owner can change roles"));
    }
    if req.role == Some(Role::Owner) {
        return Err(ApiError::validation("There is exactly one owner"));
    }
    let limits = req.limits.unwrap_or_default();
    limits.validate().map_err(ApiError::validation)?;
    if req.role.is_some() && limits != crate::limits::SettingsPatch::default() {
        return Err(ApiError::validation(
            "Change the role and the limits in separate requests: a role change resets the limits to the server default",
        ));
    }
    let patch = UserPatch { role: req.role, can_public: req.can_public, limits };
    // The checks above give clear errors; this transaction is the authority
    // (the session may have ended, or roles changed, since they ran).
    // The new cap takes effect in memory in the same task as the commit, so
    // a cancelled request cannot leave the old one enforced.
    // The traffic lock is held from the commit until the cap is applied, so
    // two changes apply in commit order; the limits' audit entries are
    // written in the same task.
    let task = {
        let (state, actor, session, id, disabled, ip) =
            (state.clone(), actor.id.clone(), s.session.id_hash.clone(), id.clone(), req.disabled, s.ctx.ip_string());
        let username = target.username.clone();
        tokio::spawn(async move {
            let changes = state.traffic.changes().await;
            let updated = state
                .db
                .admin_update_user(
                    actor.clone(),
                    session,
                    id,
                    patch,
                    disabled,
                    state.config.limits.allow_public_for_clients,
                )
                .await?;
            if let Ok((user, update)) = &updated {
                for t in &update.closed {
                    state.delete_tunnel(t, CloseReason::Deleted).await?;
                }
                for t in &update.restricted {
                    state.invalidate_tunnel(t);
                    state.registry.rotate_gate_epoch(t);
                }

                let defaults = state.db.limit_defaults();
                // Always the committed row's cap: a role or limit change by a
                // concurrent request may have committed just before this one.
                let cap = defaults.resolve(crate::limits::Kind::Traffic, user.role, user.limits.traffic_bytes);
                state.traffic.set_cap(&changes, &state.db, &user.id, cap).await?;
                for t in &update.shortened {
                    state.invalidate_tunnel(t);
                }
                let mut entries: Vec<(&'static str, String)> = update
                    .limits
                    .iter()
                    .map(|c| {
                        let (old, new) = (
                            defaults.describe(c.kind, c.old_role, c.old),
                            defaults.describe(c.kind, c.new_role, c.new),
                        );
                        ("limit_set", format!("{username}: {} {old} → {new}", c.kind.label()))
                    })
                    .collect();
                if !update.shortened.is_empty() {
                    let limit = defaults
                        .resolve(crate::limits::Kind::TunnelTtl, user.role, user.limits.tunnel_ttl_s)
                        .map_or_else(String::new, crate::limits::duration_text);
                    let n = update.shortened.len();
                    entries.push(("tunnels_shortened", format!("{username}: {n} tunnel(s) now end within {limit}")));
                }
                for (action, entry) in entries {
                    if let Err(e) = state.db.audit(Some(actor.clone()), action, Some(entry), ip.clone()).await {
                        tracing::warn!(error = %format!("{e:#}"), "audit write failed");
                    }
                }
            }
            anyhow::Ok(updated)
        })
    };
    let (user, update) = match task.await.map_err(|e| ApiError::internal(e.into()))?? {
        Ok(found) => found,
        Err(crate::accounts::AdminError::NotFound) => return Err(ApiError::not_found("user")),
        Err(crate::accounts::AdminError::Forbidden) => {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "You may not change this user"));
        }
        Err(crate::accounts::AdminError::SignedOut) => return Err(changed_meanwhile()),
    };
    audit(&state, Some(&actor.id), "user_updated", Some(target.username.clone()), &s.ctx).await;
    if user.role != target.role {
        let n = Notice::RoleChanged { to: user.role.as_str().into(), by: actor.username.clone() };
        notify(&state, &user.id, n, &s.ctx).await;
    }
    if let Some(disabled) = req.disabled {
        let action = if disabled { "user_disabled" } else { "user_enabled" };
        audit(&state, Some(&actor.id), action, Some(target.username.clone()), &s.ctx).await;
    }
    Ok(Json(json!({ "user": user_json(&state, &user), "shortened_tunnels": update.shortened.len() })))
}

/// Start the user's traffic for this month again from zero (audited).
async fn reset_user_traffic(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let actor = s.user().clone();
    let reset = state
        .traffic
        .reset_month(&state.db, id.clone(), actor.id.clone(), s.session.id_hash.clone(), s.ctx.ip_string())
        .await?;
    match reset {
        Ok(_) => Ok(Json(json!({ "traffic": state.traffic.view(&state.db, &id).await? }))),
        Err(crate::accounts::AdminError::NotFound) => Err(ApiError::not_found("user")),
        Err(crate::accounts::AdminError::Forbidden) => {
            Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "You may not change this user"))
        }
        Err(crate::accounts::AdminError::SignedOut) => Err(changed_meanwhile()),
    }
}

/// Invites and sign-in reset links; `revocable` says whether this admin may
/// revoke each (as `Db::delete_invite` decides: resets for members only,
/// unless the owner asks).
async fn list_invites(State(state): State<Arc<AppState>>, AdminSigned(s): AdminSigned) -> ApiResult<Json<Value>> {
    let owner = s.user().role == Role::Owner;
    let invites: Vec<Value> = state
        .db
        .list_invites()
        .await?
        .into_iter()
        .map(|i| {
            let revocable = i.kind != InviteKind::AccountReset || owner || i.user_role == Some(Role::Member);
            let mut v = serde_json::to_value(&i).unwrap_or_default();
            v["revocable"] = json!(revocable);
            v
        })
        .collect();
    Ok(Json(json!({ "invites": invites })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewInvite {
    role: Role,
    #[serde(default)]
    ttl_s: Option<i64>,
    /// Mail the link here too (mail on only); signing up with it confirms the address.
    #[serde(default)]
    email: Option<String>,
}

async fn create_invite(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    ApiJson(req): ApiJson<NewInvite>,
) -> ApiResult<Json<Value>> {
    match req.role {
        Role::Owner => return Err(ApiError::validation("There is exactly one owner")),
        Role::Admin if s.user().role != Role::Owner => {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Only the owner can invite admins"));
        }
        _ => {}
    }
    let ttl = req.ttl_s.unwrap_or(INVITE_TTL_S);
    if !(3600..=30 * 86_400).contains(&ttl) {
        return Err(ApiError::validation("Ttl_s must be within 3600..=2592000"));
    }
    let ui = state.config.ui_host.clone().ok_or_else(|| ApiError::not_found("route"))?;
    let email = match req.email.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
        None => None,
        Some(e) => {
            email::mailer(&state).map_err(|_| ApiError::validation("This server sends no email; copy the link"))?;
            let e = crate::config::smtp::parse_address(e).map_err(ApiError::validation)?;
            if state.db.email_in_use(e.clone()).await? {
                return Err(ApiError::new(StatusCode::CONFLICT, "email_taken", "An account already has this address"));
            }
            if !state.ui.mail_user.check_key(s.user().id.clone()) {
                return Err(too_many());
            }
            Some(e)
        }
    };
    let token = tokens::random_token(INVITE_PREFIX);
    let invite = state
        .db
        .create_invite(
            format!("in{}", tokens::random_tunnel_id()),
            tokens::hash_token(&token),
            InviteKind::Invite,
            req.role,
            Some(s.user().id.clone()),
            Some(s.session.id_hash.clone()),
            now() + ttl,
            email.clone(),
        )
        .await?
        .ok_or_else(changed_meanwhile)?;
    let url = format!("https://{ui}/invite#{token}");
    let mailed = match (&email, state.ui.mail.as_ref()) {
        (Some(to), Some(mailer)) => {
            let mail = mailer.texts().invite(&url, req.role.as_str(), Some(&s.user().username), ttl);
            // A full queue drops it: then the admin hands the link over instead.
            mailer.send_later("invite", to.clone(), mail)
        }
        _ => false,
    };
    let target = format!("{} {}{}", invite.id, req.role.as_str(), if mailed { " (mailed)" } else { "" });
    audit(&state, Some(&s.user().id), "invite_created", Some(target), &s.ctx).await;
    // The token goes in the fragment: it never reaches a server log or a Referer.
    Ok(Json(json!({ "url": url, "invite": invite, "mailed": mailed })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewResetLink {
    #[serde(default)]
    ttl_s: Option<i64>,
    /// TOTP or recovery code when the session's last check is stale.
    #[serde(default)]
    code: Option<String>,
    /// Also mail the link to the account's confirmed address (mail on only).
    #[serde(default)]
    send_email: bool,
}

fn reset_forbidden() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "Admins reset members and the owner resets admins; the owner uses `tunnel-server admin link`",
    )
}

fn no_email() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "no_email", "This account has no confirmed email address; copy the link")
}

/// One recovery mail per account per `RECOVERY_MAIL_COOLDOWN_S`; the link itself may still be handed over.
fn mail_cooldown(wait_s: i64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "mail_cooldown",
        format!(
            "A reset mail was sent to this account recently; try again in {wait_s} s, or make the link without mailing it"
        ),
    )
}

/// A single-use link that sets a new password for another account and turns
/// its two-factor sign-in off (for someone locked out); the admin hands it over.
async fn create_reset_link(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<NewResetLink>,
) -> ApiResult<Json<Value>> {
    let ttl = req.ttl_s.unwrap_or(RESET_LINK_TTL_S);
    if !RESET_LINK_TTL_RANGE.contains(&ttl) {
        return Err(ApiError::validation(format!(
            "Ttl_s must be within {}..={}",
            RESET_LINK_TTL_RANGE.start(),
            RESET_LINK_TTL_RANGE.end()
        )));
    }
    let ui = state.config.ui_host.clone().ok_or_else(|| ApiError::not_found("route"))?;
    // A clear refusal before a code is asked for; the transaction below is the authority.
    let target = state.db.credentials(None, Some(id.clone())).await?.ok_or_else(|| ApiError::not_found("user"))?.user;
    if target.role == Role::Owner || target.id == s.user().id || !may_manage(&state, s.user(), &target.id).await? {
        return Err(reset_forbidden());
    }
    let mailer = if req.send_email {
        let mailer =
            email::mailer(&state).map_err(|_| ApiError::validation("This server sends no email; copy the link"))?;
        if target.email.is_none() {
            return Err(no_email());
        }
        // Per admin, and per account it goes to (no mail bombing through resets),
        // then the account's recovery-mail cooldown shared with "Forgot password?".
        if !state.ui.mail_user.check_key(s.user().id.clone())
            || !state.ui.mail_user.check_key(format!("reset-to:{}", target.id))
        {
            return Err(too_many());
        }
        if let Some(wait) = state.db.recovery_mail_wait(target.id.clone()).await? {
            return Err(mail_cooldown(wait));
        }
        Some(mailer.clone())
    } else {
        None
    };
    require_fresh_auth(&state, &s, req.code.as_deref()).await?;
    let token = tokens::random_token(INVITE_PREFIX);
    let made = state
        .db
        .create_reset_link(
            format!("in{}", tokens::random_tunnel_id()),
            tokens::hash_token(&token),
            id,
            Some((s.user().id.clone(), s.session.id_hash.clone())),
            now() + ttl,
            mailer.is_some(),
        )
        .await?;
    let invite = match made {
        Ok(invite) => invite,
        Err(ResetLinkError::NotFound) => return Err(ApiError::not_found("user")),
        Err(ResetLinkError::Forbidden) => return Err(reset_forbidden()),
        Err(ResetLinkError::Disabled) => {
            return Err(ApiError::new(StatusCode::CONFLICT, "disabled", "This account is disabled; enable it first"));
        }
        Err(ResetLinkError::SignedOut) => return Err(changed_meanwhile()),
        Err(ResetLinkError::NoEmail) => return Err(no_email()),
        Err(ResetLinkError::MailCooldown(wait)) => return Err(mail_cooldown(wait)),
    };
    let url = format!("https://{ui}/invite#{token}");
    // A full queue drops the mail: then the admin hands the link over instead.
    let mailed = match (mailer, invite.email.clone()) {
        (Some(mailer), Some(to)) => {
            let mail = mailer.texts().sign_in_reset(&url, &target.username, &s.user().username, ttl);
            mailer.send_later("account_reset", to, mail)
        }
        _ => false,
    };
    let what = invite.user.clone().map(|u| if mailed { format!("{u} (mailed)") } else { u });
    audit(&state, Some(&s.user().id), "reset_link_created", what, &s.ctx).await;
    // The token goes in the fragment: it never reaches a server log or a Referer.
    Ok(Json(json!({ "url": url, "invite": invite, "mailed": mailed })))
}

async fn delete_invite(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    if !state.db.delete_invite(id.clone(), s.user().id.clone(), s.session.id_hash.clone()).await? {
        return Err(ApiError::not_found("invite"));
    }
    audit(&state, Some(&s.user().id), "invite_revoked", Some(id), &s.ctx).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_services(State(state): State<Arc<AppState>>, _a: AdminSigned) -> ApiResult<Json<Value>> {
    let services = services::list(&state.db, None, None).await?;
    Ok(Json(json!({ "services": services })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewService {
    name: String,
    max_tunnels: Option<u32>,
    code: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ServiceAuth {
    code: Option<String>,
    password: Option<String>,
}

fn service_actor(s: &Signed) -> ServiceActor {
    ServiceActor::new(s.user().id.clone(), s.session.id_hash.clone(), s.session.auth_epoch, s.ctx.ip_string())
}

async fn add_service(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    ApiJson(req): ApiJson<NewService>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    require_credential_auth(&state, &s, req.code.as_deref(), req.password.as_deref(), CredentialKind::Service).await?;
    let token = services::new_token();
    services::add(&state.db, &req.name, req.max_tunnels, &token, Some(service_actor(&s))).await?;
    let connection = services::connection_string(&token, &state.config.api_host);
    Ok((StatusCode::CREATED, Json(json!({ "connection_string": connection }))))
}

async fn rotate_service(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: ServiceAuth = api::optional_json(&body)?;
    require_credential_auth(&state, &s, req.code.as_deref(), req.password.as_deref(), CredentialKind::Service).await?;
    let token = services::new_token();
    services::rotate(&state.db, ServiceTarget::Id(id), &token, Some(service_actor(&s))).await?;
    let connection = services::connection_string(&token, &state.config.api_host);
    Ok(Json(json!({ "connection_string": connection })))
}

async fn delete_service(
    State(state): State<Arc<AppState>>,
    AdminSigned(s): AdminSigned,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let req: ServiceAuth = api::optional_json(&body)?;
    require_credential_auth(&state, &s, req.code.as_deref(), req.password.as_deref(), CredentialKind::Service).await?;
    services::delete(&state, ServiceTarget::Id(id), Some(service_actor(&s))).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    #[serde(default)]
    before: Option<i64>,
}

async fn audit_log(
    State(state): State<Arc<AppState>>,
    _a: AdminSigned,
    q: Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "entries": state.db.list_audit(q.before, 100).await? })))
}

async fn status(State(state): State<Arc<AppState>>, _a: AdminSigned) -> ApiResult<Json<Value>> {
    let cfg = &state.config;
    let (tunnels, tombstones, links, sessions) = state.db.counts().await?;
    let limits = &cfg.limits;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "hosts": { "ui": cfg.ui_host, "api": cfg.api_host, "tunnel": cfg.tunnel_host, "preview_zone": cfg.preview_zone },
        "same_site": cfg.ui_same_site_as_previews(),
        "certificate_not_after": state.certs.not_after(),
        "connected_tunnels": state.registry.len(),
        "password_checks_running": password::slots_in_use(),
        "counts": { "tunnels": tunnels, "tombstones": tombstones, "access_links": links, "gate_sessions": sessions },
        "webrtc": cfg.webrtc.enabled,
        "gate_owner_link": cfg.gate_owner_link,
        "limits": {
            "max_tunnels_per_client": limits.max_tunnels_per_client,
            "member_max_tunnels": limits.member_max_tunnels,
            "member_max_clients": limits.member_max_clients,
            "member_max_tunnel_ttl_s": limits.member_max_tunnel_ttl_s,
            "max_tunnel_ttl_s": limits.max_tunnel_ttl_s,
            "allow_public_for_clients": limits.allow_public_for_clients,
            "member_monthly_traffic_gb": limits.member_monthly_traffic_gb,
        },
        "traffic_month": crate::traffic::month_label(state.traffic.month()),
        "abuse_contact": cfg.abuse_contact,
        "mail": email::status(&state),
    })))
}
