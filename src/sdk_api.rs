use crate::{
    State,
    config::{Integration, countries, find_integration, random_id, valid_country},
    store::Session,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as AppState, rejection::JsonRejection},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const IDENTITY_TTL: u64 = 30 * 86400;
type Result<T> = std::result::Result<T, Error>;
pub struct Error(StatusCode, &'static str, &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"code": self.1, "error": self.2}))).into_response()
    }
}
fn storage(_: impl std::fmt::Display) -> Error {
    Error(
        StatusCode::SERVICE_UNAVAILABLE,
        "STORAGE_UNAVAILABLE",
        "Session storage unavailable",
    )
}
fn unauthorized() -> Error {
    Error(
        StatusCode::UNAUTHORIZED,
        "AUTH_REQUIRED",
        "Start a browsing session",
    )
}
fn bad_input(_: JsonRejection) -> Error {
    Error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_INPUT",
        "Invalid request body",
    )
}
/// Resolve the requesting integration and the concrete origin it matched.
fn integration<'a>(h: &HeaderMap, s: &'a State) -> Result<(&'a Integration, String)> {
    let origin = h.get("origin").and_then(|h| h.to_str().ok());
    // Browsers omit Origin on same-origin GETs. Require their Fetch Metadata signal
    // and a configured Host; cross-origin and mutating requests use Origin.
    let same_origin = origin.is_none()
        && h.get("sec-fetch-site").and_then(|h| h.to_str().ok()) == Some("same-origin");
    let found = match (origin, h.get("host").and_then(|h| h.to_str().ok())) {
        (Some(origin), _) => {
            find_integration(&s.cfg.integrations, origin).map(|i| (i, origin.to_owned()))
        }
        (None, Some(host)) if same_origin => ["https", "http"].iter().find_map(|scheme| {
            let origin = format!("{scheme}://{host}");
            find_integration(&s.cfg.integrations, &origin).map(|i| (i, origin))
        }),
        _ => None,
    };
    found.ok_or(Error(
        StatusCode::FORBIDDEN,
        "ORIGIN_DENIED",
        "This website is not allowed",
    ))
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
#[derive(Serialize, Deserialize)]
struct Identity {
    site: String,
    visitor: String,
}
fn bearer(h: &HeaderMap) -> Result<Option<&str>> {
    let Some(h) = h.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let token = h
        .to_str()
        .ok()
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unauthorized());
    }
    Ok(Some(token))
}
async fn identity(h: &HeaderMap, s: &State, site: &str) -> Result<Option<(String, Identity)>> {
    let Some(token) = bearer(h)? else {
        return Ok(None);
    };
    let key = format!("identity:{}", digest(token));
    let value: Option<String> = s.store.db.clone().get(&key).await.map_err(storage)?;
    let identity: Identity =
        serde_json::from_str(&value.ok_or_else(unauthorized)?).map_err(storage)?;
    if identity.site != site {
        return Err(unauthorized());
    }
    Ok(Some((key, identity)))
}
async fn session(h: &HeaderMap, s: &State) -> Result<Session> {
    let site = &integration(h, s)?.0.site;
    let (key, id) = identity(h, s, site).await?.ok_or_else(unauthorized)?;
    let current = s
        .store
        .current(&format!("{}:{}", id.site, id.visitor), &s.cfg)
        .await
        .map_err(storage)?
        .ok_or(Error(
            StatusCode::NOT_FOUND,
            "NO_SESSION",
            "No browsing session",
        ))?;
    if !s
        .store
        .bind_identity(&current, &key)
        .await
        .map_err(storage)?
    {
        return Err(unauthorized());
    }
    Ok(current)
}
fn active(s: &Session) -> Result<()> {
    if !s.active() {
        return Err(Error(
            StatusCode::GONE,
            "SESSION_ENDED",
            "Browsing session ended",
        ));
    }
    Ok(())
}
fn public(s: &Session) -> Value {
    let mut v = s.public();
    v.as_object_mut().unwrap().remove("developmentIdentity");
    v
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Start {
    country: String,
    #[serde(default)]
    proxy: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    country: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    revision: u64,
    url: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyCheck {
    proxy: String,
}
fn invalid_proxy() -> Error {
    Error(
        StatusCode::BAD_REQUEST,
        "INVALID_PROXY",
        "Enter a valid proxy address (socks5://, http:// or https://), for example socks5://user:password@host:port.",
    )
}
fn country(value: &str) -> Result<()> {
    if !valid_country(value) {
        return Err(Error(
            StatusCode::BAD_REQUEST,
            "INVALID_COUNTRY",
            "Select an available country",
        ));
    }
    Ok(())
}

pub fn router(s: &State) -> Router<State> {
    let integrations = s.cfg.integrations.clone();
    let origins = tower_http::cors::AllowOrigin::predicate(move |origin: &HeaderValue, _| {
        origin
            .to_str()
            .is_ok_and(|origin| find_integration(&integrations, origin).is_some())
    });
    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE]);
    Router::new()
        .route("/api/v1/config", get(config))
        .route("/api/v1/sessions", post(start))
        .route("/api/v1/session", get(current).delete(stop))
        .route("/api/v1/session/tickets", post(ticket))
        .route("/api/v1/session/reconnect", post(reconnect))
        .route("/api/v1/session/recover", post(recover))
        .route("/api/v1/session/country", post(change))
        .route("/api/v1/proxy/check", post(proxy_check))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(cors)
}
async fn proxy_check(
    AppState(s): AppState<State>,
    h: HeaderMap,
    input: std::result::Result<Json<ProxyCheck>, JsonRejection>,
) -> Result<Json<Value>> {
    integration(&h, &s)?;
    let Json(input) = input.map_err(bad_input)?;
    let value = input.proxy.trim();
    if value.is_empty() {
        return Err(invalid_proxy());
    }
    let parsed = crate::proxy::parse(value).map_err(|_| invalid_proxy())?;
    let report = crate::relay::proxy_check::check(&s, &parsed).await;
    Ok(Json(report.into_json()))
}
async fn config(AppState(s): AppState<State>, h: HeaderMap) -> Result<Json<Value>> {
    let (site, _) = integration(&h, &s)?;
    Ok(Json(config_body(site, &s.cfg.runtime_origin)))
}

/// The `/api/v1/config` answer for one integration.
fn config_body(site: &Integration, runtime_origin: &str) -> Value {
    json!({"site":site.site, "countries":countries().iter().map(|(code,name)|json!({"code":code,"name":name})).collect::<Vec<_>>(),
        "runtimeOrigin":runtime_origin,"protocolVersion":1})
}
async fn start(
    AppState(s): AppState<State>,
    h: HeaderMap,
    input: std::result::Result<Json<Start>, JsonRejection>,
) -> Result<Json<Value>> {
    let (site, _) = integration(&h, &s)?;
    let Json(input) = input.map_err(bad_input)?;
    country(&input.country)?;
    let proxy = match input
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(value) => {
            let parsed = crate::proxy::parse(value).map_err(|_| invalid_proxy())?;
            let resolved = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                crate::proxy::resolve(&s.resolver, &parsed),
            )
            .await
            .ok()
            .and_then(|result| result.ok())
            .is_some();
            if !resolved {
                return Err(invalid_proxy());
            }
            Some(parsed)
        }
        None => None,
    };
    let existing = identity(&h, &s, &site.site).await?;
    let (key, id, credential) = match existing {
        Some((key, id)) => (key, id, None),
        None => {
            let token = format!("{}{}", random_id(), random_id());
            (
                format!("identity:{}", digest(&token)),
                Identity {
                    site: site.site.clone(),
                    visitor: random_id(),
                },
                Some(token),
            )
        }
    };
    let (current, proxy_changed) = s
        .store
        .start(
            &format!("{}:{}", id.site, id.visitor),
            &input.country,
            &s.cfg,
            proxy.as_ref(),
        )
        .await
        .map_err(storage)?;
    // Session creation may establish identity; subsequent authorized activity extends it.
    let _: () = s
        .store
        .db
        .clone()
        .set_ex(
            &key,
            serde_json::to_string(&id).map_err(storage)?,
            IDENTITY_TTL,
        )
        .await
        .map_err(storage)?;
    if !s
        .store
        .bind_identity(&current, &key)
        .await
        .map_err(storage)?
    {
        return Err(unauthorized());
    }
    Ok(Json(json!({
        "session": public(&current),
        "credential": credential,
        "proxyChanged": proxy_changed
    })))
}
async fn current(AppState(s): AppState<State>, h: HeaderMap) -> Result<Json<Value>> {
    Ok(Json(public(&session(&h, &s).await?)))
}
async fn ticket(AppState(s): AppState<State>, h: HeaderMap) -> Result<Json<Value>> {
    let current = session(&h, &s).await?;
    active(&current)?;
    Ok(Json(
        json!({"ticket":s.store.ticket(&current).await.map_err(storage)?,"revision":current.revision,"expiresIn":30,"runtimeOrigin":s.cfg.runtime_origin}),
    ))
}
async fn reconnect(AppState(s): AppState<State>, h: HeaderMap) -> Result<Json<Value>> {
    let current = session(&h, &s).await?;
    active(&current)?;
    s.store.reconnect(&current).await.map_err(storage)?;
    Ok(Json(json!({"status":"reconnecting"})))
}
async fn recover(
    AppState(s): AppState<State>,
    h: HeaderMap,
    input: std::result::Result<Json<Recovery>, JsonRejection>,
) -> Result<Json<Value>> {
    let current = session(&h, &s).await?;
    active(&current)?;
    let Json(input) = input.map_err(bad_input)?;
    let url = url::Url::parse(&input.url).ok().filter(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && matches!(u.port_or_known_default(), Some(80 | 443))
    });
    let Some(url) = url else {
        return Err(Error(
            StatusCode::BAD_REQUEST,
            "INVALID_INPUT",
            "Invalid recovery request",
        ));
    };
    if !matches!(input.reason.as_str(), "websocket" | "upstream") {
        return Err(Error(
            StatusCode::BAD_REQUEST,
            "INVALID_INPUT",
            "Invalid recovery request",
        ));
    }
    if !s
        .store
        .recover(
            &current,
            input.revision,
            url.host_str().unwrap(),
            input.reason == "upstream",
        )
        .await
        .map_err(storage)?
    {
        return Err(Error(
            StatusCode::CONFLICT,
            "RECOVERY_UNAVAILABLE",
            "The connection could not be restored. Please try again.",
        ));
    }
    Ok(Json(json!({"status":"reconnecting","retryAfterMs":6500})))
}
async fn change(
    AppState(s): AppState<State>,
    h: HeaderMap,
    input: std::result::Result<Json<Selection>, JsonRejection>,
) -> Result<Json<Value>> {
    let current = session(&h, &s).await?;
    active(&current)?;
    let Json(input) = input.map_err(bad_input)?;
    country(&input.country)?;
    s.store
        .change(&current, Some(&input.country))
        .await
        .map_err(storage)?;
    Ok(Json(public(&session(&h, &s).await?)))
}
async fn stop(AppState(s): AppState<State>, h: HeaderMap) -> Result<Json<Value>> {
    let current = session(&h, &s).await?;
    s.store.change(&current, None).await.map_err(storage)?;
    Ok(Json(json!({"status":"stopped"})))
}

#[cfg(test)]
#[path = "sdk_api_tests.rs"]
mod tests;
