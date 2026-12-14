//! axum HTTP API。只做参数校验、调用内核与错误映射，不写业务逻辑。

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{header::AUTHORIZATION, HeaderMap},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use drafftink_contracts::{ActorRole, Capability, CapabilityClaims};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    config::Config,
    error::{HealthDto, IdError, IdResult},
    store::{verify_password, SqliteStore},
    token::TokenService,
};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<SqliteStore>,
    pub tokens: Arc<TokenService>,
    pub config: Arc<Config>,
}

pub fn router(state: AppState) -> Router {
    router_inner(state, true)
}

/// 网关聚合用：不注册 `/health`（由网关统一提供），其余路由与独立部署一致。
pub fn router_no_health(state: AppState) -> Router {
    router_inner(state, false)
}

fn router_inner(state: AppState, include_health: bool) -> Router {
    let mut r = Router::new()
        .route("/.well-known/drafftink-id.json", get(discovery))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/api/id/keys/rotate", post(rotate_key))
        .route("/api/id/token", post(issue_token))
        .route("/api/id/userinfo", get(userinfo))
        .route("/api/id/capabilities", post(issue_capability))
        .route("/api/id/capabilities/{jti}", get(get_capability))
        .route("/api/id/capabilities/{jti}/revoke", post(revoke_capability));
    if include_health {
        r = r.route("/health", get(health));
    }
    r.with_state(state)
}

async fn health() -> Json<HealthDto> {
    Json(HealthDto {
        status: "ok",
        service: "drafftink-id",
    })
}

async fn discovery(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "issuer": state.config.issuer,
        "algorithm": "RS256",
        "jwksUri": "/.well-known/jwks.json",
        "tokenEndpoint": "/api/id/token",
        "userinfoEndpoint": "/api/id/userinfo",
        "capabilitiesEndpoint": "/api/id/capabilities",
        "audiences": state.config.allowed_audiences,
    }))
}

async fn jwks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.tokens.keys().jwks())
}

/// 密钥轮换：仅校级管理员可调用。旧公钥保留在 JWKS 中供在途 token 验签。
async fn rotate_key(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> IdResult<Json<serde_json::Value>> {
    let actor = state
        .tokens
        .verify_access_any_audience(&bearer(&headers)?)?;
    if actor.role != ActorRole::SchoolAdmin {
        return Err(IdError::Forbidden);
    }
    let kid = state.tokens.keys().rotate()?;
    Ok(Json(json!({ "kid": kid })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRequest {
    pub username: String,
    pub password: String,
    pub audience: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
}

async fn issue_token(
    State(state): State<AppState>,
    Json(input): Json<TokenRequest>,
) -> IdResult<Json<TokenResponse>> {
    if !state.config.allows_audience(&input.audience) {
        return Err(IdError::InvalidArgument);
    }
    let user = state
        .store
        .find_user_by_username(&input.username)?
        .ok_or(IdError::Unauthorized)?;
    if !verify_password(&user.password_hash, &input.password) {
        return Err(IdError::Unauthorized);
    }
    let issued = state.tokens.issue_access(&user.actor, &input.audience)?;
    Ok(Json(TokenResponse {
        access_token: issued.token,
        token_type: "Bearer",
        expires_in: issued.expires_in,
    }))
}

fn bearer(headers: &HeaderMap) -> IdResult<String> {
    let raw = headers
        .get(AUTHORIZATION)
        .ok_or(IdError::Unauthorized)?
        .to_str()
        .map_err(|_| IdError::Unauthorized)?;
    let token = raw
        .strip_prefix("Bearer ")
        .ok_or(IdError::Unauthorized)?
        .trim();
    if token.is_empty() {
        return Err(IdError::Unauthorized);
    }
    Ok(token.to_owned())
}

async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> IdResult<Json<drafftink_contracts::Actor>> {
    let actor = state
        .tokens
        .verify_access_any_audience(&bearer(&headers)?)?;
    Ok(Json(actor))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityRequest {
    pub audience: String,
    pub permission: Capability,
    pub resource: Option<String>,
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityResponse {
    pub capability_token: String,
    pub claims: CapabilityClaims,
    pub expires_in: i64,
}

async fn issue_capability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CapabilityRequest>,
) -> IdResult<Json<CapabilityResponse>> {
    if !state.config.allows_audience(&input.audience) {
        return Err(IdError::InvalidArgument);
    }
    let actor = state
        .tokens
        .verify_access_any_audience(&bearer(&headers)?)?;
    let (issued, claims) = state.tokens.issue_capability(
        &actor,
        &input.audience,
        input.permission,
        input.resource.as_deref(),
        input.ttl_seconds,
    )?;
    state.store.insert_capability(&claims, &actor.id)?;
    Ok(Json(CapabilityResponse {
        capability_token: issued.token,
        claims,
        expires_in: issued.expires_in,
    }))
}

async fn get_capability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> IdResult<Json<serde_json::Value>> {
    let _actor = state
        .tokens
        .verify_access_any_audience(&bearer(&headers)?)?;
    let record = state.store.get_capability(&jti)?.ok_or(IdError::NotFound)?;
    Ok(Json(json!({
        "claims": record.claims,
        "revokedAt": record.revoked_at,
    })))
}

async fn revoke_capability(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> IdResult<Json<serde_json::Value>> {
    let actor = state
        .tokens
        .verify_access_any_audience(&bearer(&headers)?)?;
    let record = state.store.get_capability(&jti)?.ok_or(IdError::NotFound)?;
    if actor.id != record.created_by && actor.role != ActorRole::SchoolAdmin {
        return Err(IdError::Forbidden);
    }
    if record.revoked_at.is_none() {
        state.store.revoke_capability(&jti, Utc::now())?;
    }
    Ok(Json(json!({ "revoked": true, "jti": jti })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{hash_password, UserRecord};
    use axum::{
        body::{to_bytes, Body},
        http::{header::CONTENT_TYPE, Method, Request, StatusCode},
    };
    use drafftink_contracts::{Actor, Scope};
    use tower::util::ServiceExt;

    fn test_state() -> AppState {
        let store = Arc::new(SqliteStore::open(":memory:").unwrap());
        let actor = Actor::new("teacher-1", ActorRole::Teacher, Scope::new("school-1"));
        store
            .upsert_user(&UserRecord {
                id: actor.id.clone(),
                username: "teacher_1".into(),
                password_hash: hash_password("pw").unwrap(),
                actor,
            })
            .unwrap();
        let config = Arc::new(Config {
            bind: "127.0.0.1:0".into(),
            db_path: ":memory:".into(),
            key_dir: ":memory:".into(),
            issuer: "drafftink-id".into(),
            access_ttl_secs: 900,
            capability_ttl_secs: 3600,
            allowed_audiences: vec!["drive".into(), "admin".into()],
        });
        let key_dir = std::env::temp_dir().join(format!("id-test-{}", uuid::Uuid::new_v4()));
        let keys = Arc::new(crate::keys::KeyRing::open(&key_dir).unwrap());
        std::fs::remove_dir_all(key_dir).ok();
        let tokens = Arc::new(TokenService::new(
            keys,
            config.issuer.clone(),
            config.access_ttl_secs,
            config.capability_ttl_secs,
            config.allowed_audiences.clone(),
        ));
        AppState {
            store,
            tokens,
            config,
        }
    }

    async fn body_json(body: Body) -> serde_json::Value {
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn token_userinfo_capability_and_revoke_flow() {
        let app = router(test_state());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/id/token")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username":"teacher_1","password":"pw","audience":"drive"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let token = body_json(res.into_body()).await["accessToken"]
            .as_str()
            .unwrap()
            .to_owned();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/id/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let info = body_json(res.into_body()).await;
        assert_eq!(info["id"], "teacher-1");
        assert_eq!(info["scope"]["schoolId"], "school-1");

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/id/capabilities")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"audience":"drive","permission":"viewer","resource":"file-1"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cap = body_json(res.into_body()).await;
        let jti = cap["claims"]["jti"].as_str().unwrap().to_owned();
        assert_eq!(cap["claims"]["resource"], "file-1");

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/id/capabilities/{jti}/revoke"))
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/id/capabilities/{jti}"))
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(body_json(res.into_body()).await["revokedAt"].is_string());
    }

    #[tokio::test]
    async fn jwks_is_public_and_contains_no_private_key() {
        let app = router(test_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res.into_body()).await.to_string();
        assert!(body.contains("\"kty\":\"RSA\""));
        assert!(body.contains("\"alg\":\"RS256\""));
        assert!(!body.contains("private"));
    }

    #[tokio::test]
    async fn wrong_password_and_unknown_audience_are_rejected() {
        let app = router(test_state());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/id/token")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username":"teacher_1","password":"wrong","audience":"drive"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(res.into_body()).await["code"],
            "E_ID_UNAUTHORIZED"
        );

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/id/token")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username":"teacher_1","password":"pw","audience":"evil"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
