//! # drafftink-id
//!
//! drafftink 产品线的统一身份服务（MVP）。
//!
//! 范围：
//! - 本地 SQLite 身份源（用户名 + Argon2 密码哈希）；
//! - 签发短生命周期 access token（`sub` / `aud` / `scope`）；
//! - 签发与撤销能力卡券（复用 `drafftink-contracts` 的 `CapabilityClaims`）；
//! - 提供 userinfo 与发现端点。
//!
//! 不在本期范围：LDAP / OIDC / 企业微信上游、MFA、设备绑定、JWKS。
//! 生产化前必须把对称密钥换成非对称签名并接入审计与上游目录。

pub mod api;
pub mod config;
pub mod error;
pub mod keys;
pub mod store;
pub mod token;

pub use api::router;
pub use config::Config;
pub use error::{IdError, IdResult};
pub use keys::KeyRing;
pub use store::{CapabilityRecord, SqliteStore, UserRecord};
pub use token::{IssuedToken, TokenService};

use std::{env, sync::Arc};

use axum::Router;
use drafftink_contracts::{Actor, ActorRole, Scope};
use store::hash_password;

/// 网关聚合用：不注册 `/health`，由网关统一提供健康端点。
pub fn build_router_for_gateway(config: &Config) -> Result<Router, IdError> {
    build_router_inner(config, false)
}

/// 按配置组装身份模块 Router（含可选 seed 用户），供独立二进制与网关共用。
/// 密钥环只从 `config.key_dir` 读取，绝不自行生成——其余三产品依赖同一把密钥验签。
pub fn build_router(config: &Config) -> Result<Router, IdError> {
    build_router_inner(config, true)
}

fn build_router_inner(config: &Config, include_health: bool) -> Result<Router, IdError> {
    let store = Arc::new(SqliteStore::open(&config.db_path)?);
    seed_user(&store)?;
    let keys = Arc::new(KeyRing::open(&config.key_dir)?);
    tracing::info!(kid = keys.kid(), "RS256 密钥环就绪");
    let tokens = Arc::new(TokenService::new(
        keys,
        config.issuer.clone(),
        config.access_ttl_secs,
        config.capability_ttl_secs,
        config.allowed_audiences.clone(),
    ));
    let state = api::AppState {
        store,
        tokens,
        config: Arc::new(config.clone()),
    };
    Ok(if include_health {
        router(state)
    } else {
        api::router_no_health(state)
    })
}

fn seed_user(store: &SqliteStore) -> Result<(), IdError> {
    let (Ok(username), Ok(password)) = (env::var("ID_SEED_USERNAME"), env::var("ID_SEED_PASSWORD"))
    else {
        return Ok(());
    };
    if username.trim().is_empty() || password.is_empty() {
        return Err(IdError::InvalidArgument);
    }
    let id = env::var("ID_SEED_ACTOR_ID").unwrap_or_else(|_| "seed-1".into());
    let school_id = env::var("ID_SEED_SCHOOL_ID").unwrap_or_else(|_| "school-1".into());
    let role = match env::var("ID_SEED_ROLE")
        .unwrap_or_else(|_| "teacher".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "student" => ActorRole::Student,
        "teacher" => ActorRole::Teacher,
        "class_teacher" | "classteacher" => ActorRole::ClassTeacher,
        "parent" => ActorRole::Parent,
        "dean" => ActorRole::Dean,
        "school_admin" | "schooladmin" => ActorRole::SchoolAdmin,
        "asset_admin" | "assetadmin" => ActorRole::AssetAdmin,
        _ => return Err(IdError::InvalidArgument),
    };
    let mut scope = Scope::new(school_id);
    scope.class_ids = csv("ID_SEED_CLASS_IDS");
    scope.subject_ids = csv("ID_SEED_SUBJECT_IDS");
    scope.student_id = env::var("ID_SEED_STUDENT_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let actor = Actor::new(id.clone(), role, scope);
    store.upsert_user(&UserRecord {
        id,
        username,
        password_hash: hash_password(&password)?,
        actor,
    })?;
    tracing::info!("seed user provisioned");
    Ok(())
}

fn csv(key: &str) -> Vec<String> {
    env::var(key)
        .ok()
        .map(|v| {
            v.split(',')
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
