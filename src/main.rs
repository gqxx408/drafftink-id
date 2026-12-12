//! drafftink-id 服务入口。只组装配置、存储、签发器与路由。

use std::{env, sync::Arc};

use drafftink_contracts::{Actor, ActorRole, Scope};
use drafftink_id::{
    api::AppState,
    config::Config,
    router,
    store::{hash_password, SqliteStore, UserRecord},
    token::TokenService,
    IdError, KeyRing,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env()?;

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
    let state = AppState {
        store,
        tokens,
        config: Arc::new(config.clone()),
    };

    let listener = tokio::net::TcpListener::bind(&config.bind).await?;
    tracing::info!(addr = %config.bind, "drafftink-id listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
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
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
