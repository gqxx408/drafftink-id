//! 运行配置。RS256 私钥由 KeyRing 管理，配置中不再出现任何密钥材料。

use std::{env, path::PathBuf};

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub db_path: PathBuf,
    pub key_dir: PathBuf,
    pub issuer: String,
    pub access_ttl_secs: i64,
    pub capability_ttl_secs: i64,
    pub allowed_audiences: Vec<String>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let audiences = env::var("ID_ALLOWED_AUDIENCES")
            .unwrap_or_else(|_| {
                "id,im,drive,homework,mistakes,whiteboard,admin,sharing,quickmark".into()
            })
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        if audiences.is_empty() {
            return Err("ID_ALLOWED_AUDIENCES 不能为空".into());
        }
        Ok(Self {
            bind: env::var("ID_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into()),
            db_path: env::var("ID_DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("drafftink-id.sqlite3")),
            key_dir: env::var("ID_KEY_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("drafftink-id-keys")),
            issuer: env::var("ID_ISSUER").unwrap_or_else(|_| "drafftink-id".into()),
            access_ttl_secs: env_num("ID_ACCESS_TTL_SECS", 900)?,
            capability_ttl_secs: env_num("ID_CAPABILITY_TTL_SECS", 3600)?,
            allowed_audiences: audiences,
        })
    }

    pub fn allows_audience(&self, aud: &str) -> bool {
        self.allowed_audiences.iter().any(|a| a == aud)
    }
}

fn env_num(key: &str, default: i64) -> Result<i64, String> {
    match env::var(key) {
        Ok(raw) => raw.parse::<i64>().map_err(|_| format!("{key} 必须是整数")),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_has_no_secret_field() {
        let cfg = Config {
            bind: "127.0.0.1:0".into(),
            db_path: PathBuf::from(":memory:"),
            key_dir: PathBuf::from("keys"),
            issuer: "drafftink-id".into(),
            access_ttl_secs: 900,
            capability_ttl_secs: 3600,
            allowed_audiences: vec!["drive".into()],
        };
        assert!(cfg.allows_audience("drive"));
        assert!(!cfg.allows_audience("im"));
    }
}
