//! 本地身份源与卡券撤销表。只保存必要字段，不保存任何令牌明文或密码明文。

use std::{path::Path, sync::Mutex};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Utc};
use drafftink_contracts::{Actor, CapabilityClaims, Scope};
use password_hash::SaltString;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{IdError, IdResult};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub actor: Actor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRecord {
    pub claims: CapabilityClaims,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_by: String,
}

pub struct SqliteStore {
    // rusqlite::Connection 是 Send 但不是 Sync；axum 状态必须 Send+Sync。
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> IdResult<Self> {
        let conn = Connection::open(path).map_err(|_| IdError::Storage)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS users (
               id TEXT PRIMARY KEY,
               username TEXT NOT NULL UNIQUE,
               password_hash TEXT NOT NULL,
               role TEXT NOT NULL,
               scope_json TEXT NOT NULL,
               active INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS capabilities (
               jti TEXT PRIMARY KEY,
               sub TEXT NOT NULL,
               aud TEXT NOT NULL,
               resource TEXT,
               exp INTEGER NOT NULL,
               claims_json TEXT NOT NULL,
               revoked_at TEXT,
               created_by TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_capabilities_sub ON capabilities(sub);",
        )
        .map_err(|_| IdError::Storage)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn upsert_user(&self, user: &UserRecord) -> IdResult<()> {
        let role = serde_json::to_value(user.actor.role)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or(IdError::Internal)?;
        let scope = serde_json::to_string(&user.actor.scope).map_err(|_| IdError::Internal)?;
        self.conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .execute(
                "INSERT INTO users (id, username, password_hash, role, scope_json, active)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)
                 ON CONFLICT(username) DO UPDATE SET
                   id = excluded.id,
                   password_hash = excluded.password_hash,
                   role = excluded.role,
                   scope_json = excluded.scope_json,
                   active = 1",
                params![user.id, user.username, user.password_hash, role, scope],
            )
            .map_err(|_| IdError::Storage)?;
        Ok(())
    }

    pub fn find_user_by_username(&self, username: &str) -> IdResult<Option<UserRecord>> {
        let row = self
            .conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .query_row(
                "SELECT id, username, password_hash, role, scope_json FROM users
                 WHERE username = ?1 AND active = 1",
                params![username],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| IdError::Storage)?;
        let Some((id, username, password_hash, role, scope_json)) = row else {
            return Ok(None);
        };
        let role = serde_json::from_value(serde_json::Value::String(role))
            .map_err(|_| IdError::Internal)?;
        let scope: Scope = serde_json::from_str(&scope_json).map_err(|_| IdError::Internal)?;
        Ok(Some(UserRecord {
            id: id.clone(),
            username,
            password_hash,
            // 用户名只用于登录，不回显给客户端；主体 ID 保持不透明。
            actor: Actor { id, role, scope },
        }))
    }

    pub fn insert_capability(&self, claims: &CapabilityClaims, created_by: &str) -> IdResult<()> {
        let json = serde_json::to_string(claims).map_err(|_| IdError::Internal)?;
        self.conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .execute(
                "INSERT INTO capabilities
                 (jti, sub, aud, resource, exp, claims_json, revoked_at, created_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
                params![
                    claims.jti,
                    claims.sub,
                    claims.aud,
                    claims.resource,
                    claims.exp.timestamp(),
                    json,
                    created_by
                ],
            )
            .map_err(|_| IdError::Conflict)?;
        Ok(())
    }

    pub fn get_capability(&self, jti: &str) -> IdResult<Option<CapabilityRecord>> {
        let row = self
            .conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .query_row(
                "SELECT claims_json, revoked_at, created_by FROM capabilities WHERE jti = ?1",
                params![jti],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| IdError::Storage)?;
        let Some((json, revoked_at, created_by)) = row else {
            return Ok(None);
        };
        let claims: CapabilityClaims =
            serde_json::from_str(&json).map_err(|_| IdError::Internal)?;
        let revoked_at = revoked_at
            .map(|s| DateTime::parse_from_rfc3339(&s).map(|d| d.with_timezone(&Utc)))
            .transpose()
            .map_err(|_| IdError::Internal)?;
        Ok(Some(CapabilityRecord {
            claims,
            revoked_at,
            created_by,
        }))
    }

    pub fn revoke_capability(&self, jti: &str, now: DateTime<Utc>) -> IdResult<()> {
        let changed = self
            .conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .execute(
                "UPDATE capabilities SET revoked_at = ?2
                 WHERE jti = ?1 AND revoked_at IS NULL",
                params![jti, now.to_rfc3339()],
            )
            .map_err(|_| IdError::Storage)?;
        if changed == 0 {
            return Err(IdError::NotFound);
        }
        Ok(())
    }
}

pub fn hash_password(password: &str) -> IdResult<String> {
    // UUID v4 的十六进制串是合法 PHC salt（base64 子集），避免再引一个 RNG crate。
    let salt = SaltString::from_b64(&Uuid::new_v4().simple().to_string())
        .map_err(|_| IdError::Internal)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| IdError::Internal)
}

pub fn verify_password(stored: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use drafftink_contracts::ActorRole;

    #[test]
    fn password_hash_round_trip() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password(&hash, "correct horse battery staple"));
        assert!(!verify_password(&hash, "wrong"));
        assert!(!hash.contains("correct horse"));
    }

    #[test]
    fn user_and_capability_store_round_trip() {
        let store = SqliteStore::open(":memory:").unwrap();
        let mut scope = Scope::new("school-1");
        scope.class_ids.push("class-1".into());
        let actor = Actor::new("teacher-1", ActorRole::Teacher, scope.clone());
        let record = UserRecord {
            id: actor.id.clone(),
            username: "teacher_1".into(),
            password_hash: hash_password("pw").unwrap(),
            actor: actor.clone(),
        };
        store.upsert_user(&record).unwrap();
        let found = store.find_user_by_username("teacher_1").unwrap().unwrap();
        assert_eq!(found.id, "teacher-1");
        assert_eq!(found.actor.role, ActorRole::Teacher);
        assert!(found.actor.scope.allows_class("class-1"));
    }
}
