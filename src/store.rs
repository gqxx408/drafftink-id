//! 本地身份源与卡券撤销表。只保存必要字段，不保存任何令牌明文或密码明文。

use std::{path::Path, sync::Mutex};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Utc};
use drafftink_contracts::{Actor, AuditEvent, CapabilityClaims, Scope};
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

/// 审计查询条件（均可选，limit 在查询时钳制到 1..=500）。
#[derive(Clone, Debug, Default)]
pub struct AuditFilter {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub target: Option<String>,
    pub limit: usize,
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
             CREATE INDEX IF NOT EXISTS idx_capabilities_sub ON capabilities(sub);
             CREATE TABLE IF NOT EXISTS audit_log (
               id TEXT PRIMARY KEY,
               created_at TEXT NOT NULL,
               actor TEXT NOT NULL,
               action TEXT NOT NULL,
               target TEXT NOT NULL DEFAULT '',
               result TEXT NOT NULL,
               detail TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
             CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor, created_at);
             CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target, created_at);
             -- 只追加不可改：数据库层拒绝 UPDATE / DELETE，应用侧无法绕过。
             CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
             BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
             CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
             BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
        )
        .map_err(|_| IdError::Storage)?;
        // 存量库幂等补列：CREATE TABLE IF NOT EXISTS 不会改已有表结构。
        match conn.execute(
            "ALTER TABLE audit_log ADD COLUMN target TEXT NOT NULL DEFAULT ''",
            [],
        ) {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(_, Some(msg)))
                if msg.contains("duplicate column") => {}
            Err(_) => return Err(IdError::Storage),
        }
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

    /// 写一条审计留痕。只记录主体、动作、对象、时间与必要细节，不含任何令牌或口令。
    pub fn record_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: Option<&str>,
    ) -> IdResult<()> {
        self.insert_audit(actor, action, target, result, detail, None)
    }

    /// 追加一条跨产品契约审计事件（校验通过后落库，时间戳由事件自带）。
    pub fn record_audit_event(&self, event: &AuditEvent) -> IdResult<()> {
        if !event.is_well_formed() {
            return Err(IdError::InvalidArgument);
        }
        self.insert_audit(
            &event.actor,
            &event.action,
            &event.target,
            &event.result,
            event.detail.as_deref(),
            Some(&event.occurred_at),
        )
    }

    fn insert_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: Option<&str>,
        occurred_at: Option<&str>,
    ) -> IdResult<()> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .execute(
                "INSERT INTO audit_log (id, created_at, actor, action, target, result, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Uuid::new_v4().simple().to_string(),
                    occurred_at.unwrap_or(&now),
                    actor,
                    action,
                    target,
                    result,
                    detail
                ],
            )
            .map_err(|_| IdError::Storage)?;
        Ok(())
    }

    /// 按操作者/动作/对象筛选审计记录，按时间倒序返回（最新在前）。
    pub fn list_audit(&self, filter: AuditFilter) -> IdResult<Vec<AuditEvent>> {
        let mut sql = String::from(
            "SELECT actor, action, target, created_at, result, detail FROM audit_log WHERE 1=1",
        );
        let mut bound: Vec<String> = Vec::new();
        if let Some(actor) = filter.actor.as_deref().filter(|s| !s.is_empty()) {
            sql.push_str(" AND actor = ?");
            bound.push(actor.to_string());
        }
        if let Some(action) = filter.action.as_deref().filter(|s| !s.is_empty()) {
            sql.push_str(" AND action = ?");
            bound.push(action.to_string());
        }
        if let Some(target) = filter.target.as_deref().filter(|s| !s.is_empty()) {
            sql.push_str(" AND target = ?");
            bound.push(target.to_string());
        }
        sql.push_str(" ORDER BY created_at DESC, rowid DESC LIMIT ?");
        bound.push(filter.limit.clamp(1, 500).to_string());
        let params: Vec<&dyn rusqlite::ToSql> =
            bound.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let conn = self.conn.lock().map_err(|_| IdError::Storage)?;
        let mut stmt = conn.prepare(&sql).map_err(|_| IdError::Storage)?;
        let rows = stmt
            .query_map(params.as_slice(), |r| {
                Ok(AuditEvent {
                    actor: r.get(0)?,
                    action: r.get(1)?,
                    target: r.get(2)?,
                    occurred_at: r.get(3)?,
                    result: r.get(4)?,
                    detail: r.get(5)?,
                })
            })
            .map_err(|_| IdError::Storage)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|_| IdError::Storage)?);
        }
        Ok(out)
    }

    /// 按动作与结果统计留痕条数（供测试与管理端粗查）。
    pub fn count_audit(&self, action: &str, result: &str) -> IdResult<i64> {
        let count = self
            .conn
            .lock()
            .map_err(|_| IdError::Storage)?
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND result = ?2",
                params![action, result],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|_| IdError::Storage)?;
        Ok(count.unwrap_or(0))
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

    #[test]
    fn audit_log_is_append_only_and_filterable() {
        let store = SqliteStore::open(":memory:").unwrap();
        let event = AuditEvent {
            actor: "teacher-1".into(),
            action: drafftink_contracts::audit_action::ANALYTICS_VIEW_CLASS.into(),
            target: "class:12".into(),
            occurred_at: Utc::now().to_rfc3339(),
            result: drafftink_contracts::RESULT_OK.into(),
            detail: Some("semester=2026-2027-1".into()),
        };
        store.record_audit_event(&event).unwrap();
        store
            .record_audit("teacher-1", "login", "session", "ok", None)
            .unwrap();

        let rows = store
            .list_audit(AuditFilter {
                actor: Some("teacher-1".into()),
                action: Some(event.action.clone()),
                target: Some("class:12".into()),
                limit: 20,
            })
            .unwrap();
        assert_eq!(rows, vec![event.clone()]);

        // 数据库触发器阻断 UPDATE / DELETE：应用侧无法篡改或抹除留痕。
        let conn = store.conn.lock().unwrap();
        assert!(conn
            .execute("UPDATE audit_log SET action = 'tampered'", [])
            .is_err());
        assert!(conn.execute("DELETE FROM audit_log", []).is_err());
    }
}
