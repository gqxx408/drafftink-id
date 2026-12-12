//! Token 与能力卡券签发/验签（RS256）。
//!
//! 私钥只在服务端，产品侧通过 JWKS 公钥验签。kid 写在 JWT header，
//! 轮换后旧公钥仍可用于验签在途 token。
//! 本模块不查询数据库，卡券撤销状态由 API 层查 `SqliteStore`。

use std::sync::Arc;

use chrono::{DateTime, Utc};
use drafftink_contracts::{AccessClaims, Actor, Capability, CapabilityClaims, Scope};
use jsonwebtoken::{decode, decode_header, encode, Algorithm, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{IdError, IdResult};
use crate::keys::KeyRing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedToken {
    pub token: String,
    pub expires_in: i64,
}

#[derive(Clone)]
pub struct TokenService {
    keys: Arc<KeyRing>,
    issuer: String,
    access_ttl_secs: i64,
    capability_ttl_secs: i64,
    allowed_audiences: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CapabilityJwtClaims {
    aud: String,
    sub: String,
    jti: String,
    exp: i64,
    scope: Scope,
    permission: Capability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
}

impl TokenService {
    pub fn new(
        keys: Arc<KeyRing>,
        issuer: String,
        access_ttl_secs: i64,
        capability_ttl_secs: i64,
        allowed_audiences: Vec<String>,
    ) -> Self {
        Self {
            keys,
            issuer,
            access_ttl_secs,
            capability_ttl_secs,
            allowed_audiences,
        }
    }

    pub fn keys(&self) -> &Arc<KeyRing> {
        &self.keys
    }

    fn header(&self) -> Header {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some(self.keys.kid().to_owned());
        h
    }

    fn validation(&self, audience: Option<&str>) -> Validation {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        if let Some(aud) = audience {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }
        validation.leeway = 0;
        validation
    }

    fn decode_with<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        audience: Option<&str>,
    ) -> IdResult<T> {
        let header = decode_header(token).map_err(|_| IdError::Token)?;
        let key = self.keys.decoding_key_for(header.kid.as_deref())?;
        decode::<T>(token, &key, &self.validation(audience))
            .map(|d| d.claims)
            .map_err(|e| {
                eprintln!("RS256 verify error: {e:?}");
                IdError::Token
            })
    }

    /// 签发 access token。aud 必须是白名单内的产品 ID。
    pub fn issue_access(&self, actor: &Actor, audience: &str) -> IdResult<IssuedToken> {
        if !self.allowed_audiences.iter().any(|a| a == audience) {
            return Err(IdError::InvalidArgument);
        }
        if !actor.is_well_formed() {
            return Err(IdError::InvalidArgument);
        }
        let now = Utc::now().timestamp();
        let exp = now + self.access_ttl_secs;
        let claims = AccessClaims {
            sub: actor.id.clone(),
            aud: audience.to_owned(),
            iss: self.issuer.clone(),
            exp,
            iat: now,
            role: actor.role,
            scope: actor.scope.clone(),
        };
        let token = encode(&self.header(), &claims, &self.keys.encoding_key()).map_err(|e| {
            eprintln!("RS256 sign error: {e:?}");
            IdError::Internal
        })?;
        Ok(IssuedToken {
            token,
            expires_in: self.access_ttl_secs,
        })
    }

    /// 按指定受众验签。跨产品调用必须用本方法，防止 token 串用。
    pub fn verify_access(&self, token: &str, audience: &str) -> IdResult<Actor> {
        let claims: AccessClaims = self.decode_with(token, Some(audience))?;
        claims
            .validate_at(Utc::now(), Some(audience), Some(&self.issuer))
            .map_err(IdError::from)
    }

    /// 本服务 userinfo 使用：验签但不绑定单一产品，只要求 aud 在白名单内。
    pub fn verify_access_any_audience(&self, token: &str) -> IdResult<Actor> {
        let claims: AccessClaims = self.decode_with(token, None)?;
        let actor = claims
            .validate_at(Utc::now(), None, Some(&self.issuer))
            .map_err(IdError::from)?;
        if !self.allowed_audiences.iter().any(|a| a == &claims.aud) {
            return Err(IdError::Token);
        }
        Ok(actor)
    }

    /// 签发能力卡券。ttl 由调用方指定，但不得超过服务端上限。
    pub fn issue_capability(
        &self,
        actor: &Actor,
        audience: &str,
        permission: Capability,
        resource: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> IdResult<(IssuedToken, CapabilityClaims)> {
        if !self.allowed_audiences.iter().any(|a| a == audience) {
            return Err(IdError::InvalidArgument);
        }
        if !actor.is_well_formed() || actor.scope.school_id.is_empty() {
            return Err(IdError::InvalidArgument);
        }
        let ttl = ttl_secs
            .unwrap_or(self.capability_ttl_secs)
            .clamp(1, self.capability_ttl_secs);
        let now = Utc::now().timestamp();
        let exp = now + ttl;
        let jwt = CapabilityJwtClaims {
            aud: audience.to_owned(),
            sub: actor.id.clone(),
            jti: Uuid::new_v4().to_string(),
            exp,
            scope: actor.scope.clone(),
            permission,
            resource: resource.map(str::to_owned),
        };
        let token = encode(&self.header(), &jwt, &self.keys.encoding_key())
            .map_err(|_| IdError::Internal)?;
        let claims = CapabilityClaims {
            aud: jwt.aud,
            sub: jwt.sub,
            jti: jwt.jti,
            exp: DateTime::from_timestamp(exp, 0).ok_or(IdError::Internal)?,
            scope: jwt.scope,
            permission: jwt.permission,
            resource: jwt.resource,
        };
        Ok((
            IssuedToken {
                token,
                expires_in: ttl,
            },
            claims,
        ))
    }

    /// 按受众与可选资源验签能力卡券。撤销状态由调用方查库。
    pub fn verify_capability(
        &self,
        token: &str,
        audience: &str,
        expected_resource: Option<&str>,
    ) -> IdResult<CapabilityClaims> {
        let data: CapabilityJwtClaims = self.decode_with(token, Some(audience))?;
        let claims = CapabilityClaims {
            aud: data.aud,
            sub: data.sub,
            jti: data.jti,
            exp: DateTime::from_timestamp(data.exp, 0).ok_or(IdError::Token)?,
            scope: data.scope,
            permission: data.permission,
            resource: data.resource,
        };
        claims
            .validate_at(Utc::now(), audience, expected_resource)
            .map_err(IdError::from)?;
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drafftink_contracts::ActorRole;

    fn service() -> TokenService {
        let dir = std::env::temp_dir().join(format!("drafftink-id-token-{}", Uuid::new_v4()));
        let keys = Arc::new(KeyRing::open(&dir).unwrap());
        std::fs::remove_dir_all(dir).ok();
        TokenService::new(
            keys,
            "drafftink-id".into(),
            900,
            3600,
            vec!["id".into(), "drive".into(), "im".into()],
        )
    }

    fn actor() -> Actor {
        Actor::new("teacher-1", ActorRole::Teacher, Scope::new("school-1"))
    }

    #[test]
    fn token_header_carries_kid_and_alg_rs256() {
        let svc = service();
        let issued = svc.issue_access(&actor(), "drive").unwrap();
        let header = decode_header(&issued.token).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.kid, Some(svc.keys().kid()));
    }

    #[test]
    fn access_token_is_audience_bound() {
        let svc = service();
        let issued = svc.issue_access(&actor(), "drive").unwrap();
        assert!(svc.verify_access(&issued.token, "drive").is_ok());
        assert_eq!(svc.verify_access(&issued.token, "im"), Err(IdError::Token));
        assert!(svc.verify_access_any_audience(&issued.token).is_ok());
    }

    #[test]
    fn expired_access_token_is_rejected() {
        let dir = std::env::temp_dir().join(format!("drafftink-id-token-{}", Uuid::new_v4()));
        let keys = Arc::new(KeyRing::open(&dir).unwrap());
        std::fs::remove_dir_all(dir).ok();
        let svc = TokenService::new(
            keys,
            "drafftink-id".into(),
            -100,
            3600,
            vec!["drive".into()],
        );
        let issued = svc.issue_access(&actor(), "drive").unwrap();
        assert_eq!(
            svc.verify_access(&issued.token, "drive"),
            Err(IdError::Token)
        );
    }

    #[test]
    fn unknown_audience_is_rejected_without_leaking_secret() {
        let svc = service();
        let err = svc.issue_access(&actor(), "evil-app").unwrap_err();
        assert_eq!(err, IdError::InvalidArgument);
        assert!(!err.payload().message.contains("secret"));
    }

    #[test]
    fn capability_is_resource_bound_and_ttl_capped() {
        let svc = service();
        let (issued, claims) = svc
            .issue_capability(
                &actor(),
                "drive",
                Capability::Viewer,
                Some("file-1"),
                Some(99_999),
            )
            .unwrap();
        assert!(issued.expires_in <= 3600);
        assert_eq!(claims.resource.as_deref(), Some("file-1"));
        assert!(svc
            .verify_capability(&issued.token, "drive", Some("file-1"))
            .is_ok());
        assert_eq!(
            svc.verify_capability(&issued.token, "drive", Some("file-2")),
            Err(IdError::Forbidden)
        );
    }

    #[test]
    fn token_signed_by_old_key_verifies_after_rotation() {
        let dir = std::env::temp_dir().join(format!("drafftink-id-token-{}", Uuid::new_v4()));
        let keys = Arc::new(KeyRing::open(&dir).unwrap());
        let svc = TokenService::new(
            keys.clone(),
            "drafftink-id".into(),
            900,
            3600,
            vec!["drive".into()],
        );
        let issued = svc.issue_access(&actor(), "drive").unwrap();
        keys.rotate().unwrap();
        assert_eq!(
            svc.verify_access(&issued.token, "drive").unwrap().id,
            "teacher-1"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}
