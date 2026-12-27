//! # drafftink-id-client
//!
//! 统一身份验签客户端：只验签不查库，口径复用 `drafftink-contracts` 的 `validate_at`。
//! JWKS 按 kid 缓存并支持轮换；能力卡券还需额外查撤销状态（默认拒绝）。
//! 本 crate 是全产品线唯一的验签实现，各产品服务端（netdisk / admin / sharing /
//! quickmark / homework）统一依赖此处，避免多处口径漂移。

use std::collections::HashMap;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use drafftink_contracts::{AccessClaims, Actor, Capability, CapabilityClaims, Scope};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde::Deserialize;

/// JWKS / 撤销查询的网络超时：id 服务失联时快速失败（拒绝放行），
/// 不让鉴权路径被网络挂起拖死业务请求。
const ID_HTTP_TIMEOUT_SECS: u64 = 5;

/// 验签失败统一错误。不携带 token 片段或密钥信息。
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("capability expired or revoked")]
    CapabilityExpired,
    #[error("internal error")]
    Internal,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    n: String,
    e: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
}

/// 卡券 JWT 的线上形状：`exp` 为整数秒时间戳（RFC 7519 数值日期），
/// 与 drafftink-id 签发端逐字段对齐；验签后转成契约的 `CapabilityClaims`。
#[derive(Deserialize)]
struct CapabilityJwtDto {
    aud: String,
    sub: String,
    jti: String,
    exp: i64,
    scope: Scope,
    permission: Capability,
    #[serde(default)]
    resource: Option<String>,
}

/// 带超时的 HTTP 客户端：建不出合法超时配置属于编程错误，回退默认客户端。
fn http_client() -> Client {
    Client::builder()
        .timeout(std::time::Duration::from_secs(ID_HTTP_TIMEOUT_SECS))
        .build()
        .unwrap_or_default()
}

/// JWKS 验签器：按 kid 缓存公钥，遇到未知 kid 自动刷新（覆盖密钥轮换）。
pub struct JwksVerifier {
    client: Client,
    jwks_url: String,
    issuer: String,
    audience: String,
    keys: RwLock<HashMap<String, DecodingKey>>,
}

impl JwksVerifier {
    /// `audience` 为本产品自身受众（如 "drive" / "quickmark"），验签时强制绑定。
    pub fn new(
        jwks_url: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            client: http_client(),
            jwks_url: jwks_url.into(),
            issuer: issuer.into(),
            audience: audience.into(),
            keys: RwLock::new(HashMap::new()),
        }
    }

    pub async fn refresh(&self) -> Result<(), AuthError> {
        let response = self
            .client
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|_| AuthError::Unauthorized)?;
        let jwks = response
            .json::<Jwks>()
            .await
            .map_err(|_| AuthError::Unauthorized)?;
        let mut keys = self.keys.write().map_err(|_| AuthError::Internal)?;
        for jwk in jwks.keys {
            if jwk.alg.as_deref() != Some("RS256") {
                continue;
            }
            if jwk.use_.as_deref() == Some("enc") {
                continue;
            }
            let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)
                .map_err(|_| AuthError::Unauthorized)?;
            keys.insert(jwk.kid, key);
        }
        Ok(())
    }

    fn cached_key(&self, kid: &str) -> Option<DecodingKey> {
        self.keys.read().ok()?.get(kid).cloned()
    }

    async fn decode_header_key(&self, token: &str) -> Result<DecodingKey, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::Unauthorized)?;
        let kid = header.kid.ok_or(AuthError::Unauthorized)?;
        match self.cached_key(&kid) {
            Some(key) => Ok(key),
            None => {
                self.refresh().await?;
                self.cached_key(&kid).ok_or(AuthError::Unauthorized)
            }
        }
    }

    fn validation() -> Validation {
        let mut validation = Validation::new(Algorithm::RS256);
        // exp / aud / iss 统一交给 claims.validate_at，避免两套口径漂移。
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation
    }

    /// 验签 access token 并返回完整声明。
    /// 需要 `exp` / `role` / `scope` 原始字段的调用方（如 homework 的角色映射）用此入口。
    pub async fn verify_access_claims(&self, token: &str) -> Result<AccessClaims, AuthError> {
        let key = self.decode_header_key(token).await?;
        let claims = decode::<AccessClaims>(token, &key, &Self::validation())
            .map_err(|_| AuthError::Unauthorized)?
            .claims;
        claims
            .validate_at(Utc::now(), Some(&self.audience), Some(&self.issuer))
            .map_err(|_| AuthError::Unauthorized)?;
        Ok(claims)
    }

    /// 验签 access token 并返回调用者身份。
    pub async fn verify_access(&self, token: &str) -> Result<Actor, AuthError> {
        Ok(self.verify_access_claims(token).await?.actor())
    }

    /// 验签能力卡券签名与约束（audience / resource / 有效期）。
    /// 签名有效不等于卡券未撤销，还需 `RevocationChecker::is_revoked` 确认。
    pub async fn verify_capability(
        &self,
        token: &str,
        expected_audience: &str,
        resource: Option<&str>,
    ) -> Result<CapabilityClaims, AuthError> {
        let key = self.decode_header_key(token).await?;
        let dto = decode::<CapabilityJwtDto>(token, &key, &Self::validation())
            .map_err(|_| AuthError::CapabilityExpired)?
            .claims;
        let claims = CapabilityClaims {
            aud: dto.aud,
            sub: dto.sub,
            jti: dto.jti,
            exp: DateTime::from_timestamp(dto.exp, 0).ok_or(AuthError::CapabilityExpired)?,
            scope: dto.scope,
            permission: dto.permission,
            resource: dto.resource,
        };
        claims
            .validate_at(Utc::now(), expected_audience, resource)
            .map_err(|_| AuthError::CapabilityExpired)?;
        Ok(claims)
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }
}

/// 卡券撤销状态：以 drafftink-id 为准。
#[async_trait::async_trait]
pub trait RevocationChecker: Send + Sync {
    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthError>;
}

/// 走 id 服务查询撤销状态。服务账号 token 未配置时一律视为已撤销，
/// 避免把无法验证的卡券当作有效。
pub struct IdRevocationChecker {
    client: Client,
    base_url: String,
    service_token: Option<String>,
}

impl IdRevocationChecker {
    pub fn new(base_url: impl Into<String>, service_token: Option<String>) -> Self {
        Self {
            client: http_client(),
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            service_token,
        }
    }

    /// 代理签发票据，失败不回传身份源原始错误（避免泄露内部信息）。
    pub async fn issue_capability(
        &self,
        caller_token: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, AuthError> {
        let response = self
            .client
            .post(format!("{}/api/id/capabilities", self.base_url))
            .bearer_auth(caller_token)
            .json(body)
            .send()
            .await
            .map_err(|_| AuthError::CapabilityExpired)?;
        if !response.status().is_success() {
            return Err(AuthError::CapabilityExpired);
        }
        response
            .json::<serde_json::Value>()
            .await
            .map_err(|_| AuthError::CapabilityExpired)
    }

    /// 以调用者令牌的身份撤销卡券；非 2xx 一律按失败处理，不回传身份源原始错误。
    pub async fn revoke(&self, caller_token: &str, jti: &str) -> Result<(), AuthError> {
        let response = self
            .client
            .post(format!(
                "{}/api/id/capabilities/{jti}/revoke",
                self.base_url
            ))
            .bearer_auth(caller_token)
            .send()
            .await
            .map_err(|_| AuthError::CapabilityExpired)?;
        if !response.status().is_success() {
            return Err(AuthError::CapabilityExpired);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl RevocationChecker for IdRevocationChecker {
    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthError> {
        let Some(token) = self.service_token.as_deref() else {
            return Ok(true);
        };
        let response = self
            .client
            .get(format!("{}/api/id/capabilities/{jti}", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| AuthError::CapabilityExpired)?;
        if !response.status().is_success() {
            return Ok(true);
        }
        let payload: serde_json::Value = response
            .json()
            .await
            .map_err(|_| AuthError::CapabilityExpired)?;
        Ok(payload
            .get("revokedAt")
            .is_some_and(|value| !value.is_null()))
    }
}

/// 无身份源可用时的显式默认拒绝实现，供测试与离线部署替换。
pub struct DenyAllRevocations;

#[async_trait::async_trait]
impl RevocationChecker for DenyAllRevocations {
    async fn is_revoked(&self, _jti: &str) -> Result<bool, AuthError> {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_leaves_claims_check_to_contracts() {
        let validation = JwksVerifier::validation();
        assert!(!validation.validate_exp);
        assert!(!validation.validate_aud);
    }

    #[tokio::test]
    async fn missing_service_token_denies_all_capabilities() {
        let checker = IdRevocationChecker::new("http://127.0.0.1:1", None);
        assert!(checker.is_revoked("jti-1").await.unwrap());

        let deny = DenyAllRevocations;
        assert!(deny.is_revoked("jti-1").await.unwrap());
    }

    #[test]
    fn capability_claims_are_bound_to_audience_resource_and_time() {
        use chrono::{Duration, TimeZone};
        use drafftink_contracts::{Capability, Scope};
        let now = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
        let claims = CapabilityClaims {
            aud: "quickmark".to_owned(),
            sub: "teacher-1".to_owned(),
            jti: "jti-1".to_owned(),
            exp: now + Duration::minutes(10),
            scope: Scope::new("school-1"),
            permission: Capability::Viewer,
            resource: Some("exam-1".to_owned()),
        };
        assert!(claims.validate_at(now, "quickmark", Some("exam-1")).is_ok());
        assert!(claims.validate_at(now, "im", Some("exam-1")).is_err());
        assert!(claims
            .validate_at(now, "quickmark", Some("exam-2"))
            .is_err());
        assert!(claims
            .validate_at(now + Duration::minutes(11), "quickmark", Some("exam-1"))
            .is_err());
    }
}
