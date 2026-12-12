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
