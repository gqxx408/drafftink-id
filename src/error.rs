//! 稳定错误码。沿用项目规范：按 code 分支，消息不进程序逻辑，不含密钥。

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use drafftink_contracts::{ContractError, ErrorPayload};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    #[error("E_ID_INVALID_ARGUMENT: 参数无效")]
    InvalidArgument,
    #[error("E_ID_UNAUTHORIZED: 未认证")]
    Unauthorized,
    #[error("E_ID_FORBIDDEN: 无权限")]
    Forbidden,
    #[error("E_ID_NOT_FOUND: 资源不存在")]
    NotFound,
    #[error("E_ID_CONFLICT: 状态冲突")]
    Conflict,
    #[error("E_ID_TOKEN: 令牌无效或已过期")]
    Token,
    #[error("E_ID_STORAGE: 身份存储失败")]
    Storage,
    #[error("E_ID_INTERNAL: 内部错误")]
    Internal,
}

impl IdError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument => "E_ID_INVALID_ARGUMENT",
            Self::Unauthorized => "E_ID_UNAUTHORIZED",
            Self::Forbidden => "E_ID_FORBIDDEN",
            Self::NotFound => "E_ID_NOT_FOUND",
            Self::Conflict => "E_ID_CONFLICT",
            Self::Token => "E_ID_TOKEN",
            Self::Storage => "E_ID_STORAGE",
            Self::Internal => "E_ID_INTERNAL",
        }
    }

    pub fn payload(&self) -> ErrorPayload {
        ErrorPayload {
            code: self.code().to_owned(),
            message: self.to_string(),
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Self::InvalidArgument => StatusCode::BAD_REQUEST,
            Self::Unauthorized | Self::Token => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Storage | Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for IdError {
    fn into_response(self) -> Response {
        (self.status(), Json(self.payload())).into_response()
    }
}

/// 契约层纯校验错误 → HTTP 层错误。签名错误在 token 层单独映射为 Token。
impl From<ContractError> for IdError {
    fn from(value: ContractError) -> Self {
        match value {
            ContractError::Expired | ContractError::CapabilityExpired => Self::Token,
            ContractError::AudienceMismatch | ContractError::ScopeDenied => Self::Forbidden,
            ContractError::IssuerMismatch | ContractError::Invalid => Self::Token,
            ContractError::UnsupportedVersion | ContractError::RedactionViolation => {
                Self::InvalidArgument
            }
            _ => Self::Internal,
        }
    }
}

pub type IdResult<T> = Result<T, IdError>;

#[derive(Debug, Serialize)]
pub struct HealthDto {
    pub status: &'static str,
    pub service: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_do_not_leak_secrets() {
        let all = [
            IdError::InvalidArgument,
            IdError::Unauthorized,
            IdError::Forbidden,
            IdError::NotFound,
            IdError::Conflict,
            IdError::Token,
            IdError::Storage,
            IdError::Internal,
        ];
        let mut codes: Vec<&str> = all.iter().map(|e| e.code()).collect();
        codes.sort_unstable();
        let n = codes.len();
        codes.dedup();
        assert_eq!(n, codes.len());
        for code in codes {
            assert!(code.starts_with("E_ID_"));
        }
    }
}
