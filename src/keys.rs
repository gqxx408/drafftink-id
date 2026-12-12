//! RSA 密钥环：生成、持久化、kid 派生、JWKS 导出与轮换保留。
//!
//! 私钥以 PKCS#1 DER 落盘（文件权限 0600，Unix）；JWKS 只暴露 n/e 公钥组件。
//! 轮换时旧公钥保留在内存中用于验签在途 token，进程重启后从 `retired/*.json` 恢复。

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::RwLock,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{DecodingKey, EncodingKey};
use rsa::{
    pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey},
    traits::PublicKeyParts,
    RsaPrivateKey, RsaPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::error::{IdError, IdResult};

const RSA_BITS: usize = 2048;
const MAX_RETIRED: usize = 2;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: &'static str,
    pub kid: String,
    pub alg: &'static str,
    pub use_: &'static str,
    pub n: String,
    pub e: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyMeta {
    kid: String,
    n: String,
    e: String,
}

struct ActiveKey {
    kid: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    meta: KeyMeta,
}

struct KeyState {
    active: ActiveKey,
    retired: HashMap<String, DecodingKey>,
    retired_meta: Vec<KeyMeta>,
}

pub struct KeyRing {
    state: RwLock<KeyState>,
    dir: PathBuf,
}

impl KeyRing {
    /// 打开密钥环；首次运行生成新密钥。
    pub fn open(dir: impl AsRef<Path>) -> IdResult<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|_| IdError::Storage)?;
        let private_path = dir.join("current.pk8");
        let meta_path = dir.join("current.json");
        let private_der = if private_path.exists() {
            fs::read(&private_path).map_err(|_| IdError::Storage)?
        } else {
            create_private_key(&private_path)?
        };
        let private = RsaPrivateKey::from_pkcs1_der(&private_der).map_err(|_| IdError::Storage)?;
        let public = RsaPublicKey::from(&private);
        let meta = meta_from_public(&public)?;
        if !meta_path.exists() {
            write_meta(&meta_path, &meta)?;
        }
        let active = ActiveKey {
            kid: meta.kid.clone(),
            encoding: EncodingKey::from_rsa_der(&private_der),
            decoding: DecodingKey::from_rsa_components(&meta.n, &meta.e)
                .map_err(|_| IdError::Internal)?,
            meta,
        };
        let ring = Self {
            state: RwLock::new(KeyState {
                active,
                retired: HashMap::new(),
                retired_meta: Vec::new(),
            }),
            dir,
        };
        ring.load_retired()?;
        Ok(ring)
    }

    fn load_retired(&self) -> IdResult<()> {
        let retired_dir = self.dir.join("retired");
        if !retired_dir.exists() {
            return Ok(());
        }
        let mut metas: Vec<KeyMeta> = fs::read_dir(&retired_dir)
            .map_err(|_| IdError::Storage)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .filter_map(|p| {
                fs::read(&p)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
            })
            .collect();
        metas.sort_by(|a, b| a.kid.cmp(&b.kid));
        metas.truncate(MAX_RETIRED);
        let mut state = self.state.write().map_err(|_| IdError::Internal)?;
        state.retired.clear();
        state.retired_meta.clear();
        for meta in metas {
            if let Ok(decoding) = DecodingKey::from_rsa_components(&meta.n, &meta.e) {
                state.retired.insert(meta.kid.clone(), decoding);
                state.retired_meta.push(meta);
            }
        }
        Ok(())
    }

    pub fn kid(&self) -> String {
        self.state
            .read()
            .map(|s| s.active.kid.clone())
            .unwrap_or_default()
    }

    pub fn encoding_key(&self) -> EncodingKey {
        self.state
            .read()
            .map(|s| s.active.encoding.clone())
            .unwrap()
    }

    /// 返回克隆的 DecodingKey：调用方不持有锁守卫。
    pub fn decoding_key_for(&self, kid: Option<&str>) -> IdResult<DecodingKey> {
        let state = self.state.read().map_err(|_| IdError::Internal)?;
        match kid {
            None => Ok(state.active.decoding.clone()),
            Some(k) if k == state.active.kid => Ok(state.active.decoding.clone()),
            Some(k) => state.retired.get(k).cloned().ok_or(IdError::Token),
        }
    }

    pub fn jwks(&self) -> serde_json::Value {
        let state = match self.state.read() {
            Ok(s) => s,
            Err(_) => return serde_json::json!({ "keys": [] }),
        };
        let mut keys: Vec<Jwk> = vec![to_jwk(&state.active.meta)];
        keys.extend(state.retired_meta.iter().map(to_jwk));
        serde_json::json!({ "keys": keys })
    }

    /// 轮换：生成新密钥，把旧公钥归档到 retired/。
    pub fn rotate(&self) -> IdResult<String> {
        let retired_dir = self.dir.join("retired");
        fs::create_dir_all(&retired_dir).map_err(|_| IdError::Storage)?;
        let old_kid = self.kid();
        {
            let state = self.state.read().map_err(|_| IdError::Internal)?;
            write_meta(
                &retired_dir.join(format!("{old_kid}.json")),
                &state.active.meta,
            )?;
        }
        let private_der = create_private_key(&self.dir.join("current.pk8"))?;
        let private = RsaPrivateKey::from_pkcs1_der(&private_der).map_err(|_| IdError::Internal)?;
        let public = RsaPublicKey::from(&private);
        let meta = meta_from_public(&public)?;
        write_meta(&self.dir.join("current.json"), &meta)?;
        let kid = meta.kid.clone();
        {
            let mut state = self.state.write().map_err(|_| IdError::Internal)?;
            state.active = ActiveKey {
                kid: kid.clone(),
                encoding: EncodingKey::from_rsa_der(&private_der),
                decoding: DecodingKey::from_rsa_components(&meta.n, &meta.e)
                    .map_err(|_| IdError::Internal)?,
                meta,
            };
        }
        self.load_retired()?;
        Ok(kid)
    }
}

fn create_private_key(path: &Path) -> IdResult<Vec<u8>> {
    let private =
        RsaPrivateKey::new(&mut rand_core::OsRng, RSA_BITS).map_err(|_| IdError::Internal)?;
    let der = private
        .to_pkcs1_der()
        .map_err(|_| IdError::Internal)?
        .as_bytes()
        .to_vec();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| IdError::Storage)?;
        use std::io::Write;
        f.write_all(&der).map_err(|_| IdError::Storage)?;
    }
    #[cfg(not(unix))]
    fs::write(path, &der).map_err(|_| IdError::Storage)?;
    Ok(der)
}

fn public_to_spki_der(public: &RsaPublicKey) -> IdResult<Vec<u8>> {
    use rsa::pkcs8::EncodePublicKey;
    public
        .to_public_key_der()
        .map(|d| d.as_bytes().to_vec())
        .map_err(|_| IdError::Internal)
}

fn meta_from_public(public: &RsaPublicKey) -> IdResult<KeyMeta> {
    use sha2::{Digest, Sha256};
    let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
    let der = public_to_spki_der(public)?;
    let digest = Sha256::digest(&der);
    let kid = hex::encode(&digest[..8]);
    Ok(KeyMeta { kid, n, e })
}

fn to_jwk(meta: &KeyMeta) -> Jwk {
    Jwk {
        kty: "RSA",
        kid: meta.kid.clone(),
        alg: "RS256",
        use_: "sig",
        n: meta.n.clone(),
        e: meta.e.clone(),
    }
}

fn write_meta(path: &Path, meta: &KeyMeta) -> IdResult<()> {
    let json = serde_json::to_vec_pretty(meta).map_err(|_| IdError::Internal)?;
    fs::write(path, json).map_err(|_| IdError::Storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ring_persists_and_exposes_jwks_without_private_key() {
        let dir = std::env::temp_dir().join(format!("drafftink-id-test-{}", uuid::Uuid::new_v4()));
        let ring = KeyRing::open(&dir).unwrap();
        let kid = ring.kid().to_string();
        let jwks = ring.jwks().to_string();
        assert!(jwks.contains("\"kty\":\"RSA\""));
        assert!(jwks.contains(&kid));
        assert!(!jwks.contains("private"));
        drop(ring);
        let reopened = KeyRing::open(&dir).unwrap();
        assert_eq!(reopened.kid(), kid);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rotate_keeps_old_kid_verifiable() {
        let dir = std::env::temp_dir().join(format!("drafftink-id-test-{}", uuid::Uuid::new_v4()));
        let ring = KeyRing::open(&dir).unwrap();
        let old = ring.kid().to_string();
        let new = ring.rotate().unwrap();
        assert_ne!(new, old);
        assert!(ring.decoding_key_for(Some(&old)).is_ok());
        let jwks = ring.jwks().to_string();
        assert!(jwks.contains(&old));
        assert!(jwks.contains(&new));
        assert!(ring.decoding_key_for(Some("unknown-kid")).is_err());
        fs::remove_dir_all(dir).ok();
    }
}
