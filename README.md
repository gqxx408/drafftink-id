# drafftink-id

drafftink 产品线的统一身份服务。Rust + axum，本地 SQLite 身份源，签发 RS256 access token 与可撤销能力卡券，复用 `drafftink-contracts` 的 DTO。

## 范围

**本期做**
- 本地用户与 Argon2 密码哈希；
- RS256 签名 + JWKS 公钥分发，JWT header 带 `kid`，支持密钥轮换与在途 token 验签；
- access token：`sub` / `aud` / `scope` / `role`，按产品受众隔离；
- 能力卡券：复用 `CapabilityClaims`，带 `jti`、过期时间、资源绑定与撤销表；
- userinfo、发现端点与 JWKS 端点。

**本期不做**
- LDAP / OIDC / 企业微信上游，MFA，设备绑定；
- 审计流、限流与多节点共享密钥（当前密钥环是本地文件，单机部署）；

## 启动

```bash
cd drafftink-id
export ID_SEED_USERNAME='teacher_1'
export ID_SEED_PASSWORD='change-me'
export ID_SEED_ACTOR_ID='teacher-1'
export ID_SEED_SCHOOL_ID='school-1'
export ID_SEED_ROLE='teacher'
cargo run --release
```

默认监听 `127.0.0.1:8080`，数据文件 `drafftink-id.sqlite3`，密钥目录 `drafftink-id-keys/`。首次启动自动生成 2048-bit RSA 密钥（PKCS#1 DER，Unix 文件权限 0600），不需要任何环境变量提供密钥。

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `ID_BIND` | `127.0.0.1:8080` | 监听地址 |
| `ID_DB_PATH` | `drafftink-id.sqlite3` | SQLite 路径 |
| `ID_KEY_DIR` | `drafftink-id-keys` | RSA 密钥目录（私钥 + 元数据 + retired/） |
| `ID_ISSUER` | `drafftink-id` | JWT iss |
| `ID_ACCESS_TTL_SECS` | `900` | access token 有效期 |
| `ID_CAPABILITY_TTL_SECS` | `3600` | 能力卡券最长有效期 |
| `ID_ALLOWED_AUDIENCES` | `id,im,drive,homework,mistakes,whiteboard,admin,sharing,quickmark` | 允许的产品受众 |
| `ID_SEED_*` | 无 | 首次启动的可选种子用户 |

`ID_SEED_CLASS_IDS` / `ID_SEED_SUBJECT_IDS` 用逗号分隔；`ID_SEED_STUDENT_ID` 仅家长角色需要。

## API

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/health` | 无 | 健康检查 |
| GET | `/.well-known/drafftink-id.json` | 无 | 发现端点：issuer、RS256、jwks_uri、端点、受众白名单 |
| GET | `/.well-known/jwks.json` | 无 | 公钥集合（kty/kid/alg/use/n/e），永不含私钥 |
| POST | `/api/id/token` | 用户名密码 | 签发 access token |
| GET | `/api/id/userinfo` | Bearer | 返回 `Actor`（不含用户名与密钥） |
| POST | `/api/id/capabilities` | Bearer | 签发能力卡券并登记 jti |
| GET | `/api/id/capabilities/{jti}` | Bearer | 查询卡券声明与撤销时间 |
| POST | `/api/id/capabilities/{jti}/revoke` | Bearer | 撤销卡券（本人或校级管理员） |
| POST | `/api/id/keys/rotate` | Bearer（SchoolAdmin） | 轮换签名密钥，旧公钥保留在 JWKS |

示例：

```bash
TOKEN=$(curl -s http://127.0.0.1:8080/api/id/token \
  -H 'content-type: application/json' \
  -d '{"username":"teacher_1","password":"change-me","audience":"drive"}' \
  | python -c 'import sys,json;print(json.load(sys.stdin)["accessToken"])')

curl http://127.0.0.1:8080/api/id/userinfo -H "Authorization: Bearer $TOKEN"
curl http://127.0.0.1:8080/.well-known/jwks.json
```

错误码稳定：`E_ID_INVALID_ARGUMENT`、`E_ID_UNAUTHORIZED`、`E_ID_FORBIDDEN`、`E_ID_NOT_FOUND`、`E_ID_CONFLICT`、`E_ID_TOKEN`、`E_ID_STORAGE`、`E_ID_INTERNAL`。消息只给人看，程序按 `code` 分支；日志与错误不含密钥。

## 产品侧验签

1. 拉 `/.well-known/jwks.json`，按 `kid` 缓存公钥；
2. 用 `jsonwebtoken` 按 RS256 验签，校验 `iss`、`aud`、`exp`；
3. 解码到 `drafftink_contracts::AccessClaims`，调用 `validate_at(now, Some(aud), Some(iss))` 复用统一口径；
4. 能力卡券解码到 `CapabilityClaims` 后调用 `validate_at(now, aud, resource)`，并**额外查撤销表**。

密钥轮换后旧 kid 仍在 JWKS 中（最多保留 2 个），在途 token 可继续验签；发现新 kid 时刷新缓存。

## 验证

全部使用 release：

```bash
cargo fmt
cargo clippy --all-targets --release -- -D warnings
cargo test --release
cargo build --release
```

当前状态：15 个测试全部通过（含 RS256 kid/alg、受众隔离、过期拒绝、资源绑定、撤销流程、JWKS 无私钥、轮换后在途 token 验签），clippy 与 build 无警告。

## 生产化清单

1. 接 LDAP / OIDC / 企业微信作为上游，本地库只做映射缓存；
2. 加 MFA、设备绑定、失败次数限制与审计流；
3. 密钥环改为 KMS / HSM 或多节点共享方案，当前本地文件仅适合单机；
4. token 撤销与卡券撤销进入事件总线；
5. 部署绑定内网地址，TLS 终止在反向代理。
