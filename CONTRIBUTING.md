# drafftink-id 贡献指南

本服务是 drafftink 产品线的统一身份服务：本地 SQLite 身份源、RS256 access token、可撤销能力卡券，复用 `drafftink-contracts` 的 DTO。改动必须优先保证 token 口径一致、密钥不外泄、撤销可追踪。

## RS256 / JWKS 约定

- token 使用 RS256 签名；JWT header 必须带 `kid`，便于密钥轮换期间选择验签公钥。
- JWKS 端点 `/.well-known/jwks.json` 只导出公钥组件（`kty` / `kid` / `alg` / `use` / `n` / `e`），永远不得包含私钥。
- 发现端点 `/.well-known/drafftink-id.json` 发布 issuer、RS256、jwks_uri、端点与受众白名单。
- 产品侧验签流程：拉取 JWKS 并按 `kid` 缓存公钥；用 `jsonwebtoken` 按 RS256 验签并校验 `iss`、`aud`、`exp`；解码到 `drafftink_contracts::AccessClaims` 后调用 `validate_at(now, Some(aud), Some(iss))`；能力卡券解码到 `CapabilityClaims` 后调用 `validate_at(now, aud, resource)`，并额外查撤销表。
- 密钥轮换后旧 `kid` 仍保留在 JWKS 中（最多 2 个），保证在途 token 可继续验签；客户端发现新 `kid` 时刷新缓存。

## 密钥环

- 密钥目录由 `ID_KEY_DIR` 指定，默认 `drafftink-id-keys/`；私钥使用 PKCS#1 DER 格式，Unix 文件权限 `0600`，不得提交到仓库或日志。
- 每把密钥都有稳定 `kid`，与 JWT header 和 JWKS 条目一致；轮换后旧公钥保留在 JWKS 中，最多保留 2 个 kid，确保轮换期间旧 token 仍可验签。
- 首次启动自动生成 2048-bit RSA 密钥；不要把密钥写进环境变量、测试用例、错误对象或提交记录。
- 当前密钥环是本地文件，仅适合单机；生产化时应迁移到 KMS / HSM 或多节点共享方案。

## 受众白名单

- `ID_ALLOWED_AUDIENCES` 默认 `id,im,drive,homework,mistakes,whiteboard,admin`，签发和验签都按产品受众隔离。
- **接入新产品时，必须把新产品的 `aud` 加入白名单**，并同步更新发现端点/文档与产品侧 `ID_ALLOWED_AUDIENCES` 配置；否则 `/api/id/token` 会拒绝该受众。
- 新增受众后补测试覆盖：签发成功、错误受众被拒、`AccessClaims::validate_at` 按 aud 校验。

## 能力卡券撤销表

- 卡券复用 `CapabilityClaims`，带 `jti`、过期时间、资源绑定与撤销表；签发时登记 `jti`。
- `POST /api/id/capabilities/{jti}/revoke` 只允许本人或校级管理员；`GET /api/id/capabilities/{jti}` 可查询声明与撤销时间。
- 产品侧验签后必须额外查撤销表，不能只靠 `exp` 判断卡券有效。
- 修改撤销状态机时保留已撤销记录，补充撤销后拒绝访问的测试。

## 错误与日志

- 稳定错误码：`E_ID_INVALID_ARGUMENT`、`E_ID_UNAUTHORIZED`、`E_ID_FORBIDDEN`、`E_ID_NOT_FOUND`、`E_ID_CONFLICT`、`E_ID_TOKEN`、`E_ID_STORAGE`、`E_ID_INTERNAL`。程序按 `code` 分支，消息只给人看。
- 错误响应、日志与 panic 信息不得包含私钥、密钥字节、kid 对应的敏感元数据、口令或 token 原文；JWKS 只返回公钥组件。

## 验证命令

在 `drafftink-id` 目录运行。`cargo fmt` 无 release 概念；其余命令必须使用 release（项目规范）：

```bash
cargo fmt
cargo clippy --release --all-targets -- -D warnings
cargo test --release
cargo build --release
```

当前状态：15 个测试全部通过（RS256 kid/alg、受众隔离、过期拒绝、资源绑定、撤销流程、JWKS 无私钥、轮换后在途 token 验签），clippy 与 build 无警告。测试使用 SQLite 内存库，不依赖外部 DB 或 service。

## 不做什么

- 本期不做 LDAP / OIDC / 企业微信上游、MFA、设备绑定；
- 不做审计流、限流与多节点共享密钥（本地文件密钥环仅适合单机）；
- 不重复定义 contracts 中的 DTO；不把签名/验签逻辑塞回 contracts。
