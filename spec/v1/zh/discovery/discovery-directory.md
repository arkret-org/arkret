---
title: Directory Public Realm Metadata
status: candidate
normative: true
stability: v1
updated: 2026-09-22
---

# Directory：公开 Realm metadata 只读索引

本文的规范关键词按 [`../conformance/normative-language.md`](../conformance/normative-language.md) 解释。

机器可执行闭包由 `ak.vector.directory.public_realm_search.v1` 与
`ak.vector.directory.ttl_expiry_removal.v1` 覆盖。

## 1. 公开只读范围（normative）

Directory 是可选的公开 Realm 元数据索引。唯一操作束 `ak.operation_bundle.directory_service.public_read.v1` 恰含以下三项读取。

- `ak.find.directory.read.describe.v1` 描述服务。
- `ak.find.directory.realm.read.search.v1` 搜索公开条目。
- `ak.find.directory.realm.read.resolve.v1` 精确解析公开条目。

Directory 不提供私有联系人发现、PSI 或 Handle、Organization、Actor、User、Applet 查询。未登记的写请求按路由规则拒绝，索引零变化。不得公开私有写入别名。

## 2. 可索引条件（normative）

每次返回前，条目必须同时具有 `public` 公开资格、当前有效确认和未届满的有效期。索引只接受部署私有维护流程装载的闭合 `PublicRealmMetadata`，不得自动续期或通过实时回源绕过资格核验。协议客户端不得调用维护流程，服务不得通过 ServiceDescribe、SDK 或 HTTP 别名广告维护能力。

## 3. 查询（normative）

每条 `PublicRealmDirectoryEntry` 恰含 `realm_id`、闭合的 `public_metadata` 及目录本地的 `indexed_at` 和 `expires_at`。禁止存储或返回 Event、StreamCommit、来源引用、权威证明、治理链、成员身份或数量、角色、能力、入群或邀请状态、加入规则、受限声明、历史策略与历史内容。响应夹带这些材料时须整份拒绝。

### 3.1 Locator

目录搜索 `query` 必填，最多 128 个字符。NFC 归一化并裁剪首尾 Unicode White_Space 后至少含一个非空白标量，允许单字查询。空查询返回 `422 schema_violation`。服务端仍须限制分页和查询频率。`public_locator` 仅为非权威提示，须用 URI 解析器验证绝对 HTTPS 地址、合法非空主机、无用户信息和片段、无控制字符，显式端口为 1 至 65535。非法值返回 422。实际出站访问还须执行 API 约定 §11.2。

`public_locator` 只能位于 `public_metadata`。查询结果与联系提示均不能证明当前权威、认证、成员资格、入群、历史访问或能力授权。使用方必须向目标 Realm 当前治理站重新验证。

### 3.2 防枚举

非 `public`（含 `listed`、`restricted`、`unlisted`、`invite_only`、`secret`）、隐藏、过期、未经当前确认与不存在的条目必须保持相同的错误码、字段集合与时序等价类。即使已知 RealmId 也不能绕过此边界。搜索不返回这些条目，精确解析统一返回不透明的 `not_found`。

## 4. 验证矩阵（normative）

验证服务只广告三项读取、未登记写入零索引变化、过期立即停止回答、搜索与精确解析均执行防枚举、返回条目闭合，以及消费方拒绝用查询结果代替权威或授权证据。
