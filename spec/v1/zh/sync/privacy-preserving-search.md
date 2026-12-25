---
title: Privacy-Preserving Search
status: candidate
normative: true
stability: v1
updated: 2026-07-02
see_also:
  - service-surface.md
  - client-sync.md
  - ../crypto-media/encryption-and-audit.md
  - ../../artifacts/schemas/search-service.schema.json
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具有规范约束力。

## 1. 范围

搜索不是 Arkret 真相源。客户端本地搜索、受托明文作用域检索服务和 directory search 都必须回到 signed Event、fixed reducer semantics、Realm policy 与对应 stream 的 StreamCommit position 校验结果。

v1 登记两类正交的可选检索 profile：

- `ak.profile.search.client_index.v1`：客户端本地构建并同步端到端加密索引分片（`full_client` 不要求上传；本地搜索默认只保留在设备）。
- `ak.profile.search.authorized_plaintext.v1`（配套操作束 `ak.operation_bundle.station.authorized_plaintext_search.v1`、只读操作 `ak.self.realm.content.read.search.v1`，`POST /_arkret/self/realms/{realm_id}/search`）：仅面向**明文作用域**或**已由当前提交 `realm_settings.plaintext_visible_services` 显式授权当前执行 Station 服务身份**的作用域提供受限只读服务端全文与结构化检索（详见 §4.1）。

任何接收 plaintext、可逆摘要、embedding 或用户可读 snippet 的服务仍必须通过 `plaintext_visible_services` 授权；本文任一 profile 均不得绕过该硬门禁。Directory search、本文的 Realm 内容检索与 bridge interop 三类检索面 MUST 保持隔离、互不泄露私有 plaintext；该不变量由 `ak.vector.search.surface_separation_no_plaintext_leakage.v1` 覆盖。

## 2. Client Encrypted Index

客户端加密索引只写 `ak.search.index_manifest.<scope_key>`，后缀为 `derive_account_data_key(RFC8785_JCS(["ak.search.index_manifest.v1", scope_ref]))`。完整清单只携一个 scope_ref，普通协作与 Direct 用 {kind:"realm", realm_id}，已激活聊天 MLS 的私人流用 {kind:"realm",realm_id}。禁止 PCR、realm_control 及通话组。解密后 MUST 重算并逐字核对存储键。每个分片携带不透明 shard_key、上传回执原样返回的 blob_ref 及下列私有参数。不得从明文词项、对象或消息 ID 直接派生 shard_key。按 BlobRef 标明的 SHA-256 或 BLAKE3 校验实收密文，认证解密后重验同流、历史下界与源内容当前可见性。

私人明文索引留在归属站 H，升级后旧索引停止收录，历史按原读取下界裁剪。游标绑定实际流、准入世代与索引代次，世代变化拒绝旧游标和越界分片。项目查询、计数和分页不并入私人命中；录音、转写和纪要另验段读权。

托管 `client_index` 分片存储的服务只能返回 encrypted shard / manifest bytes，MUST NOT 从加密索引分片返回 hit、ref、snippet、score 或 term-level metadata。客户端解密后仍必须按当前 Realm policy、history visibility、redaction、expiry 和 local capability state 过滤。

每片明文不超过 1,048,576 字节。采用 [文件传输](../models/file-transfer.md) 的私有交钥和整件加密，存储侧仅声明 `ak.blob.whole_file_aead.v1`。每片使用独立随机 32 字节密钥和 24 字节随机 nonce，固定使用 `ak.aead.xchacha20_poly1305.v1`。key_base64url、nonce_base64url 均为无填充 Base64URL，二者与 format_name 仅存于加密清单内。AAD 固定为 `RFC8785_JCS(["ak.search.index_manifest.v1", account_id, scope_ref, index_generation, shard_key, format_name])`，禁止套用文件 transfer_handle。先验证密文摘要再认证解密。未知格式只允许本地重建，禁止执行外来代码或覆盖未知清单。

先上传新片，再按整键 CAS 发布新代清单。响应丢失先重读核对获胜清单，未确定胜负不得清理任何可能仍被引用的分片。获胜后释放已确认不再引用的旧片，按既有引用计数回收。撤权、撤回、过期、恢复或换钥时立即停用受影响的旧代结果，只用仍可见内容重建，未满足 recovery_unlock 写门时不得发布。加密不隐藏上传大小和时间。

## 3. 候选能力

`ak.profile.search.blind_index.v1` 与 `ak.profile.search.forward_private.v1` 仅为候选。不得发布、协商或接受其查询，能力选择返回 unsupported_feature，非法闭合字段返回 schema_violation。公开目录检索不受影响。候选能力拒绝及过期结果不得披露见 `ak.vector.search.blind_index_stale_posting_fail_closed.v1`。

## 4. Realm Search Policy

`ak.realm.settings.update` 写入 Realm policy current state。默认行为是 fail closed：未声明允许的受托 search 服务不得接收 plaintext 或可逆派生数据，也不得接收 blind-index token。

`enabled_profile_refs` 仅可为空，或取自闭合集合 `["ak.profile.search.client_index.v1", "ak.profile.search.authorized_plaintext.v1"]`（去重）；空集关闭对应检索扩展。`allowed_service_ids` 和 `data_classes` 自身不单独授予明文访问权，服务端明文检索仍须同时通过 `plaintext_visible_services` 与逐页实时披露门。禁止使用 `blind_tokens`、`leakage_class` 或 `token_rotation_cadence_ms` 作为活动策略字段。

### 4.1 受权明文作用域只读服务端检索（`ak.profile.search.authorized_plaintext.v1`，normative）

声明 `ak.operation_bundle.station.authorized_plaintext_search.v1` 与 `ak.profile.search.authorized_plaintext.v1` 的 Station 通过单 Realm 路由 `POST /_arkret/self/realms/{realm_id}/search`（操作 `ak.self.realm.content.read.search.v1`，请求／响应 Schema 见 [`query.schema.json#/$defs/search_request_body` 与 `#/$defs/search_response_body`](../../artifacts/schemas/query.schema.json)）暴露只读检索，并 MUST 无条件执行以下安全门禁：

1. **E2EE 零明文泄漏硬门禁**：仅当目标 `{realm_id}` 当前已提交 `realm_settings.search_policy.enabled_profile_refs` 包含 `"ak.profile.search.authorized_plaintext.v1"`，且（a）目标 `{realm_id}` 当前尚未激活 MLS（明文作用域），**或者**（b）`realm_settings.search_policy.allowed_service_ids` 包含当前执行检索的 Station 服务身份 `current_station_service_id`，并且当前已提交 `realm_settings.plaintext_visible_services` 存在未过期条目（缺省 `expires_at` 或 `expires_at > evaluation_time`）同时满足 `service_id == current_station_service_id`、`service_kind == "station"`、`data_classes` 包含 `"full_text_index"` 以及本次查询 `object_kinds` 所涉内容类别（检索 `message` 必含 `"message_content"`，检索 `strand`／`space` 必含 `"strand_content"`；`purposes[]` 仅作展示说明，**MUST NOT** 参与授权判定或替代 `data_classes`）时，才允许建立明文索引并执行该操作；返回非空 `matches[].snippet` 另须同一有效条目在 `data_classes`（及 `search_policy.data_classes`）中显式包含 `"search_snippet"`，否则 MUST 省略 `snippet`。对任何未满足上述机器谓词的已激活 MLS E2EE Realm、Direct Conversation 或个人 Sidecar，Station MUST 保持零明文索引，并确定性拒绝该请求，返回 HTTP `403`（`error_code: "capability_denied"`，`reason_code: "encrypted_scope_server_search_forbidden"`）。
2. **逐页实时披露重验**：首页查询与每一次携带 `cursor` 的续页请求，均 MUST 在当前权威读取切面实时重验调用方在 `{realm_id}` 的有效 `member_state`、目标 `Space` / `Strand` 读取权限、`history_access`（含 `since_join` 入群位置下界）、`moderation_state` 读取封禁及 `object_redaction` 撤回状态；在首页与续页之间已失权、撤回或被封禁的命中项 MUST 立即从返回页剔除，不得凭索引快照或旧游标放行。项目 Realm 检索不得并入任何挂载于同项目的个人 Sidecar 私有内容。
3. **1-RTT 原签证据携带与非权威摘要隔离**：响应 `matches[]` 每项必带精确提交坐标 `{object_ref, scope_ref, event_id, commit_id, stream_position, created_at}`；可选 `snippet` 仅为 UI 预览辅助提示，绝不具备协议事实权威；当请求设置 `include_committed_events: true` 时，Station 在同一响应项内联返回完整原签 `committed_event`（`CommittedEventView`），使客户端无需二次往返即可直接核验原签与提交坐标。

## 5. Result Semantics

Search hit 永远不是权限证明。展示 hit 前，客户端或受托 projection MUST 重新解析目标对象状态，并检查 redaction、expiry、moderation、history visibility、成员资格和 capability。检查失败时，结果必须被省略或替换为不可泄露存在性的固定 stub。该不变量由 `ak.vector.search.result_not_authz_proof.v1` 覆盖。
