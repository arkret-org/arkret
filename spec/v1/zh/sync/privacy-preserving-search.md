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

搜索不是 Arkret 真相源。客户端本地搜索、受托 search / projection 服务和 directory search 都必须回到 signed Event、fixed reducer semantics、Realm policy 与对应 stream 的 StreamCommit position 校验结果。

v1 仅允许自愿声明 `ak.profile.search.client_index.v1` 的客户端同步加密索引。full_client 不要求上传。本地搜索默认只保留在设备。

任何接收 plaintext、可逆摘要、embedding 或用户可读 snippet 的服务仍必须通过 `plaintext_visible_services` 授权；本文 profile 不得被用来绕过该要求。Directory search、本文的 privacy-preserving search 与 bridge interop 三类检索面 MUST 保持隔离、互不泄露私有 plaintext；该不变量由 `ak.vector.search.surface_separation_no_plaintext_leakage.v1` 覆盖。

## 2. Client Encrypted Index

客户端加密索引只写 `ak.search.index_manifest.<scope_key>`，后缀为 `derive_account_data_key(RFC8785_JCS(["ak.search.index_manifest.v1", scope_ref]))`。完整清单只携一个 scope_ref，普通协作与 Direct 用 {kind:"realm", realm_id}，已激活聊天 MLS 的私人流用 {kind:"realm",realm_id}。禁止 PCR、realm_control 及通话组。解密后 MUST 重算并逐字核对存储键。每个分片携带不透明 shard_key、上传回执原样返回的 blob_ref 及下列私有参数。不得从明文词项、对象或消息 ID 直接派生 shard_key。按 BlobRef 标明的 SHA-256 或 BLAKE3 校验实收密文，认证解密后重验同流、历史下界与源内容当前可见性。

私人明文索引留在归属站 H，升级后旧索引停止收录，历史按原读取下界裁剪。游标绑定实际流、准入世代与索引代次，世代变化拒绝旧游标和越界分片。项目查询、计数和分页不并入私人命中；录音、转写和纪要另验段读权。

托管服务只能返回 encrypted shard / manifest bytes，MUST NOT 返回 hit、ref、snippet、score 或 term-level metadata。客户端解密后仍必须按当前 Realm policy、history visibility、redaction、expiry 和 local capability state 过滤。

每片明文不超过 1,048,576 字节。采用 [文件传输](../models/file-transfer.md) 的私有交钥和整件加密，存储侧仅声明 `ak.blob.whole_file_aead.v1`。每片使用独立随机 32 字节密钥和 24 字节随机 nonce，固定使用 `ak.aead.xchacha20_poly1305.v1`。key_base64url、nonce_base64url 均为无填充 Base64URL，二者与 format_id 仅存于加密清单内。AAD 固定为 `RFC8785_JCS(["ak.search.index_manifest.v1", account_id, scope_ref, index_generation, shard_key, format_id])`，禁止套用文件 transfer_id。先验证密文摘要再认证解密。未知格式只允许本地重建，禁止执行外来代码或覆盖未知清单。

先上传新片，再按整键 CAS 发布新代清单。响应丢失先重读核对获胜清单，未确定胜负不得清理任何可能仍被引用的分片。获胜后释放已确认不再引用的旧片，按既有引用计数回收。撤权、撤回、过期、恢复或换钥时立即停用受影响的旧代结果，只用仍可见内容重建，未满足 recovery_unlock 写门时不得发布。加密不隐藏上传大小和时间。

## 3. 候选能力

`ak.profile.search.blind_index.v1` 与 `ak.profile.search.forward_private.v1` 仅为候选。不得发布、协商或接受其查询，能力选择返回 unsupported_feature，非法闭合字段返回 schema_violation。公开目录检索不受影响。候选能力拒绝及过期结果不得披露见 `ak.vector.search.blind_index_stale_posting_fail_closed.v1`。

## 4. Realm Search Policy

`ak.realm.settings.update` 写入 Realm policy current state。默认行为是 fail closed：未声明允许的受托 search 服务不得接收 plaintext 或可逆派生数据，也不得接收 blind-index token。

enabled_profile_refs 仅可为空或包含单个 client_index 完整标识，空集关闭同步。allowed_service_ids 和 data_classes 不授予明文访问权，仍须通过独立披露门。禁止使用 blind_tokens、leakage_class 或 token_rotation_cadence_ms 作为活动策略字段。

## 5. Result Semantics

Search hit 永远不是权限证明。展示 hit 前，客户端或受托 projection MUST 重新解析目标对象状态，并检查 redaction、expiry、moderation、history visibility、成员资格和 capability。检查失败时，结果必须被省略或替换为不可泄露存在性的固定 stub。该不变量由 `ak.vector.search.result_not_authz_proof.v1` 覆盖。
