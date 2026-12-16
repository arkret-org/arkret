---
title: Actor-private Event 持久效果合同
status: candidate
normative: true
stability: v1
updated: 2026-09-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **MUST NOT** / **SHOULD** / **MAY**）按
[`../conformance/normative-language.md`](../conformance/normative-language.md) 解释。

## 1. 范围与 canonical 真源

本章闭合六个 `wire_scope=actor_private_event` Event 的持久效果：

- `ak.account_data.set`
- `ak.agent.action_reject`
- `ak.agent.action_request`
- `ak.agent.participation.set`
- `ak.device.push_route`
- `ak.read_cursor.advance`

它们的 canonical owner directory 是
[`contract-registry.json#service_contracts`](../../artifacts/registry/contract-registry.json) 中的
`ak.actor_private.effects.v1`；每个 branch 必须以 `event_kind` 精确选择
`event_kind_registry.actor_private_contracts.event_writes` 的一个结构化合同。该合同的
`storage_owner`、`unique_key`、`value_projection`、`field_maintenance`、`concurrency`、
`exact_retry`、`rejection` 与 `shared_realm_effect` 是实现必须直接消费的规范字段。正文不得以
另一组 selector、owner 或 merge 规则覆盖它们。

六种效果都由所选完整 `AccountId` 的 `station_id` 承载在 account-private store。选择
`AccountId` 的字段来源因 Event 而异，必须读取各 branch 的 `storage_owner.account_id_source`，不得
把当前接收 Station、裸 principal DID、Realm governance Station 或调用端 origin 当作 owner。
成功写入可以向该账号的已授权设备同步，但 **MUST NOT** 写 Realm current state、推进 Realm
reducer checkpoint、进入 federation payload，或以 StreamCommit 作为其私有状态的 CAS head。

## 2. 共同事务规则

实现 **MUST** 先完成 Event envelope、payload schema、signer/owner binding、能力与领域准入，再在一个
私有事务中评估 `concurrency` 并写入 `value_projection`。`field_maintenance` 中的每个 target 都必须从
登记 source 维护；实现不得从数据库默认值、当前会话或自由推断补出 wire 决定的字段。

每个 branch 的 exact retry identity 是 `envelope.event_id` 与 canonical Event bytes 的组合。同一组合
重放 **MUST** 返回第一次保存的 outcome，不再次递增 revision、转换 workflow、fanout、生成通知、
调用 push gateway 或重算 badge。同一 Event identity 不同 bytes 必须 `duplicate_conflict`；占用同一
CAS revision / create-once key 的不同 Event 按 branch 的 `concurrency.conflict` 拒绝。

### 2.1 提交面（normative）

六种 actor-private Event 统一提交到 `ak.self.actor_private_events.command.submit.v1`（`POST /_arkret/self/actor-private-events`）。
Station 基线操作包 `ak.operation_bundle.station.http_core_active.v1` 提供此操作。请求按 closed
`service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody` 的请求体直接是原签 EventEnvelope，不增加 `event` 包装。该事件，其 `kind`
是 §1 的六类之一。服务 MUST 按 §2 验证已认证 caller 是 Event 的实际签名 actor，并逐字校验原签 Event。
按 `storage_owner.account_id_source` 选出的 AccountId 的 `station_id` MUST 等于本服务，否则返回
`param_invalid` 且零写入。通过校验后，在同一私有事务求值 `concurrency`、保存 `value_projection` 和首次接纳响应。
该操作不产生 StreamCommit，也不进入任何 commit stream。

响应 `ActorPrivateEventSubmitResponseBody` 由 `event_kind` 判别，`accepted_event_id` 始终指向提交的 Event：

| Event | 附加响应字段 |
| --- | --- |
| `ak.device.push_route` | `revision`（安全正整数 `1..9007199254740991`） |
| `ak.agent.participation.set` | `revision`（规范正有符号 64 位十进制字符串 `"1".."9223372036854775807"`，与 `agent_participation_view.revision` 同域；首次写 `expected_server_revision="0"`，后续原样回送 `next_replace_input.expected_server_revision` 直至 `"9223372036854775806"`，达 `"9223372036854775807"` 时读取视图省略 `next_replace_input` 且禁止继续递增） |
| `ak.account_data.set` | `revision`（至少 1）和 `updated_at`，包括有版本的物理删除 tombstone |
| `ak.read_cursor.advance` | `marker`，类型为 `read_cursor_marker`，取首次接纳时的胜出游标 |
| `ak.agent.action_request`、`ak.agent.action_reject` | 无 |

落后的游标候选仍可接纳为 no-op，响应保留当时的胜出 marker。任一分支的 exact retry MUST 重放首次保存的响应。
Account Data 响应省略 key 和内容。只读恢复仍通过 `GET /_arkret/self/account-data`、`GET /_arkret/self/account-data/{account_data_key}`
和 `GET /_arkret/self/read-cursors`。

`ak.self.events.command.submit.v1` 与 peer Event ingress 只接纳 shared durable Event：收到任一 `wire_scope=actor_private_event`
的 kind MUST 以 `unsupported_event_kind` 零写入拒绝，不得把它写入 StreamCommit coverage。

所有 `rejection.conditions` 都是写前条件。任一条件失败时 `side_effects="zero"`：不得写值、revision
high-water、tombstone、workflow state、幂等 outcome、queue/gateway effect、device fanout 或 shared
Realm 状态。只有 exact retry 命中已经存在的相同 outcome 时可以读取并返回它；这不是新副作用。

## 3. 六个 branch 的闭合语义

| Event | owner AccountId 来源 | 唯一键摘要 | 并发 / merge |
| --- | --- | --- | --- |
| `ak.account_data.set` | `envelope.actor_id.account_id` | `(AccountId, payload.key)` | `expected_server_revision` CAS |
| `ak.agent.action_request` | `payload.controller_account_id` | `(controller AccountId, agent_id, request_id)` | canonical Event digest create-once |
| `ak.agent.action_reject` | `envelope.actor_id.account_id` | `(controller AccountId, agent_id, rejection_id)` | rejection-id create-once + target-state CAS |
| `ak.agent.participation.set` | `envelope.actor_id.account_id` | `(controller AccountId, agent_id, target_scope)` | `expected_server_revision` CAS |
| `ak.device.push_route` | `payload.account_id` | `(AccountId, device_id, push_route)` | `expected_server_revision` CAS |
| `ak.read_cursor.advance` | `envelope.actor_id.account_id` | `(AccountId, realm_id, canonical read_scope)` | causal → concurrent HLC → equal-HLC device id |

### 3.1 Account Data（含个人 blocklist）

个人 blocklist 不是独立 Event kind：它只是 account-data key `ak.account.blocklist` 的加密值，唯一写入方是
`ak.account_data.set`，按下文 server-revision CAS 整值替换；明文形状见
[`../discovery/client-preferences.md` §3.5](../discovery/client-preferences.md)。`entries=[]` 是有效的空列表，不是删除共享事实。

`ak.account_data.set` 在 `body`、`encrypted_payload`、`tombstone` 中恰选一支，按原签 `payload.key` 查
`account-data-key-registry.json`。值写入要求 `holder_self_operations` 包含 `put`。物理删除要求
`tombstone: true`、`holder_self_operations` 包含 `delete` 且 `deletion_mode=physical_delete`。
`value_tombstone` key 的物理删除请求返回 `failed_precondition`。Station-CAS key 和 Agent 会话对
`controller_private` key 的写入都 MUST 零效果拒绝。首次 draft 消费仍按 §3.2 与写入同一事务完成。

接受后 revision 等于 `expected_server_revision + 1`。CAS 失配返回 `cas_conflict`，并在 Problem 顶层附带
`account_data_revision_problem_extensions` 的 `account_data_key`、`current_revision` 和 live 时的 `current_entry`。`updated_at` 投影取 payload 中已签名的值，省略时取已签名 Event
envelope 的 `created_at`。服务端不得合并 opaque encrypted bytes。tombstone GC 后仍必须保留 revision
high-water。

### 3.2 Sidecar 私密提案

自有 Agent 向主人交付私密提案使用现有个人 Sidecar 的标准 MLS Message，沿已有成员、设备／Agent 授权、密文耐久与恢复合同发送和接收。提案保持普通可读消息；v1 不提供自动导入可编辑草稿的专用协议，也不创建独立 HPKE pending-intent、AccountSubscribe 顶层通道或 AccountData 草稿键。离线恢复沿原 Sidecar 消息恢复，不以项目状态不明推断撤权。需要发布时，主人使用当前目标 scope 权限明确构造并签署正式 Event；纪要仍按独立 synthesis CAS 校验。未来若增加多设备可编辑导入，必须先证明离线恢复、到期与最多导入一次，不能恢复一套未经闭合的平行交接状态机。

### 3.3 Push route

`ak.device.push_route` 的 active 与 revoked 是互斥 whole-value。其唯一 CAS 字段是
`expected_server_revision`；接受后 revision 加一。revoked tombstone 必须移除 target、gateway、
encryption key、capabilities 与 expiry。任何 route queue / gateway 可见动作都必须发生在私有 CAS
成功之后；CAS 或 owner binding 失败时不得先行注册或撤销 provider route。首次写入仅允许由注册或注销请求内联提交，按 [推送注册](../discovery/push-notifications.md) §3.1 核对原签意图、冻结交接并按当前步骤核销。私有 revision 记载已接受的意图，不能作为网关已安装的证明。

### 3.4 Read cursor

`ak.read_cursor.advance` 只接受本人账号设备原签。账号取信封 actor，Realm 取 `scope_ref.realm_id`，设备取已验证的 `producer_proof.verification_method` 片段。任一缺失、非设备签名或跨账号、跨 Realm 均拒绝。本人 marker 省略可由当前会话唯一恢复的 actor，必须保留胜出设备。该事件不使用 revision CAS。服务先比较 position 的支配关系：两个 position Event 提交在
同一 `CommitStreamRef` 上时 `stream_position` 大者支配；不同 stream 或同一 Event 互不支配，才比较 HLC，HLC
相等才以 `device_id` 字典序决胜（[`../discovery/read-receipts.md` §6.5](../discovery/read-receipts.md)）。
Station 不持有 position 的已提交坐标时以 universal `temporarily_unavailable` 零写入拒绝，不能改变 durable
winner。winner 保存原 payload、winning Event identity 与其
envelope `created_at`；后者只投影为 read-marker / device-message 的 `updated_at`，不得写回
`ak.schema.read_cursor.v1` payload。

## 4. 门禁要求

`tools/artifact_lint:effect_ownership` 必须拒绝：未知或 inactive Event kind、漏 branch、重复或孤儿
branch、`effect_ownership` 指向错误 service、错误 account owner source、shared/private scope
混用、不可解析 value schema、未知 merge kind，以及任一结构字段缺失或开放。实现声称支持这些 Event
前，必须能按 registry 逐字段重建同一 key、projection、write condition 与 rejection outcome。
