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
Station 基线操作包 `ak.operation_bundle.station.core_base.v1` 提供此操作。请求按 closed
`service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody` 的请求体直接是原签 EventEnvelope，不增加 `event` 包装。该事件，其 `kind`
是 §1 的六类之一。服务 MUST 按 §2 验证已认证 caller 是 Event 的实际签名 actor，并逐字校验原签 Event。
按 `storage_owner.account_id_source` 选出的 AccountId 的 `station_id` MUST 等于本服务，否则返回
`param_invalid` 且零写入。通过校验后，在同一私有事务求值 `concurrency`、保存 `value_projection` 和首次接纳响应。
该操作不产生 StreamCommit，也不进入任何 commit stream。

响应 `ActorPrivateEventSubmitResponseBody` 由 `event_kind` 判别，`accepted_event_id` 始终指向提交的 Event：

| Event | 附加响应字段 |
| --- | --- |
| `ak.device.push_route` | `revision`（`nonnegative_int64_decimal` 正十进制字符串 `"1".."9223372036854775807"`；独立提交面仅重放已接纳 exact `event_id`，见 §3.3） |
| `ak.agent.participation.set` | `revision`（`nonnegative_int64_decimal` 正十进制字符串 `"1".."9223372036854775807"`，与 `agent_participation_view.revision` 同域；首次写 `expected_server_revision="0"`，后续原样回送 `next_replace_input.expected_server_revision` 直至 `"9223372036854775806"`，达 `"9223372036854775807"` 时读取视图省略 `next_replace_input` 且禁止继续递增） |
| `ak.account_data.set` | `revision`（`nonnegative_int64_decimal` 正十进制字符串 `"1".."9223372036854775807"`）和 `updated_at`，包括有版本的物理删除 tombstone |
| `ak.read_cursor.advance` | `marker`，类型为 `read_cursor_marker`，取首次接纳时的胜出游标 |
| `ak.agent.action_request`、`ak.agent.action_reject` | 无 |

**闭合四族 HTTP 409 冲突响应体（normative）**：`ak.self.actor_private_events.command.submit.v1`返回 HTTP 409 时，Problem JSON 遵循 [`account-data-operations.schema.json#/$defs/actor_private_submit_conflict_response_body`](../../artifacts/schemas/account-data-operations.schema.json) 的闭合分派，所有修订字段统一使用 `nonnegative_int64_decimal`，使客户端无需额外 round-trip 即可对齐最新私有前态：

- **Account Data CAS 冲突**（`account_data_revision_problem_extensions`）：携带 `{account_data_key, current_revision, current_entry?}`（当前为 tombstone／从未写入时省略 `current_entry`）；
- **Agent 参与度 CAS 冲突**（`agent_participation_revision_problem_extensions`）：携带 `{current_revision, current_selection?}`；
- **设备推送路由 CAS 扩展**（`device_push_route_revision_problem_extensions`）的字段为 `{device_id, push_route, current_revision}`。独立提交只允许精确重放，不接纳新路由。内联注册与注销另按 `push_device_registration_conflict_response_body` 执行，CAS 只披露 `current_revision`，其它冲突仅返回基础 Problem。
- **Agent 动作请求工作流冲突**（`agent_action_workflow_problem_extensions`）仅在本人可见且已非 `pending` 时随 `409 failed_precondition` 返回 `{request_id, workflow_revision, current_workflow_state}`，状态限 `approved`、`rejected`、`closed_expired`。缺失目标返回基础 Problem，禁止披露未授权工作流。两支均为 `fail_terminal_no_retry`。
- 非 CAS／非工作流快照类 409（如异字节复用 `event_id` 的 `duplicate_conflict`，或独立提交新 `ak.device.push_route` 的 `failed_precondition`）返回闭合基础 Problem 对象。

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
| `ak.agent.action_reject` | `envelope.actor_id.account_id` | `(controller AccountId, agent_id, rejection_handle)` | rejection-id create-once + target-state CAS |
| `ak.agent.participation.set` | `envelope.actor_id.account_id` | `(controller AccountId, agent_id, target_scope)` | `expected_server_revision` CAS |
| `ak.device.push_route` | `payload.account_id` | `(AccountId, device_id, push_route)` | `expected_server_revision` CAS |
| `ak.read_cursor.advance` | `envelope.actor_id.account_id` | `(AccountId, realm_id, canonical read_scope)` | stream_position → HLC → JCS(endpoint) → advance Event ID |

### 3.1 Account Data（含个人 blocklist）

个人 blocklist 不是独立 Event kind：它只是 account-data key `ak.account.blocklist` 的加密值，唯一写入方是
`ak.account_data.set`，按下文 server-revision CAS 整值替换；明文形状见
[`../discovery/client-preferences.md` §3.5](../discovery/client-preferences.md)。`entries=[]` 是有效的空列表，不是删除共享事实。

`ak.account_data.set` 在 `body`、`encrypted_payload`、`tombstone` 中恰选一支，按原签 `payload.key` 查
`account-data-key-registry.json`。值写入要求 `holder_self_operations` 包含 `put`。物理删除要求
`tombstone: true`、`holder_self_operations` 包含 `delete` 且 `deletion_mode=physical_delete`。
`value_tombstone` key 的物理删除请求返回 `failed_precondition`。Station-CAS key 和 Agent 会话对
`controller_private` key 的写入都 MUST 零效果拒绝。

接受后 revision 等于 `checked_add(expected_server_revision, 1)`。CAS 失配返回 `cas_conflict`，并在 Problem 顶层附带
`account_data_revision_problem_extensions` 的 `account_data_key`、`current_revision`（`nonnegative_int64_decimal`）和 live 时的 `current_entry`。`updated_at` 投影取 payload 中已签名的值，省略时取已签名 Event
envelope 的 `created_at`。服务端不得合并 opaque encrypted bytes。tombstone GC 后仍必须保留 revision
high-water。

### 3.2 Sidecar 私密提案

自有 Agent 向主人交付私密提案使用现有个人 Sidecar 的标准 MLS Message，沿已有成员、设备／Agent 授权、密文耐久与恢复合同发送和接收。提案保持普通可读消息；v1 不提供自动导入可编辑草稿的专用协议，也不创建独立 HPKE pending-intent、AccountSubscribe 顶层通道或 AccountData 草稿键。离线恢复沿原 Sidecar 消息恢复，不以项目状态不明推断撤权。需要发布时，主人使用当前目标 scope 权限明确构造并签署正式 Event；纪要仍按独立 synthesis CAS 校验。未来若增加多设备可编辑导入，必须先证明离线恢复、到期与最多导入一次，不能恢复一套未经闭合的平行交接状态机。

### 3.3 Push route

`ak.device.push_route` 的 active 与 revoked 是互斥 whole-value，唯一 CAS 字段是 `expected_server_revision`（`nonnegative_int64_decimal`），接受后 revision 单调加 1。revoked tombstone 必须移除 target、gateway、encryption key、capabilities 与 expiry。任何 route queue / gateway 可见动作都必须发生在私有 CAS 成功之后；CAS 或 owner binding 失败时不得先行注册或撤销 provider route。

**内联准入专属约束（normative）**：首次写入及任何新修订的 `ak.device.push_route` **仅允许**通过 `ak.edge.push.device_registration.command.register.v1` 或 `ak.edge.push.device_registration.command.unregister.v1` 内联提交，按 [推送注册](../discovery/push-notifications.md) §3.1／§3.2 核对 `registration_intent_digest`、冻结网关交接并按步骤核销。独立提交面 `ak.self.actor_private_events.command.submit.v1` **仅允许**重放已由内联注册／注销接纳的 exact `event_id`（canonical Event bytes 完全相同时幂等重放首次保存的响应；同 `event_id` 异字节返回 `409 duplicate_conflict`）；任何未在内联入口接纳过的初始或新修订 `ak.device.push_route` 经独立提交面送入时，MUST 以 HTTP `409 failed_precondition` 且 `reason_code="push_route_inline_registration_required"` 零效果拒绝。私有 revision 仅记载本站已接受的意图，不单独构成公共 Gateway 已安装证明。

### 3.4 Read cursor

`ak.read_cursor.advance` 只接受本人完整账号原签，`envelope.actor_id.kind` 必须为 account，提交站须等于账号 station_id。Realm 主体与 Ghost 均不得写入。Human 核验当前设备授权，从已验方法片段导出 `{kind:"device",device_id}`。Owned Agent 必须处于 active，核实当前已接纳的 `ak.agent.key.authorize`、Controller 活性和会话操作 `ak.self.actor_private_events.command.submit.v1`，从已验方法导出 `{kind:"agent_runtime",verification_method}`。目标位置须在同一截点的 Agent 与当前有效 Controller 可见性交集内，只限业务 Realm 或同站已启用的个人 Sidecar 自身流。胜出 marker 省略会话绑定的账号，保留完整 endpoint。仅 Human 账号为其它活跃设备创建更新，Agent 不生成设备消息，也不投递给主人。该事件不使用 revision CAS。服务只在所属业务 Realm 流已持有前缀查位置。未命中统一 temporarily_unavailable，严禁跨流探测。命中但超出可读区间按 param_invalid 拒绝，均零写入。按[已读规则 §6.5](../discovery/read-receipts.md) 的唯一顺序归并。保存已验目标坐标、原 payload、胜出 advance 标识及信封 created_at，与逐身份的 winner_sequence、首次回执和待投递记录原子落盘。updated_at 只从胜出信封 created_at 派生，序号与派生时间不写入原签 payload。

### 3.5 Agent 私有参与度与动作请求待办

- **`ak.agent.participation.set`**：由 controller 设备在 `(controller AccountId, agent_id, target_scope)` 槽位上按 `expected_server_revision`（`nonnegative_int64_decimal`，首写 `"0"`）执行 CAS 整值更新；修订失配返回 `409 cas_conflict` 并携带 `agent_participation_revision_problem_extensions`（`{current_revision, current_selection?}`）。
- **`ak.agent.action_request` 与 `ak.agent.action_reject`**：在 controller 归属站 H 的 `(controller AccountId, agent_id, request_id)` 工作流槽位上维护私有待办。`ak.agent.action_request` 按 canonical Event digest 执行 create-once 准入，落盘初始 `pending` 状态与单调 `workflow_revision`（`"1"`），同事务签发并保存 `home_request_attestation` 与 `home_request_descriptor`（见 [`../authz/constraint-schema.md` §9.2.6](../authz/constraint-schema.md#926-三种审批形状的边界normative)）；`ak.agent.action_reject` 按 `rejection_handle` create-once 结合目标 `pending` 态 CAS 将本地待办推进为 `rejected`（若本人可见的目标请求已非 `pending`，返回 `409 failed_precondition` 并携带 `agent_action_workflow_problem_extensions` 的 `{request_id, workflow_revision, current_workflow_state}`）。非本地显式 `reject` 的待办收口（跨站／同站 `approved` 或逾期 `closed_expired`）仅在 H 强制先读 exact 返回匹配 present，或得到 never_written 并确认越期后同任期 G 紧接返回匹配 settle 决定时，按匹配 workflow_revision 推进 pending。失答或交接重读，404 不推断终态，退群且越期可停止提醒但须保留 pending 与去重记录。已 rejected 的自助结算本地返回 409 failed_precondition，零外发。controller 设备冷启动或断线重连通过 `ak.self.agent.action_request.read.list.v1` 按绑定同一有界快照切面的分页游标拉取待办，并在末页（`has_more=false`）消费 `subscribe_after_cursor` 无缝衔接 `AccountSubscribe` 增量帧，零漏项、零乱序覆盖。

## 4. 门禁要求

`tools/artifact_lint:effect_ownership` 必须拒绝：未知或 inactive Event kind、漏 branch、重复或孤儿
branch、`effect_ownership` 指向错误 service、错误 account owner source、shared/private scope
混用、不可解析 value schema、未知 merge kind，以及任一结构字段缺失或开放。实现声称支持这些 Event
前，必须能按 registry 逐字段重建同一 key、projection、write condition 与 rejection outcome。
