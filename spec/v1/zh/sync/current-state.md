---
title: 服务器当前结果与有界基线
status: candidate
normative: true
stability: v1
updated: 2026-10-18
sidebar:
  label: 当前结果与基线
---

本文规范用语遵循 [规范性语言](../conformance/normative-language.md)。

## 快照与精确读取的值投影

`current_state_registry.snapshot_projections` 逐族规定完整物化形状及恢复路径。状态写入的 `value_schema_ref` 约束完整物化结果。快照与精确读取只使用 `current-state.schema.json` 登记的紧凑 `value`。选择器来自同一条目，Realm 来自已验证的快照或精确读取绑定。一般策略与恢复策略由互斥的规则集和恢复方法结构区分。未登记的族原样传递。

发送端先核对完整物化对象与选择器、Realm 的所有绑定，冲突必须拒绝。删除 `restore` 的键并保留其他成员及其缺席状态。接收端拒绝重复键或覆盖恢复字段，按路径恢复；`constant` 从物化 Schema 同名属性的 `const` 取得。恢复后必须再通过完整 Schema、跨字段检查及历史授权验证，方可使用或验证原签。未能确定绑定或缺少上下文时拒绝，不猜测缺省值。带实体标识的当前对象须在投影前按已接纳创建结果物化标识。关系的冲突域提供种类和起点，不能推导关系本身的标识。可缺席的 Realm 绑定不得凭周围 Realm 补造。

快照签名、快照标识及其状态摘要均在紧凑编码上计算。单独传输的原签对象仍须完整。用于变更比较的当前值摘要对已登记投影取紧凑值，选取对象必须同时绑定原选择器和作用域，禁止以相同摘要跨对象复用授权。

## 1. 权威来源

治理 Station 按目标 stream 的 StreamCommit 顺序接纳 Event，并在同一事务内更新该领域的当前结果。客户端 MUST
把 Station 返回的 current state 作为共享状态的当前权威视图；Event timeline 用于审计与内容读取，不要求客户端
重放 Event 来恢复共享状态。

Realm 与每个 Sidecar 分别拥有独立 commit stream。当前结果响应携带本次视图所覆盖 stream 的
`stream_heads[]`；不同 stream 之间不存在隐含总顺序。producer Event 不携 predecessor，只有 StreamCommit 的
`previous_commit_id` 串联同一 stream。

机器合同为
[current-state-registry](../../artifacts/registry/contract-registry.json)、
[current-state schema](../../artifacts/schemas/current-state.schema.json) 与
[account-current-state schema](../../artifacts/schemas/account-state-view.schema.json)。实现 MUST NOT 发明协议级通用状态键、
通用合并算法或客户端求值规则。

**value 形状的唯一命名方式（normative）**：current state 的 value 形状由该 family 的
写入的 `value_schema_ref` 定义完整物化对象。紧凑值按 `snapshot_projections` 的 `restore` 规则恢复。
策略族使用同一 `policy` 选择器，紧凑值按 `rules` 与 `methods` 互斥识别普通策略和恢复策略。
两项同时存在或均缺失时不得恢复。
`ak.schema.current_state.v1` 标识整份 current-state schema。

## 2. 领域 selector 与 revision

`mls_group` 精确选择器只接受普通协作群或双人会话的 Realm scope_ref。self 外层必须是同 Realm stream，peer 外层 realm_id 必须相等。
Call、控制域和创世 scope 不合法，私人 Sidecar 不经该路径或 peer 转发。G 与跨站交付的 H 必须在同一权威切面核当前成员读取权；
未知、未授权、已离群或混入私人 Realm 统一返回 404 not_found。完整切面证明从未激活才返回 never_written，存在时返回 present 和
完整 current_mls_group（含创世 EventId、当前 epoch 及密钥访问版本），两者均携 governance_generation 和 effective_stream_head。
交接未决或切面不可用为 revision_unavailable。单键读取无需访问 readable_floor 前的原件，不能替代创世回执或私钥恢复。

每条结果是一个 closed typed object，包含领域 `selector`、`revision` 与完整领域值。v1 登记的 selector kind 为：

- `realm_actor_identity`、`realm_actor_control`、`realm_actor_manager`、`realm_actor_status`、`realm_actor_device_generation`、`realm_actor_device_authorization`、`realm_actor_device_revocation_proposals`、`realm_actor_profile`、`realm_actor_recovery`：按完整 realm ActorId 和族内 selector 选择私有 current；只通过 Realm actor exact material 披露，不能使用普通成员基线或通用 current 读取。
- `realm_ghost_status`：按完整 `realm_ghost_id` 选择私有 current，只经具名 Ghost 审计 material 披露。
- `realm_profile`：当前 Realm profile；
- `calendar_schedule_source`：以 strand_id 选择与该 Strand current 同一 stream／revision 的最小日程来源与加密重建上下文，见 [Calendar §6](../models/calendar-event.md)；
- 以下十四个是 **per-Realm 单例 Realm facet**，subject 为 JSON null
  （[`../conformance/encoding.md` §9.5.1](../conformance/encoding.md) 禁止把 envelope 的
  `realm_id` 再写进 subject），各由同名 facet Event kind 单独承载：
  `realm_schema`、`realm_join_rule`、`realm_discovery`、`realm_alias`、`realm_policy_bundle`、
  `realm_asset_privacy_policy`、`realm_plaintext_visible_services`、`realm_media_service`、
  `realm_preview_policy`、`realm_tombstone`、
  `realm_set_default_strand`、`realm_archive`、`realm_freeze`。
  最后两个是**可逆对**：`realm_archive` 由 `ak.realm.archive` / `ak.realm.restore` 写
  `{archived}` 的 true / false，`realm_freeze` 由 `ak.realm.freeze` / `ak.realm.unfreeze` 写
  `{frozen}` 的 true / false，效果由 event kind 本身确定，payload 只带可选 `reason`
  （[`../models/realm-and-space.md` §2.6.0](../models/realm-and-space.md) 的表为 normative）。
  值是单成员对象而不是裸布尔，理由与 `space_parent` 相同：裸标量没有字段可供 CAS 谓词指名。
  这两条**不解除**终态、redaction、另一道 gate 或任何 capability 上限；Realm 没有 materialized
  `state` 成员，所以 archive 不是对象 lifecycle 而是一条 facet；
- `scope_read_receipt_policy`：以签名 Event 的完整 `scope_ref`（Realm）为 selector subject，
  source stream MUST 对应该 exact scope。唯一写者 `ak.scope.read_receipt_policy` 整值置换 disclosure/visibility，
  各 scope 独立，无父子继承或取更严。已验证完整 scope 基线证明 never-written 才解释默认值；
  无权、未知或缺读取证据不能当作默认，见 [read-receipts §2.5](../discovery/read-receipts.md)；
- `mimi_room_binding`：以 MIMI room URI `payload.mimi_room_uri` 选择一条 MIMI 房间绑定
  （见 [`../extensions/mimi-interop.md` §3](../extensions/mimi-interop.md)）；subject 是外部 room URI
  而**不是** Arkret id——同一 Realm / Strand 可被绑进多个 room，该值是向 MIMI 的投影，从不是 Arkret 侧的真相；
- `consent`：以完整 `payload.peer.actor_id` 选择 holder PCR 唯一许可集合，value 为完整 permissions，empty 保留真实 revision；只有原签 `ak.consent.replace` 全份替换，无独立 ID／status／any。见 [Consent §2](../identity/consent-model.md)。peer 永不可读；

- `moderation_state`：以被裁决对象 `payload.target_ref` 的 canonical string 选择该 target 的
  committed moderation 断言集合（见 [`../governance/content-moderation.md` §5.3](../governance/content-moderation.md)）；
  值是 `keyed-set projection` 的 dot 集合，`ak.moderation.decision`、`ak.moderation.decision.lift` 与 `ak.moderation.review.resolve`
  **都是 `keyed_set_add`**——lift 是再加一条断言而不是删掉原 dot，因为多个 issuer 的 record 可以同时 active
  （[`../models/common-fields.md` §2](../models/common-fields.md) 的 join 是唯一真源）；
  active record 筛选与 `hard_deny > quarantine > require_review > none` 折叠都是读侧折叠，不是存储状态；
- `object_redaction`：以被裁剪对象 `payload.message_id`（`ak.message.redact`）或 `payload.target_ref`
  （`ak.redaction`）选择该对象上的 redaction 断言集合
  （见 [`../models/event-and-patch.md` §4.2.4](../models/event-and-patch.md)）；两种拼法各自成 subject，
  从不合并；值是 `keyed-set projection` 的 dot 集合，两个 kind **都只能 `keyed_set_add`**——
  同一对象上可以并存多条 redaction，协议不为它们定义任何排序或择一规则（`ak.message.redact` 的 Message
  主体是例外：撤回是 Message 终态，至多一个 dot，见 [`../models/strand-and-message.md` §9.5.1](../models/strand-and-message.md)），
  因此这里既没有"最后一条生效"也没有单值 `redaction_event_id`；`ak:event:` 目标只裁剪该 Event 自身；
- `policy`：以 `payload.policy_id` 选择一份 Policy 文档整体，由 `ak.policy.set` 单一写者整体置换
  （见 [`../models/governance-objects.md` §3.2](../models/governance-objects.md)）；
  `rules[]` 是该值的必填非空成员，优先级与 `default_effect` 求值全在这份文档内进行，
  因此单条 rule **不是**自己的 subject——`PolicyRule.rule_id` 是文档内局部符号，不命名任何结果，
  改一条 rule 也是把整份被授权的 Policy 文档经 `ak.policy.set` 重新提交；
- `policy_action`：`ak.policy.action` 的 action 审批**配置**，whole-value set。
  selector 按 payload 顶层 `policy_id` / `action_id` 的 closed XOR 带标签分成两支：
  `policy_ref` 取 `(policy_id, value.action)`，`realm_action` 取 `(action_id)`；
  两支是两个命名空间，MUST NOT 无标签合并（见 [`../models/governance-objects.md` §3.4](../models/governance-objects.md)）；
- `realm_link`：以 `(target_realm_id, link_kind)` 选择一条 Realm 间链接
  （见 [`../models/realm-links.md` §5](../models/realm-links.md)）；
- `member_state`：以完整 `actor_id` 选择成员状态；
- `agent_interaction`：以完整 `agent_account_id` 选择本 Realm 的 Agent 模式，value 为
  `{controller_account_id,interaction_mode}`，由 `ak.agent.interaction.set` 单一 whole-value writer 写入，
  controller-only proof 与 expected_commit_id CAS 见 [Agent 交互](../models/agent-interaction.md)。
  Strand 消费父 Realm current，不注册局部覆盖；snapshot 缺项不是默认私人证明。

`parent_membership` admission 同时把 current `realm_policy_bundle`、目标 Realm 内每个 source 对应的 active
`realm_link{link_kind="join_gate_from"}`、source/target current authority tenure 与 source `member_state` 当作权威事务输入。
它们必须在 governing Station 的同一原子接纳事务中锁定、读取并重验；进程内 projection、replica、snapshot、历史 Event、
Directory 或 caller proof 都不是 current state。全部 source 依赖必须可验证，随后至少一个 source 的 exact current
membership 为 `join` 才满足 gate（[`../governance/join-policy.md` §4](../governance/join-policy.md)）。
- `actor_profile`：以 `actor_profile_id` 选择一个全局 Actor Profile，由 `ak.actor_profile.create` 与 `ak.actor_profile.update` 共写
  （[`../discovery/profiles-presence.md` §2.3](../discovery/profiles-presence.md) 对此为 normative）；create 整体置换作者区域并派生 `schema` / `realm_id` / `created_at` / `updated_by` / `updated_at`，
  update 对冻结前态 `apply_patch`，六条 `allowed_paths` 只覆盖展示成员；`principal_id` 与 `actor_kind` create-locked，
  `resolution` 由 `identity_resolution` 投影、`status` 已完全移出 durable 对象（改为读取响应的可选 `account_status`，见该节）；
- `actor_profile_realm_override`：在目标 Realm 内以 `actor_profile_id` 选择一份显示字段覆写；
  目标 Realm 仅由 envelope 的 `scope_ref.realm_id` 提供，禁止在载荷和 selector 重复传输。value 是 exact patch Event 的
  dot-tagged assertion set；读侧按 accepted commit 顺序折叠同一组六个展示路径，并以
  `expected_state_digest` 对折叠后的当前覆写作 CAS（摘要输入见本节下文）；
- `agent_action_approval`：以 `approval_id` 选择一条 controller 对 exact 预写 Event 的不可变确认；
  `(controller ActorId, approval_nonce)` 是一次性分配，exact replay 返回原结果，换字节复用 nonce 必须零写入拒绝；
- `agent_action_request_decision`：以 `(controller_actor_id, realm_id, request_event_id)` 选择目标治理站 G 对一条带 `request_id` 的跨站／同站 Agent action request 的唯一权威终态裁决（`value` 引用 [`agent-operations.schema.json#/$defs/agent_action_request_decision`](../../artifacts/schemas/agent-operations.schema.json)，`decision ∈ {"approved", "closed_expired"}`），由首次胜出的带 `request_id` `ak.agent.action_approve`（写 `"approved"`）或过期结算 `ak.{self,peer}.agent.action_request.command.settle.v1`（写 `"closed_expired"`）一次性写入；`ak.{self,peer}.current_state.read.exact.v1` 仅在调用方通过披露资格校验且当前 G 具备完整治理任期覆盖（含 `RealmAuthorityHandoff` 私态完整导入完毕）时返回 `present` 或 `never_written`（`G0 -> G1` 交接在途或覆盖不完整时返回 `revision_unavailable`，越权／不可见统一 `not_found`）；
- `sidecar_exchange_controls` 按本流及私人 Strand 定位。原签控制按原保护方式验证，认证密文先解密，再按 exchange_id、basis_event_ids 与 action 折叠。

**群内资料覆盖精确读（`ak.vector.realm.profile_override_read.v1`）。** self 请求限定 `stream_ref={kind:"realm",realm_id}`，peer 沿用外层 `realm_id`。两者只用 `{kind:"actor_profile_realm_override",actor_profile_id}`。G 在同一切面先核调用账号当前有效成员读取权、资料归属及目标成员与资料的可见性。未知 Realm、未知资料、无权或不可见统一 `not_found`。已获权但任期、来源或覆盖不完整返回 `revision_unavailable`。确证该键从未写入才返回 `never_written`。已有写入必须返回 `present` 和完整 `current_actor_profile_realm_override` 行，保留 assertion set 与最后影响该行的 revision。两种结果均绑定同一任期及有效流头，禁止从快照缺项推断未写入。展示与条件更新按下文在已接纳提交顺序上折叠，不按 dot 排序决定胜者。全部 unset 后与未写入时的摘要输入同为 `{}`，清空不删除已写入事实。不得用折叠值覆盖原集合。

self 精确读取用 `stream_ref` 和 selector。私人流只向 H 请求定义、关联或交互控制。定义只传 kind，关联再传 `source_context_ref`，交互控制再传私人 `strand_id`。由该流导出 私人 RealmId。H 在同一切面核对端点、准入世代和下界。失权、不可见或未知流统一隐藏。已获准且确知从未写入时才可给 never_written。present 与 never_written 从 `effective_stream_head.stream_ref` 取得唯一流坐标。逐项核结果来源、修订及 selector，私人流任期固定 0。peer 只处理 Realm 的既有 selector，私人流不转发。

`ak.peer.current_state.read.exact.v1` 将原 `requester_account_id` 与同一 self selector 送到当前 G。H 认证原会话；G 要求完整账号的 station_id 等于已验 Source-Service-ID，并独立按各类 selector 的当前披露门在同一治理任期／stream cut 读取。除下述无流头的 member_cleanup_basis 专项外，只有原签发人的 owned_agent grant 沿既有退群后精确撤权读取例外；受管 Applet 设备仍直接访问 G。对带流头的答复，H 独立解析并核 G 的当前权威、同 Realm／stream、generation、selector 和 revision 不超 head，再复核原 session／device 与交付权限。超时、换任期、缺覆盖或缺项均为 revision_unavailable，不能推出 never_written；越权、不可见与未知目标统一 not_found。

- `applet_registration`：在所属 Realm 内以 `applet_id, service_id` 选择 accepted 完整 registration snapshot；安装管理员原 exact read 可取同 selector 的 revision／never_written，仍要求 ak.realm.admin；新增 Service 不覆盖其它 Service，registration Event 与 source_stream_ref 固定为所属 Realm stream；每个新 accepted Event 更新 revision，同安全 epoch 连续段保留授权实例起点，exact 原 Event 重试不新增 revision。registry 的 typed_pair 顺序固定为 AppletId、Service DidCoreId；内部可逆表示为 `applet_registration:<applet_id>:<service_id>`，先解析固定 UUID AppletId，再将余部作为完整 did_core（不得按冒号随意截断其 core），两个成员均按各自类型校验；它不是新增 wire ID、权限或通用 selector。package proof、
  `registration_epoch`、namespace 与 installer authority 全部在置换前验证；
- `key_backup_active_series`：仅 Account／Agent 以 `(ActorId, backup_kind)` 选择当前 active series record；首次 `series_pointer_revision` 只能为 `"1"`（`positive_uint64_decimal`），
  后续只能为当前 `checked_add(series_pointer_revision, 1)`，回退、跳号或同修订分叉均零写入拒绝；同系列追加或尾删仅推进存储端 `series_tail_mutation_revision`，不改写本记录；
- `realm_actor_key_backup_active_series`：以完整 RealmActorId、exact Realm `effective_scope` 和 `backup_kind`
  独立选择原生 current，唯一写者是 `ak.key_backup.active_series` 的 current manager Service 分支；source stream
  必须为该主体所属 Realm 的 `realm_control`，不能拿根的业务 scope 替代控制来源。value 仅含 active_series_id、
  series_pointer_revision、manager_ref、recovery_ref、recipient_ref；完整 record／previous_series_ids／inner proof
  不进入 Device current。仅通过 Realm actor exact material 的本 Actor／exact scope 受限公共读取供给，不能以普通
  成员 current 列表枚举，见 [Realm actors §10.9](../extensions/realm-actors.md#109-原生内容根-recipient-与归档保管normative)；
- `member_identity_updates`：在 Realm 内以 `(member_actor_id, segment)` 选择 append-only update assertion set；
  `replaces[]` 是读侧 effective-set fold，坏 replacement edge 不得删除被引用 Event；可选
  `expected_state_digest` 对该 fold 的前态作 CAS（摘要输入见本节下文）；
- self 与 peer 的单条精确读支持 `{kind: "message_revision", message_id}`。只在目标与当前承载事件均可披露时返回 present，同时在响应外层返回同切面 `carrier_event_ref`，核对其流、位置与 commit_id 和当前修订一致。取原件按此引用的 event_id 调用 committed_event.resource.get，H 缺失时向 G 按同一披露门补取。取件重新验证授权、下界与撤回。解密须使用该修订的完整外层 Event 构造 AAD，不得替换成创建事件。仅最新修订在下界内时不得补发下界前的创建原件。未知、失权、撤回或低于下界均返回 not_found，禁止返回 never_written。此内容行不进入状态快照。同切面先按原创建事实核身份、流和作用域，再核当前成员或代理权限、保留、撤回、历史窗口和实际最新载体，禁止回退旧修订。创建早于下界而最新改写恰在或晚于下界时，只要目标、创建头和载体可读即返回该改写。历史窗口按自身获准切面，禁止跨流比较位置或继承旧授权。扫描与精确读共用[改写创建信息](../models/content-types.md)。
- `message_revision`：以 MessageId 选择 create / revise chain 的当前 accepted carrier；create 的 id
  由 EventId 重类型，revise 明示同一 `message_id`。物化 Message 联合读取已验创建事实（可由改写的 creation_context 证明）、当前 carrier
  与独立的 `object_redaction`，不得把 redaction 伪装成 revision payload；
- `realm_organization`：在 Realm 内以 `(organization_id, relationship)` 选择最新完整组织关系 statement；
  `statement_id` 只承载审计/替换链，Realm-side 与 Organization-side 两层授权均在置换前验证；
- `realm_search_policy`：Realm singleton，完整置换搜索 profile、服务 allowlist、数据类别与泄漏等级；
- `rsvp`：以 `(event_id, canonical occurrence, responder_actor_id)` 选择一个响应，值为完整 `rsvp_entry`；
- `schema_definition`：以稳定 JSON Schema `$id` 选择 create-once 定义；exact replay 幂等，异字节复用同 id 拒绝；
- `sidecar`：以 Event-derived `realm_id` 选择私人 Realm 的 Sidecar 投影；create 同时占用
  `(controller_account_id, source_realm_id)` singleton，禁止第二个 live Sidecar；
- `sidecar_exchange_controls` 按私人 realm_id 和真实 strand_id 选择带独立 Event dot 的集合，不以密文内部值索引。
- `sidecar_context`：以 `(realm_id, canonical source_context_ref)` 选择版本化 UI context attach；
- `strand_watch`：以 `(strand_id, watcher_actor_id)` 选择 watch current value；值是
  `null` 或 `{level, level_public?}`，`expected_value` 只作 whole-value CAS，不进入结果；
- `strand`：以 `strand_id` 选择 Strand；
  封闭 schema；`relation` 以封闭的 `payload.primary_conflict_domain`（single-component
  `canonical_json` composite）选择一个可直接写关系域，值是带 event-derived RelationId 的完整 Relation。
  create/update/tombstone 都写同一 domain subject并由 payload 的 exact `expected_commit_id` CAS；
  relation identity 字段 create-lock。同 Realm、同起点、同种类的 replace 在同一 Commit 下核旧新域和双前像，tuple 旧行墓碑、新行激活，from 原记录归档且同键只写一次新值。其它换域操作必须分别 tombstone 旧值后 create 新值（见
  [`../models/relation.md` §6](../models/relation.md)）。这些族与 `strand` 是同一对象 current-value 形态。
  需要给 producer 或 H 取得该 exact revision／终态时，只能调用
  `ak.{self,peer}.current_state.read.exact.v1`：它以 closed `primary_conflict_domain`、moderation `target_ref`、
  `agent_interaction{agent_account_id}` 或 `agent_action_request_decision{controller_actor_id,realm_id,request_event_id}`
  读取一个 selector，并在同一 durable cut 返回当前治理任期、effective stream head 与 selector-identical
  `present.current_state`／获授权且具备完整当前任期覆盖的 `never_written`。`never_written` 为 Relation create 的 null CAS、Agent mode
  首写／已确认私人默认以及 H 在 `request_expires_at` 过后发起 `agent.action_request.command.settle.v1` 前的确认开口；Relation update/tombstone 与 moderation lift、review resolve 必须消费 `present.current_state.revision`。
  Agent mode read 必须已获授权知道 exact Agent AccountId，不能用 guessed ID 探测私人参与；返回的 mode
  不授予 selector/profile 披露或第三方唤醒权。权限不足、不可见、未知或跨 Realm 统一
  `not_found`，不得通过 absence 分支枚举状态；generation/head/selector 不匹配一律 fail closed；
  带物理 lifecycle 的三族（`relation` / `space` /
  `strand`）的 `state` 成员除 §5.2 的关系改派与对象裁剪外，只由专用 `ak.<kind>.archive` / `.restore` / `.tombstone` 写入，
  reducer 按 [`../models/common-fields.md` §5.2](../models/common-fields.md) 的 kind → state 映射
  以 `object_lifecycle_state` 产出，payload 不携带目标状态；普通 update MUST NOT 复活终态。
  五族的成员来源均按 `value_member_maintenance` 逐项封闭：create 只投影 author business region，
  schema / Realm / creator / create-time / initial state 与 update metadata 由 reducer 派生；普通 update、
  stage/history 专用写者及 lifecycle 写者分别登记允许路径、派生成员与完整 retained members。
  `space_parent` 仍是 Space 对象之外的独立 family，Realm MLS group 仍由
  `mls_group` family 单源维护，不复制为第二个可写对象字段；
- `strand_position`：以 `typed_pair(id:space(board_space_id), id:strand(strand_id))` 选择一条
  Strand 在某个 Board 上的位置，值为 `{list_space_id, rank}` 或 `null`（显式清空仍保留真实 revision）。rebalance_ranks 的 for_each 只枚举同一切面已核条数和摘要的活跃列快照，按 (rank, strand_id) 顺序绑定 item.strand_id，每个 typed_pair 只写一次，共用一次提交，任一失配整笔拒绝
  （见 [`../models/realm-and-space.md` §3.6](../models/realm-and-space.md)）；
- `space_parent`：以 `space_id` 选择一个 Space 的结构父，值为单成员对象 `{parent_space_id}`（成员可空，null 即 root），**值本身不是裸 null**——本 family 的 compare-and-set 是对已存字段的谓词，裸 null 没有字段可比
  （见 [`../models/realm-and-space.md` §3.5](../models/realm-and-space.md)）；
- `message_reactions`：用 `payload.target_ref` 选中同一 effective scope 内的目标 Message。治理方按 Commit 顺序归约（`commit-ordered projection`），维护当前有效的 `{actor_id,key,source}` 条目；移除最后一项后仍保留带该次 revision 的空行。收敛、排序与快照规则见 [Strand §9.8.3](../models/strand-and-message.md#983-reaction-的-authority-order-收敛authoritative)。
- `mls_group`：以精确 `scope_ref` 选择聊天或通话组，须等于值内的 `effective_scope`。通话以父域和 CallId 区分，`source_stream_ref` 仍取父流。受限修复目标另按[纯排除读取](../crypto-media/encryption-and-audit.md)原签交付，不写入共享状态；
- `realm_authority_root`：singleton，值为 `current-state.schema.json` 的封闭 `realm_authority_root_value`（由各写入方的 `value_schema_ref` 以 JSON Pointer 指向；它没有、也 MUST NOT 有自己的 `ak.schema.*` id，见上节末段与 [`realm-and-space.md` §2.5.1](../models/realm-and-space.md)）；
- `agent_key`：以 `(agent_id, agent_key_id)` 选择一把 Agent 签名 key 的 registered authorization 投影；
- `agent_status`：以 `agent_id` 选择该 Agent 的 lifecycle 值；
- `agent_provisioning`：以 `agent_id` 选择一条 Agent provisioning 事实，值为三个 create-locked 成员 `{controller_principal_id, principal_control_realm_id, requested_scope_digest}`；它是 `commit-ordered projection`，由 `ak.agent.provision` 的四个原子投影之一写入，subject 是 Agent DID 而**不是**完整 account ActorId（见 [`../identity/key-management.md` §3.6.3](../identity/key-management.md)）；
- `agent_selector_claim`：以 `(controller principal, agent_slug)`（**不含** Station）选择一条 controller-scoped Agent selector 绑定，值为 `{subject_account_id, visibility, audience?}`；唯一写入方是 `ak.agent.provision` 的 selector 投影，AccountId 由已登记派生 `agent_account_id_from_provision` 产出，同 slug 的后续 provision 整体置换该绑定，见 [`../models/actor.md` §3.3](../models/actor.md)；
- `agent_pcr_genesis_declaration`：以 `principal_control_realm_id` 选择该 realm id 的前向声明，值为单成员索引 `{agent_id}`；Agent PCR genesis 不携带指回 provision 的 ref，因此对本家族的反查**就是**那条绑定，无行即 fail closed 且零写入（同上 §3.6.3）；
- `realm_genesis`：singleton，create-locked identity/security core（`ak.schema.realm_genesis.v1`），由 `ak.realm.create` 的 registered write 一次写入；
- `realm_history_access`：singleton，Realm history-access FSM 当前值（`since_join` / `all_history_for_current_members`）；
- `identity_resolution`：singleton，Realm 当前 did resolution 的五成员 `resolution_projection`；genesis object 携带 `initial_resolution` 时由 `ak.realm.create` 条件初始化，此后只由 `ak.identity.resolution.update` 改写（见 [`../identity/identity-did.md` §4.2](../identity/identity-did.md)）；
- `identity_accountability`：以 `(issuer principal, subject principal, 归一化 exact scope set)` 选择一条问责背书；第三个分量按 `ak.accountability_scope_set.v1` 摘要，因此 wire 上的单个字符串与它的单元素数组落在同一个 subject；它有两个写入方（独立的 `ak.identity.accountability_grant` 与 `ak.agent.provision` 的原子问责投影），见 [`../models/actor.md` §3.3.1](../models/actor.md)；
- `capability_grant`：以 `grant_id` 选择一条 Capability Grant 的完整投影（含 reducer 派生的 `authority_depth` / `authority_root_ref`，见 [`capabilities.md` §10](../authz/capabilities.md)）；

  自有受限授权原 issuer 的非枚举 exact read 也使用 `ak.self.current_state.read.exact.v1` 与该 family 的完整 selector，返回含 ineffective/terminal grant 的同 cut value/revision；不返回 grant never_written，不要求 issuer 仍有被授行动权。读取、撤回 CAS 与独立授权闭合见 [owned-agent-authority.md](../authz/owned-agent-authority.md)。
- `pin`：以完整的 `pin_scope`（`{kind,id}`）选中一份共享置顶名单。治理方按所在流的 Commit 顺序归约，客户端直接安装当前有权读取的有效条目，见 [Pin §4.1](../models/pins.md#41-收敛normative)。
- `direct_conversation_binding`：以 pair_key 选择唯一 Realm 内一次不可变确认，value 为原 binding_event_id 与完整 binding payload；无 set／dot／去重／代表引用，见 [Contact §8.3](../identity/contact-and-direct-conversation.md)。founding admission 仍负责唯一创建；

- `invite_lifecycle`：以 `invite_id` 选择一条 Invite 的流程状态轴；它是 `transition_contracts` 登记的
  状态机 family，值只有状态名本身（见 [`../models/governance-objects.md` §5.3](../models/governance-objects.md)）；
- `invite_live_target`：以 `canonical_json(invitee_account_id)` 选择该 invitee 在本 Realm 的唯一 live
  direct invite 槽位，值为 `{create_event_id, expires_at}` 或 `null`（空槽）；**subject 不含 `realm_id`**；
- `invite_directed_invitee`：以 `invite_id` 选择该 Invite 的 create-locked 定向目标 `{invitee_account_id}`；
  它是 `invite_live_target` 的反向索引，每条定向 Invite 都必须写一次不可变目标；
- `call_state` / `call_focus` / `call_moderation` / `call_roster`：以 `call_id` 选择 `ak.call.state` 对应轴的 commit-ordered 投影（见 [`call-state.md` §4.1](../crypto-media/call-state.md)）；roster／moderation 为完整有效 `{entries,last_source}`，原有效来源、历史 issuer key 与整轴修订合同见该文 §4.3，不再承载全部失效断言。普通读取复用完整内联 Snapshot，不暗增 Call exact-current operation。
- `call_recording_state` / `call_transcript_state`：以 `(call_id, recording_id)` 段键选择该段捕获的许可状态；
- `call_recording_artifact` / `call_transcript_artifact`：以 `(call_id, recording_id)` 段键选择该段捕获的 ready/failed 结果；
- `device_authorization`：以 `device_id` 选择该设备在本 principal control Realm 内的当前授权事实，整体置换写入；封闭 value 与被排除的成员（`device_status` / `attested_at` / `authorization_window`）见 [`../crypto-media/device-lifecycle.md` §5.5.1](../crypto-media/device-lifecycle.md)；
- `device_generation`：PCR singleton，值为 `current_device_generation`。仅注册有序单元中的 `ak.device.authorize`（`authorization_binding_kind="registration_anchor"`）初始化为 `1`，`ak.device.reanchor` 以精确前代推进。Realm Bot 或桥接网关由 `ak.realm.actor.create` 初始化独立 `realm_actor_device_generation`，不得创建受管 Account 或 PCR；两族分别按原 Event／Commit 重放。
- `device_revocation_proposals`：以 `device_id` 选择针对该设备的已接纳撤销提案 keyed set，审计原件不可变，当前索引只保留未决与生效撤销，已拒绝项按事务查回；`revocation_pending` / `rejected` / `revoked` 是每个元素与其覆盖 command result 的读侧折叠，不是存储轴，见 [`../crypto-media/device-lifecycle.md` §5.5.3](../crypto-media/device-lifecycle.md)。

selector 的身份字段来自已接纳 Event 的 typed payload，不得由调用方另行声明或由服务端按显示名称猜测。新增领域结果
必须先扩展 registry 与 schema；未知 selector 必须拒绝，不能退化为任意 JSON。

`revision` 是只读 closed `{commit_id, stream_position}`，指向最后改变该结果的 StreamCommit；
行内不重复 `source_stream_ref`。来源流 MUST 由具名读取合同的认证外层坐标（如 exact-current 的 `effective_stream_head.stream_ref` 或私有 entry 的 `source_ref.stream_ref`）或该 family 的固定来源规则确定。消费方 MUST 继续校验原 stream、
position、head/floor、治理任期和 Commit identity；不能从 selector 或相同数字位置推测来源。

领域写入的 exact-current CAS 只携 `expected_commit_id`；具名多目标 guard 使用
`expected_control_commit_id` 等已登记名称，Consent 同样使用必填 nullable `expected_commit_id`，null 仅为权威确认的 never_written。
治理 Station MUST 在同一接纳事务锁定 exact selector 和当前 row，比较其 covering Commit ID；
失配零写入 `failed_precondition`，仍独立执行权限、领域前态及所有其它 guard。相同 content-addressed
Commit ID 已绑定同一 position，写条件不再重复位置。读侧 revision 仍保留二元坐标。
首次 null 仅在该领域明确允许、且获授权 exact read 已证明 never-written 时合法；写后清空、tombstone、
过滤缺行和未知都不能当首次。`expected_state_digest`、`expected_server_revision`、
`expected_governance_generation` 及非此类型 guard 保持各自语义。

Problem 不携通用 current。重写必须从该 selector 已登记且获授权的读取取得前态，核对完整账号/会话、
Realm、selector、generation 与来源，再重新确认并签新 Event；不得修改旧签名、解析错误字符串或自动猜测前态。
exact accepted Event replay 返回原 Commit，不重做当前 CAS，也不复活旧授权。

**`expected_state_digest` 的摘要输入（normative）**：以 `expected_state_digest` 声明前态的 kind（`actor_profile`、
Realm authority root、Space、Strand、Relation 等单值 family）一律使用同一算法：
`expected_state_digest = "sha256:" || lowercase_hex(SHA-256(RFC8785_JCS(v)))`，其中 `v` 是接纳事务冻结的该
current state 的**紧凑当前 value**，由完整物化值按上述登记投影取得（保留未被剥离的 reducer 派生成员，
不含 `revision`、`source_stream_ref` 或 selector），摘要输入**不加** domain 前缀。不相等时以不带 `reason_code`
的 `failed_precondition` 零写入拒绝，除非该 kind 的正文另行登记了专用 reason。keyed-set family 的前态是读侧
fold，`v` 取 **fold 的结果值**，算法不变：

- `actor_profile_realm_override`：`v` 是按 accepted commit 顺序把 assertion set 中每条 `patch` 依次应用到空对象
  `{}` 上得到的展示对象，只含实际被设置的路径（`$op=unset` 删除该路径，嵌套路径形成嵌套对象）；尚无任何
  assertion 时 `v = {}`。
- `member_identity_updates`：`v` 是该 `(member_actor_id, segment)` 的 effective set（按 `replaces[]` 有效替换边折叠后仍
  未被替换的 update）中每条 update 的**逐字签名 payload 对象**组成的数组，按承载 Event 的 `event_id` 字符串
  升序排列；effective set 为空时 `v = []`。失配 reason 为已登记的 `member_identity_state_mismatch`。

逐字节 known answer 见 [`expected-state-digest-kat-fixture.json`](../../artifacts/fixtures/expected-state-digest-kat-fixture.json)。

### 2.1 生命周期轴与转换合同

某个领域结果若带有生命周期轴（状态机），该轴的转换真源是 contract registry 的
`event_kind_registry.transition_contracts` 中同名 family 条目：它封闭该轴的状态集合、入口
（`initial_state` / `initial_states` / `template` 三者恰取其一）、终态与允许的 `(from, to)` 边。
本节只定义合同的读法，不复制任何一张转换表。

- 写入**已在 `transition_contracts` 登记的 family** 的 Event MUST 使用 `transition` 投影并声明 `from` 与
  `to`；MUST NOT 使用整值投影。整值写入会绕过 `allowed_transitions`，使转换表退化为注释而不是规则。
- `from` 与 `to` 各自 MUST 恰好声明 `const` 与 `field` 之一。一行需要承载多条边（前态取值不止一个）时
  用 `field` 指向 payload 中已封闭该取值集合的字段，不得在 registry 里另抄一份常量。
- 未在 `transition_contracts` 中登记的 family MUST NOT 使用 `transition` 投影：没有状态集合的
  `from` / `to` 对没有任何可校验的对象。
- 终态 MUST NOT 带出边。终态性只由转换表本身承载；实现不得以约定、服务端表或默认值补充。

**存储的生命周期轴有两种登记载体，带此类轴的 family MUST 恰取其一**：

1. **`transition_contracts` 轴 + `transition` 投影**：result value 只承载状态名本身（`invite_lifecycle`
   即此形），该 family 的其它事实各自另立 family。
2. **封闭 reducer 派生成员**：status 是 value body 内与其它字段同层的一个成员，由
   `state_writes[].derived_members[].derivation` 中一个封闭派生名物化，MUST NOT 由 producer 自填；
   该 family MUST NOT 出现在 `transition_contracts` 中（`capability_grant`、`consent` 即此形）。

**keyed-set family 不在这两种之内**：它没有存储的状态轴，生命周期是读侧 fold
（[`models/common-fields.md` §2](../models/common-fields.md)），`moderation_state` 即此形——
`ak.moderation.decision`、`ak.moderation.decision.lift` 与 `ak.moderation.review.resolve` 都只能 `keyed_set_add`，
当前效力由读侧折叠得出。MUST NOT 为了形式统一再存第二份权威 status。

**`expected_commit_id` 不决定 value 形状。** 它要求的只是目标 typed result 存在可比较的 exact
revision：scalar 状态轴、keyed set 与 body+status 组合对象都可以被它保护，也都可以不被它保护。
决定 body 与 status 是否必须同处一个 result 的是**原子不变量**：若一个逻辑对象的
body 与 status 之间有必须原子保持的不变量，整对象 CAS MUST 绑定同一条 result revision，
MUST NOT 拆成两份各自独立的权威副本。`capability_grant` 与 `consent` 取形态 2 是这个理由，
不是因为它们的 payload 里出现了 `expected_commit_id` 这个字段名。

无论取哪一形态，该 family MUST 逐项登记：每个 value 成员的来源与维护闭包、终态与禁止复活规则、
准入 guards，以及 revision 的比较方式。这四项都 MUST NOT 由「payload 有没有 `expected_commit_id`」
二分推出。两种形态同样禁止把状态放在两处：一个 family 只有一个状态真源。

该合同缺失时 MUST 视为失败，不得当作「该轴无约束」：读不到转换表的检查只能证明没有人检查过。

### 2.2 消费清单（normative）

写入方向已经封闭：每个 family MUST 至少有一个 Event kind 在 `state_writes[]` 里写它，这条由
`check_every_state_family_has_a_writer` 强制。读取方向此前既无门禁也无记录——一个 family 可以有写者、
有投影、有 schema，却没有任何一节正文把判断条件挂在它的当前值上。这种 family 在注册表里与真正被消费的
family 完全无法区分，正文读起来像是「该状态存在」，而实际上没有任何行为依赖它。

因此 `contract-registry.json#/current_state_registry` 的每一行 MUST 携带 `consumption`，三个成员都 MUST 给出：

- `class`：取自该文件 `consumption_classes` 的封闭词表，见下；
- `consumed_by[]`：读取该 family **当前值**的正文小节引用，形如 `<page>.md §N`，
  由 `check_artifact_prose_section_refs` 解析校验；
- `note`：说明读到的是什么、用来决定什么。

词表封闭为三类，MUST NOT 扩充：

| `class` | 含义 |
| --- | --- |
| `admission_input` | 读当前值会改变某个 Event 或请求是否被接纳／授权。 |
| `delivery_input` | 读当前值决定某个服务面返回或投递什么、或合规客户端必须怎么做，但**不**参与准入判定。 |
| `record_only` | v1 没有任何正文依据该值做判断；它只作为审计或展示记录存在。 |

三条判定规则：

1. `record_only` MUST 被**显式声明**，MUST NOT 由「没人提起」推出。没有正文引用该 family 不等于它是纯记录
   用途，只等于没有人查过；两者在注册表里长得一样，正是本清单要消除的歧义。
2. 除 `record_only` 外，`consumed_by[]` MUST 非空；`record_only` 行的 `consumed_by[]` MUST 为空，
   且其 `note` MUST 指名声明该 family 用途的那一小节，使该判定本身可查。
3. 一个 family 的 class MUST 取其**最强**的消费方式：只要存在任何一处准入判定读它，就是 `admission_input`，
   即便它同时也参与投递。`delivery_input` 的含义是「v1 全文没有任何准入判定读它」，而不是「主要用于投递」。

清单只登记「谁读」，MUST NOT 被读成授权或可见性声明：某一节被列入 `consumed_by[]`，不意味着调用者有权读取该
selector——响应可见范围仍由 [§3](#3-当前结果响应) 决定。

- `realm_invite_link_definition`：以 RealmInviteLinkId 选择已接纳创建原件冻结的公钥、有效期、次数及创建者。
- `realm_invite_link_lifecycle`：同链接的 active／revoked 寄存器，撤销不可恢复。
- `realm_invite_link_use`：以链接与完整 subject_account_id 选择 create-locked 接受事实；不可删除或因退群返还。完整集合基数是已使用次数，同事务按当前规则完成成员 knock→join 或 leave→join，详见 [Realm 邀请链接](./realm-invite-links.md)。

### 2.3 本次加入来源（normative）

认证向量 `ak.vector.realm.member_join_origin.v1` 覆盖本节。仅普通协作 Realm 允许在成员详情按需精确读取 `member_join_origin {actor_id}`。G 在加入生效的同一事务以 Realm、完整目标 Actor（账号含 principal 及 station）及获胜成员提交 J 固定唯一来源。重试复用 J，拒绝、回滚、预览、未接受邀请均无结果。无法分类或无法保管必要依据时整笔拒绝。成员状态只写 membership。派生行按固定来源规则使用 J 所在的 Realm 流，revision.commit_id 与 stream_position 复用 J，joined_at 取 J.committed_at。不得另立版本、写者、CAS、同步进度或准入依据。不得进入名册、快照、订阅、搜索或发现，列表不得逐人预取。

value 闭合为 `{method, joined_at, preceded_by_knock}`。只取该目标在 J 之前最后有效的成员前态。仅本人已接纳且未撤回的 knock 为真，其它人的相邻事件不影响。邀请仅由下表两项接受事件确定，须核同群创建原件、目标及确切接受。其余按创建槽位、代加、授权准入、自主加入的顺序核定，不得从缺少邀请、可选引用、当前政策、链接转发、MLS 或父群资格推断。

| method | 接纳依据 | 敲门 | attribution 唯一可用字段 |
| --- | --- | --- | --- |
| direct_invite | ak.invite.accept，核定向目标账号 | 取真实前态 | inviter_account_id |
| invite_link | ak.realm_invite_link.accept，核链接定义及指向 J 的本人使用记录 | 取真实前态 | link_creator_account_id |
| creator | 创建单元中创建者的加入槽位 | false | 无 |
| controller_added | 控制人按代加条款直接签署 Agent 加入，仅有控制关系不算 | false | controller_actor_id |
| knock_admitted | 已授权的成员写入者从本人敲门准入 | true | admitted_by_actor_id |
| self_join | 从 leave 自著加入且有肯定准入依据 | false | 无 |

受管 Bot 或桥接网关自著仍取完整 Realm Actor。轻量 Ghost 不自行签署加入。执行代理不改变已证明的授权主体，不推断自然人操作。自动门不签署加入。未登记方法不得默认自主加入。

**按次披露。** H 从原生 Human Account Device 会话核设备、账号状态及操作范围。Agent runtime、受管设备、代理和链接持有人无此入口。G 同切面核读者和目标当前有效成员资格、目标可见性、群状态、限制与策略。本人要求完整 Actor 相等，控制人查 Agent 仍属他人。查他人另按能力章核 `ak.realm.member_origin.read`。按账号、群和来源站执行预算及异常频率限制，禁止导出、反查和跨读者合并。日志、遥测、错误、推送与群流不得泄露关系，受控访问只沿既有审计规则记录。

仅有权读取时返回 present，选择器与请求相同。即使 J 早于读者历史下限，授权仅增加上述三字段和 J 的披露，不增加历史原件或证明读取权。attribution 与 current_state 同层，仅在身份获准时返回对应的唯一字段。本人可知直接邀请人和敲门准入人，查他人另验身份可见性。链接创建者始终另验完整身份权限。控制人须同时可见关系与身份。更严格的隐私及擦除规则优先。只能省略整个归属或披露原主体，不泄露隐藏原因、当前在群状态、链接 ID 或附带线索，不凭旧 Handle、昵称或缓存补齐。若方式也不可披露则拒绝。

**跨站和失效。** H 只发送本次认证的 peer 请求，不转发用户令牌。G 校验目的、时效、防重放和 requester_account_id.station_id 等于已验 Source-Service-ID，同站同门。G 最后一次披露检查为生效点。先查权限，越权、不可见、未知、非有效资格或错群统一 not_found，绝不返回 never_written。权威不可确认或获权后依据缺失、矛盾、同 J 异值均 revision_unavailable。H 核当前 G、本次账号目标、群、任期、原流、版本和流头，可见 J 时还须核精确坐标和时间。隐藏历史仅信本次当前治理答复，不对第三方作证。交付前再核原会话、设备和已知撤权，客户端核本次详情请求及已知成员版本。版本不符先刷新再查，无版本只用新鲜答复。失权、请求过期、切换账号、离线或关闭详情即清除，迟到答复丢弃，不共享、持久缓存或备份。新结果隐藏时清除旧身份。已合法披露的数据无法追回。

**保留和交接。** 有效或可恢复期间，J、原事件、真实写者、直接前态、适用的敲门、初始化单元、代写授权或邀请及使用关联是必保依赖。仅在权威原件可验证重建时裁剪冗余，禁止用摘要、索引或通知代替，禁止复制整史、密钥或投递材料。暂停即停止披露，复活须同 J 且重新验权。退出、封禁、补偿退出、永久失效、控制人资格失效导致的 Agent 失权及群终止立即停止对应查询，不等清理写入。索引丢失不得阻碍退出和撤权。资格不可恢复时删除派生关系并结束额外保留。擦除及隐藏处置随重建和交接生效，保全不授披露权。仅有方法依据时还须证明已执行身份最小化，否则不可用。交接在冻结点按可验证的全部当前及可恢复成员逐项核对来源、原件、权限与处置，预检只用模拟材料。新站按原任期、原提交及已验依据重建，缺项、多项、异群、错代或冲突阻止接管。接管不改变 J 或事实，重新判断可见性。不得以移交缓存替代原生依据。

**永久失效清理（normative，`ak.vector.realm.member_cleanup_basis.v1`）。** 仅限普通 Collaboration，独立于以上已停止的来源查询。原加入 J 为目标当前 join 的 revision.commit_id，包括接受邀请写入的获胜提交。签入 Realm scope、目标完整账号 Actor 和 `cleanup.expected_commit_id=J` 即唯一指定该次加入的首次永久作废处置。不得用邀请、Event、位置、账号状态序号或另一处置号代替。已有获准核验的 J 可直接签署，签名不证明签署人已读处置或自愿退出。

- **共用资格。** 仅已认证的当前 Human Account Device 自签。可为合法重激活并使用新代次的目标本人，或当前获权的成员管理员。仅当 G 从完整当前权限和成员依据证明群内已无有效成员管理员时，允许当前有效普通成员兜底。有效管理员看现时能否管理本群成员，离线不失权，角色名不授予资格。部分名册、权限链缺损和无人在线均不能证明不存在。第三方还必须有权知悉本群该目标记录，隐藏与擦除优先。本人限本账号本次清理，无需有效旧加入。Agent、代签和服务无此入口。
- **按需取 J。** self 和 peer 精确读只接受已知 Realm 与 `selector={kind:"member_cleanup_basis",actor_id}`。沿用上文 H 认证、来源站核验、按次披露、预算、交付前复核及清除规则，禁止批量、预取、账号反查及转发用户令牌。G 在同一切面核上述资格、可见性、当前 join 和永久失效依据。成功仅回 `{status:"member_cleanup_basis",realm_id,selector,governance_generation,join_commit_id}`。H 核当前权威和任期、原会话、本次完整请求及响应来源，客户端核请求与已知 J，冲突时停止使用并重新核实。它不是 current，绝不返回 present、never_written、头、位置、成员详情、来源或处置原因。既不安装历史也不授权写入。
- **原签与接纳。** 使用普通 self 单 Event 和对应 peer 转交。H 即使不再复制该群也仅可为重激活本人受限转交该笔。Realm scope 的 `ak.member.state` 由实际清理人作为 actor_id，payload 恰为 `{member_actor_id,membership:"leave",cleanup:{expected_commit_id:J}}`。不得含其它目的、自由文本、Agent 级联或补偿委托。本人和兜底分支省略 authorization_ref，管理员按现行管理规则。先核原签、完整身份和请求绑定，精确已接纳重试按 §2 原样确认原提交，不重做 CAS 或恢复读权。
- **提交时重验。** G 在同一接纳事务锁定群、完整目标、成员版本、处置和当前权限。重验全部资格，读后出现有效管理员即关闭兜底。直写和读取均先过披露门，越权、不可见、错群、未知、仅暂停或无待清理事项统一 not_found，不以目标账号错误泄密。获准后权威或必要材料缺损为 revision_unavailable。仅当前仍为同一 join 且非空 J 精确相等才可提交。已有可披露的待清理对象但 J 失配为 failed_precondition。其余失败沿用原错误合同。失败零写入，不能清 ban、换 J 自动重签或降级普通 leave。可逆冻结仅适用必要减员，交接封写、分叉及墓碑不豁免。
- **一次效果。** 同一 J 仅一个真实 join → leave 与一笔结果，实际写者随原件可核。无合格人或缺目标坐标则保持失权和原行。共享证据仅揭示这是永久失效清理，不附账号状态原件、摘要或具体原因。副站按原治理提交核顺序与投影，不能只凭 J 自行批准。密钥排除独立即时生效，按实际剩余风险裁定 key_access_revision，不重复计算已排除叶。重入须新加入，旧条件永不命中新 J。

## 3. 当前结果响应

`AccountStateView.current` 是 closed：

- `realm_id`：结果所属 Realm；
- `governance_generation`：当前治理 Station 任期代次；
- `stream_heads[]`：调用者获准读取的 Realm/Sidecar stream heads；
- `entries[]`：closed typed results。

对同一读者，同一 selector 在同一 revision 下必须具有完全相同的 canonical bytes，唯一受限例外是下述不同授权 cut 的共享 Pin 视图。发现不满足此规则的相同 revision、不同值时，客户端 MUST
拒绝整批响应，并经已绑定的自己 Station 重新取得按 [server-trusted-results §2.1](./server-trusted-results.md#21-普通客户端消费既有治理结果normative) 验证的当前结果；不得任择覆盖。消费 Station 验证当前 authority bundle，普通客户端不另行执行方法历史 verifier。较新 revision 原子替换旧值；来自旧
`governance_generation` 的响应不得覆盖新任期结果。

此一致性比较的前提是两条结果均符合现行 closed typed value schema。本地持久缓存若无法通过该 schema，
客户端 MUST 将该行及依赖它的 authoring 读取视为不可用，并经已绑定的自己 Station 重新取得完整签名
Realm state snapshot；当前 authority bundle 与治理签名由消费 Station 完整验证，普通客户端按同一结果消费合同核对请求、账号、原件与坐标绑定。仅在相应验证成功后，MAY 在原子持久事务中以快照的原始 typed row 重建无效缓存。
客户端 MUST NOT 为缓存补字段、归一化已签字节或从 UI／Event 猜测值。恢复仍 MUST 检查相同 source stream、
同 position 的 Commit identity、revision／stream head 单调和 governance generation；重建无效缓存不能用来处置两个有效结果间的同 revision 冲突。增量或未验证响应 MUST NOT 触发此恢复，身份密钥、MLS 私有状态与待发送队列
MUST NOT 随投影缓存重建而清除。

共享 Pin 的 revision 标识治理站最后一次 Pin 写入。权限、目标可见性或历史下限的后续变动也会改变这个读者获准看到的条目和备注来源。只有经现有验证流程取得、绑定同一读者与 Realm 的新鲜完整 `full_recovery` 快照，才可在 Pin revision 未变时原子替换整份读者视图。两个相同来源流、相同 revision 的视图中，共同目标的 rank MUST 相等，双方都给出的 `note_source` MUST 完全相同。可变化的只有目标是否出现、同一备注来源是否获准披露。接收方 MUST 核对两份快照沿同一经验证的治理链，且前后至少一条共有流的 head 已前进，或该 Pin 来源流的已签读取下限已提高；同一读者、同一冻结 cut 仍须逐字一致，签发时间、不同 Snapshot ID 或重签本身都不能证明 cut 推进。历史快照、同一个冻结窗口各页、增量通知和未绑定读者的输入均不得触发此例外。权限收窄时同步清除旧条目／备注的可见缓存；不得拼接不同快照、账号或 Station 会话的视图，或拿读者视图作为治理归约前态。参见[共享 Pin §5](../models/pins.md#5-interactions)。

响应只包含调用者当前有权读取的 selector。省略不表示空值、删除或权限；领域若允许显式空值，必须由其 typed value
表达。成员退出或 Station 更换后，客户端必须按新授权范围清除不可再见的缓存，但不得由响应差异推断隐藏对象。

`strand_watch` 的 whole-value CAS 不能从本列表、Realm snapshot 或 stream scan 中的缺项推断
`never_written`。本人需调用 [`strand-and-message.md` §8.3](../models/strand-and-message.md)
的 exact current read；它在同一治理任期和 effective stream head 下明确区分未写入与写后清空。
该精确响应也只是一时观察，不豁免提交时的当前授权与 CAS 再验证。

Agent／Applet Policy 的 exact CAS 读取沿 `ak.self.current_state.read.exact.v1` 已登记 policy selector，
仅当前 scope 有 `ak.policy.set` 权限者可得原 typed row 或权威 never_written；不凭省略推断初次 null，
不枚举其他 Policy，read permission 不代替写入时的 current CAS 和审批校验。

## 4. 有界基线与续传

`AccountStateView.coverage` 携带 `realm_id`、`stream_heads[]` 与 `complete_for_authorized_streams`。只有在：

1. 所有获准 stream 都已扫描到所声明 head；
2. 对应 entries 已耐久安装；
3. 本次读取期间 `governance_generation` 未改变；

三项同时成立时，服务端才可返回 `complete_for_authorized_streams=true`。

current baseline 的分页 MUST 绑定同一冻结 cut C：Realm、generation、完整调用者/endpoint、
query/selector 范围、C 时获准 stream heads、floors 与同 cut typed rows，以及稳定排序进度和原到期时间。
后续页 MUST 读取 C，不能只冻结 head 却读取 live rows。实时 head 正常增长本身 MUST NOT 废止 C；
同一冻结实例自报不同 head/row cut、真实缺页、同页异字节、失权、治理任期切换或窗口不可得才按现有
失效/不可用合同重建对应范围。exact duplicate 页幂等，不因正常网络重试重启。

`complete_for_authorized_streams` 仅承诺 C 已声明范围全部安装至其冻结 heads，不承诺 C 之后全局最新；
新增授权 stream 经原发现增量取得自己的完整基线。较新可信 current delta 可在分页时先到，旧页不得覆盖它。
有职责的 Station 按连续 Commit 归约；普通客户端只安装可信 whole typed current/Snapshot，不执行领域 reducer。
完整 current、checkpoint 与进度 MUST 原子耐久；历史 scan/stream_history 不得回灌 live current 或推进其 checkpoint。

服务端在每次披露前核当前权限；普通客户端核固定账号/会话、来源及已知失权，不增加在线 DID/成员查询。
失权原件整份拒绝，不改写原签 Snapshot；权限增加不偷加 C 的 rows。cursor 使用现有不可变句柄、TTL、
原窗口保留及恢复规则，不延长租期，Snapshot 另按签名清单逐页验证，禁止引入全局 position。

Realm join bootstrap 的消费 Account Station 从当前治理 Station 获取并验证 authority bundle、获准 stream heads、committed Events 与 current
results；普通客户端经已绑定的自己 Station 按上述结果消费合同接收原件，不另行重放治理／方法历史。邀请人服务器只转交邀请和当前 governance Station 定位证据；它不是 bootstrap 真相源，除非它恰好就是经验证的
current governance Station。

## 5. 预算与失败

单次响应必须遵循 transport 的 canonical 与 wire 大小上限。分页只能在完整 entry 之间切分；一个 entry 不得截断。
结果暂不可计算、依赖 commit 缺失或授权状态不完整时，服务端 MUST fail closed，并要求调用者从当前 governance Station
重新同步；不得伪造默认值、让客户端从部分 Event 猜测结果或跨 stream 拼出虚假的全局顺序。

当前结果不授予写权限。每次提交仍由治理 Station针对当前 capability、成员资格、policy、领域 revision 与 MLS 约束重新校验。

Applet 受管 Bot 或桥接网关的持续同身份恢复由当前管理 Service、accepted recovery policy 与 DID 原生后继共同授权，见 [Realm 主体§10](../extensions/realm-actors.md)。普通创建许可不授予任意映射接管；恢复不重复申请创建，不产生新身份，恢复 current／pending／终态和安全收尾随原 Realm 交接。
