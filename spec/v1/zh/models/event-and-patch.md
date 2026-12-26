---
title: Event and Typed State Transitions
status: candidate
normative: true
stability: v1
updated: 2026-09-16
see_also:
  - ../conformance/normative-language.md
  - ../sync/authority-commit-log.md
---

# Event 与 typed 状态变更

规范关键字按[规范语言](../conformance/normative-language.md)解释。

**章节编号是稳定引用身份（normative）**：本页的编号小节都是正文，各自承载自己的完整义务。
编号是供其它领域页稳定引用的身份，不表达阅读顺序，MUST NOT 被理解为「只保留号、内容在别处」的占位别名。
引用本页某节即引用该节正文。

## 1. Event 的职责

Event 是 producer 对业务意图的签名，不是排序记录、状态证明或治理方回执。共享持久 Event 只有在当前治理
Station 签发对应 `StreamCommit` 后才进入共享历史。

Event Envelope 的顶层字段为：

| 字段 | 必需 | 语义 |
| --- | --- | --- |
| `event_id` | 是 | canonical Event bytes 的 typed content address |
| `kind` | 是 | 已登记的 Event kind |
| `scope_ref` | 是 | 所属 Realm、Sidecar 或通话 MLS 组的完整作用域，创建时按各自派生规则填写 |
| `actor_id` | 是 | 业务事实归属主体 |
| `executed_by` | 否 | 委托执行者；出现时同时要求 `authorization_ref` |
| `authorization_ref` | 否 | Grant、委托 Event、DID delegation 或封闭 profile authority |
| `applet_id` | 否 | Applet provenance |
| `external_ref` | 否 | 外部系统幂等/provenance 引用 |
| `created_at` | 是 | producer 声明的展示时间，不决定提交顺序 |
| `semantic_refs` | 否 | 封闭 role 的业务引用；`authorized_by` 只接受 `GrantId` |
| `payload` | 是 | 由 kind 选择的 closed typed payload |
| `producer_proof` | 是 | 唯一 producer proof；是单个对象，不是数组 |

Event 根只接纳 [Event Schema](../../artifacts/schemas/event-envelope.schema.json) 声明的成员。`previous_commit_id` 只存在于治理 Station 在接纳时创建的 `StreamCommit`。

## 2. Event 提交与业务引用

`semantic_refs[]` 只表达不可由 payload 更清楚表达的业务关系。`role=authorized_by` 的 `id` 必须是
`ak:grant:`；其它已登记 role 使用 immutable Event reference。排序、可见性和状态 head 不得编码为
`semantic_refs[]`。

Poll 改票使用 payload 中的 typed `poll_response_heads[]`，每项同时指明原 poll Event 与被覆盖的 response
Event；不得恢复通用 `domain_refs`。

### 2.2 Event 提交边界

SDK 必须在签名和发送前构造 immutable、schema-valid Event；服务不得回填 producer 字段。

#### 2.4.1 Signer regime

签名者类型由 Event kind、actor/executor 和已提交的委托事实唯一分派，零匹配或多匹配都 fail closed。

#### 2.4.2 Typed reducer contract

每个 durable Event kind 绑定一个封闭 typed reducer；producer 不能选择 reducer、state key 或通用 operation。

一条 Event 的 registered writes 按 registry 顺序编号，`write_index` 从 0 起。tagged-set 元素的稳定 tag 是**canonical Event dot** `<event_id>:<write_index>`，MUST NOT 退化为裸 `event_id`：同一条 Event 的多个 write 必须可分辨。

所有 dot-bearing keyed-set 的 canonical 排序 MUST 先按完整 `event_id` wire 字符串的 unsigned UTF-8 bytes 字典序升序，再按整数 `write_index` 升序；index 使用无前导零的十进制，零唯一写作 `0`。不得按完整 dot 字符串排序（同一 Event 的 index `2` 必须排在 `10` 前）。重复 dot 或相同 tag 对应不同 value 均拒绝，不得排序后静默折叠。该顺序只用于含 dot 的集合序列化。共享置顶按 [Pin §4.1](./pins.md#41-收敛normative) 的 Commit 顺序维护有效名单。Reaction 当前状态按 [Strand §9.8.3](./strand-and-message.md#983-reaction-的-authority-order-收敛authoritative) 归约并排列有效条目。

### 2.6 关系与业务前驱

业务关系使用 typed payload 或封闭 `semantic_refs` role；排序前驱只使用 StreamCommit。

### 2.7 内容对象

Message、Strand、Calendar 等对象的 create/update 字段由各自 payload schema 定义，领域 revision 来自最后影响该行的 Commit。

### 2.8 加密 payload

加密内容仍是标准 Event payload；MLS epoch、group-state ref 和 key-access revision 必须等于接纳位置的 current 值。

## 3. Typed reducer

每个 Event kind 选择一个固定 typed reducer。治理 Station 按该 Event 所属 stream 的
`StreamCommit.stream_position` 执行；Realm、不同 Sidecar 之间没有总序。

需要 compare-and-set 的领域在自身 payload 中定义 `expected_commit_id`，该值引用该 typed current row 最后
一次接受它的 Commit。协议不提供 current state key、通用 patch DSL、CRDT/deterministic projection rank 或 caller 指定的 state root。

跨 stream 工作流必须使用已提交引用、幂等 saga 和明确补偿 Event，不得因为同一部署共用数据库就暴露
跨 stream 原子性。

### 3.1 引用可见性

治理 Station 只解析 caller 在目标 stream 获权的引用；未授权隐藏 scope 不能通过错误差异枚举。

### 3.2 可变对象修订

需要防覆盖的 payload 携带领域专属 `expected_commit_id`；比较值是该 typed row 的最后 Commit 修订。

## 4. 验证边界

治理 Station 验证 Event ID、producer proof、current authorization、typed payload、引用可见性和领域不变量；
成功后原子写入 Event、StreamCommit、typed current 与 outbox。消费方验证 authority chain、逐 stream
predecessor/position、Commit signature、Event ID 和 producer proof。消费方只能证明自己获准读取的 stream
连续，不能从 Realm stream 推断隐藏 Sidecar 的活动。


### 4.2 patch path 规则

#### 4.2.1 Grammar（normative）

patch path 严格遵循下面 ABNF：

```text
path           = segment *( "." segment )
segment        = identifier
identifier     = ALPHA-LOWER *( ALPHA-LOWER / DIGIT / "_" )
ALPHA-LOWER    = %x61-7A                       ; a-z
```

具体约束：

- `identifier` MUST 匹配正则 `^[a-z][a-z0-9_]{0,63}$`（snake_case，首字符必须小写字母，长度 ≤ 64）；
- v1 只接受 snake_case `identifier` segment；quoted identifier、selector segment
  （`field[key=value]`）与数字数组下标都不属于 v1 grammar，MUST 以 `schema_violation`、
  `reason_code=patch_path_invalid` 拒绝；
- path 最多 16 段，UTF-8 编码后最多 1024 bytes；
- [`patch.schema.json`](../../artifacts/schemas/patch.schema.json) 的
  `propertyNames.pattern` 与 `propertyNames.maxLength` 是上述 grammar、16 段上限与
  1024-byte 上限的 canonical 机读投影；schema 与本节 MUST 同批更新。

#### 4.2.2 Parser 责任

reducer 与 SDK 实现 MUST 使用确定性 parser。遇到任何不匹配 §4.2.1 grammar 的 path、UTF-8
编码后超过 1024 bytes 的 path 或超过 16 段的 path 时，MUST 返回 `schema_violation`、
`reason_code=patch_path_invalid`。Parser MUST NOT 走 fallback 路径；空 segment、非法字符、
selector 形态与数组下标形态都不得在跳过无效部分后继续解析。

#### 4.2.3 无 stable-key 列表元素

v1 的 patch path 只寻址对象成员。要更新没有 stable key 的列表元素，MUST 把该对象重建为
map（key 即成员名，例如 Strand `tracks`）、使用 profile 注册的 move / update Event，或用明确的
API 约束字段表示更新目标；不得把数字数组下标或 selector segment 写入 path。

#### 4.2.4 Redactable content slots (normative)

- Message: `content`、`encrypted_content`
- Strand: `content`、`encrypted_content`、`tracks.synthesis.content`、`tracks.synthesis.encrypted_content`

上述逐对象清单的机读投影是
[`redactable-field-registry.json`](../../artifacts/registry/redactable-field-registry.json)；本节与该 registry
MUST 同批更新，reducer、SDK 与 conformance MUST 从 registry 取值，MUST NOT 各自解析本节散文。

普通更新只能用 `set` 写入空内容；清除这些 slot 必须走登记的 terminal redaction Event。理由是**槽存在性
语义**：每个内容槽是明文 / 密文二选一的一对字段，其在物化对象上的缺席只允许表达两件事——从未撰写，或
已按 redaction policy 清除。普通 `ak.<kind>.update` MUST NOT 制造第三种缺席来源。

**保留路径（规范性）**　`ak.message.redact` 与 `ak.redaction` 按 `redactable-field-registry.json` 的 `target_redaction_policies` 解析目标。原 `redactable_fields` 仍约束 patch。系统骨架 `mandatory_retained_system_paths` 自动保留，禁止写入 preserve。正文、证明、每个 encrypted_ 槽及登记的 `always_erased_content_paths` 连同后代强制清除。仅可选保留 `caller_preservable_paths` 中目标实际具有的归因和时间字段。三类互斥。未登记的目标没有可选保留路径，登记本身不授予擦除权限。

对 `ak.message.redact` 与 `ak.redaction`，省略 `preserve` 和显式 `"preserve": []` 均合法且有效集均为空。接纳端及副本 MUST 在 `assertions[].value` 原样保留原签形态，禁止补写或删除空数组。两种空终态后再提交任何合法列表或省略该字段均以 409 `failed_precondition`（`redaction_preserve_not_strict_subset`）整笔零写入拒绝。最多 64 个严格按 UTF-8 字节升序的唯一 ASCII 路径，每项最多 128 字节，匹配 `^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,3}$`。未知、必留、强制擦除路径均以 422 `schema_violation`（`redaction_preserve_invalid_path`）零写入拒绝。裸 DID 仅允许 `did:[a-z0-9]+:[A-Za-z0-9._:%-]+`，整个目标最多 512 个 ASCII 字节。

仅 Strand 和 Space 可扩展四项基础路径。治理站与副本从同 Realm 严格早于首次擦除位点的目标前态读取 `value.schema_refs`，不得采用调用者自报、Realm 默认值或浮动缓存。每项自定义绑定须解析为严格早于对象写入、同 Realm 已提交且 $id 不可变的 `current_schema_definition`。创建或修改绑定时验证定义已存在（缺依赖 409）、合并后含内置不超过 64 项（超限 422），失败零写入。目标不存在返回 404，缺失或无法验证定义绝不授权扩展，副本缺前置提交时因果挂起。无绑定无扩展。首次擦除后冻结绑定。

协议保留 [Schema 注册表](../../artifacts/registry/schema-registry.json) 的全部 schema 与协议内置 $id。`ak.schema.define` 即使定义字节相同也不得使用保留 ID，`current_schema_definition` 不得出现同名行。对象创建／更新及擦除前态均须先按集合划分 `schema_refs`：Strand 仅允许内置 `ak.schema.calendar_event.v1`，Space 不允许内置项。抢注或绑定其他内置项均为 422 `schema_violation`，零写入。内置项直接使用协议定义，禁止查 Realm 表。其余 ID 按精确 $id 解析同 Realm 严格早于本次提交的定义，缺失返回 409 `dependency_missing`，零写入。分区和结果不受数组顺序影响。

内置 Profile 不贡献可保留扩展路径，受管键视为显式声明且禁止保留。已绑定日历的 Strand 即使同时引用标注允许保留 calendar 的自定义定义，也须擦除 `metadata.fields.calendar`。请求保留该键因目标已提交的 Profile 约束而失败，返回 409 `failed_precondition`（`redaction_preserve_not_strict_subset`），零写入。静态非法路径仍为 422。

- Strand 只识别 `properties.metadata.properties.fields.properties.<key>` 或标记 `x_arkret_extension_container=strand_metadata_fields` 的子树根 `properties.<key>`，路径唯一为 `metadata.fields.<key>`。禁用 stage_reason、stage_note、stage_explanation、stage_comment、status。
- Space 只识别 `properties.fields.properties.<key>` 或标记 `x_arkret_extension_container=space_fields` 的子树根 `properties.<key>`，路径唯一为 `fields.<key>`，禁用 rank。
- 键匹配 `^[a-z][a-z0-9_]{0,63}$`，禁止 encrypted_ 前缀、内容槽及顶层别名。擦除优先，至少一份定义声明，且所有同名声明必须显式 `preservable_on_redaction: true` 且均无 `redactable: true`。未声明者不参与，除非对应容器以 `additionalProperties: false` 排除该键。仅保留获准且实际存在的叶字段，无剩余叶则删整个容器。

首次有效集为原始 preserve。之后每次提交的原始列表必须是前次有效集的严格真子集，重复、复列已剔除路径、空集后再提交均以 409 `failed_precondition`（`redaction_preserve_not_strict_subset`）零写入拒绝。点序不等于提交序，可按集合大小重建严格包含链，交集即最终有效集。至多 65 条断言、64 + … + 0 = 2,080 项。
每次写入 MUST 实测完整 `current_object_redaction` 的 JCS 长度不超过 1,048,576 B。存根没有独立子限额。不得为了局部预算删去合法保留的归因、时间或作用域。同一修订上的持久行、快照和 self／peer 精确读 MUST 输出逐字节一致的 `object_redaction_value` 规范表示。

下表按最大可编码实例核算。每条 `reason` 取 1,024 个四字节码点，流位置取 9007199254740991。前五行使用 `:0` 点标签。主体与站点标识各取 512 ASCII 字节，完整账号 ActorId 占 1,091 B。Message 同时保留创建者和更新者，Event 使用最长 34 字节 kind 和含父级 Realm 的 call 作用域（179 B）。每步先移除最短路径，同长时先移除时间再移除身份。

| 目标 | 断言数上限 | 存根尺寸范围（B） | 末阶前各步整行（B） | 末阶省略 preserve（B） | 末阶显式空数组（B） |
|---|---:|---:|---|---:|---:|
| 无可选路径（512 B 裸 DID） | 1 | 无 | — | 5,432 | 5,446 |
| Event | 3 | 438–1,581 | 6,155、10,395 | 13,548 | 13,562 |
| 无扩展基础对象（61 B 的 actor_profile） | 5 | 无 | 5,021、9,227、13,420、17,600 | 21,768 | 21,782 |
| Message | 5 | 486–2,776 | 7,405、11,701、15,984、19,189 | 22,368 | 22,382 |
| 满扩展 Strand（4 项基础及 60 项 80 B 扩展路径） | 65 | 无 | 逐阶递增 | 449,736 | 449,750 |
| 语法包络（512 B 目标、64 项 128 B 路径、`:999` 标签） | 65 | 无 | — | 580,634 | 580,648 |

仅 Message 与 Event 携带存根，均不能叠加 65 条断言。末阶显式 `,"preserve":[]` 增加 14 B。分族尺寸仅作容量证明，禁止据此拒绝或裁剪。唯一写入字节上限为整行 1,048,576 B。

禁止将可收紧的元数据值写入原签撤回载荷或只增断言。仅在同一切面的 object_redaction_value 维护可替换存根。Message 目标必带 redacted_message，Event 目标必带 redacted_event_stub，二者互斥，其他目标均禁止。每次收紧重新投影并物理删除已剔除字段。

成员同步、回填与跨站复制对已擦除 Event 和已撤回 Message 的 create/revise 原件只返回 `CommittedEventWithheldView`，保留 commit 及 event_disclosure.status=withheld，省略 event。禁止改写签名。非签名 `RedactedEventStubView` 仅有 event_id、kind、scope_ref、redaction_revision，actor_id 和 created_at 仅按当前保留集出现，禁止 payload、producer_proof。硬擦除前仅授权法律保留或合规审计可在本地隔离封存原签字节或验证存根。硬擦除销毁 payload 与 producer_proof，所有接口不可恢复。

**Event-targeted redaction 不驱动对象 state（normative）**：cross-object `ak.redaction` 的 `target_ref` 是
唯一目标载体，其词法空间同时覆盖对象 typed id 与 `ak:event:` 目标；对 `id_source=event_derived` 的对象，
同一个 33-octet token 有 `ak:event:<T>` 与 `ak:<对象种类>:<T>` 两种合法拼写。两者是**两件不同的断言**：

- `target_ref` 为 `ak:event:` 形态时，语义仅是按 `preserve[]` 对该 Event 自身做字段级裁剪。治理站接纳时 MUST 检查目标原 Event 的 `kind`；若目标 `kind == "ak.poll.close"`，MUST 以 `failed_precondition / poll_close_redaction_forbidden` 整笔零写入拒绝，禁止通过 `preserve[]` 擦除明文 `poll_message_id` 或 E2EE `encrypted_content`。它 MUST NOT
  改变任何对象的 `state`，**包括由被指向的 create Event 铸出的 event-derived 对象**。
- 对象进入 `state=redacted` 只能由 `ak:<对象种类>:` 形态的 `target_ref` 驱动。Message 仍然只走专属
  `ak.message.redact`，cross-object `ak.redaction` 的 schema 已机械排除 `ak:message:` 目标。

两种拼写落进 `object_redaction` 家族的**两个**独立 current state：它们互不影响、永不合并，reducer
MUST NOT 把 `ak:event:` 拼写 canonicalize 成派生对象的 typed id。因此回答"这条内容还在不在"必须同时读两处
投影：对象拼写决定对象 `state`，event 拼写决定该 Event 的字段级裁剪；UI 与审计视图 MUST 合并两者，不得只
查其一。判据由 `ak.vector.redaction.event_target_does_not_drive_object_state.v1` 固化。

#### 4.2.5 Typed-reducer managed paths (normative)

Generic patch path MUST NOT 操作 reducer-managed 字段: `id`、`schema`、`realm_id`、`created_by`、`created_at`、`updated_by`、`updated_at`、`state`、`state_changed_at` (完整的按对象封闭集由 `registry/reducer-managed-path-registry.json` 给出)。这些字段是 typed reducer 的固定输出，不是 current state 投影。

#### 4.3.1 Patch 冲突

Patch 不使用 causal rank；默认按同 stream Commit 顺序应用，并在具体 payload 要求时使用 `expected_commit_id`。

**原子性与声明的 pre-state（normative）**：同一个 `payload.patch` map 中的所有 path 变更属于该 Event 的
**单次原子写入**。reducer MUST 先取得该 Event 声明的 pre-state，再验证全部 path grammar、schema transition、
capability field constraint、redactable slot 限制与 reducer-managed path 限制，最后整体应用。任一检查失败时
整个 patch MUST fail closed，MUST NOT 部分应用已经通过的 path。

pre-state 的求值必须唯一且有界：携带 `expected_commit_id` 的 payload 以该 typed row 的最后 Commit 修订为准，
不一致时以 `failed_precondition` 拒绝；pre-state 无法唯一绑定——目标行不存在、解析出多于一个候选，或实现
只能依据到达顺序、本地 current 快照、墙钟或 HLC 猜测——时 MUST 以 `schema_violation`、
`reason_code=reducer_projection_failed` 拒绝，MUST NOT 落在一个未绑定的基线上应用。

同时写入父子路径、同一路径重复写入，或一条操作会改变另一条操作的目标解析结果时，producer MUST 拆分为
多个语义边界明确的 Event；receiver 无法按 canonical path order 得到唯一结果时 MUST `schema_violation`，
`reason="patch_atomic_conflict"`。canonical path order 只用于签名与诊断，MUST NOT 被实现当作"先应用 A 再
应用 B"的业务语义逃逸路径。

**与 redactable slot / reducer-managed path 的交互（normative）**：patch path 命中 §4.2.4 登记的内容槽且
`$op="unset"` 时 MUST 拒绝为 `schema_violation`、`reason=patch_unset_redactable_field`；同一槽上的
`$op="set"`（含空正文）是普通编辑，MUST 被接受；`metadata`、`metadata.title`、`metadata.summary` 与
`metadata.fields.*` 不是内容槽，其上的 `$op="unset"` MUST 被接受。patch path MUST NOT 指向目标对象 kind 的
reducer-managed 字段；逐对象封闭禁集、及其通用最小集，都只从
[`reducer-managed-path-registry.json`](../../artifacts/registry/reducer-managed-path-registry.json) 读取，

Strand 与 Space 的加密信封仅可整包操作，禁止 `encrypted_metadata`、`encrypted_content` 和 `tracks.synthesis.encrypted_content` 的点分子路径。内容槽禁止 unset，移除加密 metadata 仍需满足更新后对象及加密约束。开放扩展命中保留名时返回 `schema_violation`，不得误报受管路径或未知字段。
MUST NOT 从散文重新推导。

## 5. 事件应用

事件只能由当前治理 Station 在其所属的单一 stream 中接纳；领域 reducer 在 StreamCommit 持久事务中执行。

### 5.1 生命周期

`queued` 只是 Account Station 的本地持久态；只有有效 StreamCommit 能表示 `committed`。被拒绝或可重试请求不占 stream position。

### 原签信封提供的字段

以下取值只从已验签的原始 Event 读取，payload 不得再次携带。验 Event ID、签名和 CAS 时始终使用实际传输的闭合 payload。进入 reducer 时，涉及的作用域和主体分支必须存在且与当前授权对象逐字一致，缺失、错支或跨主体均拒绝，零写入。

- 成员身份按成员与段整值替换，群资料覆盖按已接纳顺序写时应用 patch。擦除 preserve 仅含目标登记的可保留路径，按 UTF-8 字节严格升序，最多 64 项、每项最多 128 ASCII 字节。首次后原始 preserve 必须是前次有效集的严格真子集，空集后拒绝重复擦除。原因文本按 audit_reason_text 最多 1024 码点或字段更小上限。

- `ak.applet.bridge_error`、`ak.member.identity.update`、`ak.actor_profile.realm_override`、`ak.realm.organization`、`ak.realm.owner.transfer`、`ak.realm.settings.update` 和 `ak.realm.authority.reset` 的目标 Realm 取 `scope_ref.realm_id`。组织声明的独立签名转录仍须注入该 Realm，跨 Realm 不可移植。桥接错误仍携带 Applet 标识，Realm 不能唯一确定 Applet。
- `ak.strand.watch.set` 的订阅者与 `ak.audit.accessed` 的写入者取完整 `actor_id`。`ak.device.reanchor` 的账号、`ak.agent.interaction.set` 的控制者、`ak.invite.accept` 的被邀请人取 `actor_id.account_id`。必须独立核验 PCR 归属、控制关系或冻结邀请目标，不能把代执行者当作主体。
- `ak.agent.action_request`、`ak.applet.registration`、`ak.mls.genesis` 仅使用信封的 `created_at`。时间不从提交时刻、接收时刻或当前时钟补写。
