---
title: Strand & Message
status: candidate
normative: true
stability: v1
updated: 2026-08-18
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

本文定义 Arkret 协作图中两个最常用的对象：

- **Strand**（`ak:strand:`）：Realm 内统一的协作主对象，承载"这件事本身"。
- **Message**（`ak:message:`）：Strand `discussion` track 时间线中的原子消息。

Strand 通过 `tracks` map 表达多种协作能力。普通 Strand 的所有 Track 共享该 Realm 的成员资格、历史可读区间和加密策略。

Strand / Track 的同 scope 适用、Agent 设置继承与上限、retention / legal hold / 明文服务边界见
[`scope-settings.md`](../governance/scope-settings.md)；容器导航不改变这些设置关系。

需要独立成员、历史或密钥的讨论在另一个 Realm 建立 Strand。

公共字段、lifecycle、reducer 总则见 [`common-fields.md`](./common-fields.md)。

## 2. Strand 概览

Strand 是 Realm 内被讨论、推进、引用、审阅、执行或沉淀的统一协作对象。它直接承载"这件事本身"、一组参与者和围绕它的上下文信息。

Strand 适合：

- 产品/工程 initiative
- 决策或提案
- 事故、客户 case、研究主题
- 跨多个团队的任务簇
- 需要长期沉淀的知识主题
- 外部资产或业务对象的协作锚点
- 会话主导的协作线程

Strand 顶层字段不承载额外模式或业务分类；默认入口由 track primary 解析规则决定，业务语义由 Realm schema、profile、`metadata.fields` 或 Relation表达。业务语义分类不属于 Strand 顶层字段。实现 SHOULD 通过 Realm schema/profile、`metadata.fields`、Relation 或 labels 表达业务类型，并由内置页面选择展示方式。

### 2.1 默认讨论 Strand 与发现机制

一个 Realm MAY 指定**一个**默认讨论 Strand（"general" 式的常驻讨论入口）。该指针的设计裁决如下，实现 MUST 遵循：

- **权威状态放在 Realm，单指针。** 权威当前值是 Realm 投影的 `default_strand_id`（[`realm.schema.json`](../../artifacts/schemas/realm.schema.json) 的可选 / nullable 字段）。它由 `ak.realm.settings.update` 事件投影得到（current state `realm_settings.default_strand_id`、`current-value projection`；当前值是该 stream 上最后一个被接受的写入，次序由 `stream_position` 给出）。**单一指针**避免多个 Strand 各自声明"我是默认"导致的多默认脏态；`null` / 缺省表示该 Realm 没有指定默认 Strand。**Null 归一（normative）**：current state 当前无默认时，`default_strand_id` 的 canonical 形态 MUST 为**显式 `null`**（固定二选一，不允许 "absent" 与 "explicit null" 两种语义并存）。
- **Strand 与 `StrandView` 不携带派生默认布尔位。** 物化 `Strand` 与读取投影 [`StrandView`](../../artifacts/schemas/service-operation-dtos.schema.json) 均**不**携带 `is_default_strand` 或任何"默认"布尔标记，避免跨读取对象产生平行派生副本。
- 通过完整设置更新写入或清空 `settings.default_strand_id`，使用设置行的修订。变更默认项需要 Realm 管理权或登记的默认讨论串专项权限。
- 非空新目标必须为本 Realm 已投影的 active Strand，创世单元在同一事务验证其初始 Strand。已选目标归档后保留指针，允许清空，禁止再次选中归档或已撤回目标。每次新提交均推进设置行修订，重放原签事件不新增提交。
- **条件清空（MUST）**。仅对本 Realm stream 上已获对象撤回权限的 `ak.redaction`，在同一权威事务锁定 Realm 指针与目标，按注册条件 `matches_default_strand` 比较 `payload.target_ref` 与非空指针。命中时以撤回 Commit 同时写入 `{default_strand_id:null}` 并更新设置行修订，无需另授设置权。改指针后再撤回旧目标、仅裁剪 create Event 均不改指针。撤回后不能重选该目标。禁止在其他流撤回 Strand 对象，Sidecar 主 Strand 保护优先。副本按同一提交顺序重放，缺少权威前态不得推测清空或首次写。
- **客户端确定性发现（MUST NOT 靠实现细节）。** 客户端 MUST 唯一通过比较 `strand.strand_id == realm.default_strand_id`（物化 `Strand` 对象使用 `strand.id == realm.default_strand_id`）识别默认讨论 Strand。客户端 MUST NOT 依赖"Strand 复用 Realm token""默认 Strand 是创建时间最早的 Strand"等任何实现细节或启发式来推断默认 Strand。

## 3. Strand Schema 与字段

建卡时，`ak.strand.create` 可在 object 外携带 `initial_placement`，恰含 board_space_id、非空 target_space_id 和 rank。卡片是有看板位置的 Strand。治理站从创建 Event 派生 StrandId，按 realm-and-space §3.6 对新对象执行与首次 move 相同的授权、审批、同域父子关系、排序及 WIP 校验。位置必须从未写入。创建与首版 strand_position 由同一 StreamCommit 生效，任何失败零写入。首次拖动按此提交的完整位置取前像。

Schema id: `ak.schema.strand.v1`

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `id` | yes | `id:strand` | 以 `ak:strand:` 开头。 | Strand ID。 |
| `schema` | yes | `ak.schema.strand.v1` | 固定。 | 对象 schema。 |
| `realm_id` | yes | `id:realm` |  | 所属 Realm。 |
| `schema_refs` | no | `array<string>` | 出现时至少 1 项且唯一，每项形如 `ak.schema.<name>.v1`。容器 self-schema `ak.schema.strand.v1` MUST NOT 出现在此。Realm 结构角色只取自签名 genesis 的 `purpose`。本字段可选：没有 profile 子树的普通讨论 Strand MUST 整体省略，而不是填占位 schema id。**双向共现（normative）**：每个被列出的 profile schema 与其在 `metadata.fields` 下的命名空间子树 MUST 在 post-patch 对象上同时出现或同时不出现，任一方向缺失均 `schema_violation`（Calendar 用 `reason=calendar_activation_mismatch`）。因此 ref 与子树可增可减，但只能整体成对增减。该规则对每一对已登记的 `(schema id, metadata.fields 命名空间)` 生效，并 MUST 在 `strand.schema.json` 中逐对以 `if/then` 机器强制；v1 只登记一对：`ak.schema.calendar_event.v1` ↔ `metadata.fields.calendar`。新增 Strand profile 子树时 MUST 在同一处补齐该对的双向分支，MUST NOT 只写正文。 | `metadata.fields` 下 profile 子树的权威 schema 集合，也是唯一的 profile 激活轴。`metadata.fields.profile` / `profile_refs` 等替代形态 MUST 被拒绝。 |
| `agent_participation` | no | `object{agent:{message_creation_allowed,reaction_addition_allowed,reaction_removal_allowed,third_party_mention_delivery_allowed,acting_on_behalf_allowed:boolean}}` | component省略时继承所属 Realm；一旦出现五位全部required且closed，只能逐位收紧，unknown/stale/fork全deny。旧三位/`reply`别名拒绝。第三方mention gate见§9.4.5。 | Agent在Strand scope内的治理上限。 |
| `metadata` | no | `object` | 固定成员 `title`、`summary`、`fields` 之外仅允许 `^x_(?!crit_)[a-z][a-z0-9_]{0,61}$`（`additionalProperties: false`，`maxProperties: 32`，`<= 65536` JCS bytes）；`metadata.fields` 闭合在 `calendar` 与 `^(?!encrypted_\|ak_\|x_crit_)(?:[a-z][a-z0-9_]{0,63}\|[a-z][a-z0-9-]{0,31}(?:\.[a-z0-9_-]{1,63})+)$`（`maxProperties: 64`，`<= 65536` JCS bytes），严禁注入归约器字段或 `x_crit_*`。`metadata.title` 1..512 chars；`metadata.summary` SHOULD <= 2048 chars。 | 用户可读 Strand metadata；scope 激活 MLS 后必须放入 `encrypted_metadata`，签名覆盖的允许扩展项须无损保留 JCS 字节。 |
| `encrypted_metadata` | conditional | `EncryptedPayload` | 与 `metadata` 二选一；plaintext 是同一个 Strand metadata object。 | E2EE 场景下包裹 `title` / `summary` / 用户可读 `fields` 等 metadata。 |
| `topic` | no | `object{space_id:SpaceId,rank:string}` | 普通 Realm 的 Chat 见 §9.4.6，稳定 DM 的 Chat 见 Contact／Direct Conversation §8.3.1。create 必须省略；整体 set/unset 均须提供完整前像的 expected_commit_id。 | Realm 内唯一共享分类；不是 Board position，省略表示未分类。 |
| `chat_rank` | no | `string` | §9.4.7；Encoding §9.1 的 1..128 位 ASCII 字母数字 rank，显式 null 非法。 | Realm 平铺 Chats 的共享默认顺序；独立于 Topic 内顺序、Board position 和个人偏好。 |
| `content` | no | `ContentBlock` | 见 [`content-types.md`](./content-types.md)；与 `encrypted_content` 二选一。 | Strand 自身的正文，即 UI 的 **Description**。它不属于 synthesis / discussion 任一 track。 |
| `encrypted_content` | conditional | `EncryptedPayload` | 与 `content` 二选一；见 `encrypted-envelope.schema.json`。 | E2EE 场景下包裹 Strand Description 的 ContentBlock。 |
| `tracks` | yes | `map<TrackName, StrandTrack>` | 至少 1 个 key；key 唯一性由 map 结构保证；至多 1 个 entry `primary=true`。 | 轨道定义、默认入口与轨道访问继承。 |
| `state` | no | `enum(active, archived, redacted)` | lifecycle 转换与 reason_code 见本文件 Strand lifecycle 合同入口。**Strand 不引入独立 `tombstoned` 终态**；deletion 语义通过指向该 Strand 的 `ak.redaction` 表达。 | 物化状态（物理生命周期）。 |
| `state_changed_at` | conditional | `timestamp` | `state != active` 时必填。 | 最近一次 state 转换时间。 |
| `stage` | no | `enum(draft, proposed, planned, in_progress, blocked, done, cancelled, superseded)` | 枚举、唯一写入路径、reserved-name guard 与 reducer 硬约束以 [common-fields.md §5.3](./common-fields.md) 为唯一权威。create payload MUST NOT 携带本字段；需要进度轴时，首条 `ak.strand.stage.set` 初始化为合法值。Strand 的人类解释写入 discussion Message 并 `references` stage event。 | 可选业务进度阶段（与 `state` 正交）。 |
| `stage_changed_at` | conditional | `timestamp` | **Reducer-derived**：仅当 `stage` 存在且实际变更时由 reducer 用触发 event 的 `created_at` 覆盖写入；与 `stage` 必须同时存在或同时省略，两者均禁止 null，StrandView 与当前状态同样适用；same-value self-transition 不更新本字段。 | 最近一次 stage 转换时间。 |
| `synthesis_revision` | conditional | `CurrentRevision` | reducer 派生，不可由作者填写；仅从未写纪要时省略。 | 最后显式纪要正文写入的独立 Commit 修订，其它卡片字段变更保留。 |
| `created_by` | conditional | `ActorId` | 未擦除时必填，擦除后仅显式保留时出现。 | 创建者。 |
| `created_at` | conditional | `timestamp` | 未擦除时必填，擦除后仅显式保留时出现。 | 创建时间。 |
| `updated_by` | no | `ActorId` |  | 最近更新者。 |
| `updated_at` | no | `timestamp` |  | 更新时间。 |

### 3.1 最小示例

```json schema=schemas/strand.schema.json
{
  "id": "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
  "schema": "ak.schema.strand.v1",
  "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
  "metadata": {
    "title": "支付重构",
    "summary": "统一支付链路、风控回调和退款状态机；同步 owner、决策与 blocker。",
    "fields": {
      "component": "payments",
      "priority": "high",
      "due_at": "2026-05-01T00:00:00.000Z"
    }
  },
  "content": {
    "kind": "ak.content.text",
    "body": "统一支付链路的背景、范围和验收说明。",
    "format": "markdown",
    "formatted_body": "统一支付链路的背景、范围和验收说明。"
  },
  "tracks": {
    "synthesis": {
      "primary": true,
      "content": {
        "kind": "ak.content.text",
        "body": "当前共识：先统一退款状态机，再迁移风控回调。",
        "format": "markdown",
        "formatted_body": "当前共识：先统一退款状态机，再迁移风控回调。"
      }
    },
    "discussion": { "profile": "discussion" }
  },
  "state": "active",
  "stage": "in_progress",
  "stage_changed_at": "2026-04-26T00:00:01.000Z",
  "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
  "created_at": "2026-04-26T00:00:00.000Z"
}
```

### 3.2 Stage（业务进度）

`stage` 是 Strand 的可选业务进度字段，表达"这件事走到哪了"。普通业务 Strand SHOULD 填写；DM 主 Strand MAY 省略或选填合法值。它与 `state`（物理生命周期）正交：archive 一个 `stage=in_progress` 的 Strand 不会自动改 stage；`stage=done` 也不会自动 archive。

完整枚举与 bucket 映射以 [common-fields.md §5.3.2](./common-fields.md) 为唯一权威；下表只保留说明性的典型来源：

| 值 | 典型来源（informative） |
| --- | --- |
| `draft` | 默认起点，正在 scoping。 |
| `proposed` | 待评审 / 决策。 |
| `planned` | 已接受，排期中。 |
| `in_progress` | 当前推进中。 |
| `blocked` | 依赖未解。 |
| `done` | 成功完成。 |
| `cancelled` | 主动放弃。 |
| `superseded` | 被另一个 Strand 取代，SHOULD 写 Relation `superseded_by --> strand:<successor>`。 |

**Wire 写入路径**：唯一 event 是 `ak.strand.stage.set`，payload 形态：

```json fragment
{
  "kind": "ak.strand.stage.set",
  "payload": {
    "strand_id": "ak:strand:...",
    "stage": "blocked",
    "expected_commit_id": "ak:stream_commit:AQTZUQWhSCmw_2KxNPC2Qc-ZVOfu1a07t3-z34n69CW6"
  }
}
```
- `strand_id`：必填。
- `stage`：必填，必须是上面 8 值之一。
- `expected_commit_id` 必填且非空，严格匹配 Strand 对象行的 `revision.commit_id`，阶段首次初始化也不例外。标题更新、其它编辑或阶段往返均使旧请求失效。先核 CAS，再处理同值。新的同值提交推进行修订和更新信息，保留 stage_changed_at，精确重放返回原结果。

**Payload 不携带 reason / note / explanation 字段**。stage 变更的"为什么"由人类讨论承担：

- actor SHOULD 在该 Strand 的 `discussion` track 发一条 `ak.message.create`，并通过 Relation `references` 指向本次 `ak.strand.stage.set` event。
- 该 Message 受 `discussion` track 的权限、E2EE、redaction、editing 规则约束（与所有其他讨论同级），可以被引用、回应、撤回。
- 审计归属由 `ak.strand.stage.set` event 自身的 `actor_id` / `created_at` 提供——事件日志就是真源，不需要在对象上再开一个 256-char 黑盒字段。

**Capability**：`ak.strand.stage.set`（low action_risk_tier）—— 允许把推进 Strand 进度的权限授予 reporter / assignee / member，而无需授予任何正文编辑权限。Description 与 Synthesis 是两个独立写入面：前者的 canonical path 是 `content` / `encrypted_content`，后者是 `tracks.synthesis.content` / `tracks.synthesis.encrypted_content`。两者虽都通过 `ak.strand.update` event 写入，但 grant MUST 使用该 action 强制要求的 `allowed_write_fields` 逐路径授权；获准编辑其中一面 MUST NOT 推导出另一面的编辑权。Track 的启用、关闭、primary 与 profile 仍由独立的 `ak.strand.tracks.update` action 管理。

**Reducer 硬约束**以 [common-fields.md §5.3.3](./common-fields.md) 为唯一权威。Strand 另有一条对象专属约束：`ak.strand.update` MAY patch `schema_refs`，但 reducer MUST 对 **post-patch 完整对象**重新求值 §3 的双向共现，而不是只看被 patch 的路径；同一 patch 未成对增删 ref 与 profile 子树时 `schema_violation`。该校验由已登记 event kind 的封闭 payload class 与 reducer 执行；current-v1 不携带 per-Event `requirements.schema[]`。

内置 ID 全局保留与自定义绑定分区遵循 [事件与补丁 §4.2.4](./event-and-patch.md)。Strand 只准绑定内置日历 Profile，Space 不准绑定内置项。双向共现仅约束未擦除对象。Strand 进入 `redacted` 时 MUST 原样保留 `schema_refs`，彻底移除 `metadata.fields.calendar` 和 `encrypted_metadata`。在同一事务中将已有 `current_calendar_schedule_source` 的 `source` 和 `metadata_context` 均置为 null，`strand_revision` 推进到本次擦除提交。后续收紧不得恢复已删内容。

**与本地 workflow 的关系**：v1 没有 Realm workflow profile carrier；actor 直接调用 `ak.strand.stage.set` 推进 stage，reducer 只执行 [common-fields.md §5.3.3](./common-fields.md) 硬约束，不得按任何 Realm 私有配置收紧。产品侧的细粒度 workflow state 是本地语义，按 [common-fields.md §5.3.4](./common-fields.md) 放在 domain-named `metadata.fields.<domain>_status`，并由客户端把粗粒度进度另写为 `stage`——携带 `stage` 的 Strand 以该字段作为跨 Realm dashboard 可聚合的协议级粗投影。

**与 `metadata.fields.*` 的关系**：`metadata.fields.status` 与 `stage` / `stage_reason` / `lifecycle` / `progress_state` 一样是 [`forbidden-wire-fields.json`](../../artifacts/registry/forbidden-wire-fields.json) 的 `hard_reject` 保留名（`status` 是 stage 概念最直接的同义拼写），出现即 `schema_violation`。fine-grained 业务子状态 MUST 使用领域命名 key（例如 `metadata.fields.jira_status`），并把粗粒度进度映射到顶层 `stage`；stage 本身也**不允许**藏在 `metadata.fields` 下。

纪要发布沿用 `ak.strand.update`。`synthesis_revision` 是 reducer 维护的独立纪要槽修订：create 携纪要或显式写 `tracks.synthesis.content`／`tracks.synthesis.encrypted_content`（含清空及同值写）时取本次 accepted Commit 的完整 CurrentRevision，其余标题、优先级、Description、stage 与 track 启停写保留旧值；从未写入时省略。作者不得在 create 或 patch 中提供此派生字段。明密文使用同一槽，不另设版本。发布任一纪要正文路径必须签入 `expected_synthesis_commit_id`，为起草时该槽的 exact CommitId，或仅在完整权威 current 确认从未写入时为 null。G 在同一接纳事务比较此槽，并检查当前写权及 synthesis track 仍存在且启用；冲突返回 failed_precondition，草稿保留并提示冲突，不自动换成最新修订重签。当 `patch` 触及 `tracks.synthesis.content`／`tracks.synthesis.encrypted_content` 之外的任意普通 Strand 属性（含 `schema_refs`、`agent_participation`、`metadata.*`、`encrypted_metadata`、`content.*`、`encrypted_content`、`topic`、`chat_rank`）时，载荷 **MUST** 携带非空 `expected_commit_id` 精确匹配目标 Strand 行的 `revision.commit_id`（同时触及普通属性与纪要正文时须同时携带 `expected_commit_id` 与 `expected_synthesis_commit_id`）；仅写纪要正文时不强制要求 `expected_commit_id`，若作者一并签入仍独立核验。因此他人仅改卡片字段不阻挡纯纪要提交，而普通属性修改与两份基于同一纪要的并发发布各自受独立 CAS 保护。私有 Sidecar 可独立保存草稿；父群暂不可确认与明确拒绝须分别呈现，项目撤权不使仍有私人资格的 Sidecar 整体只读。

## 4. Tracks 模型

`tracks` 是 track entry map：

- key 是 track 稳定名（`TrackName = ^[a-z][a-z0-9_]{0,63}$`）；
- value 是该 track 的 entry；它包含 track 配置，且 `synthesis` entry 还可携带自己的正文；
- `primary=true` 是可选显式 primary 标记。

TrackName 的 canonical 真源是
[`contract-registry.json#/track_name_registry`](../../artifacts/registry/contract-registry.json)；当前 active
集合精确为 `discussion` 与 `synthesis`。`^[a-z][a-z0-9_]{0,63}$` 只定义登记时的语法上限，
不能单独构成准入。profile MAY 声明更多 track name，但 MUST 在
`contract-registry.json#track_name_registry.track_names` 增加带 owner 的条目、经 artifact
pipeline 生成唯一视图，并在同一协议变更中更新 versioned Strand schema。未登记、重复、
inactive 或 owner 不可解析的名称 MUST `schema_violation`，不得仅因匹配正则而接受。

### 4.1 `StrandTrack` 字段

track 名是 `tracks` map 的 key，不重复在 value 中。

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enabled` | no | `boolean` | 省略时默认 `true`。设为 `false` 后，活动 Strand 上的消息与表态写入按 §4.3 返回 `discussion_track_disabled`，纪要写入返回 `failed_precondition`（`reason_code="track_disabled"`）。 | track 是否接受新写入；置 `false` 仅冻结新写入，不删除历史；UI MAY 隐藏或只读化已禁用 track；重新置 `true` 恢复写入。 |
| `primary` | no | `boolean` | 同一 Strand 至多一个 track 为 true；省略或 false 均表示无显式 primary。 | 是否为显式默认入口。 |
| `profile` | no | `string` | 客户端可提供展示提示，常规讨论使用 `discussion`。 | track 交互 profile（pure UI hint）。 |
| `template` | no | `string` | track profile 可声明结构模板。 | 模板引用。 |
| `metadata` | no | `object` | 闭合扩展槽：`^(?!encrypted_\|ak_\|x_crit_)[a-z][a-z0-9_]{0,63}$`（`additionalProperties: false`，`maxProperties: 64`，`<= 16384` JCS bytes），禁止 `members`/`access`/`participants`/`watchers`。 | track-local UI metadata（pure UI hint，不影响访问，归约器不解释但原签 JCS 无损保留）。 |
| `content` | no | `ContentBlock` | v1 仅 `synthesis` track 可携带；与 `encrypted_content` 二选一。`discussion` 携带该字段 MUST `schema_violation`。 | track 自身的叙事正文。 |
| `encrypted_content` | conditional | `EncryptedPayload` | v1 仅 `synthesis` track 可携带；与 `content` 二选一。 | E2EE 场景下包裹 track ContentBlock。 |

### 4.2 `synthesis` track

`synthesis` track 承载 Strand 随 `discussion` 推进而沉淀下来的**正式记录**：把讨论中逐步形成的共识、结论与决策整理、收敛成连贯的正式表达。它不是 Strand 本身的 Description，也不是被动、只读、自动生成的"摘要侧栏"；它是由人主动整理、可持续编辑的独立协作面。

适合放入：

- `tracks.synthesis.content`（或同一 track 内的 E2EE 对偶 `encrypted_content`）
- 从 discussion Message 引用、归纳出的共识、结论与决策
- 与正式记录直接相关的附件或 Content Block 结构

`tracks.synthesis.content` SHOULD 使用 `content-types.md` 定义的 Content Block。`metadata.title`、`metadata.summary`、`metadata.fields`、`stage` 和其他基础 reducer 字段属于 Strand 本体，不因 UI 当前打开哪个 track 而改变归属；尤其是 Strand 顶层 `content` 永远是 Description，MUST NOT 被解释或投影为 synthesis。

`synthesis` 是可选 track：`tracks` map 不要求声明它。「只聊天不归纳」的 Strand（仅 `discussion`）是合法形态，见 §9.4 与 [`overview/current-model.md` §3](../overview/current-model.md)。若 Strand 同时声明了 `synthesis` 与 `discussion` 且未显式标 primary，`synthesis` 按 §4.5 第 2 条派生为 primary。关闭已存在的 `synthesis` track 与关闭任何 track 同形：在 `ak.strand.tracks.update` 同一 patch 中写 `tracks.synthesis.enabled: set false`；若当前 primary 是 `synthesis`，同一 patch 必须把 primary 转给另一个 active track（§4.6 / §4.7 / §4.8）。

`ak.strand.update` 对 `tracks.synthesis.content` / `tracks.synthesis.encrypted_content` 的写入必须在 pre-state 与 post-state 上验证该 track 存在且 active；否则 MUST 以 `failed_precondition`、`reason_code="track_disabled"` 拒绝。该 gate 只覆盖 Synthesis track 内容，不覆盖 Strand 顶层 `content` / `encrypted_content`：Description 是 Strand 本体，即使 Strand 只有 discussion track 也可独立读写。禁用 track 只冻结新写入，不删除已存在的 track 内容。

#### 4.2.1 `Synthesis` 实时协同编辑扩展（`ak.profile.synthesis_realtime_collab.v1`，normative）

协议核心层与 `Strand` reducer 保持零文档级 CRDT 依赖：持久权威真相唯一为经 `ak.strand.update` 提交并由治理 Station 签发 `StreamCommit` 确认的 `tracks.synthesis.content` / `tracks.synthesis.encrypted_content` 与独立 `synthesis_revision`。在此基础上，自愿声明可选扩展 `ak.profile.synthesis_realtime_collab.v1` 的客户端 MAY 通过强制端到端加密的 [Signal Extension](../sync/signal.md)（外层 `signal_class="session"`）交换亚秒级协同光标与文档增量更新，其解密后明文 MUST 严格符合闭合 Schema [`synthesis-collab-signal-plaintext.schema.json`](../../artifacts/schemas/synthesis-collab-signal-plaintext.schema.json)（`ak.schema.synthesis_collab_signal_plaintext.v1`）：

- **双分支闭合载荷与唯一二进制互操作格式**：明文 `oneOf` 闭合为两个 `kind` 分支——`cursor_presence`（携带 `{kind: "cursor_presence", payload_sequence, strand_id, base_synthesis_commit_id, anchor_offset, head_offset}`）与 `incremental_update`（携带 `{kind: "incremental_update", payload_sequence, strand_id, base_synthesis_commit_id, crdt_format: "yjs_update_v2", crdt_update_base64url}`）。`crdt_format` 唯一锁定为常量 `"yjs_update_v2"`（Yjs v2 二进制增量更新的无填充 Base64URL 编码），禁止私有编辑器帧或双格式猜测。
- **基线锚定与持久落盘边界**：`base_synthesis_commit_id`（`StreamCommitId | null`）精确标识本次实时会话所锚定的权威 `Strand.synthesis_revision.commit_id`（仅在目标 `synthesis` 从未有过持久提交时为 `null`）；接收端 MUST 忽略或缓存尚未对齐本机已验证 `synthesis_revision` 的异基线增量，Station 绝不解密、合入或持久化任何 Signal 帧。
- **显式检查点提交与冲突重定基（Rebase）**：协同客户端在周期性检查点或会话收尾落盘时，MUST 将当前合并文档收敛为标准 `ContentBlock`（或 E2EE `EncryptedPayload`），通过 `ak.strand.update` 显式签入 `expected_synthesis_commit_id = base_synthesis_commit_id` 提交至治理 Station。若因另一端并发落盘触发 `409 failed_precondition` CAS 冲突，客户端 MUST 先拉取最新权威 `StreamCommit` 对应的 `tracks.synthesis` 正文作为新基线完成本地合并／重定基，并以新的 `synthesis_revision.commit_id` 重新签发，严禁静默覆盖已确认的权威纪要。

### 4.3 `discussion` track

`discussion` track 也是可选 track：`tracks` map 不要求声明它，纯结构化 Strand（仅 `synthesis`，例如归档文档、只读规格条目）合法。与 `synthesis` 不对称的一点：reducer MUST NOT 隐式创建 `discussion` track——切换 primary 到 `discussion` 时，必须在同一 `ak.strand.tracks.update` patch 中显式 `tracks.discussion.enabled: set true`（详见 §4.6 / §4.8）。

`discussion` track 承载会话能力，而不是独立对象。它包含：

- Message timeline
- timeline / notification profile
- 讨论相关 track-local UI metadata

发言权限由 capability 和 policy 决定。系统与 Agent 产生的消息遵循同一时间线规则。

- Discussion 的读取以 Realm 成员资格、历史策略和 capability 为准。`assigned_to` 与 Watch 都不授予读权。
- 对 `ak.message.create`、`ak.message.revise`、`ak.message.redact` 及目标为该 Strand 消息的 `ak.reaction.add`、`ak.reaction.remove`，必须先完成 [目标可见性与授权门](./event-and-patch.md)。不可见、不存在、跨 scope 与 tombstone 目标保持相同的 `not_found` / opaque denial。可见且已授权时先核所属 Strand，非 active 必须返回 `409 failed_precondition`、`reason_code="strand_not_active"`。活动 Strand 无 discussion 或其 enabled 为 false 时必须返回 `409 discussion_track_disabled`。不得以 synthesis、展示布局或外部话题作为替代轨道，消息显式指定其他轨道一律 `422 schema_violation`。

### 4.4 Track 是协作面，不是独立 access 域

Track entry 可以携带交互配置。`synthesis` 承载内容槽，`discussion` 关联 Message 时间线。两者均使用所属 Strand 的访问范围。

Track 配置拒绝 `access` 子对象。独立访问域使用单独的 Realm。

`assigned_to`、`watches` 或其他业务关系不会自动成为 discussion 成员或获取访问权，除非 Realm policy 明确把它们映射为授权条件。`watches` Relation 表达**通知订阅偏好**，与访问控制完全正交——完整语义、状态枚举、投影脱敏规则见 §8。

### 4.5 Primary track 解析规则

若没有显式 `primary=true`，Reducer MUST 按确定性规则派生 primary：

1. 若恰好一个 track entry 设置 `primary=true`，对应 key 是 primary。
2. 若没有显式 primary 且 `tracks` 中存在 key `synthesis`，`synthesis` 是 primary。
3. 若没有显式 primary 且 map 只有一个 key，该唯一 key 是 primary。
4. 若没有显式 primary，且 profile 声明了可验证默认 track 且该 key 存在于 `tracks`，使用该默认 track。
5. 仍无法唯一确定时，Reducer MUST fail closed，要求通过 `ak.strand.tracks.update` 显式设置 `tracks.<name>.primary=true`。

`primary=false` 与省略 `primary` 等价；它不是阻止默认派生的 veto。
上述候选集只包含 `enabled=true`（或按 schema 缺省为 true）的 track。显式 primary 指向
disabled track 时 reducer MUST `failed_precondition`（`reason_code="track_disabled"`）。

resolved primary 只在调用方明确需要选择一个 track 协作面时提供默认值，不改变 `strand_id`，不授予读取、写入或管理权限。Description 是 Strand 本体而非 track；primary 解析不规定 Description tab 与 track tabs 的排列或对象详情页默认 tab，也不得用于隐藏、删除或重解释 Description。

### 4.6 Track 转换

切换 primary track、启用 / 关闭 track、修改 track profile 全部通过 `ak.strand.tracks.update` 的 patch 完成（详见 §4.8）。不存在独立的 `set_primary` / `enable` / `disable` event kind。

规则：

- 转换不改变 `strand_id`。
- 转换不复制或迁移消息历史。
- 切换到 `discussion` track 时，若 `discussion` track 尚不存在，必须在同一 patch 中同时写 `tracks.discussion.enabled: set true` + `tracks.discussion.primary: set true`；写入仅含 `primary` 而 track 未 enabled 时 MUST `failed_precondition`，不得隐式创建 track。
- 切换到其他 track 时，不得自动删除 `discussion` track 或既有消息；若需要关闭讨论，必须在同一或后续 `ak.strand.tracks.update` patch 中显式 `tracks.discussion.enabled: set false`（或按 profile 声明的 archive 语义）。
- 转换不自动移除 Board Space / List Space 中的 `contains` Relation；是否保留位置由独立的 workflow policy 或后续 `ak.strand.move` 决定。
- `ak.strand.tracks.update` 只改变 Track 配置、primary 和 enabled 状态。

### 4.7 Track 启用 / 禁用

- track 在 map 中存在且 `enabled=true`（或 schema 默认为 true）即表示 active。
- 关闭 track 通过 `ak.strand.tracks.update` patch `tracks.<name>.enabled: set false`（或写 profile 声明的 archived state；不得删除 map key 或隐式删除既有 Synthesis 正文），不得留下可写入的 disabled track。
- 关闭任何当前 primary track 时，MUST 在同一 patch 把 primary 移交给另一个 active track；
  若不存在其它 active track，整个 patch MUST `failed_precondition`
  （`reason_code="primary_track_required"`）。该规则不因 track 名是否为 `synthesis` 而改变。
- 内置页面的展示方式 SHOULD 基于对象类型、Realm schema/profile、track config 和可见字段；不得要求 Strand 额外声明模式字段。

### 4.8 Track 写入: `ak.strand.tracks.update`

Track **配置**写入只有 `ak.strand.tracks.update`：开关、primary、profile 与 metadata 走该 kind；Synthesis 的 `content` / `encrypted_content` 仅由 `ak.strand.update` 的两个精确路径写入。配置 patch 不得触及这两个正文成员，也不得通过整值替换 track entry 或 tracks map 绕过该分工；需要同时变更配置与正文时提交对应两条 Event，并按各自权限与 active gate 验证。

**典型 patch 示例**:

```json fragment
{
  "kind": "ak.strand.tracks.update",
  "payload": {
    "strand_id": "ak:strand:...",
    "expected_commit_id": "ak:stream_commit:...",
    "patch": {
      "tracks.discussion.enabled":   { "$op": "set", "value": true },
      "tracks.discussion.profile":   { "$op": "set", "value": "discussion" },
      "tracks.synthesis.primary": { "$op": "set", "value": false },
      "tracks.discussion.primary": { "$op": "set", "value": true }
    }
  }
}
```
整个变更由单个 Event 的 reducer projection 原子写入同一 `current-value projection` current state；并发更新由 Station 在该 stream 上串行化，当前值是最后一个被接受的写入，后续写入按 [`event-and-patch.md` §4.3.1](./event-and-patch.md) 引用确切 current source，不得依赖接收顺序静默覆盖。

Strand authoring 复用 current 的 `{value,source:{event_id,depth}}`，不定义第二份来源镜像。
标题、描述、字段、track、日历都按 [typed reducer 规则](./event-and-patch.md#3-typed-reducer)
固定值与来源；多个已观察来源的显式合并由普通 patch 加签名覆盖的非空必填 `expected_commit_id`（精确匹配目标 Strand 行的 `revision.commit_id`）完成。
日历 schedule checkpoint 仅用于 RSVP 领域投影，不能替代对象 patch 的来源。

**Capability**: `ak.strand.tracks.update` 一个 action 覆盖该 event。

**Reducer 规则**: 同 §4.6 §4.7 — 切到 `discussion` 前 `discussion` track MUST 已 enabled(可在同一 patch 中通过 `tracks.discussion.enabled: set true` + `tracks.discussion.primary: set true` 原子完成); primary track 不能空缺(切走旧 primary 后必须有一个新 primary); 每个 track key 必须命中 `contract-registry.json#/track_name_registry` 的 active 唯一行；正则匹配不足以准入，未登记名称 MUST `schema_violation`。

## 5. Strand 的内容边界

普通 Strand 的内容边界由其所属 Realm 唯一确定。所有 Track 共用 Realm 的成员、历史与密钥范围。接纳方 MUST 对照已接纳的 Strand 核验 Event 签名中的 Realm，原 Event 的范围不可改写。独立成员与历史需求通过独立的协作 Realm 表达。

## 6. Strand 行为规则

- Strand identity 只保存一份，resolved primary track 只决定默认视角，不创建新的对象副本。
- `tracks` 是 map，key 唯一性由结构保证；至多一个 active track MAY 设置 `primary=true`。
- 多个显式 primary MUST 被 reducer 拒绝。
- `synthesis` track 与 `discussion` track 共享同一 effective scope 和基础 Strand identity，但不共享内容槽：Description 使用 Strand 顶层 `content` / `encrypted_content`，Synthesis 使用 `tracks.synthesis.content` / `tracks.synthesis.encrypted_content`，Discussion 使用 Message timeline。
- `synthesis` track 字段级限制使用 capability constraints；不为 `synthesis` 单独创建成员表或 access 域。
- `primary` 只是默认入口标记，不授予读取、写入或管理权限。

## 7. Strand 常见关系

- `List Space --contains--> strand`
- `strand --contains--> strand`（profile-declared subtask / checklist item 语义）
- `strand --assigned_to--> actor`
- `actor --watches--> strand`
- `strand --depends_on--> strand`
- `strand --blocks--> strand`
- `strand --references--> strand / message / blob`
- `strand --derived_from--> strand / message`

Checklist / subtask 不在 v1 core 中新增独立顶层对象。需要独立负责人、截止时间、评论、stage 或审计的子项 SHOULD 表达为子 `Strand`，并用 `contains` / `depends_on` / `blocks` 等 Relation 记录关系；只服务于正文展示的清单项 MAY 留在 `content` 内，但不得被当作跨实现可调度对象。

`assigned_to` 与 `contains` 的基数和跨 Realm 规则见 [relation.md](./relation.md) §3-§4。

### 7.1 Assignment / Assignee 投影

Strand 的 assignment 真相源是标准 Relation，而不是 Strand 对象字段：

```text
strand --assigned_to--> actor
```

Wire 上 MUST 表达为 active `ak.schema.relation.v1` 对象，且满足：

- `relation_kind = "assigned_to"`
- `from_ref = <strand_id>`
- `to_ref = <完整 ActorId object>`

UI MAY 把该关系显示为 "Assignee" / "Assignees"。`unassigned` 只表示当前 Strand 没有任何 visible active `assigned_to` edge；它是本地显示文案，MUST NOT 作为字符串写入 Strand、Relation 或 projection canonical state。

默认基数按 [relation.md §3.2](./relation.md#32-默认基数表)：一个 Strand MAY 同时分配给多个 Actor。分配记录不授予或撤销任何权限。应用的单负责人交互不构成协议约束；客户端不得仅凭 UI 标签 "Assignee" 推断协议是单值。

独立新增 assignment MUST 使用 `ak.relation.create` 创建 `assigned_to` edge；解除 assignment MUST tombstone 对应 Relation。同 Realm、同起点、同种类更换负责人 MUST 以单个 `ak.relation.replace` 原子改派，按 [Relation §6.3](./relation.md) 核双动作和双前像，保留其它分配；协议不将不同 Actor 的分配视为互斥。`ak.strand.update` 不得修改 assignment。

Strand `metadata.fields` 中的 `assignee` / `assignees` / `assigned_to` / `assigned_actor_ids` / `board_space_id` / `list_space_id` / `rank` 路径是 forbidden-wire reserved names，MUST `schema_violation`。`ak.strand.update` 直接 patch 这些路径、patch 其子路径，或 patch 父 map `metadata.fields` / `metadata` 且 `value` 中包含这些 key，均 MUST `schema_violation`。assignment 名会与 `assigned_to` Relation 及 projection 字段形成双源；三个定位名会与 `strand_position` current state 形成双源。字段式 assignment / placement 都不是 profile extension 点。Profile 如需 assignment-specific metadata（例如分配原因、轮值班次、分派来源）应写在对应 Relation 的 `fields` 中。

Projection 层（[`StrandView`](../../artifacts/schemas/service-operation-dtos.schema.json)）通过只读派生字段 `assigned_to_relations: [{ relation_id, actor_id }]` 暴露当前可见 active `assigned_to` Relation，不再重复投影平行的 `assigned_actor_ids` 数组（避免同一 DTO 内出现无绑定的重复主体镜像）。`assigned_to_relations[].relation_id` 是 tombstone 或 replace 旧 assignment edge 的精确目标 ID，`actor_id` MUST 等于该 Relation 的 `to_ref`；列表 / Board UI 直接从 `assigned_to_relations` 读取受派 Actor 集合，不得从 Strand metadata 读出，也不得扩大访问权。assignment Relation 的可见性不得宽于 Strand effective scope；非该 scope 成员不得通过 `assigned_to_relations`、计数、排序空洞或 timing 推断隐藏 assignment。

## 8. Watch 与通知订阅

### 8.1 概念与边界

Watch 是个人通知订阅模型：actor 声明自己对某个 Strand（或 profile 声明的其他 watchable 对象）的**通知偏好**。它**只影响通知派发**，**不影响访问控制**——访问权仍由对象 effective scope（所属 Realm）与 capability 共同决定，与本节完全正交（参见 §4.4 与 §5）。

Wire 形态：`ak.strand.watch.set` durable event 写入下文 §8.3 描述的 current-value projection current state（current state 是 truth source）。读侧暴露一个**派生** `watches` Relation（`actor --watches--> strand`，见 [relation.md §3](./relation.md)）供查询，但 **`ak.relation.create relation_kind=watches` 直接写入派生 Relation MUST schema_violation**——与 [`./realm-and-space.md` §3.6](./realm-and-space.md) Strand position 派生 `contains` Relation 的双源约束同模式。

在 Strand 顶层或 `metadata.fields` 中携带 `participants` / `watchers` 列表等价物 MUST 被 reducer 拒绝（`schema_violation`），避免与 watch current state 双源并存。

### 8.2 Watch 级别枚举

`ak.strand.watch.set` payload 的 `level` 字段（v1 reducer-enforced 枚举）。这里用 `level`（不复用 Relation 顶层 `state` 的 active / tombstone 命名，避免歧义）：

| `level` | 含义 | 通知行为 |
| --- | --- | --- |
| `mentions_only` | 默认（≡ 无 watch 记录） | 仅当客户端解密后由 content AST / `mentions` Relation 判定 `mentions_actor` 为本人，或本人在 `assigned_to` Relation `to_ref` 上时通知；E2EE wire 不含 mention sidecar/token，server 只作 blind/batch wakeup，见 [push-notifications.md §4.3 / §4.5](../discovery/push-notifications.md) |
| `participating` | 在我参与过的 thread 之上叠加订阅 | 上面那些 + 本人发过 Message 后该 thread 的新回复 + 与本人 `replies_to` 链相连的更新 |
| `all` | 全量订阅 | 该 Strand 任何 `ak.message.create` / `ak.reaction.add` / `ak.reaction.remove` / Strand synthesis 字段变更 |
| `muted` | 显式静音 | 一律不通知，**覆盖** `mentions_only` 的定向通知；显式声明"即使被 @ 也不要打扰" |

未声明 `level` 或 current state value 为 `null` 时等价于 `mentions_only`。

### 8.3 current state basis 与写入事件

`watches` 由 current-value projection current state 维护：

```text
event_kind  := ak.strand.watch.set
state_family := strand_watch
result_id     := strand_watch:<strand_id>:<watcher_actor_id>
projection     := current-value projection
value shape := { "level": "mentions_only" | "participating" | "all" | "muted",
                 "level_public": boolean? }
              | null
```

`ak.strand.watch.set` payload（详见 [`event-payload.schema.json`](../../artifacts/schemas/event-payload.schema.json) 的 `strand_watch_set_payload`）：

| 字段 | 必填 | 类型 | 说明 |
| --- | --- | --- | --- |
| `strand_id` | yes | `id:strand` | 被订阅的 Strand（current state key 之一）。 |
| `level` | **yes** | `enum / null` | 期望写入的级别；`null` 等价于"清空 current state"（= `mentions_only` 默认行为）。`level=null` 时 `level_public` MUST 省略。 |
| `level_public` | conditional | `boolean` | Opt-in publication；默认 `false`。仅在 `level` 为非 null 字符串值时允许出现；详见 §8.5。 |
| `expected_commit_id` | yes | `StreamCommitId \| null` | 当前本人关注行修订，仅在从未写入时为 null。 |

约束：

- `null` value 等价于 `mentions_only`。客户端必须显式 `level: null` 来清空，不允许通过省略 `level` 字段隐式清空——避免 wire 上的歧义。
- 每次写入或取消关注均推进修订。取消后保留 value 为 null 的当前行，任何基于更早修订的写入均失败，即使业务值相同。精确重放不新增提交。
- **current state 是 truth source，`watches` Relation 是派生投影**。客户端 MUST NOT 通过 `ak.relation.create / update / delete relation_kind=watches` 直接编辑该 Relation；reducer 收到对该派生 Relation 的直接写入 MUST `schema_violation`（与 [`./realm-and-space.md` §3.6](./realm-and-space.md) 派生 `contains` Relation 的双源约束同模式）。
- **精确前态读取** 使用 `ak.self.current_state.read.exact.v1`，以目标 Realm 的 `stream_ref` 和 `selector={kind:"strand_watch",strand_id,watcher_actor_id}` 读取本人单行，不列举 watcher。Account Station MUST 从经验证的 current governing Station 在同一次一致观察中核对 current tenure、Strand 的 Realm／effective scope、调用者在该 scope 的当前可读权、该 selector 的 durable typed current row 与对应 stream head。该操作仅供 `watcher_actor_id` 与当前认证的 effective ActorId 完整相等的本人使用；`.others` 写入能力不授予本读取。不可见／不存在／他人 selector 一律 `not_found` 且不得泄露其区别；current authority、membership、head 或 reducer row 未决时 MUST `revision_unavailable`，不能退回本地 Event、snapshot 缺项或旧缓存。
- 成功响应只在两支中择一：`status=never_written` 表示在所报 `governance_generation` 与 exact `effective_stream_head` 下，该 selector **从未有过 accepted watch 写入**，不携 revision/value；`status=present` 携完整 `current_strand_watch{selector,revision,value}`。已写入又以 `level:null` 清空时仍是 `present`，`value:null` 且 revision 必须存在；绝不能归为 `never_written`。请求和响应的 Realm、selector、effective stream 必须逐字对应。客户端在确认当前任期与读取依据后，never_written 签入显式 null，present 签入 revision.commit_id。冲突或换届后重读，并重新确认意图。
- Watch current 的主语包含 watcher 与目标 Strand。原始写入的来源是该 Strand 所属 Realm 的内容流。

### 8.3.1 跨站本人精确 Watch 读取（normative）

**唯一承载与身份**：当 Account Station 不是 Realm 的 current governing Station 时，MUST 调用
`ak.peer.current_state.read.exact.v1`。使用 `peer_exact_current_state_read_request_body`，
`requester_account_id` 必须逐字等于 `selector.watcher_actor_id.account_id`。仅限目标 Realm 的单一选择器，
使用 exact 读取的请求预算和响应。self 面仅接受
账号认证的 effective `ActorId`，包括托管的 human／Agent／integration Account；`kind=service` 没有本操作的本人读权。
发起站先验证当前 session／device 与完整本人 selector，不向外站传递 bearer、DPoP 或 session grant。
peer 请求 MUST 使用 [HTTP service-to-service 签名](../sync/service-http-binding.md#82-peer-signature-与-content-digestnormative)，
接收方 MUST 核对 `watcher_actor_id.kind=account`、完整 `account_id.station_id` 等于已认证 `Source-Service-ID`，
且自身 current governing service 等于 `Destination-Service-ID`。来源站为其本人认证决定负责；S2S 签名不代替治理站的
当前 Realm／effective scope 可读权校验。相同 principal、另一 station、`.others` 写能力、普通复制权、审计能力或
`level_public=true` 均不授权本 peer 面读取他人的 cell；其它主体的私人 watch 不披露。

**治理 cut 与肯定未写入**：治理站 MUST 在同一次一致耐久观察中验证 current tenure、Strand effective scope、
完整 watcher 的当前成员资格和可读权、持久化行以及该 Realm 流的准确 head。
`present` 的来源流由 `effective_stream_head.stream_ref` 唯一确定，revision 必须属于该 stream 的已接纳连续前缀，不得跨 stream 比较 position。
`never_written` 仅在治理站已证明该 effective namespace 的 accepted Watch 写入来源完整、同 cut durable 物化完整，且
该完整 selector 从未写入时成立；检查对象是由 envelope author 确定的 `watcher_actor_id`，必须覆盖该 selector 的全部合法原 accepted 写入。generation 为零、缺 durable row、成员 snapshot 省略或保留历史 floor 都不构成证明。
已写后清空的 `value:null` 与 revision MUST 保留，压缩、重启和交接不得删除该事实或重置为初始态。

**handoff 与恢复**：新治理站 MUST 在 [planned handoff](../sync/authority-commit-log.md#8-治理-station-更换) 的同一冻结 cut
完整验证并原子导入所有相关 stream 的原 accepted Watch 来源及完整 durable Watch current（包括 null 行），
并核对原件／reducer 重建结果与导入值、revision、source stream 一致。交接治理权限的完整原件与 current 不得套用普通
成员 snapshot 的披露过滤或 history floor；本条不增加 handoff wire 字段或独立 omission proof。完整验证／导入前
不得签 new acceptance 或启动该 authority。完成后，即使 generation 非零，新治理站也 MUST 能肯定回答从未写入的
合法 selector；不能一律以非零任期拒绝。来源缺失、清空行遗漏、物化冲突或恢复完备性未确认时
MUST `revision_unavailable`，不能从交接 snapshot 缺项或新数据库空表补造 never-written。

**返回与最终交付**：Account Station MUST 先按 [authority discovery](../sync/service-http-binding.md#41-nonce-bound-bundle)
验证 genesis、连续 handoff chain、最高已观察 generation 与自己的 fresh nonce-bound assertion，再向唯一 current governor
发起 peer read，并通过已验证服务 endpoint 的认证安全 transport 绑定请求与响应。响应 MUST 精确匹配 request Realm／
完整 selector、已验证 generation／governor；head、source stream、revision 与两支 presence 必须通过校验，响应不得
泄漏额外 watcher、隐藏 stream head、membership roster 或原件。该结果是治理站认证的当前观察，不是客户端必须下载的
治理历史证明，也不授予未来写权。普通客户端仍只请求自己的 Account Station。

远端读事务是 Realm 授权与 current 的线性化点；释放 self 响应前的本地交付 guard 是 session／device／账号授权的
线性化点，两者不得冒称分布式数据库事务。Account Station MUST 以这次已验证的远端完整结果作为 current 来源，
在最终交付边界重验原会话／device generation、撤回及适用的 Agent session 内容门；不得因本地没有 governing tenure、
完整 reducer row 或同字节本地副本而拒绝一个已合法验证的远端 cut，也不得跳过交付 guard。该响应仅用于这次读，
不得作为可重放的授权缓存。若最终交付前已观察更高治理 generation、调用者权限撤回或与结果冲突的较新 scope／current
依据，MUST 丢弃结果并重新取得合法当前 cut；不可确认时失败关闭。未观察到的读后并发变更不追溯撤销已线性化读取，
后续写入仍由接纳时的当前权限与 whole-value CAS 裁决，冲突后重读并重新确认。不得为了反复重读同一授权依据形成无界重试。

**失败与发现**：认证通过后，错误来源站、service／他人 selector、未知或不可读 Strand／scope 使用同一 `not_found`；
signature／audience／请求字节错误保持既有通用认证及预算错误。authority、head、Watch 来源、远端响应验证或 handoff
未决使用 `revision_unavailable`，远端不可达也不得转为成功缺项、默认 level 或 never-written。已确认本地 session／device
撤回保持原认证／交付拒绝，不伪装成 remote 成功。peer 操作属于已登记的
`ak.operation_bundle.station.http_peer_watch_current.v1`；Station／federation profile 的提供与消费义务由机器矩阵声明，
发现不支持时失败关闭，不调用外站 self 面。同站路径执行相同 cut、presence、隐私与最终交付语义。

### 8.4 写入授权

选择器中的 `watcher_actor_id` 唯一取自 Event 的完整 `actor_id`，且必须是本人有效账号。跨主体写入以 `failed_precondition` / `watch_must_be_self` 零写入拒绝。管理员权限、审计权限与 Agent 委派不能替代本人选择。Realm 治理站继续在同一 current cut 核成员、scope 读取权及原 whole-value CAS。

私人 Realm 的真实 Strand 仅按 Sidecar §3 管理。挂载到项目 Strand 或 Relation 不继承或改写项目 Watch，也不得合成 Strand ID。私人消息、通话与已读操作不产生公开关注行。

### 8.5 投影脱敏（normative）

本人可经既有 self/peer current-read 精确读取自己的完整 watch。默认不向其它主体披露私人 watch；只有作者明确 `level_public=true` 时可按当前 scope 的正常读取权限公开该值。公共 opt-in 不授予审计入口或枚举私有值。通知派发与 Agent 可见性的既有门继续生效；任何读取不增加写权。

### 8.6 Agent / Bot watcher

经 Agent provisioning / accountability 证明，且 Actor Profile 分类为 `actor_kind = agent` 的 actor（见 [actor.md §2](./actor.md)），其 watch 级别**完整公开**（包括 level），不应用 §8.5 的脱敏规则。理由：Agent 的关注度是协作功能信号（“Agent 在监听状态变更”），不是个人隐私。projection MUST 同时验证权威 Agent provenance；不得只凭 Profile `actor_kind` 字面值派生该例外，也不需要另设 opt-in。

`muted` 级别对 agent 同样适用（agent 持有方可能希望临时停用某个 Strand 上的 agent 行为），但投影上仍按 §8.5 规则——`muted` agent 在 watcher 列表中消失，等价于"该 agent 未订阅"。

### 8.7 隐含订阅

下列业务关系对**通知派发**等价于 `level=participating`，但**不**写入 watch current state，也**不**出现在显式 watcher 列表：

- `strand --assigned_to--> self`（active edge）
- 我在该 Strand `discussion` track 中发过至少一条 active Message

Station sync surface 在计算"是否应该通知 X"时 MUST 取以下集合的并集：
1. X 的 active watch current state `level ∈ {participating, all}`
2. X 的隐含订阅来源（assigned_to / 自己发过消息）

并应用 X 的 `muted` 覆盖：若 X 显式 `level=muted`，则**所有**隐含订阅与定向 mention 一律抑制。

显式 `watches` current state 优先于隐含订阅；用户可通过显式写 `muted` 屏蔽被 assigned 后的通知。

#### 8.7.1 Watch 与 audience mention

Audience mention 可以把 watch state 用作 receiver-side fanout 条件，但不得把 watch 列表公开给发送者。具体规则：

- `strand_watchers` audience 只包含在 source Event 的 committed stream position 处对该 Strand 有读取权、且 effective watch level 为 `participating` 或 `all` 的 actor；`mentions_only` 与无记录不算 watcher，`muted` 必须排除。
- `strand_engaged` audience 是 `strand_participants ∪ strand_watchers`。其中 `strand_participants` 由该 Strand discussion track 中至少一条 active Message 的 `created_by` 派生；被 redacted 后不再可见的消息不得单独使作者进入参与者集合。
- Dispatcher MAY 使用完整 watch current state、actor-private watch state 或受托通知服务状态计算 receiver 是否命中 audience mention；但它 MUST NOT 把命中原因、watch level、watcher 列表或 recipient count 暴露给 sender、普通 Realm 成员、push gateway 或公开日志。
- `level_public=true` 只影响普通 projection 是否展示该 actor 正在 watch；不影响该 actor 是否被 `strand_watchers` / `strand_engaged` audience 命中。通知命中仍由完整 effective watch level 计算。

### 8.8 与 push-notification rule 引擎的关系

Watch 级别参与 [`../discovery/push-notifications.md`](../discovery/push-notifications.md) §4 push rule 引擎评估，但 `level=muted` 必须收敛到 `dont_notify`。Station sync surface MUST 通过以下三种等价实现之一保证该收敛：

- (a) 在引擎评估**之前**短路：直接 `dont_notify`，跳过 rule chain；
- (b) 在引擎最高优先级位置注入**系统内置 deny rule**（与用户规则同形但 actor 不可写）；
- (c) 接受用户显式 `override` rule with `condition=watch_state=muted` —— 仍由引擎匹配到。

三者在 wire 上不可区分（最终 dispatcher decision 一致）。实现 SHOULD 在 dispatch decision log 中标记 `muted_short_circuit=true` 便于审计调试，但**不要求**对外暴露具体实现路径。

更一般地：

- **Watch level = "通知是否发生"**：Station sync surface 在派发前 MUST 解析 receiver 的 effective level（含 §8.7 隐含订阅、`muted` 覆盖）；effective level 为 `mentions_only` 且当前 Event 非定向事件时，直接 `dont_notify`。
- **Push rule = "通知如何投递"**：在 watch level 允许通知发生的前提下，push rule 决定提示音、是否高亮、DND 例外等。
- Push rule 引擎 MAY 通过 `watch_state` condition 显式引用本节级别（详见 [push-notifications.md §4.3](../discovery/push-notifications.md)），常见用途是用户显式声明"watching=all 也只想要静默通知"等更细粒度策略。

### 8.9 通知的访问边界

派发方 MUST 核实接收者对源消息的成员与历史资格，再应用 watch、提及与通知偏好。退出 Realm 后停止新的投递。

## 9. Message

### 9.1 概览

Message 是 Strand `discussion` track 时间线中的原子消息对象。

`ak.schema.message.v1` 的 schema identity 固定 discussion family；物化 Message 不携 `track_name`。
进入签名原像的 `ak.message.create` / `ak.message.revise` Event payload 仍可按其 owning Event schema
携带并校验 discussion track，不能从物化对象字段反向替代该签名事实。需要其它 timeline 语义的
profile MUST 注册独立对象/event profile。

该禁止是机读的，不依赖读者自觉：[`message.schema.json`](../../artifacts/schemas/message.schema.json)
顶层用 `unevaluatedProperties: false` 闭合（顶层 `oneOf` 分支会贡献 evaluated properties，所以这里
刻意不用 `additionalProperties`），并在顶层 `not.anyOf` 中与 `track` 并列显式列出 `track_name`；
[Message Schema](../../artifacts/schemas/message.schema.json) 限定物化对象的成员。
消费者需要 track 维度时按 [`../discovery/push-notifications.md` §4.3.1](../discovery/push-notifications.md)
的派生表从已验证 Event 与 Strand state 推导；普通 Realm 和 Direct 中 Message payload 的 `track_name` 本身是
`const "discussion"`（[`event-payload.schema.json`](../../artifacts/schemas/event-payload.schema.json)
`#/$defs/track_name`），因此物化一份拷贝不携带任何信息，只会制造第二个真相源。

Message 创建是 append-only。编辑通过 revision chain；撤回通过 redaction/tombstone。

`ak.message.create` 只有一个内容派生创建身份：Event wire 的
`event_id=ak:event:<44-char-suite-tagged-full-digest-token>`。reducer MUST 把同一33-octet token重类型为
`Message.id=ak:message:<same-token>`；create payload MUST NOT 携带 `message_id`。两个 typed ID
分别寻址 durable 创建事实与物化 Message 对象，但不得成为两个可独立选择的 identity。网络重试
MUST 重发相同 digest-preimage canonical Event；相同 `event_id` 的不同 digest-preimage canonical
bytes 是完整 hash collision evidence，按整组 quarantine 处理；新 `event_id` 则创建新的 Message。

未加密消息的 `content` MUST 是 `content-types.md` 定义的 Content Block。Event wire 上，`ak.message.create` / `ak.message.revise` 的正文位于 Event Envelope 的 `payload.content`，E2EE 对偶位于 `payload.encrypted_content`；物化 Message 对象的字段名分别是顶层 `content` / `encrypted_content`。`strand_id` 等字段只表达归属或目标（Message 主键是顶层 `id`，不是 `message_id`）；物化 Message 对象的回复关系不走标量字段，由 `replies_to` 关系表达（`ak.message.create` payload 可携带 `reply_to_id` 作为唯一不可变的父指针，reducer 仅据此投影 `replies_to`，禁止直接写关系或修订换父）。Message 的用户可读扩展 metadata 使用 `metadata` / `encrypted_metadata`。

创建 payload 按原签 scope_ref 选择。普通、Direct 和 Sidecar 讨论都必须有本 Realm 的 strand_id 和 track_name=discussion，授权依据按可信创世分派，禁止用项目挂载充当私人目标。

父消息必须在同一 effective_scope 严格早于本次接纳，发送人当前可读且可引用。所有讨论的双方 strand_id 必填且相等。私人回复另核准入世代、历史下界及适用的来源挂载，source_context_ref 只定位来源，挂载 Relation 不产生私人 Strand。项目与私人流不得互为父子，资料引用单独验权，对外发布须主人确认并另签新消息。验证失败不泄露父消息是否存在。

无父指针才是根。已读、订阅及通知沿创建指针逐级求同一根，缺前驱时暂不归根。撤回、隔离或失权后隐藏不可见部分，不重选首条可见消息为根，不泄露隐藏根标识、摘要或计数。

Message MAY reply to another Message, mention Actor or object, reference Strand / Realm, or be redacted.

### 9.2 Schema 与字段

活跃 Message 要求创建归因及明密文二选一。撤回后只保留系统骨架、原有 strand_id 与 revision_root_id 以及有效集内归因，删除正文、密文、metadata、encrypted_metadata 与 edited_at。不生成占位正文。

Schema id: `ak.schema.message.v1`

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `id` | yes | `id:message` | 以 `ak:message:` 开头；创建时 MUST 等于把 `ak.message.create` Event 的完整33-octet token重类型为 `ak:message:`。 | Message ID。 |
| `schema` | yes | `ak.schema.message.v1` | const。 | Schema ID。 |
| `strand_id` | conditional | `id:strand` |  | Realm 和 Direct 必填，Sidecar 省略。 |
| `effective_scope` | materialized | `EffectiveScope` | 只读投影，MUST 等于签名 `Event.scope_ref`；actor 的 content payload 不重复携带，accepted 后 immutable。 | Message 的实际可见与授权边界。 |
| `content` | conditional | `object` | 富文本/parts 见 `content-types.md`；先按 `kind` 分派：已知 13 种 `ak.content.*` 分支各自 `additionalProperties: false` 严格拒绝额外键（Strand `content` 闭合在 `text`、`code`、`composite`、`long_text` 4 种标准分支或反向域名扩展），非 `ak.` 反向域名扩展块闭合在通用块成员与受限扩展键（`maxProperties: 64`，`<= 65536` JCS bytes，禁 `encrypted_*`/`x_crit_*`）。`state=active` 且未加密时必填；已激活 MLS 的 scope 下 MUST 改用 `encrypted_content`，plaintext `content` 由 reducer 拒绝（`mls_activation_required`）。 | 消息正文。 |
| `encrypted_content` | conditional | `EncryptedPayload` | 与 `content` 二选一；`content_type` MUST 精确为 `application/vnd.arkret.message+json`，见 `encrypted-envelope.schema.json`。 | E2EE 场景下包裹消息正文与附件 ContentBlock。 |
| `metadata` | no | `object` | 固定成员 `fields`、`sidecar_exchange_binding`、`sidecar_exchange_ref` 之外仅允许 `^x_(?!crit_)[a-z][a-z0-9_]{0,61}$`（`additionalProperties: false`，`maxProperties: 32`，`<= 65536` JCS bytes）；`metadata.fields` 仅允许 `^(?!encrypted_\|ak_\|x_crit_)(?:x_[a-z][a-z0-9_]{0,61}\|[a-z][a-z0-9-]{0,31}(?:\.[a-z0-9_-]{1,63})+)$`（`maxProperties: 64`，`<= 65536` JCS bytes，禁归约器保留键）。`sidecar_exchange_binding`（`ak.schema.sidecar_event_exchange_binding.v1`）仅适用于已验签的 Sidecar，只允许作为 authenticated `encrypted_metadata` 解密所得 metadata 的直接成员；共享作用域、明密混用或放在其他位置 MUST 以 `schema_violation` 拒绝（见 [`sidecar.md` §8](./sidecar.md) 与 [`forbidden-wire-fields.json`](../../artifacts/registry/forbidden-wire-fields.json)）。完整逐槽扩展表见 [`../sync/api-conventions.md` §11.3](../sync/api-conventions.md#113-v100-冻结后的不可变-v1-符号与零例外闭合-schema-演进合同normative)。 | 用户可读 Message metadata；scope 激活 MLS 后必须放入 `encrypted_metadata`，签名覆盖的允许扩展项须无损保留 JCS 字节。 |
| `encrypted_metadata` | conditional | `EncryptedPayload` | 与 `metadata` 二选一；plaintext 是同一个 Message metadata object，`content_type` MUST 精确为 `application/vnd.arkret.message-metadata+json`。不得用 ContentBlock 的 `application/vnd.arkret.message+json` wrapper 携带。 | E2EE 场景下包裹 Message metadata。 |
| `state` | yes | `enum(active, redacted)` | 新建时 MUST 显式写 `active`(`state` 为 required，不靠默认补齐)。`redacted` 由 `ak.message.redact` reducer 设置（content / encrypted_content 被清空或替换为 redaction tombstone，但消息槽和审计元数据保留）。Message 不定义单独 `deleted` 终态；治理、retention 或 moderation 清除均落到 `redacted`。Message lifecycle 使用顶层 `state` 字段表达可见性。 | 消息生命周期状态。 |
| `state_changed_at` | conditional | `timestamp` | `state != active` 时必填。 | 最近一次 state 转换时间。 |
| `revision_root_id` | no | `id:message` | 第一条 revision MUST 等于 `id`；后续 revision 引用 chain 起点。同一 `revision_root_id` 下的 revision 形成有序 chain，由 `ak.message.revise` reducer 维护。**`ak.message.create` 的 payload MUST NOT 携带 `revision_root_id` 字段**（即使值与 `id` 相同）——首次创建时 reducer 自行初始化 `revision_root_id = id`；只有 `ak.message.revise` 与后续 revise event 才允许携带 `revision_root_id`，且其值 MUST 等于 chain 起点 message 的 `id`。create payload 出现 `revision_root_id` MUST 触发 `schema_violation`（见 [Message 创建载荷](../../artifacts/schemas/event-payload.schema.json#/$defs/message_create_payload)）。 | revision chain 起点（顶层 schema-validated）。 |
| `edited_at` | no | `timestamp` | 取 §9.5.1 canonical revision 对应 revise event 的 `created_at`；首次 create 后未编辑时缺省。MUST be no earlier than `created_at`。**仅为展示派生时间戳**；历史 revision 全部保留在 revision chain。 | canonical revision 的编辑时间。 |
| `redaction_event_id` | conditional | `id:event` | `state=redacted` 时必填，指向触发 redaction 的 `ak.message.redact` event；其他 state MUST 缺省。 | redaction event 引用。 |
| `created_by` | conditional | `ActorId` | 未擦除时必填，擦除后仅显式保留时出现。 | 发送者。 |
| `created_at` | conditional | `timestamp` | 未擦除时必填，擦除后仅显式保留时出现。 | 创建时间。 |
| `updated_by` | no | `ActorId` | 由最近一次 revise / redact 等 materialized update 的 Event actor 派生。 | 最近更新者。 |
| `updated_at` | no | `timestamp` | 不早于 `created_at`。 | 最近更新时间。 |

> `revision_root_id` 字段位于对象顶层，**不**藏在 `metadata.fields` 黑盒中；可见性由顶层 `state` 枚举（`active` / `redacted`）表达，不存在独立的 `visible_state` 顶层字段。`metadata.fields.revision_root_id` / `metadata.fields.visible_state` / `metadata.fields.redacted` 形态在 v1 wire 上 MUST 被拒绝（`schema_violation`），不接受双源并存。

**长文本正文的物化与生命周期（normative）**：`content`（或 `encrypted_content` 的 plaintext）为 `ak.content.long_text` 时，Message 物化的仍然是**一个** Message 对象，正文分成已认证的 inline `body` fallback 与一个 Blob-backed 完整正文（见 [`content-types.md` §4.1.1](./content-types.md)）。

- 客户端 MUST 在提交 `ak.message.create` / `ak.message.revise` 之前完成 Blob 上传并取得稳定 hash ref；reducer 不为 Blob 可达性背书，接收端按现有 Blob / Content 校验错误（`digest_mismatch` 等）处理。
- Message 转为 `state=redacted`、超出适用的 retention 窗口或所属 Realm/Strand 不再可见时，实现 MUST 同步使 inline fallback、搜索索引、本地缓存与该 Blob 的访问一并失效；Blob GC 沿用现有引用追踪。仅清空 `content` 而让完整正文仍可从索引或缓存恢复不满足 redaction 语义。
- long text 与 revision chain、reply Relation、reaction、mention 通知的关系与普通 `ak.content.text` 完全相同：引用方引用 Message ID，MUST NOT 复制完整长正文；canonical mentions MUST 仍在所属 Content Block 的 `mentions[]` 中（§9.2 的唯一 wire 承载位置），MUST NOT 要求服务端扫描 Blob。

### 9.3 最小示例

```json schema=schemas/message.schema.json
{
  "id": "ak:message:AVSHhSS_nHM-k8vB4erfnnvnUFbfkHBYoo9gahFWqZQE",
  "schema": "ak.schema.message.v1",
  "effective_scope": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "strand_id": "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
  "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
  "content": {
    "kind": "ak.content.text",
    "body": "@bob 请确认这个 item 的 legal 风险。",
    "format": "markdown",
    "formatted_body": "<mention did=\"ak:did_core:webvh:zHuXvTbhiRsj2KEPE64TLhzG4\">@bob</mention> 请确认这个 item 的 legal 风险。"
  },
  "state": "active",
  "revision_root_id": "ak:message:AVSHhSS_nHM-k8vB4erfnnvnUFbfkHBYoo9gahFWqZQE",
  "created_at": "2026-04-26T00:00:00.000Z"
}
```

### 9.4 Chat 模式示例

讨论型 Realm 的最小实施序列：创建 Strand（`discussion` 默认 primary）→
加入成员 → 发消息 → 编辑 / 撤回 / reaction。

```json fragment
[
  {
    "kind": "ak.strand.create",
    "payload": {
      "object": {
        "schema": "ak.schema.strand.v1",
        "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
        "metadata": {
          "title": "项目同步"
        },
        "tracks": {
          "discussion": { "primary": true }
        },
        "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
        "created_at": "2026-04-26T00:00:00.000Z"
      }
    }
  },
  {
    "kind": "ak.message.create",
    "payload": {
      "strand_id": "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
      "track_name": "discussion",
      "content": {
        "kind": "ak.content.text",
        "body": "@bob 请确认这个 strand 的 legal 风险。",
        "format": "markdown"
      }
    }
  }
]
```
> `ak.strand.create` 的 payload 已在 `tracks.discussion` 中声明该 track 启用，无需额外事件。
> Strand 创建后想新增 / 重新启用某个被 disable 过的 track 时通过 `ak.strand.tracks.update` 完成（见 §4.8）。

#### 9.4.1 Direct Conversation 主 Strand

1:1 私聊仍然是 Strand discussion track 上的 Message，不存在独立"消息表"或不经过 Strand 的 DM timeline。Direct conversation 的完整关系模型见 [`../identity/contact-and-direct-conversation.md`](../identity/contact-and-direct-conversation.md)。

DM 主 Strand MUST：

- 位于 direct conversation Realm 内。
- 主 Chat 使用双人 DM Realm 的 MLS group，所有消息受该 Realm 的成员资格与历史规则约束。
- 启用 `tracks.discussion` 且 `tracks.discussion.primary=true`。
- `stage` MAY 省略；若携带，MUST 是当前 v1 Strand schema 的合法枚举值。推荐 wire 值为 `stage="in_progress"`；UI MUST NOT 把 DM 主 Strand 的 `stage` 当成待办进度展示，也 SHOULD 禁用普通 `ak.strand.stage.set` 控件。
- 由 首笔双人获胜 `ak.mls.commit` fact 的 `main_strand_id` 标识为该 pair 的 canonical main Strand。`discussion.primary=true` 只是 Strand 内默认入口，不能单独证明"这是 DM 主 Strand"。

同一 DM Realm 至多一个 active canonical main Strand。DM Realm 内 MAY 有其它普通 Strand 用于把某个话题升级成独立议题；默认聊天消息必须写入 binding 指向的 main Strand。

`@mention` 与 reference：消息正文 SHOULD 使用结构化 AST 或带 DID/object ref 的
Markdown 链接。客户端 reducer 可从 Message content AST 派生 mention 关系和通知，
但派生关系不得扩大权限。跨 Realm 引用按 [relation.md](./relation.md) §4 的跨 Realm
规则处理：源消息可暴露 ref 与最小 metadata，目标对象内容与 preview 必须重新按
目标 Realm policy 授权。


Agent 不要求拥有公开 handle。v1 仅允许已授权 picker 从已知完整 Agent `subject_account_id` 构造普通结构化 mention；picker MAY 展示经当前 `agent_selector_claim` typed current 与该 AccountId 逐字节校验的 controller-scoped `agent_slug` label。该值的 `visibility` / `audience` 必须允许该 requester 与当前 Realm 的 `intent="mention"`，并检查 Agent active lifecycle、Agent Profile 分类和已验证 accountability；没有通过校验的 label 不显示为 verified，也不能参与目标选择。已知 AccountId 仍需独立满足 Message effective scope 的成员、历史可读性及 Agent gate；label 不授予这些权限。

未绑定到具体候选的自由文本 `@<controller-handle>/<agent_slug>` 在 v1 **不是** Agent mention 自动寻址别名。`@holder/slug` 与自有 Agent 的 `@me/slug` MAY 用于过滤已授权完整候选，显式选择或明确确认该具体候选后才建立结构化 mention；客户端 MUST NOT 因只有一个搜索结果而在普通发送时自动绑定，多候选 MUST 提供完整身份与上下文消歧，不得静默选择第一个。客户端 MUST NOT 用 controller handle、slug、roster/Profile hint、某一 Station 的 selector current 行或本地 Event/cache 猜出完整 Agent AccountId，也不得恢复旧 transport convenience／未登记 Directory resolve。原因是 selector namespace 只有 `(controller principal, agent_slug)`，而同 principal 在不同 Station 的 Account/PCR 独立；现行协议没有跨 Station 完整 current 候选集与 absence proof，单站读数不能证明全局唯一。未解析 token MAY 保留为普通文本，但 MUST NOT 生成 mention 节点、Agent selector metadata 或定向通知。已知目标 picker 成功后，mention 节点的 `subject_account_id` MUST 逐字节来自该获授权完整 AccountId，不得从裸 principal、controller handle Station、DID 默认 Station 或当前 authoring Station 重建。服务端 / reducer / dispatcher 对已提交事件仍只信任 `subject_account_id` 与已验证 agent/accountability/provisioning 状态，不信任 `mention_text_original`。

任何跨 roster / Directory / bridge 的已知 Agent label 披露仍须反枚举：只有请求者已与目标共享可见 scope，或当前 selector 值 `visibility="public"`／`audience` 明确授权该 requester 与 `intent="mention"`，才可展示 slug。未授权、绑定不存在、controller 不可见、Agent 已停用或撤销、或冲突一律不泄露该 label，不得用错误形态探测 Agent 是否存在。本规则不注册一个以 slug 为检索键的公开目录或跨 Station resolver。


**可读候选与草稿绑定（normative）**：

- `holder` 仅为 controller 的 UI 标签，不是新协议主体或 wire 字段。已校验且允许当前 requester/context 披露的 selector 与 controller 材料可形成 `@holder/slug`；当前 viewer 经已验证 controller 关系确认自己控制目标时 MAY 使用本地 `@me/slug`。这些字符串都不替代完整 `subject_account_id`。
- 缺少 verified selector 时，完整已授权目标仍可选择；客户端 MAY 用 `@holder/<name-only>`（含本地 `@me/<name-only>`）或普通 name-only/truncated-DID 表示，但 MUST 标注 name-only/unresolved，MUST NOT 宣称该后缀是经校验的 slug。inventory/Profile 裸 slug、旧 mention metadata 不得作为 current selector evidence。
- 已选 token 的草稿绑定 MUST 包含具体完整 AccountId 与明确的可见 token 范围。编辑 token、删除 token 或删除 chip MUST 解除其绑定；前后正文编辑可更新范围，但不得把相同字符串的另一处出现当作原 token。重输同名字符串不恢复已解除绑定；必须重新选中候选。同名、异 Station 目标可分别选择，修改文字不能暗中改绑。
- 客户端构造的共享正文与所有 mention metadata MUST 排除本地 Contact `petname`/私有 note；本地 holder 显示按 client-preferences §3.6 覆盖，出站表示使用获准披露的公开材料或安全 fallback。该规则不要求扫描或改写用户任意自由正文。
- 阅读侧以持久化 AccountId 查找本次可见 current/as-of evidence；`mention_text_original` 不参与渲染，`handle_at_time`、`controller_handle_at_time`、`agent_slug_at_time` 不作为当前显示字段。`display_name_at_time` 按现有 name-only fallback 使用。`me` 只能是 viewer 的本地显示选择，不得按阅读者自身账号重新绑定；历史 replay/audit/export 不得静默以当前状态替代缺失 as-of evidence。

**发送 scope 选择（normative）**：提及不决定共享消息的唯一发送 scope。客户端 MUST 在发送前显示实际 scope 与可读取参与者边界，并按 [sidecar §8.1](./sidecar.md#81-composer-发送路由) 选择普通 Strand 或私有 Sidecar；发送选择仅为本地草稿意图，不新增 Event 字段、不改变 §9.4.5 的第三方投递 gate。

结构化 mention 节点唯一的 wire 承载位置是所属 Content Block 的 `mentions[]` 数组（schema `$defs.mention_node`，见 [content-types.md](./content-types.md)）。节点形态（与 [`identity/identity-handles.md` §3.8.1](../identity/identity-handles.md) normative shape 对齐）：

```json fragment
{
  "kind": "mention",
  "subject_account_id": {
    "principal_id": "ak:did_core:webvh:z2dmjA1ice",
    "station_id": "ak:did_core:web:acme.example"
  },
  "display_name_at_time": "Alice Zhang",
  "handle_at_time": "alice:acme.example",
  "mention_text_original": "@alice:acme.example",
  "resolved_at": "2026-05-19T10:00:00.000Z"
}
```
从已授权 picker 取得完整 Agent AccountId，并验证当前可见 selector label 后的 mention 节点示例：

```json fragment
{
  "kind": "mention",
  "subject_account_id": {
    "principal_id": "ak:did_core:webvh:zSummaryAgent",
    "station_id": "ak:did_core:web:acme.example"
  },
  "display_name_at_time": "Alice / Summary Assistant",
  "controller_subject_account_id": {
    "principal_id": "ak:did_core:webvh:z2dmjA1ice",
    "station_id": "ak:did_core:web:acme.example"
  },
  "controller_handle_at_time": "alice:acme.example",
  "agent_slug_at_time": "summary",
  "resolved_at": "2026-06-11T10:00:00.000Z"
}
```
字段语义：

- `kind`（必填）：`const("mention")` 节点判别器。
- `subject_account_id`（普通账号分支必填）：被 mention 主体的完整 `AccountId`（`principal_id` + `station_id`）。授权、通知路由、audit attribution、阅读侧渲染查找一律以此为准，比较 MUST 覆盖两个分量。
- `subject_actor_id`（Realm Bot／Ghost 分支必填）：Bot 的完整 `ActorId.realm` 或 Ghost 的完整 `ActorId.ghost`；与 subject_account_id 互斥，禁止 handle／Agent selector 审计字段。目标必须属于消息所在 Realm；只用获准的 Bot Profile 显示名、Ghost 资料显示名或带降级标识的历史名称，不进入全局 handle 查找。
- `display_name_at_time`（可选）：发送时刻 subject 的 display name 快照；persistent snapshot 语义，写入后不再随 subject 改名而变化（反冒充护栏）。
- `handle_at_time`（可选）：发送时刻的 canonical handle string；**仅** audit / debug / 全文搜索用途，**MUST NOT** 作为阅读侧主显示路径的当前 handle 来源。
- `controller_subject_account_id`（可选）：已知目标 picker 所验证 controller 的完整 `AccountId` 快照；仅 audit / debug / fallback metadata，MUST NOT 替代 `subject_account_id`。
- `controller_handle_at_time`（可选）：已验证 controller handle 的 canonical 快照；仅 audit / debug / 全文搜索用途，MUST NOT 作为自由文本解析输入。
- `agent_slug_at_time`（可选）：已验证 selector label 的 slug 快照；仅 audit / debug / 全文搜索用途，MUST NOT 作为自由文本解析输入。
- `mention_text_original`（可选）：用户键入的原始字符串（例如 `@alice:acme.example`）；audit 与搜索索引用途。
- `resolved_at`（可选）：handle / subject 解析或已知目标 label 校验时刻；audit metadata，标记相关快照的时间点。

阅读侧渲染 MUST 按 [`identity/identity-handles.md` §3.8.2](../identity/identity-handles.md) 流程解析当前 primary handle（使用 Realm-scoped MemberIdentity disclosure + roster handle-claim snapshot；没有经验证的当前披露时不显示当前 handle），**不得**用节点内 `handle_at_time` 作为当前显示值；mention 自己携带的 `subject_account_id` 已含 Station，渲染路径不需要、也不得再去猜。`handle` 重分配的语义自然结果：旧消息里 `alice:acme.example` 这条 mention 解析到的 `subject_account_id` 仍是原 Alice，渲染时显示她**当前**的 primary handle；新拿到 `alice` localpart 的人是不同的 `subject_account_id`，不会被回填进历史 mention。若 renderer 检测到 `handle_at_time` 与当前 primary handle 不一致，MAY 加 "handle changed since" 提示（显示层增强，非 normative）。

本地没有可用的 handle / profile binding 时按 [`identity/identity-handles.md` §3.8.2](../identity/identity-handles.md) fallback 序列降级：`display_name_at_time`（若存在）作为 "name only" 兜底；都没有则显示 truncated DID。渲染路径只读本地 accepted binding / cache，MUST NOT 为显示名称触发在线 DID 解析。任何 fallback 渲染 MUST 有视觉降级标识，不得与正常解析无差别显示。

#### 9.4.2 普通 mention 的通知派生

普通 mention 是面向单个主体的定向引用。普通 Account（含个人 Agent）分支的 Notification dispatcher 在从 Message 派生 `notification_kind=mention` 时 MUST 使用下列规则：

- 目标 actor 的 account 分支 MUST 逐字节等于结构化 mention 节点的 `subject_account_id`（`principal_id` 与 `station_id` 都相等），并且在 source Event 的 committed stream position 处拥有该 Message 所在 effective scope 的读取权；否则不得产生通知，也不得把目标对象内容或 preview 泄露给该 actor。**同 principal 不同 Station 的账号 MUST NOT 命中**：只比较 principal 分量会把通知投递给另一个 Station 上的同名 principal 账号。
- 同一 Message / revision 中按完整目标 ActorId 去重；同一 `(actor_id, source_event_id, notification_kind=mention)` 最多产生一个 notification projection。
- 默认情况下，发送者自己的 direct mention 不产生通知；用户可通过 actor-private push rule 显式 opt-in，但该 opt-in 不改变 shared history 或他人投影。
- `level=muted`、个人 blocklist、DND 与更高优先级 `dont_notify` push rule MUST 覆盖 direct mention。

**Realm Bot／Ghost 分支（normative）**：Applet 的原生 Device 消费者 MUST 从现有获准内容流取得已验证 Message 原件，
E2EE 下先完成 MLS 身份验证与解密，再以 `subject_actor_id` 的完整身份判断是否提及该 Bot 或获准代表的 Ghost；目标 MUST 属于消息 Realm。Ghost 提及只由实际获准的网关设备处理，仍按被提及的完整 Ghost 身份区分。
读取和交付仍核原消息访问资格及当前安装、主体、Device、scope 与权限门。该分支 **MUST NOT** 生成
普通 `ak.schema.notification.v1` 对象、`ak:notification_projection:*`、Account subscribe 通知行或伪造 AccountId。
它不新增通知操作、权限、审批或服务端通知收件箱；普通 Account／个人 Agent 通知合同不变。
提及只表示定向引用，不授予读取、模型调用、回复或外部执行权；实际动作继续核已有权限与 Applet 配置。
本地消费者 MUST 按完整接收 ActorId、source EventId 和具体处理用途耐久去重，未知执行结果 MUST NOT 被当作未执行而重做。
这份私有处理记录不是协议 Notification，不写回共享历史，不把显示名、裸 principal、handle 或控制人当作寻址依据。
- `ak.message.create` 可以产生 mention notification。`ak.message.revise` 只有在实现能证明某个 target 相比前一条 accepted visible revision 是**新增** mention 时，才 MAY 为该 revise event 派生新的 mention notification；无法证明差异时 MUST NOT 通知，避免通过反复编辑制造重复提醒。
- `ak.message.redact` 不产生新的 mention notification。既有 notification 的 preview MUST 按 redaction / history visibility 重新裁剪；不得继续展示已撤回正文。

当 reply、assignment、reaction、watch 与 mention 同时命中同一 actor / device 时，dispatcher SHOULD 合并为单个 inbox row 或单个 push wakeup，并保留内部 reason set；若实现返回多条 inbox projection，也 MUST 在 push 出口按 [`push-notifications.md` §2.4](../discovery/push-notifications.md) 去重。

#### 9.4.3 Audience mention (`@all`)

v1 定义 audience mention 作为一等结构化 AST 节点，唯一的 wire 承载位置是所属 Content Block 的 `audience_mentions[]` 数组（schema `$defs.audience_mention_node`）；它不是把所有成员展开成多个普通 `mention` 节点，也不在共享 history 中持久化展开后的收件人列表。典型 UI token `@all` 映射为 `audience="effective_scope_members"`：

```json fragment
{
  "kind": "audience_mention",
  "audience": "effective_scope_members",
  "mention_text_original": "@all",
  "resolved_at": "2026-05-31T10:00:00.000Z"
}
```
字段语义：

- `audience`（必填）：v1 core 允许 `effective_scope_members`、`strand_participants`、`strand_watchers`、`strand_engaged`、`assigned_actors`。`effective_scope_members` 表示该 Message 写入时 effective scope 内可读取该 Message 的 active actors。`strand_participants` 表示该 Strand discussion track 中至少发过一条 active Message 的 actors。`strand_watchers` 表示 §8.7.1 定义的当前有效 watcher 集合。`strand_engaged` 是 `strand_participants ∪ strand_watchers`，是 Arkret v1 对常见 UI token `@here` 的 canonical 映射。`assigned_actors` 只包含 active `assigned_to` Relation 的 `to_ref` actors。
- `mention_text_original`（可选）：用户键入的原始 token，例如 `@all`、`@participants` 或本地化显示文本；仅用于 audit / debug / 搜索。
- `resolved_at`（可选）：客户端形成该节点的时间。最终收件人集合仍由 dispatcher 在 source Event 的 committed stream position 处计算，不能信任客户端填入的计数或列表。

`@here` 在 Arkret v1 中 **不是 presence-filtered**：它 MUST 映射为 `audience="strand_engaged"`，即“曾经参与当前 Strand discussion 或当前有效 watch 该 Strand 的接收者”。Presence 不能成为第三方 push timing oracle；实现若要提供真正在线态筛选的 `@online` / presence-based mention，MUST 声明独立 profile。该 profile MUST 明确 threat model、可观察面与机器可判定的隐私判据，并至少交付 online/offline 成对负向向量：在输入 Message、授权可见集合与非 presence 状态相同、只改变某 target 的 presence 时，未获该 target presence 读取权的 sender / observer 所见提交响应 status、响应字段集合、recipient count、delivery error、push/fanout 可见副作用与 profile 声明的 timing bucket MUST 相同；任何内部 audience expansion 计数不得返回给该 observer。未定义上述判据、未交付成对向量，或未声明该 profile 时，接收端 MUST 按未知 critical semantics fail closed 或把该节点降级为普通文本，不得宣称 presence privacy。

Audience expansion 的结果只用于 receiver-side notification / inbox / local highlight。它不得扩大访问权：不满足 Message effective scope、history visibility、Realm membership 或 target policy 的 actor MUST NOT 收到 Event、notification 或 push wakeup，也不得通过 recipient count、delivery error 或 timing 观察到该 Message 的存在。

#### 9.4.4 Audience mention 授权与防滥用

包含 `audience_mention` 节点的 `ak.message.create` 或会新增 audience mention 的 `ak.message.revise`，MUST 同时满足：

- 普通消息写入授权：actor 持有 `ak.message.create` / `ak.message.revise` 对目标 Strand discussion scope 的有效授权。
- 广播 mention 授权：actor 额外持有 `ak.message.mention.broadcast`。该 action 是 high risk，MUST 带有限期 grant、resource selector narrowing 与 rate-limit quota（`max_operation_count` + `period` + `constraint_scope`）；持有该 action 本身不授权发送消息。
- Realm policy 明确允许对应 `audience`，并声明有限 `max_recipients`、时间窗口 quota 和超过阈值时的处理（deny / require_review / quarantine）。若 effective policy 未声明 audience mention 策略，dispatcher 与 reducer admission MUST 按禁用处理。
- Dispatcher MUST 在 fanout 前计算 `recipient_count`，并在超过 effective `max_recipients`、rate limit 或 review gate 时拒绝通知派发；不得先推送再异步撤回。
- 自动化 actor / agent 使用 audience mention 时，Realm policy SHOULD 要求 `accountability_required` 或等价负责主体约束，并 SHOULD 采用更低 quota。

Audience mention 的失败不得污染普通消息写入语义：实现 MAY 接受消息但把 audience mention 降级为普通文本 / 不通知，或按 Realm policy 拒绝整条 message event；无论选择哪种模式，都 MUST 在 Realm policy 中声明并对同一 scope 内所有成员一致执行。若选择拒绝整条 event，错误语义 SHOULD 使用 `failed_precondition`、`rate_limited` 或 `quota_exceeded` 中的既有 code，不得发明只对发送者可见、对接收者造成状态分叉的本地结果。

#### 9.4.5 Agent 第三方 mention 投递 gate

dispatcher MUST 先按 [agent-interaction.md](./agent-interaction.md) 判定实际 Realm 的当前模式。
private／unknown 的第三方 direct／audience mention 不产生 Agent 定向派生；public 再求交下列门。
主人普通 Realm composer 向自己的 public Agent 请求走共享消息，向 private Agent 请求走 Sidecar；
mode 不影响普通 history 可读权；public 转 private 不撤销旧 fanout，
但实际共享回复／动作接纳仍须重新通过 current public 门。密文内容门由持钥端承担，服务端强制可验证部分。

当一条 `ak.message.create` / `ak.message.revise`（含 direct mention 与 audience mention）的某个 mention target 是一个 **Agent** principal 时，dispatcher / reducer 在为该 agent 派生 mention notification 前 MUST 解析该 message effective_scope（Strand → Realm），并以当前 `controller selection ∩ deployment/Realm/Strand governance policy` 求出 participation gate。`third_party_mention_delivery_allowed` 只决定是否允许第三方触发投递；requested scope、key scope、Realm capability、membership/history 与 E2EE access 仍是独立前置条件，任一缺失都拒绝投递：

- mention 作者 == 该 agent 的 controller principal：照常投递（仍受该 agent 是否被授权读取该 scope 约束）。
- mention 作者 != controller 且 effective `third_party_mention_delivery_allowed=false`：MUST NOT 为该 agent 派生任何 mention notification、inbox row、push wakeup，也 MUST NOT 把该 mention 纳入该 agent 的 `ak.self.committed_event.stream.subscribe.v1` 投影。该抑制只针对该 agent 自身；对 message 的其他人类 target、shared history、其它投影无影响。
- effective `third_party_mention_delivery_allowed=true`：照常投递，并继续受 `level=muted`、个人 blocklist、DND、rate-limit 等本节既有更高优先级规则约束（§9.4.1–§9.4.4）。

该 gate 由 reducer / dispatcher 执行。运行时若获准取得绑定自身 exact session 的已认证 participation overlay，可用观察值提前停止相应工作；公开签发不要求向运行时提供该 overlay。`ak.self.agent.participation.resource.get.v1` 与 replace 始终 controller-only，runtime MUST NOT 调用或冒充 controller。overlay 是签发/refresh 时的观察，不能证明动作时 current；target MUST 独立取得当前 controller selection 与当前完整治理 cut 后重新求交，不得信任客户端复制的 effective 值。任一 required policy source 未知或 stale 时 MUST fail closed 为不投递。取材角色及跨站边界见 [conformance-profiles §18](../conformance/conformance-profiles.md)。

求值时点与非追溯语义（normative）：

- 本 gate 对每条 message event 在其进入 notification fanout / 投影派生时**一次性**求值，输入是该时刻该 agent 的 effective participation；求值结果（投递或抑制）随该 event 的派生产物固化。
- participation 的任一来源（controller selection 或任一层级 ceiling）之后发生变化，MUST NOT 触发对既有 event 的重新 fanout：由 `false` 翻转为 `true` 不补发、不回溯派生此前被抑制的 mention notification / inbox row / push wakeup / `ak.self.committed_event.stream.subscribe.v1` 投影条目；由 `true` 翻转为 `false` 也不追溯撤销已派生的 notification（redaction / erasure / retention 等既有机制不受影响）。该时间语义与 `level=muted` 一致：策略只约束变更之后新派生的投递。
- 抑制只作用于**定向投递平面**。被抑制 mention 所在的 message 仍是普通 shared history；该 agent 此后能否把这条 message 作为普通历史读到，由其对该 scope 的读取授权、[history-visibility](../governance/history-visibility.md) gate 与 E2EE key 可达性决定，与本 gate 无关。实现 MUST NOT 把本 gate 解释或复用为读取权控制；需要对 agent 隐藏消息本体的部署，应使用读取授权 / history visibility 表达。

#### 9.4.6 普通 Realm 的 Chat 分类与 Topic 排序

在普通 Realm 内，active Strand 的 resolved primary track 为 `discussion`（§4.5）时，可以作为 Chat 加入一个 Topic。目标 MUST 为同 Realm、active、没有父 Space 的 `Space.kind=topic`。分类只记录在该 Strand current 的可选字段 `topic={space_id,rank}`，并在该 Strand 的 scope 内共享。它不改变消息顺序、所属 Strand、成员、历史资格或密钥。稳定 Direct Conversation 的 participant 权限仍由 [Contact／Direct Conversation §8.3.1](../identity/contact-and-direct-conversation.md#831-chat-与平铺-topic-的结构动作normative) 规定。

| 用户操作 | 对实际 Chat 提交的 `ak.strand.update` |
| --- | --- |
| 加入 Topic 或从一个 Topic 换到另一个 | 整体 set `topic={space_id,rank}`，在一次写入中替换原分类。创建 Strand 时 MUST 省略 `topic`。 |
| 在同一个 Topic 内排序 | 整体 set 同一 `space_id` 和新的 `rank`。 |
| 移出 Topic | 对已有 `topic` 显式整体 unset。字段省略表示未分类，Chat 及其消息仍可在原 Strand 读取。 |

三种操作均 MUST 携带非空 `expected_commit_id`，等于目标 Strand 行的 `revision.commit_id`。缺少必要前像、摘要不匹配或同一 patch 的任一操作未获授权时，整次更新零写入。不得写 `topic` 子路径或以 `null` 代替 unset，不派生 Board position 或 canonical `contains`，也不调用 `ak.strand.move/reorder`。Topic 内按 `topic.rank` 升序，格式和插值沿用 [Encoding §9.1](../conformance/encoding.md) 的 1..128 位 ASCII 字母数字规则；同 rank 按 Strand ID 的 canonical bytewise 升序。Topic 自身的排序使用 Space 的 rank，同 rank 按 Space ID。

**谁可调整。** 调整者 MUST 能读取生成摘要所需的完整 Strand 前像，并在 Chat 的 effective scope 具有覆盖实际 Strand 和 `topic` 字段的有效 `ak.strand.update` 授权。set（含换组和排序）须能读取目标 Topic，对无读取权的目标沿用不可枚举的拒绝语义；unset 只校验现有分类和 Chat 的写入权限，可解除已归档 Topic 的引用。管理 Topic 自身沿用 Space 写权限。创建者身份、发消息的资格或持有目标 Space 的管理权限均不单独授予调整权限。

Chat 和 Topic 必须属于同一 Realm。投影先验证请求者对 Topic、Chat 和分类的读取及历史资格，再排序、计数、聚合未读和分页。

归档 Topic 或 Chat 保留分类，不级联归档另一端。目标 Topic 已归档时不得新加入或重排，仍可从 active Chat 显式移出或换到合格的 Topic。Chat 归档后须先恢复才能调整；track 变更本身不改写分类，失去 Chat 资格的 Strand 不进入 Topic 的 Chat 列表，仍可在 active 时显式 unset。Space tombstone 的活依赖及并发规则见 [Realm and Space §3.4](./realm-and-space.md)。不得通过改绑 scope 或把已用作分类的 root Topic 改为子 Space 绕过上述端点条件；若允许这类变更，MUST 先按完整已确认依赖检查，拒绝会使现有分类违反条件的变更。并发变更使已保存的引用不再满足条件时，读投影 MUST 隐藏失效的归属，保留 canonical 引用供显式修复。既有 Event 的历史 scope 不随分类或改绑变化。

#### 9.4.7 Realm 平铺 Chats 的共享默认顺序

Realm 的平铺 Chats 导航、选择器与默认排序管理页 MUST 先按请求者的读取与历史资格过滤，再仅保留 active 且 resolved primary track 为 `discussion` 的 Strand（§4.5）。Card 的内嵌 Discussion 不因此成为 Chat。此列表不因有无 Topic 分类而改变候选资格。

共享默认顺序唯一保存在各 Chat 的顶层可选 `chat_rank`。存在时使用其值；缺席时取 canonical Strand ID 去掉 `ak:strand:` 的 44 个 ASCII 字符，将原始字节逐个编码为两位大写十六进制，得到 88 字符临时键。按 `(排序键, 完整 Strand ID)` 的 canonical ASCII bytewise 升序排序。临时键与显式 rank 同序比较；读取不得回写。标题、语言、加载次序、Message 时间、Topic 与 Board position 均不参与。该规则与 [Boards 共享顺序](./realm-and-space.md#32-schema-id-与字段) 使用相同的缺省键和 tie-break 方法。

create MAY 在 discussion-primary Strand 上设置合法 `chat_rank`；其它 primary 的 create MUST 拒绝该字段。导航新建 Chat 的客户端 SHOULD 用最后一个可见 Chat 的排序键与末尾哨兵计算初始 rank，本机已排队创建也计入尾部；bootstrap MAY 省略。字段是 scope 内可见的结构数据，不进入 `metadata`／`encrypted_metadata`，也不得在 `metadata.fields` 镜像。

共享拖动先移除被移动项，再以落点两侧可见相邻项的排序键执行 [Encoding §9.1](../conformance/encoding.md#91-rank-编码normative) 的 `rank_between`，首尾使用哨兵。仅对实际被移动 Strand 发送 `ak.strand.update`，显式整体 set `chat_rank`。恢复该项的确定性缺省位置使用显式整体 unset，且前像中必须已有该字段。不得使用直接值、null、子路径、`ak.strand.move/reorder`、Relation 或 Topic 重分类代替。落回原位零写入；同键或耗尽区间不能生成严格中间键时，拒绝本次移动并提示先调整相邻项，不擅自重排无权修改的 Chat。

set 与 unset 均 MUST 提供 `expected_commit_id`，等于目标 Strand 行的 revision.commit_id。调整者须能读取完整前像，并具有覆盖该实际 Strand 与 `chat_rank` 字段的有效 `ak.strand.update` 授权；Realm 管理员仍须通过现行授权求值，能发消息、拥有 Topic／Board 或本地个人偏好均不授予此权。整个 patch 按同一 authority cut 原子验证；摘要不匹配、失权、非 active 或其它任一操作失败时零写入。set 另要求当前与 patch 后均为 discussion-primary；active 的非 Chat 可显式 unset 遗留值。不得为结构排序要求消息发送 MLS readiness，现有身份、设备、scope 与权限验证仍适用。稳定 DM 使用 §8.3.1 的既有 participant authority，不新增 root 权限。

归档或主轨道切换保留 `chat_rank`，不级联修改 Topic、Card position 或个人偏好；失去 Chat 资格时列表隐藏，恢复资格后按保留值重现。并发写只按目标 authority stream 的 accepted 次序折叠，不能用客户端时间选择 winner。客户端显示待确认移动时 SHOULD 保留其 pending 状态；收到有效回执后，MUST 等该目标 Strand 的 current revision 覆盖该回执再交接，不能被较旧 current 快照覆盖而闪回。拒绝则撤销该 optimistic effect 并展示可重试错误，不能呈现为共享成功。

**个人优先。** 用户自己的 Boards／Chats 顺序按 [客户端 UI 偏好 §3.4](../discovery/client-preferences.md#34-客户端-ui-偏好-ui-state) 存于自己的 Account Station。普通个人拖动 MUST NOT 写共享 `Space.rank`、`Strand.chat_rank` 或 `topic.rank`。UI MUST 区分“我的顺序”与“Realm 默认顺序”；个人覆盖的项按个人 rank 在前，其余可见项继承共享默认序。清除某 Realm／类别的个人覆盖后整体恢复当前共享默认，不影响另一类别。治理站共享默认的变更不得覆盖已有个人偏好。

### 9.5 冲突与收敛规则

Message timeline 的同步与 reducer 行为：

| 场景 | 收敛规则 |
| --- | --- |
| Message 创建 | append-only。Timeline 展示排序是 projection-only，默认键为该 Event 所在 stream 的 `StreamCommit.stream_position`；跨 stream 合并展示时按 `(stream_ref, stream_position)` 稳定分组——元组字典序只在 `stream_ref` 相同时才比较 position，永不做跨流位置比较，故不违反 [`../conformance/encoding.md` §3.3](../conformance/encoding.md)；跨流展示序的定义点见 [`../sync/client-sync.md` §6](../sync/client-sync.md)。不得输入 canonical state、授权或 winner 选择。 |
| Message 编辑 | 同一 revision chain 的全部 revise 落在同一条 authority stream，canonical revision 由下文 §9.5.1 的 `stream_position` 最大者唯一决定；历史 revision 全部保留在普通 branch 读取面。 |
| Message 撤回 | 若 revision 与 redaction 同时存在，默认视图 redaction 优先；审计视图保留完整历史。 |
| 撤回先到、原消息后到 | 接收方 MUST 保留 dangling redaction，待原消息到达后再应用；保留键为 `ak.message.redact` 的 `payload.message_id`。 |
| Reaction | 同一 authority stream 按 Commit position 取最后一条 add/remove 断言；同一 actor 对同一 emoji 的折叠由 §9.8.3 定义。 |

历史可见性枚举与 canonical 语义见 [`../governance/history-visibility.md`](../governance/history-visibility.md)。

#### 9.5.1 canonical revision 由 stream position 唯一决定（normative）

同一 `revision_root_id` chain 的全部 `ak.message.revise`（以及作为 chain 起点的 `ak.message.create`）都写同一条 Message，而该 Message 属于唯一一个 Strand、唯一一个 effective scope。因此它们全部由同一个治理 Station 在**同一条 authority stream** 上接纳，各自取得该 stream 严格 +1 的 `StreamCommit.stream_position`（[`../sync/authority-commit-log.md` §3](../sync/authority-commit-log.md)）。这是一个全序，「谁更晚」不需要再推断：

1. **canonical revision 唯一**：该 chain 的 canonical revision 是 `stream_position` 最大的那一条已接受 revise；chain 只有 create 时就是 create。不存在并发 head，也不需要 presentation-order 破局。
2. **绝对禁止的语义选择键**：`created_at` / HLC / `actor_id` / canonical Event digest / 本地接收顺序 / 数据库 ID / 服务端插入顺序都不参与该选择，也不得把 position 较小的 revision 重新扶为 canonical。`created_at`（及由其派生的 `edited_at`，见 §9.2）只可作显示信息。
3. **前缀视图是 provisional**：消费方持有的是该 stream 的一个前缀，position 连续性校验保证它不会把缺口当成「没有更晚的 revision」。缺口未补齐时 MUST 把该 chain 报告为 provisional，MUST NOT 宣布已收敛；补齐后 canonical revision 只沿 position 单向前移。

canonical event log 不因此改变：全部历史 revision 仍保留在 revision chain 与普通 branch 读取面中，不得只在管理员审计面暴露，也不得因 position 较小而被删除或标成 tombstone。`edited_at` 是 canonical revision 的派生展示时间戳，不参与 canonical 状态。

> 与撤回的交互：若 revision 与 redaction 同时存在，先按本节取 canonical revision，再按 §9.5 表「Message 撤回」行（redaction 优先）裁决可见性。

**双人 Direct 的本机签署设备标记（normative，`ak.vector.message.direct_revision_device.v1`）。** 未选配 `ak.profile.contact_device_verification.v1` 的客户端不得显示或输出任何已核对标记。选配端须在各自生效流头之后逐版核验实际签署设备。双方 comparison 双签即可独立核对，不要求换机。由已独立核对设备与新端签出的 introduction 仅支持一次直接确认，不能继承独立核对或继续引介。本节只约束已独立核对或由已核设备一次直接确认的本机展示。无相应用途的有效证据即未核对。它不定义证据签发，不改变接纳、读权、MLS 或事件签名。合法但未核对的消息仍按原规则展示。

1. 读者设备 R 消费一次挑战并耐久保存核对结论时，与本机该 Direct 安装串行，在同一事务固定生效前最后已确认流头 F（流、提交标识和位置，按[治理结果](../sync/server-trusted-results.md)验证）。挑战中先安装的提交计入 F。已知更高位置尚未接通、分叉或无法确认时只存核对事实，待可确认时从当时的头向后启用，不能选择较低前缀。不得用已读进度、最大已见位置或时间代替。重启、补拉和重放沿用持久起点，丢失不能从创世推定或补标。
2. 先按本节确定当前正文及可见性，核 create 或 revise 原件、实际签署者、历史授权、联系区间和内容认证。仅在本版是 F 同一已验证分支的严格后继、双方完整身份、Direct、联系轮次、具体签名公钥、授权实例和代次与核对记录全部匹配时，才可标为“独立核对”或“已核设备直接确认”。裸位置较大不够。前缀暂定、证据缺失或冲突不给当前肯定标记。换钥、冲突或依据缺失醒目提示。隔离、撤回、隐藏和解密失败不恢复旧版冒充当前版。历史查看只判该版。
3. 同账号另一设备修订也须逐版重判，缓存重建及可见性变化同理。标记紧邻本版或编辑信息，仅涵盖本版签入的正文与引用值，不涵盖另取的原文、附件、创建父指针、摘要和预览。不能区分时隐藏整卡标记。不得挂到头像或整段会话。F 及以前不补标。漏收或离线预签的原件可能在 F 后才接纳或验证，标记只证明签署设备匹配，不能声称在核对后签出。
4. 重验不覆盖旧证据的历史判断。撤销、待撤销、过期、切换账号、重建关系、恢复换代或本地依据不可确认即停止相应当前沿用。失陷时段不明标待复核。原确认设备正常退役不自动撤销其已确认的新设备，新设备不能据此再介绍第三端，其他读者设备也不继承。

**revise 显式前态 CAS（normative）**：`message_revise_payload` **MUST** 携带必填且非空的 `expected_commit_id`（`StreamCommitId`）。当目标 Message 尚未发生过任何已接纳 `ak.message.revise` 时，`expected_commit_id` MUST 精确等于创建该 Message 的 `ak.message.create` 的 covering `StreamCommit.commit_id`；当目标 Message 已有 `message_revision` 当前行时，`expected_commit_id` MUST 精确等于当前 `message_revision` 行的 `revision.commit_id`。治理 Station 在同一 authority stream 接纳锁内核验该 CAS 前置条件，失配时 MUST 以 `409 failed_precondition` 零写入拒绝，防止并发编辑在未感知最新正文的情况下盲覆写已接纳版本；已接纳的历史 revision 仍按本节第 1 条保留在 revision chain 中。

**撤回是 Message 的终态（normative）**：首次 `ak.message.redact` 被接纳即进入 `state=redacted`，`redaction_event_id` 固定为首次撤回 Event。后续 `ak.message.revise` 必须拒绝。再次撤回只允许在原授权门下严格缩小有效保留集，禁止恢复内容或改写首次撤回身份。无增量或已完全擦除时以 `failed_precondition` 零写入拒绝。

### 9.6 Ephemeral 信号

以下高频交互状态 MUST NOT 作为持久化共享对象写入 Event 链：

- typing
- 当前输入草稿
- 尚未提交的生成式正文预览
- 临时在线状态
- 高频 read cursor，经 `POST /_arkret/self/actor-private-events` 提交原签 `ak.read_cursor.advance`

它们 SHOULD 使用强制密文的 [Signal Extension](../sync/signal.md)，或由各端本地缓存。声明
`ak.profile.signal_message_stream.v1` 的实现可按 [`signal.md` §7](../sync/signal.md#7-message-正文流式预览-payload-profile)
发送 `ak.message.stream` transient preview；声明 `ak.profile.synthesis_realtime_collab.v1` 的实现可按 §4.2.1 发送 `ak.schema.synthesis_collab_signal_plaintext.v1`（`cursor_presence` / `incremental_update`）承载 `Synthesis` 实时协同光标与 Yjs v2 增量帧。preview 与实时协同帧均不进入 Realm history、不参与 reducer、
不建立持久 cursor/replay，也不是最终权威对象；最终真相仍只有通过普通 Event 验证与 reducer
接受的 `ak.message.create` 或带 `expected_synthesis_commit_id` 的 `ak.strand.update`。Read receipt / read cursor 的具体规则见
[`../discovery/read-receipts.md`](../discovery/read-receipts.md)。

### 9.7 Message 常见关系

- `strand(discussion) --contains--> message`
- `message --replies_to--> message`
- `message --mentions--> actor / strand`
- `message --references--> strand / blob`

### 9.8 表情回复（Reaction）

附着消息的表态增删均须由目标消息原件解析所属 Strand，并按 §4.3 在接纳时核对同一可写状态。冻结不撤销已接纳消息、编辑、撤回、表态及 Portal 映射对有权读者的读取和同步可见性。

Reaction 是附着在 discussion timeline 对象上的轻量表态。它**不是** Message：不进入 revision chain、不单独承载 Content Block、不产生独立顶层对象，也没有 `state=redacted` 终态。它通过 `ak.reaction.add` / `ak.reaction.remove` 两个 durable event 维护一个 per-target 的 active-only current。本节是 Reaction 的权威模型定义；E2EE 可见性见 [`../crypto-media/encryption-and-audit.md` §2.8](../crypto-media/encryption-and-audit.md)，reducer 向量见 [`reaction-authority-order-fixture.json`](../../artifacts/fixtures/reaction-authority-order-fixture.json)。

#### 9.8.1 事件与 payload

写入路径只有 `ak.reaction.add` / `ak.reaction.remove`（均 `durable_event` / `reducer_input`，见 [`event-kind-registry.json`](../../artifacts/registry/event-kind-registry.json)）。Reaction **不**定义 `revise` / `redact` 形态——改变表态用 remove + add，移除表态用 remove。

Payload schema：add 使用 [`event-payload.schema.json#/$defs/reaction_payload`](../../artifacts/schemas/event-payload.schema.json)，remove 使用同文件的 `reaction_remove_payload`。

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `target_ref` | yes | `ref:object` | 见 §9.8.2 target 范围；v1 core 固定为 `ak:message:` `MessageId`，路由对象、KDF 与业务键逐字一致。 | 被表态的对象。 |
| `key` | yes | `string` | 1..128 chars。非 E2EE：单 Unicode emoji cluster（NFC 归一化）或 profile 注册的短 tag；E2EE 的 add 与普通带密文自行 remove：MUST 为 [`../crypto-media/encryption-and-audit.md` §2.8](../crypto-media/encryption-and-audit.md#28-reaction-routing-window) 及 [`exporter-label-registry.json`](../../artifacts/registry/exporter-label-registry.json) `ak.reaction_routing.key.v1` 派生的 43 字符无填充 Base64URL keyed-HMAC routing tag，真实 emoji 在 `encrypted_payload`；精确自行撤回与审核 remove 原样复制目标 active entry 的外层 `key`。 | 表情键 / 路由键；active current 成员键之一。 |
| `annotation` | no | `string` | E2EE 或精确引用 remove 下 MUST 省略（普通 E2EE 随 `encrypted_payload` 一同加密）。 | 可选附注。 |
| `encrypted_payload` | conditional | `EncryptedPayload` | E2EE Realm 下 `ak.reaction.add` 与普通按键自行 `ak.reaction.remove` 必填，承载真实 emoji 与可选 annotation，且 `encryption_context` MUST 含闭合 `routing_context = {target_ref, routing_tag}`（`target_ref` 为 `ak:message:` `MessageId`，`routing_tag == payload.key`）；精确自行撤回与审核 remove MUST 省略 `encrypted_payload` 与 `annotation`。 | E2EE 载体。 |

`ak.reaction.remove` 使用 [`event-payload.schema.json#/$defs/reaction_remove_payload`](../../artifacts/schemas/event-payload.schema.json)，在上述共同字段之外定义两个条件精确引用字段，构成**三种互斥形状**：

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `reaction_actor_id` | conditional | `ActorId` | 仅审核 remove 分支携带，出现时 MUST 同时携带 `expected_reaction_event_id`。 | 被审核移除的完整原作者，含 Station。 |
| `expected_reaction_event_id` | conditional | `id:event` | 精确自行撤回（省略 `reaction_actor_id`）或精确审核 remove（同时携带 `reaction_actor_id`）携带，须等于目标作者／`target_ref`／外层 `key` 的当前 active add `source.event_id`。 | 精确绑定待移除 active entry，防止跨窗口误删或覆盖后来重新表态。 |

三种互斥 `ak.reaction.remove` 形状的准入与加密边界：

1. **普通按键自行删除（`reaction_actor_id` 与 `expected_reaction_event_id` 均缺席）**：保留普通按键删除及原明文／E2EE 加密规则；E2EE 下只影响本次 `created_at` 小时窗口与当前 MLS 周期对应的路由键，客户端不得据此宣称其它路由窗口或旧周期下的旧键已删除。
2. **精确自行撤回（仅携带 `expected_reaction_event_id`，省略 `reaction_actor_id`）**：目标作者固定为本次签名 Event 的完整 `actor_id`，使用本人 `ak.reaction.remove` 权限。调用方从当前可见的自身 active entry 原样复制 `target_ref` 和外层 `key`（含跨小时路由窗口或跨 MLS 周期的原 opaque `routing_tag`），绑定其 `source.event_id == expected_reaction_event_id`。MUST NOT 携带 `annotation`、`encrypted_payload` 或 `reaction_actor_id`，不需要旧 MLS／路由密钥，MUST NOT 重放旧密文，也不提供跨窗等值查询或从旧标签恢复明文。
3. **精确审核移除（同时携带 `reaction_actor_id` 与 `expected_reaction_event_id`）**：即使 `reaction_actor_id` 恰好等于签名者本人 `Event.actor_id`，也 MUST 校验目标 scope 的 `ak.reaction.remove.others`，不得降级为普通 `ak.reaction.remove`。同样原样复制目标 active add 的 `target_ref` 与外层 `key`，MUST NOT 携带 `annotation` 或 `encrypted_payload`，不要求审核者持有历史密钥或解密旧表态。

上述第 2、3 两种精确删除分支均是引用已接受 active add 的控制原件：接纳事务 MUST 在同一原子切面核验当前权限、effective scope、`target_ref`、完整目标作者（分支 2 为 `Event.actor_id`，分支 3 为 `payload.reaction_actor_id`）、原外层 `key` 与当前 active `source.event_id == expected_reaction_event_id`；权限已满足但该键缺失或 `source.event_id` 已变时 MUST 以 `failed_precondition` 拒绝且零写入。已接纳请求的精确重试、原件历史读取下界及后续重新 `ak.reaction.add` 保持不变。

解密后的 `application/json` 明文按事件种类分别验证 [`reaction_add_encrypted_payload_plaintext` 与 `reaction_remove_encrypted_payload_plaintext`](../../artifacts/schemas/event-payload.schema.json)。下表最后一行只适用于删除。

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `key` | yes | `string` | 单 NFC Unicode emoji cluster 或 profile 注册短 tag；MUST NOT 是外层 HMAC routing tag。 | 真实 reaction key。 |
| `annotation` | no | `string` | 最大 2048 chars。 | 加密附注。 |
| `remove_add_event_ids` | no | `array<id:event>` | 仅 `ak.reaction.remove` MAY 携带；`ak.reaction.add` MUST 省略。 | 客户端收敛加速 hint；服务端仍按外层 actor / target_ref / key 和已提交的业务依赖求值。 |

#### 9.8.2 Target 范围（v1 决策）

v1 core 的 Reaction `target_ref` MUST 指向与该 reaction 同一 effective scope 内的一条 `ak:message:`（即 discussion track 上的 Message）。`reaction_payload.target_ref` 的 wire 类型虽是通用 `ref:object`，但 reducer MUST 对 v1 core 以 active `schema_violation` 拒绝非 `ak:message:` 的 target，且零写入。Profile MAY 注册额外可表态对象（例如 Strand synthesis）；未声明该 profile 的实现遇到未知 target kind MUST fail closed，不得静默接受。

跨 security scope 表态不允许：`target_ref` 必须落在 reaction Event 自身签名 `scope_ref` 内，否则以 active `failed_precondition` 拒绝且零写入。未激活的 `reaction_target_unsupported` 与 `reaction_scope_mismatch` 不得发射。

#### 9.8.3 Reaction 的 authority-order 收敛（authoritative）

`message_reactions` MUST 使用专属 `commit-ordered projection`。业务键为 `(完整 actor_id,target_ref,外层 key,effective scope)`；target 与 scope 由 current selector／source_stream_ref 固定。current value 的唯一 closed shape 是 `{entries:[{actor_id,key,source},...]}`，只存 active add；`source` 复用完整 `CommittedEventRef` 四坐标，取该键最后一个尚未被 remove 覆盖的 accepted add。

receiver MUST 从原签 Event、完整冻结前态与真实 covering Commit 通过已登记 `reaction_effective_entries` 派生整份 entries。`ak.reaction.add` 插入或替换自己的键；普通按键 `ak.reaction.remove`（无精确引用字段）真实删除自己的键。仅携 `expected_reaction_event_id` 的精确自行撤回分支在同一接纳事务核验本人 `ak.reaction.remove`、当前 active add 的完整 `actor_id == Event.actor_id`、原外层 `key` 与精确 `source.event_id == expected_reaction_event_id` 后仅删除该确切 entry；同时携带 `reaction_actor_id` 与 `expected_reaction_event_id` 的审核分支在同一接纳事务验证目标 scope 的 `ak.reaction.remove.others`（即使 `reaction_actor_id == Event.actor_id` 亦不得降级）、完整原作者与精确 `source.event_id` 后仅删除该确切 entry；两种精确分支在前态不符时均 MUST 以 `failed_precondition` 拒绝且零写入。普通无引用 remove 即使针对当前不存在的键也可在完整准入通过后接纳，保留真实新 revision，不能伪称 exact replay。空集合 MUST 为带真实整行 revision 的 `entries:[]`，不能变成 never_written 或省略。current 不存历史 dot、remove 墓碑、annotation、encrypted_payload 或 count/members 镜像。

entries MUST 按 `UTF8(RFC8785_JCS(actor_id))` 再按 key 的 UTF-8 字节序排序，同 `(actor_id,key)` 不得出现两项。完整 ActorId 的 Station 分量参与身份。每项 source 的 stream MUST 等于外行 source_stream_ref，position 不晚于 row revision 和该 stream head；嵌套 source 只定位状态，不构造完整 committed_event_view、不作为历史 signer-key selector，也不授予 floor 以下原件读取权。

明文成员/count 是 active entries 按 key 的集合投影。加密表态只维护每位作者的 opaque key。仅在有权获得并成功解密验证相关原件后，客户端才可按规范表情本地聚合。没有历史密钥或原件时只能展示可见的表态活动，禁止将不同作者的标签当作同一表情计数。原件可读时仍按原职责核 producer／来源；floor 前 active metadata 由治理 Snapshot 承诺并由消费 Station 核验，普通客户端不得被迫补不可见前史。

**顺序与基线（normative）**：治理／有职责的消费 Station MUST 按同 stream 已验证连续 Commit 归约，并原子保存 current 与 checkpoint。完整 Snapshot cut C 必须与其 stream head 原子安装；position≤已覆盖 checkpoint 的旧输入只读／去重，不得再改 live current。下一连续 position 及 predecessor 验证成功才归约；更大 position 先缓冲补缺，不得跳过未知语义伪造连续性。同 position 不同有效 identity MUST 按既有 equivocation 失败关闭，不以 EventId、到达时间或墙钟选 winner。

partial baseline、缺页、preview、无可靠 checkpoint 或缺依赖时，MUST NOT 宣告完整空集合或清除全集合。普通客户端只安装自己 Station 的可信完整 typed row／Snapshot，不执行 current reducer；历史 scan 展示重建不能回灌 live current 或推进其 checkpoint。旧 row／Snapshot 不得覆盖新 revision，current row 也不证明 timeline 或其他 selector 已完整读取。

**内容与隐私（normative）**：annotation／encrypted_payload 仍通过原 Event 的 history floor、当前 scope、redaction、moderation、历史 key 与 AEAD/AAD 合同读取，不经 current 复制。Snapshot 披露 Reaction metadata 仍 MUST 核 target 当前可见性／scope／撤回；旧消息在加入后被合法修订而当前可见时，active metadata 足以恢复 members/count，不要求旧反应原件。已删除 actor／旧 key 不永久留在 current。

明文 key 保持原 canonical emoji／短 tag；E2EE key 保持原 routing tag，不跨 epoch/window 猜测去重。opaque metadata 只承诺已接受 routing cluster 状态，不证明真实 emoji 已解密或另一 actor 的 ciphertext 已经 AEAD 验证；即使以前认识同 tag，也不得把未验证密文标为 verified。MUST NOT 从 current 伪造原 Event/AAD、放开 floor 前原件或让服务器解密生成 emoji summary。

**审计与容量（normative）**：原 add/remove Event／Commit 按原权限和 retention 保留，删除 current 历史不删除审计。最后操作为 add 当且仅当该键在 active map 中；完整前缀状态 `S_C` 接连续 suffix 与从创世顺序归约等价。这个证明依赖完整 cut/checkpoint，不声明任意 partial 集合并可交换，不需要 per-key 墓碑或新 GC 协议。current 规模随当前活跃完整业务键与已写 target 行增长，不随同键操作次数或已删除 key 数增长；不同 E2EE epoch/window 的活跃 tag 仍可增加规模，Realm 8MiB 最大披露准入预算完整保留。

`ak.vector.reaction.authority_order_current.v1` 与 `reaction-authority-order-fixture.json` 固化 active-only、空行、顺序／缺口／重放、floor、撤回、E2EE 与授权行为。

#### 9.8.4 授权与防滥用

- Capability：`ak.reaction.add` / `ak.reaction.remove`（均 low action_risk_tier，admin 默认 bundle 给成员）。capability 撤销后，因果上位于 revoke checkpoint 之后的 add MUST 在 reducer 改状态前被拒（`capability_denied`）；revoke checkpoint 之前已接受的 reaction 保留在 authority-ordered current（见 fixture `capability_revoked_blocks_subsequent_add`）。
- **精确作者边界**：add、普通无引用 remove 与仅携 `expected_reaction_event_id` 的精确自行撤回只影响签名者 `Event.actor_id` 自己的 active current 成员（精确自行撤回指定他人 `source.event_id` 或异站同 principal `actor_id` 时以 `failed_precondition` 零写入拒绝）；凡显式携带 `reaction_actor_id`（必同时携带 `expected_reaction_event_id`）的 remove 必须持有目标 scope 的 `ak.reaction.remove.others`，即使 `reaction_actor_id == Event.actor_id` 也不得回退到普通 `ak.reaction.remove` 权限。其余原件可见性、scope 与治理门禁保持有效；两种精确引用分支均仅引用现有 active metadata，不携带或重放加密正文。
- **限流**：Server MAY 对 `ak.reaction.add` 按 actor 限流；reducer MUST 把被限流事件归为 `rate_limited` / `quota_exceeded` / `quarantine` 之一，绝不可"接受后静默丢弃"（见 fixture `rate_limit_high_rate_reaction_burst`）。频率约束通过 `quota`(`constraint_subkind=rate`) constraint 表达。
- **允许的 key 集合**：非 E2EE Realm MAY 通过 profile 把允许的 `key` 限定为注册 emoji 集合 / 短 tag 白名单；未命中白名单的 add 按 profile 声明 `deny` / `quarantine` 处理。E2EE Realm 下 server 看不到真实 emoji，key 集合策略只能在客户端 / 解密后 enforce。
- **每 target / 每 actor 的去重 key 上限**：Realm/profile MAY 通过 `quota`(`constraint_subkind=resource`) 约束单 target 的 distinct key 数与单 actor 的 distinct key 数，防止表态轰炸。

#### 9.8.5 与 redaction / moderation 的关系

- **annotation 是用户内容**：admission 与展示时 MUST 与 Message content 接受同级的部署本地过滤、Organization deny 层和 committed moderation decision；命中可 `quarantine` / `require_review`（见 [`../governance/content-moderation.md` §5.3](../governance/content-moderation.md)）。
- **目标撤回级联**：目标 Message redact 后其 reaction 一并从默认视图消失（§9.8.3）；不需要逐条 remove。
- **清除单条滥用表态**：有 `ak.reaction.remove.others` 的操作者使用 §9.8.1 的精确审核分支。原 moderator Event／Commit 保留实际操作者审计；只删除指定原作者／对象／key 的当前 add，不删除其它表态，也不禁止原作者后来重新 add。需要阻止后续表态时仍走独立 capability／moderation 治理。

#### 9.8.6 通知

Reaction 不是 mention。`ak.reaction.add` / `ak.reaction.remove` 仅对 effective watch `level=all` 的订阅者产生通知（见 [§8.2](#82-watch-级别枚举)）；`participating` / `mentions_only` 不因他人对自己消息的 reaction 收到推送，除非 push rule 引擎另有显式规则。目标对象被 redact 后既有 reaction 通知的 preview MUST 按 redaction 重新裁剪。

## 10. 规范性引用

- 公共字段、stage 轴（§5.3）：[common-fields.md](./common-fields.md)。
- Space / Strand 位置语义：[realm-and-space.md](./realm-and-space.md) §3.6。
- Relation 基数与跨 Realm：[relation.md](./relation.md)。
- Content Block：[content-types.md](./content-types.md)。
- Read receipts / read cursors：[`../discovery/read-receipts.md`](../discovery/read-receipts.md)。
- 历史可见性 / E2EE：[`../authz/event-auth-state-resolution.md`](../authz/event-auth-state-resolution.md)。
- Strand / Message schema：`artifacts/schemas/strand.schema.json`、`artifacts/schemas/message.schema.json`。
- Stage 事件 payload：`artifacts/schemas/event-payload.schema.json#/$defs/strand_stage_set_payload`。
- Stage 事件 / capability 注册：`artifacts/registry/event-kind-registry.json`、`artifacts/registry/capability-action-registry.json`。
- Stage 字段 forbidden-wire 规则：`artifacts/registry/forbidden-wire-fields.json`。
- Reaction payload / 收敛向量：`artifacts/schemas/event-payload.schema.json#/$defs/reaction_payload`、`artifacts/fixtures/reaction-authority-order-fixture.json`；E2EE 可见性见 [`../crypto-media/encryption-and-audit.md` §2.8](../crypto-media/encryption-and-audit.md)。
- 编辑窗口 / 撤回窗口约束：[`../authz/constraint-schema.md` §14.2](../authz/constraint-schema.md)（`message_edit_window_ms` / `message_redact_window_ms` / `redact_after_window_allowed`）。


### Strand lifecycle 合同入口

`strand` 的生命周期按 [common-fields §5.2](common-fields.md) 和 Event 的 `state_writes` 执行；本节只定义对象组合规则，不复制转换表。`ak.strand.archive` 与 `ak.strand.restore` 共用单态闭合载荷 [`event-payload.schema.json#/$defs/strand_state_transition_payload`](../../artifacts/schemas/event-payload.schema.json)（`{strand_id, expected_commit_id, reason?}`，`additionalProperties: false`），其中 `strand_id` 与 `expected_commit_id` 均为必填：治理站 MUST 在同一接纳事务锁定目标 `strand` current state 并核验 `expected_commit_id == revision.commit_id`，版本失配返回 `failed_precondition` 且零写入。archive 只从 active、restore 只从 archived 发起；非法源分别返回 `strand_not_active` / `strand_not_archived`；终态操作对已终态对象返回 `strand_already_terminal`。新的 same-state 写入不当作幂等成功，已接受 Event 的 exact replay 仍沿通用幂等合同处理。普通 update 只允许 active，不能隐式恢复对象。对象 redaction/terminal 优先于可逆 archive，restore 不能恢复已清除内容。缺对象或依赖时按 common-fields §5.1 保留 pending/replay。

#### 对象裁剪的原子条件写

`ak.redaction` 须先检查目标类型、权限、依赖及原件重放。以下条件均在同一权威提交前态上求值，与 `object_redaction` 和默认指针清除同成同败。缺少前态的副本等待补齐，禁止按空值推断。

- `targets_strand` 只匹配 Strand 对象 ID。active 或 archived 转为 redacted，后续仅允许严格收紧，清空所有正文、topic、chat_rank、agent_participation 及未保留的 metadata，tracks 仅留结构和 primary。其他终态新写返回 `failed_precondition` 与 `strand_already_terminal`。保留 tracks 等结构，读面、复制及调度禁止再披露被裁剪内容，restore 禁止复活。命中默认指针须同提交清空。
- `targets_existing_calendar_source` 要求前项成立且已有配对行。保留范围，清空 source 和 metadata_context 为 null，strand_revision 前进至本次修订，停止调度。无行不建。
- `targets_current_relation` 只匹配 Relation 对象 ID。按该 ID 的创建事实反查 `current.target_relation.primary_conflict_domain`，按创建时相同的 JCS 域键锁定并复核当前边的 ID。仅原边仍为 active 才写 tombstoned。已被替换时只裁剪旧对象，严禁改动后继。反查材料缺失不得猜测冲突域。
- `ak:event:` 只裁剪单事件，禁止转换为派生对象 ID。Space 裁剪须复用活跃子依赖检查。Message 对象只能由 `ak.message.redact` 处理。
