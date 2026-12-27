---
title: Realm & Space
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

本文定义 Arkret 协作图中的两个一等对象：

- **Realm**（`ak:realm:`）：security / sync / auth / E2EE / federation 的硬边界。
- **Space**（`ak:space:`）：用户可理解的结构容器与导航节点，可表达 organization 下的 workspace、project、folder、board、list、section、calendar bucket 等形态；Space 自身不是安全边界。

两类对象的边界职责严格分离：

- `Realm` 承担 security / sync / auth / E2EE / federation 边界；**不**承担产品导航树职责，也不应被建模为 parent/child hierarchy。
- `Space` 承担层级、排序、分类、项目组织和工作流容器职责；自身不是安全边界。
- 强保密差异通过切分 Realm 表达；同一 Realm 内的 capability / Group 只承诺操作隔离，不承诺对已入组成员的强读隔离。

Realm 之间只允许显式 link graph（governance / discoverability / import-export / confidential-extension 等关系），详见 [`realm-links.md`](./realm-links.md)。Space 层级与跨 Realm 导航见 [`space-hierarchy.md`](./space-hierarchy.md)。

Realm 治理域与 Realm-default 内容 scope 的区别，以及 Realm / Sidecar / Space / Strand 的
设置继承、上限求交、资格约束、retention / legal hold 与明文服务适用矩阵，统一见
[`scope-settings.md`](../governance/scope-settings.md)。嵌套或导航关系不构成通用策略继承。

公共字段、lifecycle、reducer 总则见 [`common-fields.md`](./common-fields.md)。

## 2. Realm

### 2.1 概念

每个 `ak:realm:` ID 都是一个 security / sync / auth / E2EE 边界。以下语义全部以 Realm 为根解析：

- membership
- capability grant / revoke 的授权上下文
- history visibility
- E2EE / MLS group governance
- federation policy
- retention / legal hold
- plaintext-visible service
- event checkpoint / StreamCommit pipeline

`Realm` 的语义接近“保护域”或“治理域”，不是“项目文件夹”。一个组织通常会拥有多个 Realm：公开项目、普通内部项目、机密项目、HR 项目、法务项目可以由同一组织入口按授权展示，但每棵 canonical Space tree MUST 位于同一个 Realm。

`security_class=high_assurance` 是 Realm 的可选标签，进一步收紧 federation policy 与默认审计 / E2EE 选项。

### 2.2 Realm 与 MLS group

普通 Realm 在首个 accepted `ak.mls.genesis` 后不可逆地启用 RFC 9420。个人 Sidecar 在主人归属站激活独立 MLS 组。要求加密时在激活前暂停新业务。

**canonical effective scope key bytes（normative）** 根据签名范围的判别值唯一编码。

```text
realm:    UTF8(realm_id)

call:     UTF8(call_id)
```

完整 typed ID 含不同的类型前缀。CallId 由已接受的 `ak.call.create` 事件 ID 重定类型而来，创建事件已签入父作用域。通话建组、领取、投递与恢复在验算前必须核对原件派生的 CallId、原件的 scope_ref 与当前 parent_scope 一致。父流只承载提交，不能以父域 ID 作为通话组编码。按上述字节计算组标识与 MLS-Exporter context。

**MLS `group_id` 的唯一派生式（normative）**：RFC 9420 原生 `group_id` bytes 固定为

```text
group_id_bytes = SHA-256(
  UTF8("ak.mls.group_id.v1") || 0x00 || canonical_effective_scope_key_bytes(effective_scope)
)
```

Arkret JSON 中的 `mls_group_id` 是 `base64url_no_pad(group_id_bytes)`，v1 固定 43 个字符。digest 固定为
SHA-256，与 Event／StreamCommit 的固定 current-v1 content-address suite 相同——group identity 不为每个 Realm 增加 suite 分支。**承运与省略边界（normative）**：当请求或短应答同层已携带足以唯一派生 `effective_scope` 的已验证字段（含明确 `intended_scope → effective_scope` 映射与父级 Sidecar 绑定，不得取项目 Realm 代替私人范围）时，省略调用方可选择的 `mls_group_id` 镜像并由 reducer/SDK 从 `effective_scope` 派生验证；而在无同层 scope 的上传/上下文对象、RFC 9420 原生 MLS 字节及独立签名证据（回执、清单）中 MUST 显式保留 `mls_group_id`（不得按字段名批删）。领取请求自身已嵌完整原件时可由精确原件派生 `leaf_allocation_digest`，同时保留仅有摘要的独立消费者及主体/整包/幂等承诺。接收方 MUST 实际验证 `GroupInfo`、目标树与精确授权，不得仅凭派生字符串接受。

v1 **只有**这一个公式。实现 MUST NOT 同时接受早期的可逆编码
`base64url_no_pad(utf8(canonical_effective_scope_key(scope)))`，MUST NOT 按字符串长度、group epoch 或
接收方本地状态在两个公式之间猜测，也 MUST NOT 把已有 group 的 `group_id` 原地改写后继续沿用原
transcript：旧 group 只能整体重建。本派生**不**承诺隐藏同一 group 的流量关联，也不抵抗已知候选 scope ID
的字典验证；它只阻止被动观察者从 `group_id` 直接还原 effective scope ID。

普通 Realm、私人 Realm 与通话三个用例的 byte-exact KAT 与旧公式拒收向量是
`ak.vector.mls.group_id_derivation_kat.v1` 与
`ak.vector.mls.group_id_reversible_formula_rejected.v1`，材料在
[`mls-group-id-derivation-fixture.json`](../../artifacts/fixtures/mls-group-id-derivation-fixture.json)。

`history_access` 是 Realm 自有的单向安全 ratchet：create 初始化为二态之一，之后仅允许
`all_history_for_current_members → since_join`，永久禁止放宽；MLS激活支持这两个值；获权历史必须有实际解密材料。
它只约束历史交付，不进入 MLS key-access revision。具体 T0/T1 与恢复规则见
[`history-visibility.md`](../governance/history-visibility.md)。

### 2.3 Schema id 与字段

Schema id: `ak.schema.realm.v1`

> Materialized Realm 上以 **reducer 派生** 标注的字段只是当前态快照。写入路径必须使用对应 per-facet state Event，不得直接 PATCH Realm 对象更新这些字段。`trust_domain` 在 create 时锁定；MLS 激活状态只由该 scope 的 accepted Genesis/Commit 链派生。

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `id` | yes | `id:realm` | 以 `ak:realm:` 开头。 | Realm ID。 |
| `schema` | yes | `ak.schema.realm.v1` | 固定。 | 对象 schema。 |
| `purpose` | yes | `enum(collaboration, direct_conversation, principal_control, agent_control, sidecar)` | 只读；逐值复制自已验 `RealmGenesis.purpose`。 | Realm 唯一用途投影；`fields.purpose` 与 `fields.collaboration_role` 均被禁止。 |
| `title` | yes | `string` | 1..256 UTF-8 chars。 | 人类可读名称；产品 UI MAY 隐藏或弱化它。 |
| `summary` | no | `string` | SHOULD <= 2048 chars。 | 简短说明。 |
| `security_class` | no | `enum(standard, high_assurance)` | 默认 `standard`。`high_assurance` MUST 满足 `federation_policy ∈ {closed, restricted, quarantine}`。 | 安全等级标签。 |
| `trust_domain` | yes | `id:trust_domain` | create-locked；必须匹配部署 `ServiceDescribe.trust_domain` 与 Realm receive context。 | 跨 deployment replay boundary。 |
| `historical_predecessor_ref` | no | `object{predecessor_realm_id:RealmId, frozen_at_commit_id:StreamCommitId, predecessor_snapshot_id?:RealmStateSnapshotId}` | 只读；仅 `purpose == "collaboration"` 可选存在（其余四种 `purpose` 禁止），逐字复制自已验 `RealmGenesis.historical_predecessor_ref`，且 `predecessor_realm_id != id`。 | 显式新建普通协作后继群的非权威历史前驱锚点；零权限／成员／流位置／密钥继承。 |
| `owning_organization_ids` | no | `array<did_core_id>` | 只读，派生自当前有效 owner，空集省略。 | 不授予权限或徽章。 |
| `schema_refs` | yes | `array<string>` | 完整依据证明未写时投影核心单项；MUST 始终包含核心 schema `ak.schema.realm.v1`，其余成员只允许已注册 `ak.schema.*.vN`。 | 当前激活 schema 集合；唯一作者入口是 `ak.realm.settings.update` 的完整替换。**不承载结构角色**，也不是通用 conformance / policy profile 激活面。 |
| `fields` | no | object | 遵循 schema_refs | 扩展业务字段。 |
| `policy_id` | no | `id:policy` | reducer 派生。 | 当前 Realm access policy 引用。 |
| `preview_policy_id` | no | `id:policy` | reducer 派生或投影字段；canonical 写入路径为 `ak.realm.settings.update`。 | 加入前 / token-scoped preview 的 policy 引用或摘要。 |
| `default_strand_id` | no | StrandId | 派生 | 默认 Strand。 |
| `default_discoverability` | yes | `enum(public, listed, restricted, unlisted, invite_only, secret)` | reducer 派生。 | 默认可发现性。 |
| `default_join_rule` | yes | `enum(public, invite, knock, restricted, knock_restricted, closed)` | reducer 派生。 | 默认加入规则。 |
| `history_access` | yes | `enum(since_join, all_history_for_current_members)` | reducer 派生且在任一时点恰有一个 current 值；accepted MLS Genesis支持两种值，历史按原Actor floor及授权材料读取。 | scope-local 历史访问策略。 |
| `encryption_backup_policy` | yes | registered strategy id | create-locked；从genesis `initial_encryption_backup_policy`投影。 | 内容备份／恢复策略，独立于消息encryption_scheme。 |
| `governance_station_id` | yes | `did_core_id` | genesis 固定 generation 0；仅具备交接资格的 materialized Realm 由连续 handoff chain 派生当前值；Direct Conversation 永久保持 genesis Station 与 generation 0。 | 当前治理 Station；该 Station 为本 Realm 签发 StreamCommit，Sidecar 固定为主人 H。 |
| `agent_participation` | no | object | 只能收紧上限 | Agent 参与权限。 |
| `federation_policy` | no | `enum(open, restricted, closed, quarantine)` | reducer 派生。 | 联邦策略。 |
| `max_authority_lifetime_ms` | no | `integer` | 默认 24h；用于 [`capabilities.md` §10.1](../authz/capabilities.md) 无有限上界来源本次签发 required-finite child 时的最大 TTL；finite parent 的原上界保持不变。effective 值取 Realm 字段与任何 grant / policy / deployment / profile 更短窗口的最小值。 | 委托防滚动续期窗口。 |
| `retention_policy_id` | no | PolicyId | 同域引用 | 保留策略。 |
| `avatar_blob_ref` | no | `id:blob` | 必须满足 media auth。 | 图标 Blob。 |
| `created_by` | yes | `ActorId` | 必须是 create event 授权主体。 | 创建 Actor。 |
| `created_at` | yes | `timestamp` |  | 创建时间。 |
| `updated_by` | no | `ActorId` |  | 最近更新者。 |
| `updated_at` | no | `timestamp` |  | 更新时间。 |

#### 2.3.A 字段 carrier inventory（normative）

`ak.schema.realm.v1` 是 effective query projection，不是 `ak.realm.create` 的 payload schema。每个字段必须从下列唯一 carrier 构造，禁止 create/profile/policy 重复声明：

| 字段组 | 唯一 canonical carrier |
| --- | --- |
| `trust_domain`、`security_class`、`governance_station_id`、`initial_join_rule`、`initial_history_access`、`initial_encryption_backup_policy`、`initial_discoverability` | `ak.realm.create` 的 closed `ak.schema.realm_genesis.v1` object；这些 generation-0 identity、authority 与初始策略坐标进入 Realm ID preimage。 |
| 可选只读 `historical_predecessor_ref` | `ak.realm.create` 的 closed genesis `historical_predecessor_ref`（仅限 `purpose="collaboration"`）；进入创世 Event ID preimage 并只读投影至物化 `Realm`，无后续修改入口，不含任何平行摘要镜像。 |
| 顶层只读 `purpose` | `ak.realm.create` 的 closed genesis `purpose`；reducer 逐值复制五值枚举，无独立作者入口；`fields.purpose` 与 `fields.collaboration_role` 禁止出现。 |
| `schema_refs` | `realm_settings.schema_refs`。 |
| `title`、`summary`、`avatar_blob_ref` | `ak.realm.profile`（载荷闭合为 `{expected_commit_id, profile}`，`expected_commit_id` 为 `StreamCommitId \| null`，投影仅写入 `payload.profile`）→ `realm_profile`。 |
| `default_discoverability` | `ak.realm.settings.update`。 |
| `default_join_rule` | `ak.realm.settings.update`。 |
| `history_access` | `ak.realm.settings.update`。 |
| non-public history range | 该 scope 唯一 current `ak.realm.settings.update`；Event projection与授权历史分页共用它。 |
| 治理策略组件 | `realm_settings.policy_components`。 |
| alias | `ak.realm.alias`。 |
| plaintext-visible services | `ak.realm.settings.update`。 |
| Station admission policy | 直接约束 member AccountId 中的 `station_id`；不复制成员级 route evidence。 |
| verified organization relationship | `ak.realm.organization`。 |
| lifecycle、其它已有专用 facet | 对应 registered event/current state。 |
| `id`、`created_by`、`created_at`、`updated_by`、`updated_at` 与其它 query-only 字段 | 分别由 Realm identity、signed envelope 与 reducer history 派生，不由 producer 在 Realm object 中重复写入。 |

**结构角色只由签名 genesis `purpose` 决定（normative）**：Realm 类别的唯一 authority 是已验证的 closed `ak.schema.realm_genesis.v1` 的 `purpose`（见 [§2.5](#25-akrealmcreate-reducer-bootstrapnormative)）。`schema_refs` **MUST NOT** 承载结构角色 profile。创世载荷不得含 `schema_refs`。receiver MUST NOT 从 `schema_refs`、`fields`、私有 active-profile 集合、`ServiceDescribe` 或任何可编辑投影反推 Realm 类别；判定前 MUST 先验证 genesis 及其接受记录。

genesis `purpose` 确定性投影到物化 `Realm` 的顶层只读 `purpose`（五值逐字相等：`collaboration`、`direct_conversation`、`principal_control`、`agent_control`、`sidecar`）。普通协作也显式输出。`fields.purpose` 与 `fields.collaboration_role` 禁止出现（含 `null`、等值与冲突值），也不得通过扩展、profile 或 policy bundle 注入。

**协作群单例设置（normative）**。治理站在同一 Realm 接纳锁内串行处理 `ak.realm.settings.update` 与 `ak.realm.lifecycle.set`。设置负载只含必填的 `expected_commit_id` 和完整 `settings`，按 [RealmSettings](../../artifacts/schemas/event-payload.schema.json#/$defs/realm_settings) 整体替换 `realm_settings`。每次均须给出 join_rule、discoverability、history_access、schema_refs、default_strand_id、preview_policy、asset_privacy_policy、read_receipt_policy、search_policy、plaintext_visible_services、media_service、policy_components。discoverability 与 preview_policy 保存含披露限制的完整对象。未绑定媒体服务和无默认讨论串分别用显式 null 表示。

冻结或归档时拒绝整个配置写入，禁止在解除限制的请求中夹带设置。其它情况下先锁定本行修订、逐字段比较规范化前后值，再核验全部变化的授权，创世时视为全字段写入。一般字段要求 Realm 管理权。默认讨论串、预览、检索、媒体及明文可见服务分别按 capability-action-registry 的对应专项 action 核验，仅在该 action 的授权映射允许时使用聚合权限。以新设置整体复核入群规则、跨字段依赖、服务资格与历史范围，任一失败均零写入。禁止将 since_join 放宽到 all_history_for_current_members。收到匹配默认讨论串的合法对象撤回时，必须在同一事务保留其余设置、清空 default_strand_id 并用撤回 Commit 更新设置行。

**核心 schema 与激活集合（normative）**。设置中 schema_refs 按签名顺序覆盖，必须唯一、含核心 `ak.schema.realm.v1` 且全部已在 schema registry 激活。定义 schema 不自动激活它。

客户端恢复时 MUST 核验治理 genesis 及有效集合。由创世连续重放至当前流头，或验证当前治理方的 完整基线并连续应用尾部。可安装基线 MUST 完整覆盖该 Realm 的 `realm_settings.schema_refs`，无权覆盖时不得发放该基线。核对签名、Realm、治理任期、流头、全部页摘要和总行数后方能以缺行证明未写。历史窗口、缓存缺项和不完整披露均不能证明未写。依据不足或验证失败时停止提交 Event、MLS Commit 与应用密文，重新取得完整依据后再恢复。

所有实现只读写上述唯一 carrier，不得把完整 Realm create object 缓存为第二真相源。

`owning_organization_ids`、`fields`、`policy_id`、`preview_policy_id`、`default_strand_id` 与 `retention_policy_id` 不构成遗漏的自由写入面：它们分别由已接受的 `ak.realm.organization` 关系、registered extension projection、`ak.policy.set`、`ak.realm.settings.update` 与 retention Policy 投影。`fields` 禁止包含 `purpose` 或 `collaboration_role`；Realm 用途唯一由签名 genesis `purpose` 投影至物化 `Realm` 顶层只读 `purpose`。producer MUST NOT 在 profile 或 policy bundle 中重复声明这些 query 字段。

跨字段约束（normative）：`history_access` 只有 `since_join` 与 `all_history_for_current_members`。治理Station可在两种history_access值下接纳首个MLS Genesis，必须执行content-history.md的材料耐久及交付规则；激活后任何放宽历史范围的更新均以 `failed_precondition` 拒绝。

### 2.3.0 Realm 组织归属与治理同意（normative）

`owning_organization_ids` MUST 仅取同一截点 `lifecycle_phase=verified_active` 且 `relationship=owner` 的 `organization_id`，去重按无符号 UTF-8 字节升序，空集省略。预览需另获披露许可。该数组不得用作 verified badge、背书、治理权或控制权证明。

已验证的组织关系 MUST 由 active `ak.realm.organization` 表示。该事件有两层独立授权：

1. **Realm-side acceptance**：事件必须作为目标 Realm 的 durable reducer-input event 被接受；写入者必须满足 `ak.realm.admin`，或处于 §2.5 允许的 create bootstrap 同批初始配置路径。这表示 Realm 当前治理面接受该组织关系声明。
2. **Organization-side consent**：`payload.authorization` 必须验证到 `payload.organization_id` 的 DID control state、threshold governance proof，或该组织 DID Document / governance profile 显式委派的 Account Authority / `ArkretGovernanceService`。委派 purpose MUST 覆盖 `ak.realm.organization`、`payload.relationship` 和 `payload.control_scopes`；事件时间必须落在 delegation 有效期内，且未被撤销。

`ak.realm.organization` 的 reducer current state subject 是 `(payload.organization_id, payload.relationship)`；`payload.status="active"` 表示该组织关系当前生效，`payload.status="revoked"` 表示同一组织关系已撤销。`statement_handle` 只用于审计和替换 / 撤销链路，不是 current state subject。Directory 或客户端显示"官方 / 组织治理 / sponsor / directory certified"状态时，MUST 同时检查该 current state 的 latest accepted value 为 `active`、已到 `not_before`（若存在）、未超过 `expires_at`（若存在）、`control_scopes` 覆盖所展示的语义，并按时点解析组织 DID / delegation。

不同控制语义不能由组织归属自动推导：

- `relationship="owner"` 或 `control_scopes` 包含 `official_badge` 只表示组织背书该 Realm 的身份归属；不自动授予组织管理员 capability。
- 组织能否管理成员、policy、retention、moderation 或明文可见服务，仍由 `ak.realm.admin` capability、Realm policy facet、service binding 或对应控制事件决定。
- 组织能否控制治理 Station handoff，必须由 Realm authority、capability 与 `ak.realm.governance_station.change` 明确表示；不得从 `owning_organization_ids` 或 `ak.realm.organization` 自动继承。组织关系本身也不能替账号选择 Station。
禁止单方组织提示。没有已接纳声明就没有关系行。对每个键按权威接纳顺序只取最新声明；active 且满足可选的 `not_before <= t` 与 `t < expires_at` 时为 `verified_active`，否则为 `revoked_or_expired`，不得复活旧声明。

`ak.self.realm_organization.read.list.v1` 返回 `realm_organization_relationship_page`。按 `(organization_id, relationship)` 逐分量以无符号 UTF-8 升序，续页严格从最后完整键之后开始。适用 [Realm 导航分页 §7.1](./realm-links.md) 的截点与求值时刻冻结、逐页授权复核、先过滤后切片、条数与字节双界及错误规则。`has_more=true` 时 `relationships` 至少一行且必须带 `next_cursor`；空数组仅允许出现在省略游标的末页。旧页不得证明当前授权。公开 Directory 不提供本操作。

### 2.4 最小示例

```json schema=schemas/realm.schema.json
{
  "id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
  "schema": "ak.schema.realm.v1",
  "purpose": "collaboration",
  "title": "Launch Plan Confidential Realm",
  "trust_domain": "ak:trust_domain:did.webvh.acme.example",
  "schema_refs": [
    "ak.schema.realm.v1"
  ],
  "default_discoverability": "invite_only",
  "default_join_rule": "invite",
  "history_access": "since_join",
  "governance_station_id": "ak:did_core:webvh:zAKD7rB7Tn8G84VgUBAjn8p2h",
  "created_by": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:zGUwpRSnyVCLzU7upsm9iSwEv",
      "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
    }
  },
  "created_at": "2026-04-26T00:00:00.000Z",
  "encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1"
}
```

### 2.5 `ak.realm.create` Reducer Bootstrap（normative）

#### 2.5.0 `realm_id` 由 genesis Event 派生且自证（normative）

Realm ID 不由创建者选取，而是由 genesis Event 自身派生。`ak.realm.create` MUST 满足：

```text
envelope.realm_id       MUST 省略
envelope.scope_ref      MUST 是 {"kind":"realm_genesis"}（不含 realm_id）
payload.object.id       MUST 省略

receiver 派生：realm_id = retype(event_id, "realm")
```

违反 MUST `schema_violation`，`reason_code=realm_id_not_event_derived`。

每一个 Realm（含 Sidecar）的 closed genesis object MUST 使用 `schema="ak.schema.realm_genesis.v1"`，并携带：`purpose`、`genesis_salt`、`trust_domain`、`security_class`、`governance_station_id`、`initial_join_rule`、`initial_history_access`、`initial_encryption_backup_policy`、`initial_discoverability`；仅当 `purpose == "collaboration"` 时 MAY 额外携带闭合可选字段 `historical_predecessor_ref`（`{predecessor_realm_id, frozen_at_commit_id, predecessor_snapshot_id?}`，要求 `predecessor_realm_id != realm_id`，不携带平行摘要字段；在 `principal_control`、`agent_control`、`direct_conversation` 或 `sidecar` 上出现 MUST 以 `422 schema_violation` 零写入拒绝；该字段仅为创建者单方声明的非权威来源锚点，不产生治理权威、成员资格、Capability、流位置或 MLS 群组继承，详见 [`../sync/authority-commit-log.md` §8.1](../sync/authority-commit-log.md)）。其中：

```text
genesis_salt = base64url_no_pad(CSPRNG(32 octets))
```

canonical wire 恰为 43 chars，禁止 padding、非 URL-safe alphabet、31/33 bytes、时间/HLC/UUID/计数器或可预测 PRNG。每个新 create intent 只生成一次并先与 intent 持久化；prepare、签名、HTTP retry、receipt 查询与 crash recovery 必须复用同一 salt 以及首次持久化的 exact signed unit。salt 不是 replay nonce、授权、新鲜度、排序或 winner 输入。**PCR 与 Agent PCR 同样 MUST 携带 `genesis_salt`**：收敛为 event-derived 后它们不再是例外分支。salt 在此的作用是 (i) 消除例外、(ii) 使 PCR 地址不可由 DID 预先推算、(iii) 强制 durable intent 纪律——崩溃后重建 create 会得到不同 `event_id`，复用同一 salt 与首次持久化的 exact signed unit 才能避免产生第二个 PCR；该纪律与账号维度唯一约束互为正反面。

**为什么必须省略而不是"携带并校验相等"（normative rationale）**：`event_digest` 的 preimage 只排除 `event_id` / `producer_proof`（[`../conformance/encoding.md` §6](../conformance/encoding.md)），`realm_id` 与 `scope_ref` **仍在 preimage 内**。而 §4.0 的 `event_id` 由该 digest 决定，`realm_id` 又要等于 `retype(event_id)`——于是 `realm_id` 成为 digest 的函数，却又是 digest 的输入，**定义即循环，没有不动点可解**。唯一出路是把它移出 preimage，即从 envelope 省略；`scope_ref` 同理，故 genesis 使用不含 `realm_id` 的 `realm_genesis` 形态。这与 Matrix room v12 把 `room_id` 从 create event 移除的理由完全相同。

Realm 之外的 create-once 对象没有这个问题：它们的 ID 只出现在 payload，且按 [`common-fields.md` §6.0](./common-fields.md) 一律省略。

**Principal Control Realm 与 Agent PCR 适用本节通则（normative）**：
**全部 Realm——含 human PCR 与 Agent PCR——一律按 §2.5.0 从各自 genesis Event 派生
`realm_id`**，使用同一个 33-octet / 44-character Realm token wire form，不使用 UUID。

理由：PCR 的作用域是「某个 DID 在**当前 Station** 上的账号」，同一 DID 在不同 Station
上是完全独立、不可迁移的 PCR。因此 `realm_id` MUST NOT 只由 principal DID 决定：那样会让这些互不
相关的 PCR 算出**同一个 `realm_id`**，使该 id 无法标识“哪一个 PCR”。这些值只在同一账号 authority 内用于设备、恢复与审计状态重建，不进入普通联邦 Event 的外部 identity；event-derived 仍能避免本地状态与恢复记录碰撞。
event-derived 天然按创建事件区分，同时使 `realm_id` 承诺 create Event 的完整内容。

**「一个账号至多一个 PCR」不再由 id 碰撞保证**：event-derived 下两次 genesis 产生两个不同 `realm_id`，
`realm_already_exists` 不再拦截重复。Station MUST 在**账号维度**（其本地 accounts 记录）强制
该唯一性，并在冲突时零写入拒绝；实现 MUST NOT 依赖 id 相等来发现并发 genesis。

`realm_token[0]` 按 nibble 拆分：**高 4 位永久保留并 MUST 为 `0x0`**，低 4 位是 `digest_suite`。
v1 Realm 算法固定为 `digest_suite=0x1`（SHA-256），因此 v1 唯一合法 header 是 `0x01`。
该 nibble 不承载派生类别信息，语义与 Event ID 的 reserved nibble 完全一致。任何非零高 nibble MUST NOT 产出，收到 MUST 以 `realm_id_not_event_derived`
拒绝。低 nibble `0x0` 与 `0x2..0xF` 非法/保留；普通 Event 支持其它低-nibble suite 不代表 Realm 自动支持。

PCR 的**身份锚**与其 `realm_id` 是两件事：realm id 按上述通则由 genesis Event 派生，而该 PCR 属于哪个 principal 由 create 携带的唯一 critical root anchor ref 决定（见 [`../identity/key-management.md` §5.0.1](../identity/key-management.md)）。远端 verifier 需要判定"某 StreamCommit 是否属于该 principal 的 PCR"时，MUST 以有权取得且已验证的 PCR 创世原件和归属站签名 StreamCommit 所绑定的 `realm_id` 为准，MUST NOT 从 principal DID 自行重算。

因此 `ak:realm:` 始终只有一种物理形态：`ak:realm:<44-char-token>`，解码后恰为 33 octets。所有 Realm（含 human PCR 与 Agent PCR）都重类型其 create Event 的 token（header `0x0S`）。它不是 producer 自选。

**Realm id 不编码 Realm 类别。** header 只说明 token 布局与 digest suite，收敛后已无可分配的类别空间；
Realm **是什么**由签名 create payload 的 `purpose` 表达。新增 `purpose` 取值不改变 id 形态，
实现 MUST NOT 从 `realm_id` 反推 `purpose`——判定类别的唯一权威是已验证的 genesis Event payload，
receiver 按上文首次接触校验义务取得它。实现 MUST NOT 逐调用点自选，不得接受 UUID Realm ID，也不得把 Realm token 存入原生 UUID / `BYTEA(16)`；推荐存储为完整 typed string 或 raw `BYTEA(33)`。

持久化实现 MAY 建立 `canonical_realms(pk, identity, wire_id, ...)` 一类本地 intern 表，并以
`realm_pk` 作为 Event、投影和 Realm 业务表的物理外键；这与 Event 的本地 `event_pk` 分层相同。
`pk` 仅服务数据库 join/index，永远不得序列化。`identity` 必须无损保存完整 33 octets并唯一约束，
`wire_id` 必须能 canonical round-trip；写入关联行时必须确认 `realm_pk` 与其 wire `realm_id` 相同，
不得因本地 `pk` 相同或不同改变协议身份、重放、冲突或首次接触判断。

固定 KAT 与负例由 `ak.vector.object_identity.event_derived_realm.v1` 承载。
human `purpose="principal_control"` 分支的可构造 genesis 字节、第二 Station 重算出不同 Realm 的对照，
以及账号维度唯一性的状态判定，由 `ak.vector.identity.human_pcr_genesis_constructive.v1` 承载。

**首次接触校验义务（normative）**：receiver 首次接触某个 `realm_id` 时 MUST：

1. 先定位该 Realm 的 `ak.realm.create` 并取得其完整 canonical bytes；
2. 对所有分支重算并校验 `event_id`；
3. 对**所有** `purpose` 校验 `retype(event_id) == realm_id`，且 `genesis_salt` 为 canonical Base64URL-no-pad 的 32 octets；`purpose="principal_control"` 的两个分支以 `executed_by` 与 `authorization_ref` 这一对 executor 字段的**全缺席／全存在**互斥：两者均缺席时走 self-principal `registration_anchor` 分支，改验该提交冻结的 typed `principal_registration_anchor`（复算 `SHA-256(JCS(完整 anchor))` 并要求逐字节等于 identity creation control proof 的 `registration_anchor_digest`），create **不携带任何 DID inception ref**；两者同时存在时走 organization-governed `delegated_pcr_genesis` 分支，改验 `executed_by` / `authorization_ref` 的 governance delegation。只出现其中一个（含显式 `null`，`null` 仍算出现）不匹配任何 variant，MUST 零写入拒绝，不得回落到另一分支；选择器只决定用哪个验证器，本身不构成任何授权证明；`purpose="agent_control"` 时 create **不携带任何 anchor ref**，改为反查 controller PCR 中是否已存在 accepted 的 `ak.agent.provision` 声明了 `retype(本 create 的 event_id)`，无匹配 MUST 零写入拒绝（见 [`../identity/agent-key-lifecycle.md` §1.3](../identity/agent-key-lifecycle.md#13-agent-pcr-genesis-的构造顺序normative)）；
4. 取得并验证完整 ordered genesis unit 与其 genesis StreamCommit/state commitment；identity 或 genesis closure 任一未完成前 MUST NOT 接受该 Realm 的后续 Event、StreamCommit 或 effective Realm projection；
5. 把该 genesis 与完整初始 facet commitment 持久化为该 `realm_id` 的永久本地绑定；
6. 此后出现的任何不同 genesis MUST 拒绝，MUST NOT 因为它先到、更新、或来自"更权威"的 peer 而覆盖。

上面第 3 条大体已被现有机制隐含——state-changing Event 的领域 payload 要 `expected_commit_id`、每条 Event 的授权由治理 Station 在接纳事务内解析，StreamCommit 链最终 root 在 genesis StreamCommit——但仍 MUST 显式执行，否则实现会在 backfill 乱序时先落一半状态。

**这条使 `realm_id` 自证。**一个恶意 join candidate 服务自造的"Realm S"时，其 genesis 内容不同 → `event_id` 不同 → `retype(event_id) ≠ S` → 首次接触即被拒。因此 invite、`join_candidates[]` 与 Directory 响应 **MUST NOT** 被要求携带 genesis digest 或 authority-root 值：自证不需要外部背书，也不引入对邀请者或 Directory 的新信任。拒绝时的对外语义复用 [`../sync/federation.md` §5.0](../sync/federation.md) 规则 4 的统一最小披露失败族。

> **边界：identity 自证，naming 不自证。**攻击者仍可创建一个 `realm_id` 完全合法自证的 Realm，再去抢注一个像样的 alias。alias 抢注与目录投毒是独立问题，本节不解决，也 MUST NOT 被表述为已解决。

除非底层 256-bit digest 发生完整 hash collision，两条不同 digest preimage 的 create 必然有不同
`event_id`、因而是两个不同的 Realm。"同一 Realm id 的第二条 create"要么是携带 ID 与重算 digest
不符的伪造输入（必须在 lookup 前以 `event_id_digest_mismatch` 拒绝），要么是约 `2^128` 通用复杂度的
完整 collision evidence（必须整组 quarantine）。下文步骤 3 的 `realm_already_exists` 因此是防御性
剩余分支，不是常规路径，也不得退化为 first-create-wins。

#### 2.5.1 Bootstrap 步骤

`ak.realm.create` 是 Realm 生命周期的 genesis Event，建立 Realm identity/security core、generation-0 governance Station、终身稳定的 authority root 及下述已登记条件状态。显示内容、policy 与 membership 都由同一原子 bootstrap unit 中各自的 registered facet Event 建立。


以下两项是所有 purpose 共有的无条件 registered writes；另有五条 registered condition row。任何实现不得由 create 顺带写 profile 或 member 状态；Agent lifecycle、三个互斥 purpose 的 history-access 初始化仅限下述已登记条件写入。完整集合及条件以机读 registry 为准。

`ak.realm.create` 的 registered writes MUST 由该 Event 的 canonical reducer contract 原子承担。全部 writes 在 [`contract-registry.json`](../../artifacts/registry/contract-registry.json) 的 `ak.realm.create.state_writes[]` 中登记；wire 不重复携带：

1. **写入 `realm_genesis` singleton**：值为 closed `ak.schema.realm_genesis.v1` object；该 current state 是 create-locked identity/security core 的唯一权威。accepted create 本身由 genesis StreamCommit 记录，不再另投影一份 create 日志；同一 Realm 的不同 create 以 `realm_already_exists` 或 collision quarantine 拒绝，不由 projection 选择 winner。
2. **写入 `realm_authority_root` current state**（`state_selector=null`），值由注册 `value_projection` 从 signed envelope 与 create payload 确定性派生：

   ```text
   {
     "controller_actor_id": "<envelope.actor_id>",
     "controller_epoch": 0,
     "authority_generation": 0,
     "authority_event_id": "<envelope.event_id>"
   }
   ```

   该值是 [`current-state.schema.json`](../../artifacts/schemas/current-state.schema.json) 的封闭 `realm_authority_root_value`，由三个写入方的 `value_schema_ref` 以 JSON Pointer 指向；它**没有**自己的 `ak.schema.*` id，理由见 [`../sync/current-state.md` §1](../sync/current-state.md)。`(realm_id, state_selector)` 是该 Realm **终身稳定的 authority root identity**；`controller_actor_id` 是当前控制者，`controller_epoch` 只随 `ak.realm.owner.transfer` 递增，`authority_generation` 只随 `ak.realm.authority.reset` 递增；二者都由 registered reducer contract 从 `expected_commit_id` 锁定的冻结前态 `checked_add` 得出，author 无可选值。该 `authority_generation` 是**授权委派代次**，与 `StreamCommit` 的治理 Station 任期代次 `governance_generation` 是两个不同的计数器，MUST NOT 互相替代（见 [`authz/capabilities.md` §10](../authz/capabilities.md#10-issuer-authority)）。owner/admin coverage 由 v1 固定领域 reducer 解释，不进入该 current state。author 不得自行提供这些派生字段。

   `authority_event_id` MUST 是创建当前委派代次的 exact EventId：genesis 为本 create Event，authority reset 在同一接纳事务递增 generation 并设置为本 reset Event；owner transfer 与 Station handoff MUST 保留该引用。它与 current state 的 revision 正交。`expected_commit_id` MUST 匹配当前行的 revision.commit_id。普通客户端经已认证 own Station 的既有 exact root current 取得该引用，MUST 绑定请求账号／会话、Realm、selector 与 cut；该引用不授予隐藏 reset 原件读取权。无法从已验证耐久事实确定引用时 MUST 保持不可用，不得猜测或以 Station generation 替代。

3. **条件写入 `identity_resolution` singleton**：仅当 `payload.object.initial_resolution` 存在时，投影其完整已登记 resolution commitment。
4. **条件写入 `agent_status` current state**：仅当 `payload.object.purpose == "agent_control"` 时，以完整 Agent account ActorId 的 `canonical_json(envelope.actor_id)` 作为唯一 composite 分量派生 subject，把该 Agent 从 `uninitialized` 推进到 `active`。后续 pause / resume / deactivate 必须复用同一 subject；Agent 与 controller 的 principal 分量分别由 `envelope.actor_id` / `executed_by` 派生，lifecycle payload 不携 `agent_id` 或任何 controller identity 镜像，且这四个 kind 的 `executed_by` 与配对 `authorization_ref` 由 event-kind admission 规则强制存在。
5. **条件写入 `realm_settings.history_access` FSM current state**：仅当 `payload.object.purpose == "direct_conversation"` 时，原子执行 `null -> since_join`。
6. **条件写入同一 history-access FSM current state**：仅当 `payload.object.purpose == "principal_control"` 时，原子执行 `null -> since_join`。
7. **条件写入同一 history-access FSM current state**：仅当 `payload.object.purpose == "agent_control"` 时，原子执行 `null -> since_join`。

以上两条无条件写入加五条条件 row 构成 create 的完整 projection；第 5 至 7 条按唯一 `payload.object.purpose` 互斥命中。普通 Collaboration 的 history 初值仍来自显式 bootstrap facet；profile、member 与其它初始 state 由后续 slots 的 registered writes 产生，完整 unit 的所有 writes 在**同一个接纳事务**内一起落下；各条 Event 各自获得同一 Realm stream 上 position 连续的独立 StreamCommit（一条 StreamCommit 恰好接纳一条 Event，见 [`../identity/contact-and-direct-conversation.md` §6.1](../identity/contact-and-direct-conversation.md)），不存在一笔覆盖整个 unit 的 Commit。任一 required write 失败，整个 unit MUST 原子回滚；authority-root 缺失时返回 `realm_authority_root_missing`。

普通 Collaboration 的 create 作者与初始 root controller MUST 满足 [`capabilities.md` §3.2](../authz/capabilities.md#32-首发-grant-的-issuer-自身权限上界normative) 的同一可操作 Human Account Device root 资格；其 joined membership 可由本原子 bootstrap unit 的真实 staged slot 建立。不得仅因 Actor union 能解析就把 owned Agent、RealmActor 或 Service 写为不可操作根，也不得为它们绕过原 AND／Device 用途／root_control_only。专用 PCR、Agent control 与 Direct genesis 的原生 bootstrap 身份／治理资格保持独立，本段不改变那些原合同。

普通 Collaboration bootstrap 的唯一 self 提交载体是 `ak.self.events.command.submit.v1`
的 `ordinary_realm_bootstrap` closed 分支（`POST /_arkret/self/events`，见
[`../sync/service-http-binding.md` §2.6](../sync/service-http-binding.md)）。请求携
`unit_kind` 与按
`contract-registry.json.realm_bootstrap_registry.ordinary_collaboration` 排列的
完整 `EventAdmissionSubmission[]`；每项保留原 caller-signed Event bytes，所需
`approval_signatures` 仍只在该项唯一的 transport sidecar，不进入 Event preimage。
这不是 caller 可任意选择成员的通用原子 batch，也不授权跨 Realm 或
Sidecar stream 的共同 position／事务。

**state_writes[] 的覆盖度（normative）**：`state_writes[]` 是「某个 Event kind 写哪些 current state、顺序如何、条件是什么」的唯一机读合同，由 `tools/artifact_lint:result_write_contracts` 校验。**当前它只在部分 Event kind 上登记**（见 `contract-registry.json` 的 `event_kind_registry.registry_rules`，其中记录了确切的已覆盖 / 未覆盖计数）；其余 reducer-input kind 的 registered writes 目前只存在于正文。规范正文 **MUST NOT** 对尚未登记的 kind 引用其 `state_writes[]`——引用一个不存在的登记项，正是这个数组被引入来消除的缺陷。扩大覆盖面时同时收缩该注记，**MUST NOT** 把规则改写成看起来已经完整。

反方向的义务同样是规范性的，且强度相同：**已登记的 kind，它的 `state_writes[]` MUST 穷举该 kind 被接纳时在共享面上写的每一个 current state**。部分登记算违规——一个原子写四个家族的 kind 只登记其中一个，就是在「唯一机读合同」这份工件里把自己描述错了，而读者正是被告知要以它为准。因此这类 kind 的登记是**整体的**：四个家族要么在同一批一起落，要么一个都不落，`ak.agent.provision` 就是这条规则的判例（见 [`../identity/agent-key-lifecycle.md` §1.3](../identity/agent-key-lifecycle.md#13-agent-pcr-genesis-的构造顺序normative)）。

这条义务**按其本性无法门禁化**，必须由裁决与评审承担：lint 手上没有第二份「该 kind 到底写哪些家族」的清单可以与 `state_writes[]` 比对——`state_writes[]` 自己就是那份清单。`tools/artifact_lint:result_write_contracts` 只能校验已声明的行**自身**自洽（成员被 `value_schema_ref` 声明、whole-value set 写齐 required 成员），它对「少了一行」结构性无感。所以「pipeline 全绿」MUST NOT 被当作某个 kind 覆盖完整的证据。

**root authority 的语义边界（normative）**：authority-root current state 的 current controller 在给定 StreamCommit basis 下凭该 current state 的 inclusion proof 获得 effective `ak.realm.owner` 与封闭的 root-control authority。它是显式、committed、profile-bound 的协议状态，**不是** `realm_state.owner`、membership 或 `created_by` 身份旁路：

- 授权判定 MUST 使用该 current state 在同一 StreamCommit basis 下的 registered inclusion proof，并逐项校验 `controller_actor_id`、`controller_epoch` 与 `authority_generation`，再由该 Realm 的 fixed reducer semantics compiled rules 判定 owner coverage。任何以 `created_by`、membership、projection mirror 或运行时 registry digest 回退的实现都重新引入了隐式提权洞。
- 服务实现若维护 `realm_state.owner` 一类投影镜像，它只能是该 current state 的可丢弃 projection mirror，MUST NOT 参与授权判定。
- 该 authority 的 resource 固定为本 Realm 的 `realm_wide`，MUST NOT 为其它 Realm 提供普通 issuer upper bound。跨 Realm 不自动派生 authority；另一 Realm 必须由其 current controller／获授权 issuer 独立签发本地 grant（[`realm-links.md` §6](./realm-links.md)）。
- 普通 `ak.realm.owner` grant 只表示**可撤销的 co-owner**：持有人具有 owner 的 operational / grant authority，但不控制 authority-root current state，因而不能 author root-control Event。`ak.realm.owner` 逐字存在于 owner 的 `grant_authority_actions`，所以 root controller 与 co-owner **都可以**把 `ak.realm.owner` 继续授予他人——这是期望行为，不是漏洞；它不改变"root-control 平面唯一且不可经普通 grant 获得"。
- current-v1 没有 authority-policy override / role-assignment singleton。owner/admin 的可配置差异由显式 capability grant、revoke、constraint 与既有 policy control typed results 表达；未知 current state、部署配置、`ServiceDescribe` 或 UI role 不得进入 owner 判定。`ak.realm.owner.target_event_kinds` 与 `grant_authority_actions` 只来自 fixed reducer semantics compiled bundle，并保持 direct-author 与 grant-issuer 两个集合分离。

**genesis batch 内的 staged root proof（normative）**：同一 ordered submit batch 中位于 create 之后的 Event MAY 使用 staged authority-root proof，其绑定的 create Event MUST 是同批 slot 0，且 `controller_actor_id` MUST 等于 signed envelope `actor_id`。该 proof 只在此原子 unit 内有效；batch 外一律要求 accepted StreamCommit 下的 root-current state inclusion proof。

Realm bootstrap event set 以 create 开始。创建时没有 accepted StreamCommit，因此下列**互斥封闭分支**内的 Event MAY 免 `expected_commit_id`（与 [`event-auth-state-resolution.md` §5](../authz/event-auth-state-resolution.md#8-安全状态与-authority commit) 使用同一句，两处 MUST 保持逐条一致）：

- 普通 Collaboration 分支：`ak.realm.create`；同批同 actor 的 initial facets，顺序唯一由 `contract-registry.json.realm_bootstrap_registry.ordinary_collaboration` 登记：required `profile → policy_bundle → join_rule → history_access → discovery`，可选 `alias`，条件 `plaintext_visible_services`，required creator `member.state{join}`，可选成对 `ak.strand.create → ak.realm.settings.update`，最后可选 `ak.mls.genesis`。不得在实现中维护第二套顺序常量；
- Sidecar 分支恰好本人原签 `ak.realm.create` 与主讨论 `ak.strand.create`，仅按 [Sidecar §3](./sidecar.md) 使用专用 ensure 接纳。统一使用 RealmId，无普通成员、邀请、权限转让或公开权威取材。
- 1:1 Direct Conversation 分支：恰好 `ak.realm.create → founder ak.member.state{join} → peer ak.member.state{join} → main ak.strand.create → ak.mls.genesis` 五条，不得携普通 Collaboration facet。固定 profile、policy、join、history 与 discovery baseline 由 [`../identity/contact-and-direct-conversation.md` §6.2](../identity/contact-and-direct-conversation.md) 的 registered reducer contract 机械投影；第 2 槽显式写 founder membership，按创世单元免 basis，省略 expected_commit_id。`ak.strand.create` 平时由治理 Station 解析出既有授权实例后才被接纳；但该 exact unit 的五条 Event 在同一个接纳事务内各自获得连续的 StreamCommit，Strand 无法引用尚未签发的 StreamCommit，因此在且仅在该 unit 内免 basis。

不在该列表内的 state-changing Event 一律要求 `expected_commit_id`。Human PCR 只允许上文 root create + founding authorize 两项 shape；不得把普通 Realm follow-up 白名单混入 PCR genesis。批次结束后所有非锚点 state-changing Event 按 [`event-auth-state-resolution.md` §5](../authz/event-auth-state-resolution.md#8-安全状态与-authority commit) 携带 basis。

普通协作群由初始治理站的同一有效人类设备签署 4 至 7 项，省略 executed_by。顺序固定为 `ak.realm.create`、`ak.realm.profile`、`ak.realm.settings.update`、可选 `ak.realm.alias`、创建者 `ak.member.state{join}`、可选 `ak.strand.create`、可选 `ak.mls.genesis`。三个可选项独立，只有八种组合。
从零起算的槽 1（`ak.realm.profile`）与槽 2（`ak.realm.settings.update`）均必须显式签入 `expected_commit_id: null`。若有初始讨论串，`settings.default_strand_id` 必须精确等于该单元内 discussion 主轨 Strand 创建事件派生的 StrandId，否则必须为 null。先验证全部签名和交叉引用，在隔离的暂存状态按序执行，禁止在完整单元通过前发布任何状态。
除首项外均引用首项派生的 Realm。初始讨论串省略 metadata 与 encrypted_metadata，须在创建者加入之后创建。
末尾可选 Genesis 的 effective_scope 等于外层 Realm，creator_leaf_authority 必须精确匹配同一设备及其有效 authorize_event_id。
按独立激活相同规则核零基线、摘要、单叶、RFC 9420 GroupInfo 原签、external_pub、树及容量预留。
两份公开 Blob、MLS current 与所有槽位同事务发布，任一失败全部回滚。

Authz 含义：

- 同批 facet 在 creator member slot 生效前依赖 staged authority-root proof，而不是 create 隐式 membership。批次外的授权不得回退到 envelope actor、create author 或服务本地 owner mirror。
- `policy_components.policy_revision` 初值为 1，仅在组件发生变化时加一，未改变的组件保持其原有修订。
- **加密激活不可逆（normative）**：scope 在其唯一 `ak.mls.genesis` 被接受之前是明文 scope；该 Genesis 的 accepted StreamCommit 把 scope 不可逆地激活为 standard RFC 9420。协议不提供任何把已激活 scope 退回明文的 Event、policy 字段或 reducer 路径；激活后到达的明文内容写入 MUST `failed_precondition`，reason=`mls_activation_required`。
- 同一 submit 批次内 reducer MUST 按 wire 顺序处理。普通 Realm：create 第一，其后是白名单内的 follow-up，创建者显式 join 后才可按序追加默认讨论串及 MLS 创世；slot 数量、kind 或顺序不符按 closed request schema 以 `schema_violation` 整组零写入拒绝。human PCR：root-anchored create 第一、founding-device-signed authorize 第二、同一创始设备签署的初始 ak.policy.set 第三；其顺序或形态不符以 `pcr_genesis_unit_invalid` 原子拒绝。
- byte-identical unit retry 返回原 accepted identity/receipt，不产生第二个 Realm 或副作用；不同 canonical bytes 声称同一 Realm id 时 MUST `realm_already_exists` 或 collision quarantine。

Server 端实现合规要点：

- server 必须先在隔离 staged state 上按 wire order 验证完整 unit，再以一个 storage transaction 提交 canonical Events、全部 registered typed results、receipt/ack 与 federation outbox；任何失败后上述可观察状态均为零。
- `ordinary_realm_bootstrap` 的成功 outcome 按输入顺序返回同一 Realm stream 上连续的完整 source StreamCommits；`committed` 与 exact `duplicate` 重试均返回原 Commit bytes，不重签或重置 `committed_at`。同一 `Idempotency-Key` 携不同 canonical 请求 MUST `duplicate_conflict` 且零写入。不存在批次级超级 Commit 或另一个可被引用的 receipt；失败只返回整组拒绝，不得返回部分 committed 结果。source outbox 在事务提交后才可见；peer 即使逐条收到已确认 Event，也必须在完整 bootstrap closure 与 genesis state commitment 验证前保持 unresolved。
- effective Realm query 必须组合 genesis/profile/discovery/join/history/policy/alias/lifecycle typed results；不得把 create payload 原样复制为完整 Realm，也不得读取 `realm_metadata` current state。
- 不允许通过 spec 之外的 REST 端点（如 `POST /spaces` 之类的私造 lifecycle 命令面）来兜底 bootstrap。此类端点违反 [`sync/service-http-binding.md` §2.1](../sync/service-http-binding.md#21-rest-api-命名空间组织) 的"实现不得用未声明路径绕过 canonical operation"规则，且会让事件流上的 read-only consumer 看不到完整的 source-of-truth 事件。

**Backfill / federation peer 一致性（normative）**：peer 可先取得 create bytes，但在完整 bootstrap closure 与 genesis state commitment 验证前必须保持 unresolved，不得接受后续 Realm Event、StreamCommit 或发布 effective projection。creator membership 来自 unit 中独立 `ak.member.state{join}` slot；缺失不得本地补造。

### 2.6 Realm 终态

仅当前 authority-root 控制者可按不可转授的 `ak.realm.tombstone` 权限在适用 Realm 签署一次墓碑，在同一 Realm 接纳锁内校验必填的 `expected_lifecycle_commit_id`（精确匹配当前 `realm_lifecycle` 行的 `revision.commit_id`，或仅当 `realm_lifecycle` 从未写入时为 `null`）且确认尚无既有 `realm_tombstone` 行后，将 `{reason, successor_realm_id, replacement_event_id?}` 写入 `realm_tombstone`（不持久化前置条件字段 `expected_lifecycle_commit_id`，失配返回 `failed_precondition` 并零写入）。必须明确指向不同的 successor。原域历史按原权限读取，后继域不继承旧域身份、写权、流位置或 MLS 组。

**v1 准入限制（normative）**：`ak.realm.destroy` 仅保留名称。self 与 peer 入口均在准入前拒绝，零事件、提交、投影和交付效果。无后继时没有不可逆解散入口。可逆锁场、隐藏和独立物理擦除分别按下文处理。

#### 2.6.0 Realm archive/restore 与 freeze/unfreeze

`ak.realm.lifecycle.set` 只接受必填的 `expected_commit_id`、布尔 `archived` 与 `frozen`，另允许可选 `reason` 用于审计。唯一 `realm_lifecycle` 行保存两项布尔值。首次写入以 null 声明从未写入，未写入时两值均为 false。治理站在同一锁内对照行修订，并对归档及恢复核验归档权限，对冻结及解冻核验冻结权限。若两者同时改变，须同时通过。任何失败均不得推进修订或解除另一限制。恢复不能绕过终态、撤回或其它门禁。

可逆期间仅为纯排除放行必要材料，不恢复依赖来源的私人新业务或媒体续租。被 archived 或 frozen 关闭的非豁免普通写入返回 `realm_frozen`（HTTP 403）。封闭豁免集合为：(a) `ak.realm.lifecycle.set`；(b) tombstone 终态升级；(c) `ak.audit.*` 与 `ak.audit.erasure_receipt`；(d) `ak.member.state{membership="leave"}`、capability/delegation/device/key revoke 及其必需审计；(e) [纯排除](../crypto-media/encryption-and-audit.md#221-mls-group-admin-推导)与必要验证材料，仅按该节原生资格，不得夹带业务或增加成员。所有豁免仍验证各自授权、CAS basis、签名与 schema。设置更新、新增成员和授权扩张不豁免；子对象直接复用此集合。终态按 §2.6.1 的更严格规则处理，不能凭恢复豁免绕过。

任何时钟推进均不解除冻结。只有经授权的显式生命周期提交才能更改这些标志。

#### 2.6.0.1 产品态"解散 Realm"映射（normative）

v1 产品层 MUST NOT 提供不可逆的“无 successor 永久解散”提交入口；不得将它伪装成 `ak.realm.tombstone` 或可逆 freeze。以下区分定义已登记 lifecycle 的语义：

- `ak.realm.tombstone` 只用于**有 successor Realm 的迁移 / 接续**。它 MUST 携带 `successor_realm_id`，表示旧 Realm 不再活跃但由 successor 接续历史可达性。没有 successor 时，客户端 / server MUST NOT 用 tombstone 表达"解散"。
- `frozen: true` 表示可逆只读冻结。
- `archived: true` 用于软隐藏或从默认列表移出。

实现的 UI 可以把可逆 `freeze` 命名为“冻结 Realm”，但 MUST 明示可恢复；不得将它宣传为永久解散。ownership transfer 是成员 / capability 治理动作，不改变 Realm lifecycle；没有 successor 时 v1 只能选择可逆 freeze/archive 或保留原状，不能滥用 `tombstone`。

#### 2.6.1 `ak.realm.tombstone` 终态规则（normative）

在位置 T 接纳墓碑的同一事务起：

1. **拒绝后续普通写入**：仅允许独立通过各自授权门的 `ak.audit.erasure_receipt` 和 `ak.audit.accessed`，不得按前缀豁免；v1 其余后续写入经 `ak.self.events.command.submit.v1` 返回 active `failed_precondition`，不得输出仍为 reserved 的 `realm_terminal_state` code 或 reason。projection 可显示同名终态标签。
2. **Snapshot / Backfill / GC**：
   - 治理方按真实可见切面签发派生快照，不创建 Event 或占用位置。业务快照止于 T，经 `ak.self.realm_state_snapshot.head.read.resolve.v1` 与 `ak.self.realm_state_snapshot.resource.get.v1` 定位和取回。后续审计从 T+1 继续推进真实流头。读最新状态须返回覆盖 T 的快照及连续审计尾部 (T, head]，按原披露门区分授权原件与受限链节点。缺口不得标为最新，也不得把 T 冒充后续流头。
   - Backfill MAY 继续提供历史 event 给已授权 reader，受 history visibility policy 控制；新读权 MUST NOT 再被授予。
   - GC：墓碑不触发物理删除，原始日志按留存及 legal hold 规则保存。
3. **终态投影**：仅已核验本域不可逆墓碑才能显示 `terminal_kind=tombstone` 或作为本域 terminated 证据。来源终止永久关闭依赖它的私人协作，H 保留本人仍获权的历史及必要验证依据，独立核销私人流恢复义务。后继项目另行建流、签认与建组，不复制旧准入、密钥或草稿。
4. **Erasure Receipt 与 Legal Hold**：墓碑不自动触发 erasure。若部署进入 erasure 阶段，仅对实际边界执行结果发布 `ak.audit.erasure_receipt`（schema `ak.schema.erasure_receipt.v1`），可能 `outcome=blocked_by_legal_hold`。Legal hold 优先于 物理删除的 GC 路径。
5. **Federation Fanout**：终态 Event MUST 按 federation §4.1.1 的 accepted view 目标集、持久 intent 与发送前重验规则，推送到仍具该 Event 完整 canonical bytes 复制资格的 peer Station。历史持有、旧 route 或 endpoint 可达不构成终态专属复制权；最后一名 effective joined 托管成员退出后的站不再接收后继终态 Commit。仍具资格的 peer 必须按既有连续链／授权 snapshot 修复缺口，验证 exact Event、StreamCommit 与治理绑定后，在安装终态的同一耐久事务内持久化 live fence，标记 `realm_terminal_state` 和相同 `terminal_kind`；不得为终态跳过 predecessor 或导入未获授权历史。离站副本按 federation §4.1.1 在终止 membership Commit（含）关闭 live 资格，保留的是最后已验证的历史状态，MUST NOT 宣称获知后续 Realm lifecycle，也不得伪造 `realm_terminal_state`。历史读取继续按已有授权关闭规则处理，任何历史导入都不得触发新 live 效果。跨站 hard erasure 的独立通知义务仍按 §2.6.2 执行。
6. **Child Space / Strand cascade**：终态 accepted 后，home Realm 内所有 non-terminal Space、Strand placement 与 structural `contains` projection MUST NOT 作为 live navigation surface 暴露。接纳事务内同步关闭导航和普通写入，后台仅可整理只读派生视图，禁止补造子对象事件；不得继续允许 `ak.strand.move`、`ak.space.parent`、`ak.space.update` 等普通写入复活它们。跨 Realm parent 禁止；普通外部引用不得进入 canonical placement 或 Space 删除依赖集合。

#### 2.6.2 跨 Station Erasure Receipt Fanout（normative）

**回执仅存证。** `ak.audit.erasure_receipt` 只证明签发者在所声明存储边界的执行终态。接收站对 `ak.peer.erasure_receipt.command.submit.v1` 按[账号生命周期 §8](../identity/account-lifecycle.md)验传输、任期状态、签发资格、原签、触发引用与内联证据。事件分支中已封写待交接或已移交治理权的旧治理站对非现任源站发来的单跳反馈分别返回 `503 revision_unavailable` 或 `409 erasure_feedback_origin_superseded`（仅封写前已持久入账的原件允许幂等重放），严禁在卸任后新收存单跳反馈使发送方误判已送达现任治理站。现任源站或接收现任源站主扇出的副本站在仅缺本地删除决定且其它验证通过时，按 `(receipt.issuer_id, receipt.receipt_id)` 封存原件并返回 200 accepted。接纳不发起删除、改变可见性或生成反馈。

**独立执行。** 站点 S 只能按以下独立核实的权威事实及本地硬擦除保留规则建立删除任务。

- 账号分支必须验证目标 AccountAuthority 的原签、单调序号链和精确匹配的已接纳 `erasure_pending` 记录。
- 事件分支必须验证治理链、StreamCommit、作者 producer_proof 和准入授权，确认已接纳的 `ak.message.redact` 或 `ak.redaction` 确实覆盖目标。
- 缺少有效决定时仅可按 `(trigger, subject)` 维护有界待核对关联，在仍有权时通过 `ak.peer.account_status.read.resolve.v1` 或 `ak.peer.committed_event.read.scan.v1` 异步只读核实。已退出且无复制资格的历史持有站须取得可离线验证的完整原签事件和提交链。不得因回执删除、裁剪、覆盖字节或投影，改变普通读取或预签名，构造任务或签发反馈。
- 本地执行键为 `(S.service_id, trigger, subject, scope.storage_boundary)`。同一法律保留切面至多执行一次并封存一张本地回执。有效 hold 阻断受保护字节删除与普通公开读取、预签名，终态为 `blocked_by_legal_hold`，必须给出 legal_hold_ref。依法解除后才能继续一次删除，使用新编号签发 completed 或 partially_completed，保留旧原件。见[跨作用域保留规则](../governance/scope-settings.md)。

**源发与反馈。** 唯一协调站 O 是账号状态记录签发站，或事件所属 Realm 经权威链验证的当前治理站。只有 O 向下述 `AffectedPeers` 扇出主回执。非源站仅在独立任务达到终态或核实零义务、封存本地回执且核实 O 后，按 `(local_receipt_id, destination=O)` 至多入队一次，使用相同提交操作向 O 单跳反馈。收到反馈的 O 只存证并更新该站追踪，非源站收到第三方回执只存证。禁止据此删除、重签、转发或回复另一张回执。

**受签清单与解除保留。** S 独立验通上述权威触发后，必须在同一数据库事务中先写入 `(S.service_id, trigger, subject)` 持久围栏，禁止迟到的触发前历史副本、Blob、to-device 消息或派生索引再物化。随后在围栏保护下核查 Schema 登记的全部九类存储边界，冻结实际持有目标数据或受 legal hold 保护的完整集合 `applicable_storage_boundaries`。同组原签清单逐字一致，按 UTF-8 字节严格升序且无重复。两种结果严格互斥。

- 有任一适用边界时，逐边界建立持久任务。每张执行回执必须包含 `scope` 和 `erased_classes`，`scope.storage_boundary` 必须在清单中。受保留保护的边界必须如实申报阻断。只有此分支可发布 `ak.audit.erasure_receipt`。
- 全部九类均无数据且无保留时，仅受影响的非源站且非本次账号原归属站可在同一事务中冻结 `[]` 并签发、封存唯一 `outcome="no_applicable_boundaries"` 原件。`completed_at` 取该事务时刻。必须省略 `scope`、`erased_classes`、`supersedes_receipt_id`、`legal_hold_ref` 与 `verification_linkage`，不得披露历史 Realm、存储拓扑、清理时间表或摘要。无需物理任务，不得删除或写 Realm 事件。证明只存于签发方和 O 的存证账本。恢复或重复触发重用同一编号及原签字节，核实 O 后只入队一次。外站回执或本地查无数据均不能代替独立核权。

每个边界只允许以下两种历史，所有出现的字段均入原签。

- 首次直接完成、部分完成或被保留阻断，均不带 `supersedes_receipt_id`。阻断必须带 legal_hold_ref。完成或部分完成即永久关闭该任务。
- 仅已签发阻断回执 H1 且依法解除保留时，允许一次补删并以新编号签发完成或部分完成回执 H2。H2 必须用 `supersedes_receipt_id` 指向同签发者、同触发、同主体、同边界的 H1，且 `H2.completed_at >= H1.completed_at`。禁止自环、竞争后继、时间倒挂、第三张回执及重开任务。

接收方先按账号生命周期 §8 验签、核资格、查重，再在同一接纳事务内核对清单、不可提前清空下界及上述关系。存在冲突时冻结 HTTP 200 rejected 与 erasure_receipt_proof_invalid，不修改任何已接纳原件或当前结果。仅收到一张合法回执即取其结果。先到的 H2 立即胜出并登记已取代的前驱号，不等待 H1。H1 迟到时仍核对配对关系，合法则返回 accepted 并保管两份原件。即使两者时间相同也始终取 H2，不按到达顺序或编号排序。禁止重开删除、重签或回声。

**传播时限与收齐条件。** 仅 O 追踪。事件分支 `t_start` 为 O 将权威触发、本地各边界任务及主回执与面向全部受影响对端的持久出站意图原子落盘的事务时刻。超时窗口 `erasure_propagation_window_ms` 默认七天。传输结果未知时以原 Idempotency-Key 和原正文重试。只有经认证且 receipt_id 匹配的 accepted 或 duplicate 才关闭传输重试，不关闭反馈计时。

账号分支 `t_start` 是原归属站 TCB 签发 `erasure_pending`、内部封口受签 `manifest` 与外部 `peers` 并提交本站任务及跨站发布意图的时刻。部署内 `Account Authority ↔ Station` 经私有通道完成封口后才对外扇出，见[账号生命周期 §§3.1、8](../identity/account-lifecycle.md)。

事件分支 O 在 `t_start` 同一事务中分别冻结 `AffectedPeers`（不含 O）和各站 `B_origin(R)`。不得广播给无关节点。对关联候选站 P，只有持久权威记录正面证明 P 从未持有且从未获准接收本次目标字节、状态或账号绑定，才可排除。

- 账号触发以完整 AccountId 为准。仅托管另一站同名 principal 且从无目标设备、会话、KeyPackage、to-device、推送路由或成员关系的站可排除。
- 事件触发可排除仅有未获接纳的 knock 或未接受的 invite 的站。若首次入群时 `history_access="since_join"` 且 `readable_floor.oldest_position` 严格大于目标 `stream_position`，还须复制与 Blob 账本证明从未交付或披露目标。
- 曾进入该账号受影响服务索引或目标复制、披露集合的站必须保留。下界为空、退群、封禁、推测 TTL 到期、HTTP 200 accepted 或 AccountStatusReceipt 均不能解除反馈义务。
- 边界属于 `B_origin(R)` 当且仅当认证持久事实证明 R 在封口切面（事件为 `t_start`，账号为 H 接纳时）必然仍持有触发执行前依法不可提前清空的受管数据。例如已确认持久接收且保留下界仍有效的活跃托管或固定租期。账号原归属站 H 固定承载 PCR 创世和本地账号状态副本，`B_origin(H)` 恒非空。仅有历史交付且允许 GC 的站、仅有成员、联系或路由关联的站仍在集合中，下界为空。

1. O 自身应收集合为非空本地清单。所有 R 初始均为 `manifest_pending`，空下界也必须等待独立反馈。
2. 仅接纳 R 本人签发、匹配触发与主体且清单覆盖该下界的回执。首张合法回执锁定 R 的完整应收集合 B_expected(R)，转为 manifest_verified。合法空证明是该站唯一胜出证明，`B_expected(R) = ∅`，不创建边界槽，迟到同样清除该站 timed_out。按 ID 经授权取回的原件须通过同样核验。
3. 对 O 和全部 R，逐站逐应收边界取胜出回执。任一清单未就绪或边界缺证时，截止前 propagation_state 为 waiting；达到截止仍缺项则缺项标 timed_out，整体为 incomplete。迟到合法反馈清除对应超时。全部清单已确认且每个应收边界都有当前终态时才为 converged，单站部分送达不足以收齐。
4. 反馈收齐允许 blocked_by_legal_hold 或 partially_completed。只有已收齐、O 自身清单非空且所有实际边界的胜出结果均为 completed 才可报告全部删除完成。零义务证明仅确认清单。分项披露留置及其引用、部分完成与缺证，禁止改写审计原件。

**持久交付。** [服务绑定 §2.2.5](../sync/service-http-binding.md)的四条擦除关系覆盖账号申请、状态接纳、本机事件准入及对端转发／复制。签发者必须在同一事务中封存不可变原签字节、执行终态或空证明围栏终态和对应持久外发意图。唯一键为 `(local_receipt_id, destination)`，每个目标冻结独立 Idempotency-Key。

- O 的 `primary_fanout` 在事件起点或账号封口时为每个外部受影响站写入 `pending_delivery`。
- 已核源站的非源站以 `single_hop_feedback` 写入发往 O 的 `pending_delivery`。账号源站固定取原签 `record.account_authority_id`（对应原归属站入口）。仅接到外站回执不得触发任何回执投递。
- **事件分支源站核实与跨治理交接改投（normative）**：封存时尚未核实源站的副本站在同事务保存 `pending_origin_feedback(local_receipt_id, trigger, subject)`（`awaiting_origin_verification`）；对于已锁定旧治理站 `G0` 为 `pending_delivery` 的事件 `single_hop_feedback` 行，在进程冷启动恢复、传输超时或 `503` 退避重发前、以及收到 `409 failed_precondition`（`reason_code="erasure_feedback_origin_superseded"`）时，同样 MUST 经 `ak.open.realm_authority_bundle.read.resolve.v1` 从创世连续验通双签交接链复核当前唯一治理站 `G_curr`。若 `G_curr` 即本站（副本站自身已合法接任治理权），原子取消待外发行并将本地已封存原件直接记入本域传播账本完成结清，零网络外发；若 `G_curr` 已变更为另一站（含连续换任 `G0 -> G1 -> G2`），在同一本地事务将旧目标待投行置为 `cancelled_authority_lost`，并保持内层原签回执字节与 `receipt_id` 完全不变，按 `(local_receipt_id, destination=G_curr)` 唯一派生新 `Idempotency-Key` 原子入队一次 `pending_delivery`（重复核源不得重复入队）。旧治理站 `G0` 封写前若存在 `blocked_by_legal_hold` 边界 `H1` 并在交接后依法解除保留，`G0` 作为历史持有站将带 `supersedes_receipt_id=H1` 的新回执 `H2` 单跳投递给当时核实的现任治理站。

首次发包前崩溃也须主动扫描恢复，不得依赖远端猜编号。同一 `(local_receipt_id, destination)` 的重试保留内层原签字节、编号和幂等键。

| 结果 | 持久迁移 |
| --- | --- |
| 超时、断连、5xx（含交接未决 `503 revision_unavailable`）或 429 | 保持 pending_delivery，按有界指数退避并遵守 Retry-After；事件反馈在重发前按需复核现任治理站。响应丢失后精确重放，槽过期后按签发者和编号查重（若旧站封写前已收并随交接迁入新站，新站按 `(issuer_id, receipt_id)` 返回 200 duplicate）。 |
| 409 failed_precondition 与 `erasure_feedback_origin_superseded` | resync_state_and_rebase，不进入隔离态、不重做物理任务或改签原件；立即重验 `RealmAuthorityBundle` 交接链并将待投目标原子迁移至现任治理站（本站接任则本地结清）。 |
| 401 auth_expired 与 signature_window_invalid | refresh_auth_and_retry，仅更新外层 RFC 9421 签名及 created、expires、nonce，继续覆盖原键和 Content-Digest，至多自动重发一次。 |
| 200 accepted 或 duplicate | 认证且编号匹配才置 delivered。错号告警退避。主回执送达绝不消除对端反馈等待。 |
| 200 rejected 与资格或证明拒绝原因 | quarantined_rejected，停止自动重试并告警。 |
| 409 duplicate_conflict、422 schema_violation 或 403 capability_denied | quarantined_conflict，停止自动重试，保存原件及拒绝摘要并告警。 |

隔离不得重跑物理任务、覆写原件或代签。合法解除保留的唯一后继使用独立新键。持久未达或拒绝缺证时账号保持 erasure_pending，事件在窗口内 waiting，截止缺项 timed_out，整体 incomplete。不得撤销已受理申请或已提交事件。

**回执载荷摘要域**。`ErasureReceipt` 除顶层 `proofs` 外的未签名回执载荷规范摘要域固定为 `SHA-256(UTF8("ak.erasure_receipt.payload.v1\n") || RFC8785_JCS(receipt_without_proofs))`。

**保留验证链接**。`scope.target_refs[]` 闭合为类型化目标引用集合（`did_core_id`、`realm_id`、`space_id`、`strand_id`、`message_id`、`relation_id`、`event_id`、`blob_ref`、`device_id`、`policy_id`、`receipt_id` 或 `prefixed_digest`，严禁裸 `did:` 字面量）。适用时在签名覆盖的非空 `verification_linkage`（`minProperties: 1`）中内联 `retained_digests`（`prefixed_digest[]`）、`commit_inclusion`（闭合四坐标 `CommittedEventRef`：`{event_id, commit_id, stream_ref, stream_position}`）与 `redaction_authorization_ref`（闭合限定于授权 `event_id`、留存 `policy_id` 或 `account_status_record_id`，禁止普通内容对象、设备、Blob 或裸摘要冒充授权引用），连接仍存在的 proof、StreamCommit 和授权证据。不得保留已擦除明文、裸明文摘要或可用于低熵明文猜测的摘要。原 canonical Event bytes 已擦除后，链接不能独立重算或证明其 hash preimage。projection / UI MUST 显示 `[erased]` 占位。

### 2.7 Realm Membership FSM（normative）

`ak.member.state` 以完整 `payload.member_actor_id: ActorId` 写入 `member_state`，状态模型为 `commit-ordered projection`，领域 membership 转移在唯一确认顺序处检查；账号分支的相等性包含 AccountId 两个分量。Realm 使用 [`common-fields.md` §4.5](./common-fields.md#45-membership-fsmnormative) 的共享 materialized membership FSM。永久作废加入的清理按[当前状态 §2.3](../sync/current-state.md)执行，属于 §2.6 的必要 leave。只投影 membership，成员版本取实际清理提交，原加入引用与实际写者保留在原签 Event。普通 Collaboration bootstrap 的创建者 membership 仅由 §2.5 原子 unit 中独立 `ak.member.state{membership="join"}` 建立；该 slot 是对应 member current state 的 genesis write，MUST 携带 `expected_commit_id null` 并进入 genesis StreamCommit。`ak.realm.create` 自身 MUST NOT 隐式写入 membership，receiver 也不得在仅收到 create 时预置本地成员。完整 unit 接受后，服务端 MAY 从该显式 slot 建立可重建 read index。same-state transition 非法；endpoint 刷新不写 membership，更换 Station 则是 old Actor leave + new Actor 的定向 invite lifecycle create/accept，其中 accept 按当前规则原子执行新 Actor 的成员转移（knock_restricted 为 `knock -> join`，其它允许接受的规则为 `leave -> join`）。

Invite 过期只推进 `invite_lifecycle`，不写共享 member current state。base v1 bare `knock` 的过期只影响 operation eligibility，不会由本地计时器自动改写共享 member current state；其清理必须由上表列出的 authorized writer 提交显式 `leave`。receiver MUST NOT 根据本地墙钟合成 reducer-derived member event。

共享表未列出的 transition MUST `failed_precondition`，reason_code=`invalid_membership_transition` 或更具体的 join-policy reason。`ban -> join`、`join -> join`、`leave -> leave` 等均非法；需要重试时 producer 必须基于当前 state 重新提交合法 transition。

`parent_membership` 只是在目标 join 接纳时读取同一 current governing Station 所持有的 source Realm authoritative
`member_state`，不是持续继承关系。接受后的目标 `member_state` 是独立的 Realm-local current state；后续 source
leave／ban、link tombstone 或 Realm handoff不会级联改写或撤销它。接纳时的 active link、co-governance、事务锁与并发规则
由 [`../governance/join-policy.md` §4](../governance/join-policy.md) 定义。

上表 `leave -> join` 另有一个封闭的 Agent controller carve-out：当 writer 是 target agent 的已验证 controller、writer 自身在目标 Realm 为 active `join`、target agent lifecycle 为 `active`，且 accountability / Realm agent policy / Join Policy / MLS admission 全部通过时，controller MAY 直接写入 target agent 的 `join`。该写入不产生 invite，也不需要 agent runtime 接受；payload 的 `agent_controller_binding` MUST 钉住 controller exact authority pair 与建立当前 `join` 的 Event ID。该 carve-out 不授予 writer 通用 `ak.realm.admin`，不得用于其他 principal。

controller terminal transition 不再隐式改写 Agent canonical member current state。effective Agent membership 从 accepted member/controller/provision facts确定性派生；controller 不再处于 binding 所指 generation 的 active `join` 时，Agent 在同一 control view 立即无效。canonical cleanup 只接受 [`actor.md` §3.3](./actor.md) 定义的签名 cascade unit：self leave 为 controller transition + exact Agent leave set 的原子 batch；第三方紧急 ban/remove 为 terminal Event + durable exact-set cleanup intent，后续 complete-set batch 一次性写入 Agent leave。已为 `ban` 的 Agent 保持 `ban`，不得被 cleanup 降级；controller rejoin 的新 Event ID 不复活旧 Agent binding。

### 2.8 Realm 角色分类（normative）

**Account 与 Realm 的生存边界（normative）**：所有 Realm 均遵守
[`common-fields.md` §4.2 的账号隔离铁律](./common-fields.md#42-主体引用字段)。PCR 绑定完整 AccountId，
原 Station 永久停止服务时不能由另一 Station 上同 principal 的 Account 接续。Collaboration Realm
的创建者或管理员账号失效，不会把其权力赋予同 principal 的另一账号；Realm 是否能继续推进
由其已接受治理状态及已定义恢复授权决定。StreamCommit signer、恢复签名者与管理员的 account 身份比较 MUST
包含 `station_id`，历史签名验证成功不构成账号替换或当前治理授权。

schema 层只有一个 `ak.schema.realm.v1`；按 **用途** 把 Realm 分成两大类，Collaboration 再按 **成员是否跨信任域** 分两类。所有 Realm 共享同一组生命周期 event（`ak.realm.create` / `ak.realm.tombstone`）与同一套 reducer 规则；下面的分类影响的是 marker 字段、policy 字段默认值与允许的 event kind 集合。

```
Realm（ak.schema.realm.v1，schema 层统一）
├── Collaboration Realm        ← 多方业务协作（Strand / Message / Space / Relation）
│   ├── Internal Collaboration Realm   ← 仅本信任域成员
│   └── External Collaboration Realm   ← 含跨信任域成员
└── Principal Control Realm    ← 单 principal 身份基础设施流（device / session / KeyPackage / profile / consent / contact fact / DM binding）
```

#### 2.8.1 Principal Control Realm（PCR）

- 与完整 AccountId **1:1 绑定**，由 accepted inception 的 `principal_control_realm_id` 标识；同 principal 异 Station 是不同账号／PCR，DID 本身不是跨账号授权（参见 [`identity/key-management.md` §4.1 与 §5.0](../identity/key-management.md)）。
- Genesis discriminator 与 effective projection MUST：
  - human / organization PCR create genesis `purpose = "principal_control"`；Agent PCR create genesis `purpose = "agent_control"`。两者是该 discriminator 的完整取值集合，`realm.schema.json` 与 `realm-genesis.schema.json` 的 enum 与本表逐字相等
  - 该 discriminator 的唯一权威是已验证 genesis 自身；`schema_refs` 与 materialized `fields.purpose` 都不是判定依据（[§2.3.A](#23a-字段-carrier-inventorynormative)）
  - PCR **不启用** MLS 群组加密：`ak.mls.genesis`、`ak.mls.commit`、`ak.mls.history_request` 与 `ak.mls.history_grant` 均在 PCR allowlist 中禁止写入。原生身份／设备／policy／握手事实以及公开展示的 Profile 字段均以闭合 schema 规定的明文控制 metadata 提交，不得加密整个控制 Event。私有资料不得写入 PCR Event。
  - `created_by` 从 create envelope 的完整 `actor_id` 派生；`governance_station_id` 明确指定 generation-0 治理 Station。StreamCommit 必须由该 generation 的治理 Station service identity 签署，并通过 service DID 的 historical method evidence 验证。
  - genesis `security_class = "high_assurance"`；effective `federation_policy ∈ {closed, restricted, quarantine}` 来自 profile/policy projection。
  - effective `history_access = "since_join"`。同Actor新endpoint保留原Actor的genesis join floor；历史按content-history.md的获权根／DEK恢复，不以新Add时间截断。控制baseline不得冒充全部原历史。
- 事件类型由 `ak.profile.principal_control_realm.v1` 的 allowlist 约束（该 profile 的适用条件是 genesis `purpose ∈ {principal_control, agent_control}`，不是它出现在某个可编辑集合里）：只接受 identity resolution / device / session / KeyPackage / recovery / profile / consent / contact fact / direct conversation binding 等身份基础设施 event；普通 Message / Strand / Space / Relation / Call 协作 event MUST `principal_control_event_kind_forbidden`。allowlist 是**闭合**的：正文要求写入 PCR 的每个 kind MUST 出现在其中，反之亦然；`ak.identity.resolution.update`（[`../identity/identity-did.md` §4.2](../identity/identity-did.md)）与 `ak.contact.scope.update`（[`../identity/contact-and-direct-conversation.md` §3](../identity/contact-and-direct-conversation.md)）同属该 allowlist。
- Agent 作为独立 principal 使用自己的 PCR，不得复用 controller PCR id。Agent DID 与 PCR id 的绑定、controller delegation、`actor_id` / `executed_by` authoring 和 agent/controller 控制事实落点以 [`identity/key-management.md` §4.1](../identity/key-management.md) 为权威；Agent lifecycle 的 `actor_id` 必须是 exact account variant，service variant、同 principal 异 Station 的替代或 payload principal mirror 不匹配均 fail closed。realm id 本身按 §2.5.0 通则从 genesis Event 派生，**实现私有的 deterministic id 派生不是验证证据**。Profile allowlist 虽包含 Agent PCR 与 controller PCR 两组 agent-control kind，reducer 必须按 `agent_control_event_placement` 再做落点约束，不能把 allowlist 并集解释成跨 principal 通用写权限。
- 跨 principal 写入（另一个 principal 的 device / session 状态）MUST `unauthorized` reject。
- **Human PCR 固定治理（normative）**：以 accepted Human `registration_anchor` 创世、完整 unit／receipt 固定主体来源与完整 Account／PCR／Station 绑定。创世与所有 current governor MUST 为该 Account 的 Station；`ak.realm.governance_station.change` 及跨站冻结、迁入、acceptance、激活均零效果拒绝，不能通过后续委托或 profile 改判。合法同 Station endpoint／key／部署更新不推进治理任期。该限制不改变设备、MLS、recovery、session 与最终 CAS 检查。完整资格合同见 [`authority-commit-log.md` §8.1](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative)。
- **共享 PCR planned handoff（normative）**：仅独立 Organization PCR 的 accepted 原生来源与组织控制权核验通过后，才可按同一 §8 迁移；Human 与用户管理的 Agent PCR 固定原账号 Station，generation0，禁止独立 change／freeze／export／import／acceptance／activation／foreign-current／proxy／publication；Agent 独立 DID、换 runtime 或 controller 委派不产生例外。Agent generation0 的既有最小披露保留，不能套用 Human 公开 bundle 全禁。`ak.realm.governance_station.change` 保留在 profile 的共享 allowlist，并由 `pcr_governance_policy` 按主体来源限制，不是 Human／用户管理 Agent 必需能力或通用写许可。完整 AccountId、inception PCR、原 Event／Commit、MLS group、Consent ID／revision 不变，不开放 `ak.realm.authority.reset`，不复活撤权。所有私态、幂等 fence、quota／去重、quarantine、delivery 与待发布意图完整迁入，未闭合则不冻结／不激活。hosting 仅经正式 peer carrier 代理，不能成为第二 CAS writer。普通 PCR 历史与披露权限不因交接扩大。
- "私有"语义由 **用途 + event-kind allowlist + 外露注册表** 共同锁定，不是 access control。PCR 在结构上允许 multi-member（该 principal 的所有设备 / agent）。
- **外露方向同样闭合（normative）**：`realm_event_kind_policy.allowed_event_kinds` 只锁"能写什么"。允许写入的 kind 中，有一部分必须离开该 Realm 才能让协议成立——远端做设备信任重放、StreamCommit 归属判定、Contact 验证闭环与 KeyPackage claim 都需要它们。**这些外露路径 MUST 逐条登记在 [`contract-registry.json#/event_kind_registry/pcr_exposure`](../../artifacts/registry/contract-registry.json)**，其 `event_kinds[]` 集合 MUST 与本 allowlist 逐字相等。每条 `exposures[]` 声明 carrier 形态（`exact_event` / `derived_field` / `receipt` / `authority commit` / `did_service_entry`）、surface、`operation` 与方向、exact `schema_ref` 与 JSON Pointer、`authorization_policy_id`，以及适用时的 `anti_enumeration_policy_id`。`exposures[]` 为空即 **PCR-private**：该 kind MUST NOT 经任何 `ak.open.*` / `ak.peer.*` / 跨 principal `ak.self.*` 面或公开 DID Document entry 到达域外。conformance vector `ak.vector.identity.pcr_outward_exposure_registry.v1` 覆盖 registry 正反向闭合与各授权分支的反枚举等价性。
- **`public` 是显式策略值，不是缺省**：缺少 `authorization_policy_id` MUST NOT 被解释为公开。新增任何承载 PCR 派生字段的对外面而未在该注册表登记，release gate MUST 红；把某个 carrier 悄悄扩大到第二个仍标记 private 的 kind 同样 MUST 红。
- 个人 Sidecar 从创世起使用 H 上的独立私人流。创建与后续原件均按 [Sidecar §3](./sidecar.md#3-创建与原生-scope) 核验。
- **PCR 历史读取（normative）**：PCR 固定 `history_access=since_join`，且不激活 PCR MLS scope。同 Actor 换端从 genesis 按明文控制流与归一化当前状态恢复控制基线；业务内容加密与历史恢复仅适用于协作 Realm 与私人 Sidecar（见 content-history.md）。
- **PCR 不得有 alias（normative）**：`ak.realm.alias` 同样不在 allowlist 内，PCR 只能按 `realm_id` 寻址；给身份基础设施控制流挂一个人类可读、可猜测的短地址会把 principal 的控制 Realm 公开暴露。写入 MUST `principal_control_event_kind_forbidden`。

#### 2.8.2 Collaboration Realm

承载多方业务协作。除 PCR 之外的所有 Realm 都属于这一类。

- create genesis `purpose` MUST 为 `"collaboration"` 或 `"direct_conversation"`，不得省略或藏入通用 `fields` map。
- 不适用 `ak.profile.principal_control_realm.v1`；判定依据是 genesis `purpose`，不是任何对象字段。
- 按 `federation_policy` 与实际成员构成进一步分为 Internal / External 两种。

##### Internal Collaboration Realm

- `federation_policy ∈ {closed, restricted}`，且实际成员仅来自本部署 trust domain。
- 组织主网络上的普通项目 / 团队 / 文档 / 群聊 Realm 默认属于此类。
- 不需要外部组织 authority chain 或外部 principal 验证流程。

##### External Collaboration Realm

- 含至少一个跨信任域成员（external Organization DID、external principal、跨部署 service DID）。
- `federation_policy` 通常为 `restricted`（allowlist）或 `open`；`discoverability` / `join_rule` 与 `external_federation` 由 deployment policy 决定。
- 外部主体进入 MUST 经过组织 authority chain 或 verifiable credential 验证（详细规则见 [`sync/sovereign-deployment.md` §5–§6](../sync/sovereign-deployment.md)）。

启用 `ak.profile.sovereign_deployment.v1` 的部署对 External Collaboration Realm 施加额外的强制约束（allowlist federation、独立 enclave、E2EE、deny-default applet/agent 等），规则见 [`sync/sovereign-deployment.md` §4](../sync/sovereign-deployment.md)。非 sovereign 部署下 External Collaboration Realm 仍须遵守 federation_policy / E2EE / capability 等普通 Realm 规则，但不强制 sovereign profile 的全部约束。

#### 2.8.3 关系与正交轴

- "Internal / External" 的判定轴是 **是否含跨信任域成员**，不是 hosting 在哪台 server 上：一个 Realm 由组织自己的 Station 托管，但邀请了外部 Organization DID 的成员——它就是 External Collaboration Realm。
- Sovereign deployment 对 External Collaboration Realm 加的那一组 policy 来自 `ak.profile.sovereign_deployment.v1`，是 **部署 profile** 决定的 policy 配置，不是另一种 Realm 类型。
- PCR 永远是 Internal 的，不存在 "External PCR"：principal DID 与其 control Realm 1:1 绑定，跨域 PCR 在结构上不存在。
- `security_class=high_assurance` 是横切标签，可叠加在 Internal / External Collaboration Realm 与 PCR 上，不属于本分类的一层节点。
- 这套分类是 **prose / glossary 层** 的角色术语，便于跨章节统一指代；底层 schema、reducer、StreamCommit pipeline、Event 处理对三类一视同仁。

#### 2.8.4 Direct Conversation Realm（1:1 DM）

Direct Conversation Realm 是 Collaboration Realm 的受约束形态，不是新的 Realm 类型。完整生命周期见 [`../identity/contact-and-direct-conversation.md`](../identity/contact-and-direct-conversation.md)。

Direct Conversation Realm MUST：

- 从已接受原 genesis 的 purpose=direct_conversation 固定终身治理 Station 与 generation 0，禁止跨 Station governance change／handoff；规则覆盖所有阶段且不能通过可变 profile、owner grant 或双站签名绕过。普通 generation-0 authority bundle、历史验签及同 Station 身份的 endpoint／key／部署变化保留，不新增在线探测或恢复机制。

- 在 founding unit 之后提交该 scope 唯一的 `ak.mls.genesis`；其 accepted StreamCommit 把 Realm scope 不可逆激活为 standard RFC 9420，之后不存在明文内容写入分支。
- genesis `purpose="direct_conversation"`；reducer 据此投影只读的顶层 `purpose="direct_conversation"`（[§2.3.A](#23a-字段-carrier-inventorynormative)）。`schema_refs` 不承载该角色，`ak.profile.direct_conversation_realm.v1` 的适用条件是该 genesis `purpose`。`fields.purpose` 与 `fields.collaboration_role` 均被 schema 显式禁止。
- `found` 且可发送时 active member count 等于 2；任一 participant 离开、被移除或其它 gate 失败时，同一稳定 DM 投影为 `suspended`，恢复时仍使用原 Realm。向 DM Realm 加第三人 MUST 被拒绝。binding 或 membership 投影不能解析为恰好两个 distinct principal participant 时，新写入 MUST fail closed，reason 为 `direct_conversation_member_count_invalid`；既有稳定会话投影为 `suspended` 而不是被替换。升级多人聊天必须创建新的普通 Realm / Strand，再用 Relation 或 Message 引用旧 DM 内容。
- `default_join_rule` 为 `closed` 或等价 fail-closed policy。**这里必须区分三件事（normative）**：（a）**bootstrap peer join**——Realm bootstrap batch 内由 creator 写入的第二个成员（pair 的另一方）是 DM Realm 成立的必要步骤，MUST 被接受；它走 authorized-writer 分支（creator 在同批 genesis unit 内使用 staged authority-root proof 取得的 effective `ak.realm.owner`，见 [§2.5](#25-akrealmcreate-reducer-bootstrapnormative)），属于 [`../governance/join-policy.md` §4](../governance/join-policy.md) `closed` 行的封闭豁免列表第 3 项。（b）**pair 外 invite/join**——候选 Actor 不属于 immutable pair 时，MUST 先以 `direct_conversation_third_party_member_forbidden` 拒绝；即使同一请求也是 invite，也不得改报 invite reason。（c）**pair 内 active-DM invite**——候选属于 immutable pair、但请求仍试图走 invite flow 时，MUST 以 `direct_conversation_invite_forbidden` 拒绝。实现 MUST NOT 把（a）当成（b）或（c）拒掉，否则 1:1 私聊永远只有 1 个成员，违反“active member count 等于 2”。
- 稳定 binding 后允许 [Contact／Direct Conversation §8.3.1](../identity/contact-and-direct-conversation.md#831-chat-与平铺-topic-的结构动作normative) 登记的 root Topic Space(kind=topic)、Strand.topic 唯一分类与额外普通 discussion Strand；逐目标 participant evaluator 必须完整通过。其它 Space kinds、parent 拓扑、field_access 与 bootstrap 结构扩展均拒绝，不改变 binding 指定的默认 main Strand。
- 通过一次性 principal-scoped 首笔双人获胜 `ak.mls.commit` fact 绑定 unordered participant pair、`realm_id` 与 `main_strand_id`。同一 `(trust_domain,pair_key)` 只有一组永久坐标，且由 founder 一次 author 的五 Event atomic unit 自身派生（见 [`../identity/contact-and-direct-conversation.md` §5.5](../identity/contact-and-direct-conversation.md)）；不存在服务端预分配 ID、reserved/materializing draft、第二候选或 winner tie-break。
- DM Realm 继续只有一个技术 authority-root controller，但 root 的 operational owner aggregate MUST 与 `ak.profile.direct_conversation_realm.v1` 的 phase mask 求交。founding 之外的普通消息、成员、policy、grant 与 terminal 写不得借 owner 绕过；双方日常写统一从 `ak.authority.direct_conversation_participant.v1` 求值。
- participant authority 只在 immutable binding、恰好两个 stable participant、actor active membership、conversation 未 suspended、Realm/Strand/MLS cross-binding、非终态 scope 与 action-specific gate 同时成立时生效。membership、`created_by`、role/projection mirror 与相同 `pair_key` 都不是其替代来源；authority reset 不使 baseline 失效。
- 基数是同一 trust domain/pair 的 `0..1` stable binding，且一旦 accepted，该 pair 永久复用同一个 Realm 与 main Strand。suspended、rejoin、rekey、恢复或 erasure 都不创建 successor；结果不明的创建只能由 founder 重放逐字节相同的 signed unit，不得重新 author 另一组 Event。

任一参与方主动离开或被移出 DM Realm 后，同一 immutable binding 立即投影为 `suspended`，双方 participant authority 失效，不需要也不得写 retirement fact。后续 `ak.self.direct_conversation.read.resolve.v1` MUST 返回同一 `pair_key`、Realm 与 main Strand；只有恢复所需 authorization basis 后，才可在同一 Realm 执行标准 rejoin/rekey 并恢复为 `found`。resolve 是查询入口，MUST NOT 承载 `create` phase；DM Realm 的唯一创建入口是 [`../identity/contact-and-direct-conversation.md` §5.4](../identity/contact-and-direct-conversation.md) 的 founder-only founding admission。实现不得创建 successor、predecessor-linked binding、竞争 Realm 或历史 segment；客户端只能解密其本地仍持有对应 MLS state/material 的密文。

## 3. Space

### 3.1 概念

Space 是用户和产品层可见的结构容器。它可以表达：

- organization 下的 workspace / project / folder / section
- board / list / swimlane / calendar bucket
- document outline group / page group
- 任意 profile 注册的结构节点

Space **不**拥有自己的 membership、policy、history visibility、E2EE group 或 federation policy。Space metadata 及 canonical parent / placement 结构子资源 MUST 使用同一个实际 `realm_id`。对象 scope 和 capability 仍独立验证。跨 Realm 内容仅通过已授权查询与普通引用聚合。

### 3.2 Schema id 与字段

Schema id: `ak.schema.space.v1`

| 字段 | 必填 | 类型 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `id` | yes | `id:space` | 以 `ak:space:` 开头。 | Space ID。 |
| `schema` | yes | `ak.schema.space.v1` | 固定。 | 对象 schema。 |
| `realm_id` | yes | `id:realm` | MUST 指向 `ak:realm:`。 | Space metadata 的 home Realm。 |
| `parent_space_id` | no | `id:space` | MUST 指向同一实际 Realm 的 Space；不级联权限。 | 结构层级父。 |
| `kind` | yes | `string` | v1 标准 kind 包括 `space`、`project`、`folder`、`board`、`list`、`topic`；profile 可注册新 kind。 | Space 类型。 |
| `rank` | no | `string` | 见 `encoding.md` §9。 | 在 parent 内的位置。MUST 出现在 Space 顶层，**不**得作为 `fields.rank` 嵌套字段（与 [`relation.md` §2](./relation.md) 对 Relation 的相同约束对齐；wire 上 `fields.rank` MUST 被拒绝为 `schema_violation`，详见 [`artifacts/registry/forbidden-wire-fields.json`](../../artifacts/registry/forbidden-wire-fields.json)）。 |
| `schema_refs` | no | `array<string>` | 可选 schema/profile 引用。 | 约束本 Space 容纳的资源类型 / fields。 |
| `title` | conditional | `string` | 1..256 chars；与 `encrypted_metadata` 互斥。 | 未激活 MLS 时的明文显示名。 |
| `summary` | no | `string` | <= 2048 chars。 | 简短说明。 |
| `labels` | no | `array<string>` |  | 用户/系统标签。 |
| `fields` | no | `object` | kind-specific 字段。 | 扩展字段。 |
| `avatar_blob_ref` | no | `id:blob` |  | Space 图标。 |
| `encrypted_metadata` | conditional | `EncryptedEnvelope` | 与明文 title／summary／labels／avatar 互斥；MLS 激活后必填。 | 解密后为封闭 `space_metadata`，不复制用户明文到服务端投影。 |
| `state` | no | `enum(active, archived, tombstoned)` | 默认 `active`。 | Space 生命周期状态。 |
| `state_changed_at` | no | `timestamp` | `state != active` 时必填。 | 最近一次 state 转换时间。 |
| `created_by` | conditional | `ActorId` | 未擦除时必填，擦除后仅显式保留时出现。 | 创建者。 |
| `created_at` | conditional | `timestamp` | 未擦除时必填，擦除后仅显式保留时出现。 | 创建时间。 |
| `updated_by` | no | `ActorId` |  | 最近更新者。 |
| `updated_at` | no | `timestamp` | 不早于 `created_at`。 | 最近更新时间。 |

Space 是 v1 标准协作容器中唯一把顶层 `kind` 用作产品 / 容器子类型的对象：`board`、`list`、`folder` 等都在 Space.kind 表达。Realm 不按 kind 分裂安全边界；Strand 的业务分类也不放顶层 kind，必须通过 schema/profile、`metadata.fields`、Relation、labels 或 facet 表达。

### 3.2.1 Space metadata 的 MLS 载体（normative）

Space 的用户 metadata 明文形状为 `space.schema.json#/$defs/space_metadata`：必填 `title`，可选 `summary`、`labels`、`fields`、`avatar_blob_ref`，字段集封闭，依次沿用上表约束。未激活 scope MLS 时以这些顶层字段表示；一旦该 scope 的 `ak.mls.genesis` accepted，create 与 update MUST 使用唯一完整 `encrypted_metadata: EncryptedEnvelope`，采用已登记的 `ak.encryption.epoch_content_aead.v1` 信封与独立 32 字节随机 `content_key_salt`，解密 plaintext MUST 符合 `space_metadata` 形状，`content_context.purpose` 固定为 `event_body`（按原 `content_type` 及外层绑定区分业务，不得使用未登记的 `metadata` purpose 或原始 MLS `PrivateMessage` 应用密文），AAD 按 [`../crypto-media/content-history.md` §2](../crypto-media/content-history.md#2-精确kdf与原件绑定) 精确取 `JCS({outer_event:E,envelope:M})`（`E` 从冻结外层 Event 移除 `event_id,payload,producer_proof`，禁止把加密后才形成的 `EventId` 作为先决输入）。MUST NOT 往 title 塞 ciphertext、加密整条结构 Event、保留旧用户明文镜像或回退 plaintext。

`id/schema/realm_id/parent_space_id/kind/rank/schema_refs/state` 与审计字段仍为结构／路由字段；Station 无需解密即可验证 authority、拓扑、lifecycle 与 CAS。encrypted 分支禁止顶层 title／summary／labels／avatar；顶层 fields 仅允许已登记机器政策 `max_active_strand_count/active_strand_count_enforcement`，用户扩展 fields 在密文 plaintext 内，且不得重述这些机器政策或 rank。DM 分类的更窄 participant 合同禁止这些机器政策与 schema 扩展。

create 原子写 space／space_parent；密文作为 space 的唯一用户 metadata 被 current/read/snapshot/replica 原样保留。update 沿用 `ak.space.update.patch`，加密 metadata 只能整体 set `encrypted_metadata`，不得 patch envelope 子路径或产生明密文双份。客户端在获授权且验证 accepted cut 后解密到个人显示缓存；服务 API、搜索索引、通知预览与服务缓存 MUST NOT 生成用户明文副本。非 participant 的查询／枚举裁剪不因结构可见字段放宽。

Topic 使用独立的 `Space.kind=topic`，与 `list`、`board` 并列；不是 List 的显示别名或 Board 列。普通 Realm 的 Chat 可按 [Strand and Message §9.4.6](./strand-and-message.md#946-普通-realm-的-chat-分类与-topic-排序) 加入同 Realm 的 root Topic，归属与排序落在 Chat 的 scope 内。稳定 Direct Conversation 的用途由 [Contact／Direct Conversation §8.3.1](../identity/contact-and-direct-conversation.md#831-chat-与平铺-topic-的结构动作normative) 锁定：同 Realm root Topic 通过唯一 `Strand.topic` 分类 Chat，复用 Space ID、加密 metadata、rank 与 lifecycle。MUST NOT 将 List 或 Board 接纳为 Topic，MUST NOT 对 Topic 执行 Board-scoped Strand placement、List WIP 或 List 专属字段政策。该 subtype 不扩展通用 `ak.strand.move/reorder` 的载体或位置语义。

**Boards 选择器的共享顺序（normative）。** 在同一 Realm 的 Boards 选择器内，先按请求者的可见范围筛选 `Space.kind=board`，再按以下二元组升序排列。标题、语言和本地加载次序均不参与排序。

1. 有顶层 `Space.rank` 时，使用其原值作为排序键。已有 Board 缺少该字段时，取其规范 Space ID 去掉 `ak:space:` 的 44 个 ASCII 字符，将这些字符的原始字节逐个编码为两位**大写十六进制**，拼成 88 字符的临时排序键。例如后缀以 `Az` 开头时，排序键以 `417A` 开头。此键与显式 rank 按同一 ASCII 字典序比较；两块都缺 rank 的 Board 因而按 Space ID 排列。读取不回写旧 Board，改名不改变位置。
2. 排序键相同时，按完整 Space ID 的 canonical bytewise 升序。此规则同样覆盖并发创建取得相同 rank，以及显式 rank 恰好等于另一块 Board 临时键的情况。

客户端从选择器新建 Board 时，MUST 在同一 `ak.space.create` 的 `object.rank` 写入最后一个可见 Board 的排序键与末尾哨兵之间的合法 rank（[Encoding §9.1](../conformance/encoding.md)）；空列表使用首尾哨兵。本机已排队的新建操作也计入尾部。并发客户端可以选择相同 rank，接纳后的顺序由上述二元组唯一确定。

拖动时先从列表移除被移动项，再对落点两侧可见相邻项的排序键调用 `rank_between`（首尾使用哨兵），通过 `ak.space.update` 仅对被移动 Board 整体 set 顶层 `rank`。旧 Board 首次被移动时由此获得显式 rank。落回原位无需写入；若相邻键相同或区间已耗尽，未能产生严格介于两端的 rank 时不得提交该移动，须先调整相邻项再重试。更新沿用目标 Space 的现有写权限、scope 与生命周期规则；同一选择器中的排序不改变任何 Board 的 parent或成员。

### 3.3 行为规则

- **授权**：任何对 Space 的写入（`ak.space.create` / `ak.space.update` / `ak.space.archive` / `ak.space.restore` / `ak.space.tombstone` / `ak.space.parent`）都在 `realm_id` 指向的 home Realm 内授权。
- **同步与联邦**：Space metadata 跟随 home Realm 同步。parent 与 child MUST 属于同一 authority-committed Realm state。
- **加密**：Space metadata 与结构事实绑定其所属 Realm，由该 Realm 的 MLS 激活状态决定内容保护。
- **导航**：Space hierarchy 是产品结构树 / DAG。遍历每个 Space 节点时 MUST 独立校验该节点 home Realm 的可见性。
- **默认资源边界**：创建 Strand / Blob 引用等资源时，客户端 MUST 显式写入 `realm_id` ；新资源 MUST 使用当前 Space 的 `realm_id`；scope MUST 在该 Realm 中独立授权。

### 3.4 Lifecycle 与 Cascade 规则

Space lifecycle 只影响结构容器，不影响 Realm membership、E2EE group 或 history visibility。

- `ak.space.archive`：使用闭合载荷 `space_state_transition_payload`（`{space_id, expected_commit_id, reason?}`），必带精确匹配目标 `space` 当前行 `revision.commit_id` 的 `expected_commit_id`（失配零写入拒绝），把 `active` Space 设为 `archived`，默认 UI 隐藏；不自动 archive child Space 或内部 Strand。
- `ak.space.restore`：共用 `space_state_transition_payload` 并核验必填 `expected_commit_id == revision.commit_id`，仅允许 `archived -> active`；不级联 restore。
- `ak.space.tombstone`：不可逆，使用闭合载荷 `space_object_tombstone_payload`（`{space_id, expected_commit_id, reason?}`），必带非空且精确匹配目标 `space` 当前行 `revision.commit_id` 的 `expected_commit_id`（失配返回 `failed_precondition` 并零写入）；在它自己签名的 accepted StreamCommit basis 中存在 non-tombstoned child Space、non-redacted Strand 的有效 canonical `contains` placement，或 non-redacted Strand 对该 Topic 的 canonical `topic.space_id` 引用时 MUST `failed_precondition / space_has_live_dependents`。archived 子项仍是依赖；tombstoned child 的历史 parent current state 和 redacted Strand 的历史 position 不算活依赖。必须先显式移出或终结已观察到的子项，禁止隐式级联或清空 canonical typed results。
- 上述准入检查 MUST 使用指定 accepted StreamCommit basis 的完整 canonical parent / position / Strand.topic / lifecycle 状态；可见列表、权限裁剪、缓存未命中、unresolved current state 均不能证明无依赖。缺少完整可验证状态时 MUST fail closed。
- v1 不为 Space lifecycle 与所有可能指向它的 parent/position current state 新建跨 current state 事务或全 Realm dependency-lock。普通 reparent/placement Event 可能在尚未知道目标 Space tombstone 时合法创作；两条 canonical Event/current state 历史事实都保留，但派生结构边只有在当前 confirmed lifecycle 非 `tombstoned` 时才有效。目标已 tombstoned 时，该 parent/position 不得形成 `contains`、不得把目标复活、不得被投影成 root，也不得授予导航或写入能力；客户端/服务端必须把它显示为待显式 reparent/move 的不可用结构引用。后续修复写使用原 parent/position current state 的唯一 current source。该规则由已确认安全状态与普通因果状态共同唯一决定，与接收顺序无关，也不新增 recovery Event。

同一 accepted basis 规则适用于并发的 Topic 分类和 tombstone。未观察到 tombstone 的合法分类保留原 strand current，已 tombstoned 的目标不形成有效 Topic 列表项；后续显式 unset 或换 Topic 使用该 Strand 前像。对无权读取依赖的调用者，拒绝删除不得披露依赖 Chat 的标识、数量或位置。

错误码 MUST 使用 `space_not_active`、`space_not_archived`、`space_has_live_dependents`、`space_already_terminal`。

### 3.5 `ak.space.parent` 因果父边

`space_parent` 是已登记的 current state family（[`contract-registry.json#/current_state_registry`](../../artifacts/registry/contract-registry.json) 行，result schema 见 [`current-state.schema.json#/$defs/current_space_parent`](../../artifacts/schemas/current-state.schema.json)）。它以 SpaceId 为 subject，special form 渲染为 `space_parent:<space_id>`，使用普通 `current-value projection`。

值是**单成员对象** `{"parent_space_id": <SpaceId> | null}`，成员可空，**值本身永不是裸 null**。这一点是规范性的，有两条独立理由：一是「只有成员才能缺失」（与 `realm_settings.default_strand_id` 同一论证）；二是本 family 自己的 compare-and-set 是**对已存字段的谓词**，裸 null 没有字段可比，`expected_parent_space_id` 就无法表达。成员取 null 表示 root，即没有结构父。

写入方由 `state_writes[]` 唯一给定，共两条 Event kind：

- `ak.space.create.state_writes[]` 用两条互斥条件写覆盖 genesis：签名 `object.parent_space_id` **存在**时取该字段，**缺席**时把成员显式写成 null。因此每个 Space 从它的第一条 Event 起就有该寄存器，后续写入不可能把「寄存器缺失」误读成 root。Space 对象用**字段缺席**表达无父，本 family 的 payload 用**显式 null** 表达，归一化只发生在这一处。
- `ak.space.parent.state_writes[]` 是唯一的后续写入路径，且**无条件**：`space_parent_payload.parent_space_id` 是必填且可空的，脱离到 root 是显式 null 而不是省略成员，所以一条写就覆盖全部情形。

metadata 投影排除 `parent_space_id`，所以真源是本 family 而不是 Space 对象；通用 metadata patch 禁止触及该路径，这条禁令在 [`reducer-managed-path-registry.json`](../../artifacts/registry/reducer-managed-path-registry.json) 里以 `owner_kind: state_family` / `owner: space_parent` 登记，指向的正是上面两条写。普通父边变更不需要新 StreamCommit。

`expected_parent_space_id` 是**必填的前态声明**，不是可选 CAS。它在 `space_parent_payload.required` 里，并登记为 `ak.space.parent.pre_state_requirements[]` 的一条 `stored_field_equals_payload` 谓词：reducer 在提交位置读该 Space 冻结前态的 `parent_space_id` 成员，与该字段逐字节比较，不等即 `failed_precondition / space_parent_mismatch` 且**零写入**。这与 `agent_deactivate_payload.expected_status`、`invite_*` 的 `expected_state` 是同一个惯用法：**每一条 state-changing Event 都在 payload 里声明它读到的前态**。因此本 kind 没有「不做并发保护」的分支，实现 MUST NOT 提供一个省略该字段的旁路——省略在 wire 上就是 `schema_violation`。

这里用两值相等谓词 `stored_field_equals_payload` 而不是三值的 `stored_field_matches_payload`：双方**永远都在**（payload 成员必填，寄存器由 genesis 写保证存在），所以「双方都缺失」不是一个可达状态，用三值谓词只会引入一条无法触发的分支。

写入在该基底内验证存在性、同 Realm、可读 scope、自指及无环；缺证明 pending，不以本地当前图替换基底。不可读 parent 对外返回既有 `space_parent_unreadable`，已验证跨 Realm 返回 `space_realm_mismatch`，成环返回既有 `space_parent_cycle`。

先取每个 Space 的当前 parent——该 stream 上最后一个被接受的 parent 写入，次序只由 `stream_position` 给出；再将有向环内的所有 current parent 边标记为领域 `unresolved`。该环诊断不得反向重选寄存器值，不得伪装 root，也不得产生有效 contains。后续有权写引用各自 current source 后可修复。指向不可见、终态或不兼容 scope 的目标不产生 live navigation，但保留原始因果事实。

parent 只是导航关系，不授予读取权，不修改 Realm、creator 或安全 policy。普通对象 archive/restore 的写权限来自独立安全授权；restore 不能要求对象先 active。terminal 仍不可逆，不能通过 reparent 复活。

### 3.6 Strand 位置

Strand 在 board/list 类 Space 中的位置由普通 typed current 当前值维护：

```text
result_id     := strand_position:<board_space_id>:<strand_id>
domain reducer := current-value projection
execution   := data
value shape := { "list_space_id": id:space, "rank": string } | null
```

该 family 的 registry `state_selector.kind` 固定为 `typed_pair`，两个有序分量依次为
`id:space(payload.board_space_id)` 与 `id:strand(payload.strand_id)`。因此上式是可逆的
canonical wire 编码，不适用 `tuple/composite` 的 SHA-256 subject；producer、reducer、Current
publisher 与 selector validator MUST 从同一 registry row 得到完全相同的 current state id。解析时必须同时
验证 Board 与 Strand 两个 typed-ID 分量，不能只截取末尾 Strand，也不能接受 hash subject。

携带 initial_placement 的 ak.strand.create 按同一 typed pair 直接写出初始位置，第二分量为创建事件派生的 StrandId。

`ak.strand.move` / `ak.strand.reorder` 的执行类别为普通数据。`expected_position` 是**可选的显式 compare-and-set 前置**：存在时 MUST 将完整 `{list_space_id, rank}` 前像与该 position current state 的当前已定位值按 canonical JSON 字节比较；字段缺失、`space_id`／`relation_id` 或其它额外成员均为 `schema_violation`。reorder 使用同一完整前像，不能只比较 rank。move 的 `expected_position:null` 显式比较当前未定位（从未定位或已清空）值，且禁止 `from_space_id`；首次放置也可省略该成员以明确不比较。reorder 不支持 null 前像。不等即 `failed_precondition` 且零写入；缺席时该次移动不做并发保护，MUST NOT 被实现补成隐式 CAS。该 position current state 的当前值就是**该 stream 上最后一个被接受的位置写入**，次序只由治理 Station 给出的 `stream_position` 决定；实现 MUST NOT 依据任何客户端可见的深度、HLC、`created_at` 或到达顺序另选 winner。多个并发位置写因此被 Station 串行化为该 stream 上的一串位置，不产生需要人工合并的第二个 UI “冲突列”；被 CAS 拒绝的写没有任何业务效果，客户端重读当前值后重新签发再试。WIP 容量在同一当前值上计算，不得按到达顺序撤销某一已接受的合法写来伪装硬容量保证。

`ak.strand.move` payload 是 closed object（未知字段 MUST `schema_violation`）：

| 字段 | 必填 | 类型 | 语义 |
| --- | --- | --- | --- |
| `board_space_id` | yes | `id:space`（Board） | position edge 的所属 Board；与 `strand_id` 共同构成去重 key。 |
| `strand_id` | yes | `id:strand` | 被移动的 Strand。 |
| `from_space_id` | no | `id:space`（List） | 源 List；省略时 reducer 从该 position current state 的当前值推导。 |
| `target_space_id` | yes | `id:space`（List）或 `null` | 移动后的目标 List；payload 不得另带 `list_space_id`。 |
| `rank` | conditional | `string` | 非空目标必填；目标为 null 时禁止。 |
| `expected_position` | no | `null` 或 `object{list_space_id: id:space, rank: string}` | 可选 CAS 完整前像；两个成员均必填，与当前已定位值形状相同，字段集封闭。 |

指定列建卡必须一次提交带 initial_placement（board_space_id、非空 List target_space_id、rank）的 ak.strand.create，失败不得降级裸建。后续移动以前述位置为前像。纯讨论可裸建，之后首次入板再提交 ak.strand.move；首次 Event 的 position current state 前像是不存在 / `null`，payload 省略 `from_space_id`，`expected_position:null` 显式比较空位置，省略则不比较，并与后续 Event 使用相同的独立授权、可选 CAS 前置与 WIP 后像判定。create 成功而 Event 失败时，已创建的未定位 Strand 仍是合法状态；修正后只重试 Event，不得重建或撤销 Strand。派生 `contains` 仍只由当前 position current state 投影，不得合成 canonical Relation Event。

显式清空使用 `target_space_id:null`，禁止 `rank`，必带完整非空 `expected_position`；有 `from_space_id` 时须与前像相等。只把本 Board／Strand 位置写成带真实 Commit 版本的 null，释放原列占用，保留讨论及其它看板位置。旧列不可导航时仍须可验证原归属及覆盖该范围的当前权限，照常核 Realm、板和卡片写门，不直写 contains。

Board、List 与 Strand 的实际 `realm_id` MUST 相同；创建、首次 move、后续 move 和 reorder 均无 profile 例外。已可验证的跨 Realm placement MUST `failed_precondition / space_realm_mismatch`；普通 move / reparent MUST NOT 修改 Realm。 跨 Realm 展示可以通过已授权 Relation 和查询聚合完成，但不得把目标 Realm 的读权隐式带入源 Realm。

Board 或目标 List 的 lifecycle 在写入签名 basis 下已是 `tombstoned` 时，带 initial_placement 的创建、首次 move、后续 move 与 reorder MUST 以既有 `failed_precondition / space_not_active` 拒绝。合流后得知目标已 tombstoned 时，按 §3.4 的 joined-view gate 保留 position current state 但不派生有效 placement/contains 边，直到显式 move；不得静默改到 root、清除 current state 或用到达顺序选择 tombstone 与 placement 的赢家。

#### 3.6.1 列表 `rank_exhausted` 的严格保序重排（`ak.space.rebalance_ranks`）

当看板 List Space 内因高频前插或同秩碰撞触发 `rank_exhausted` 时，使用专门的容器局部保序重排事件 `ak.space.rebalance_ranks`（payload schema `space_rebalance_ranks_payload`，closed object：`{board_space_id, list_space_id, expected_card_count, expected_list_snapshot_digest}`，体积恒定 $O(1)$ 以确保万卡大列永不超 1 MiB Event 上限）。治理站在单事务内校验以下全部条件，任一不满足即零写入拒绝：

1. **容器活性与同 Realm 校验**：`board_space_id`（`kind == "board"`）与 `list_space_id`（`kind == "list"`，且当前有效父容器为该 Board）均归属当前 `realm_id` 且处于 `active` 态；`1 <= expected_card_count <= 1000000`。
2. **全列有序快照摘要精确 CAS 锁定**：读取当前 `realm_id` 内 `strand_position:<board_space_id>:*` 中所有 `value.list_space_id == payload.list_space_id` 的活跃定位项，按 [`../conformance/encoding.md` §9.1](../conformance/encoding.md) 唯一规范序 `(rank, strand_id)` 严格升序排列得到有序快照数组 $O_{\text{before}} = [\{\text{"strand\_id"}: s_0, \text{"rank"}: r_0\}, \dots, \{\text{"strand\_id"}: s_{N-1}, \text{"rank"}: r_{N-1}\}]$；核验 $N == \text{payload.expected\_card\_count}$ 且 `"sha256:" + lowercase_hex(SHA256(JCS(O_before))) == payload.expected_list_snapshot_digest`（不匹配返回 `failed_precondition / rank_rebalance_stale_snapshot`）。
3. **构造上 100% 严格保序同构与唯一确定性 6 字符定长重编码 `canonical_even_ranks(N)`**：在 62 进制字母表 `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz` 的 6 字符定长整数空间内，取 $L = 62^5 = 916{,}132{,}832$、$U = 61 \times 62^5 = 55{,}884{,}102{,}752$、跨度 $S = U - L = 60 \times 62^5 = 54{,}967{,}969{,}920$，第 $i$ 项（$0 \le i < N$）整数值唯一取 $v_i = L + \lfloor (i + 1) \cdot S / (N + 1) \rfloor$ 并编码为**严格固定 6 个字符宽度的 62 进制字符串（左侧补 `'0'`，严禁剥离末尾 `'0'`）**。Reducer 与所有重放副本直接将 $O_{\text{before}}[i]$ 的新 `rank` 确定性赋值为 `canonical_even_ranks(N)[i]`（客户端零输入 `new_rank` 通道，从结构上根除越权改序）。
4. **必要性门槛**：仅当 $O_{\text{before}}$ 满足以下任一条件时才准许执行：① $r_0 == \text{"0"}$；② `rank_between(r_{N-1}, "") == rank_exhausted`；③ 存在某项 $\text{len}(r_i) \ge 64$；④ 存在相邻两项同秩碰撞 $r_i == r_{i+1}$；⑤ 存在相邻严格递增两项 $r_i < r_{i+1}$ 且 `rank_between(r_i, r_{i+1}) == rank_exhausted`。均不满足时返回 `failed_precondition / rank_rebalance_not_needed`。
5. **唯一确定性授权判定与纯位置更新**：调用方为当前有效 Realm 成员，对该 `list_space_id` 具备有效 `ak.strand.read` 可见性，且在当前授权切面持有覆盖该 `list_space_id`（含 `board_space_id` / `realm_wide`）的 `ak.space.rebalance_ranks`，**或者**持有本 Realm 内覆盖任一活跃 `Strand` 的有效 `ak.strand.move` / `ak.strand.reorder` 授权。接纳后在同一 `StreamCommit` 事务内批量更新这批 `strand_position` 的 `rank` 字段，不改变 WIP 计数，不派生通知提醒。

### 3.7 示例

Project Space：

```json schema=schemas/space.schema.json
{
  "id": "ak:space:AdkL35R2W53p6Pt8Wi0dJHZhmP2mvu01sM1lM1wB1lb-",
  "schema": "ak.schema.space.v1",
  "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
  "kind": "project",
  "title": "Website Redesign",
  "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
  "created_at": "2026-04-26T00:00:00.000Z"
}
```

Confidential sibling Space：

```json schema=schemas/space.schema.json
{
  "id": "ak:space:AScD0xd0vWSGWhC2n9BZHco7N_jYnNgmEIifpAo_uxUJ",
  "schema": "ak.schema.space.v1",
  "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
  "parent_space_id": "ak:space:AUwbeCUMZI_GuEADljowhvFwzl6wIkaSiCDhu2oaOqTg",
  "kind": "project",
  "title": "Pricing Strategy",
  "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
  "created_at": "2026-04-26T00:00:00.000Z"
}
```

## 4. Group 与 Capability 的位置

Group 不是资源容器，也不是安全边界。Group 是 principal / actor 的集合，可作为 capability grant subject、join policy 条件或组织角色投影。

规范性区分：

- Realm membership 决定能否接收 Realm event、参与 Realm MLS group、获得 Realm 历史资格。
- Capability 决定在 Realm 内能否执行动作，例如发消息、改 Strand、移动 Strand、管理 Space、邀请成员。
- Group 只是授权主体集合；把 Group 授予 capability 不等于把 Group 加入 Realm。若 Group 被授予 Realm membership，必须物化为每个成员的 Realm membership / MLS add 路径。

同一 Realm 中已经具备 MLS key 的成员，不能仅靠撤销 capability 来实现强读隔离。强读隔离必须切 Realm。

## 5. 通用对象 ID 规则

完整 ID 列表与 ID kind registry 见 [common-fields.md](./common-fields.md) §6。Realm / Space 相关：

- `ak:realm:<44-char-event-token>`
- `ak:space:<44-char-event-token>`

## 6. 规范性引用

- 公共字段：[common-fields.md](./common-fields.md)。
- Space hierarchy：[`space-hierarchy.md`](./space-hierarchy.md)。
- Realm links：[`realm-links.md`](./realm-links.md)。
- Strand / Message / track 语义：[strand-and-message.md](./strand-and-message.md)。
- Relation 基数与跨 Realm 规则：[relation.md](./relation.md)。
- authority-commit projection：[`../authz/event-auth-state-resolution.md`](../authz/event-auth-state-resolution.md)。
- `ak.strand.move` / current-value projection sync 编译：[`../sync/operations-sync.md`](../sync/operations-sync.md)。
- Realm genesis/profile/effective projection 与 Space schema：`artifacts/schemas/realm-genesis.schema.json`、`artifacts/schemas/realm-profile.schema.json`、`artifacts/schemas/realm.schema.json`、`artifacts/schemas/space.schema.json`。


### Space lifecycle 合同入口

`space` 的 lifecycle 以 contract registry 中对应 current state family 的 `transition_contracts` 与 Event `state_projection` 为转换真源；本节只定义对象组合规则，不复制转换表。`ak.space.archive` 与 `ak.space.restore` 共用单态闭合载荷 [`event-payload.schema.json#/$defs/space_state_transition_payload`](../../artifacts/schemas/event-payload.schema.json)（`{space_id, expected_commit_id, reason?}`，`additionalProperties: false`），其中 `space_id` 与 `expected_commit_id` 均为必填：治理站 MUST 在同一接纳事务锁定目标 `space` current state 并核验 `expected_commit_id == revision.commit_id`，版本失配返回 `failed_precondition` 且零写入。archive 只从 active、restore 只从 archived 发起；非法源分别返回 `space_not_active` / `space_not_archived`；终态操作对已终态对象返回 `space_already_terminal`。新的 same-state 写入不当作幂等成功，已接受 Event 的 exact replay 仍沿通用幂等合同处理。普通 update 只允许 active，不能隐式恢复对象。对象 redaction/terminal 优先于可逆 archive，restore 不能恢复已清除内容。缺对象或依赖时按 common-fields §5.1 保留 pending/replay。


Applet业务下放按[managed-governance §4](../authz/managed-governance.md#4-applet-授权来源与持续上界)执行。

Realm genesis的必填initial_encryption_backup_policy参与原Event ID preimage；当前策略及未来登记／未知拒绝规则见[可恢复内容 §1](../crypto-media/content-history.md#1-两个独立选择器)。profile／policy bundle／generic patch不得写该create-locked字段。

MLS 激活后，Space 创建或替换用户元数据须使用 `encrypted_metadata`，禁止同时提交明文 `title`、`summary`、`labels` 或用户自定义 `fields`。列表公开 WIP 策略仍只允许 Schema 登记的结构字段，不能作为空对象或自定义元数据的替代通道。仅更新排序或结构时保留原密文，无须重加密。
