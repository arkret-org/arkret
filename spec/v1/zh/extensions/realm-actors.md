---
title: Realm Bot／Ghost 与私有控制流
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

# Realm Bot／Ghost 与私有控制流

规范关键词遵循 [规范语言](../conformance/normative-language.md)。

## 1. 范围与身份


Bot 与受管桥接网关均由已安装 Applet Service 背书。仅 Service 使用经方法原生验证的 did:webvh 服务身份。控制流上的创建原件派生 `bot_id = retype("ak:bot:", create_event.event_id)`。身份为 `{kind:"realm",realm_actor_id:{realm_id,bot_id}}`，比较完整二元组，跨群不继承权限。Applet 保管端点 Ed25519、HPKE 与 MLS 私态。站点不持有这些私钥。Bot 无 Account、PCR、独立 DID 或个人备份仓。

### 1.1 Ghost Actor 与共享安装级单 MLS 叶子

Ghost 业务代发同时适用 Applet §4b、§9.1、§16 及本章 §8。每次接纳须冻结唯一安装、唯一网关及 Ghost 状态来源，不能以外部用户映射或当前网关代替。

**身份与资料。** 外部用户即使是机器人，也只用 `{kind:"ghost",realm_ghost_id:{realm_id,ghost_id}}` 表示。治理站按 §3.1 接纳 Bridge Service 原签的 `ak.realm.ghost.create`，由创建 EventId 换前缀派生 `ghost_id = retype("ak:ghost:", event.event_id)`。创建原件及已接纳的 `ak.realm.ghost.profile.update` 决定资料，`ak.realm.ghost.status.set` 更新按完整 `realm_ghost_id` 选择的 `realm_ghost_status`；两类既有行更新载荷均 **MUST** 携带必填且非空的 `expected_commit_id` 并精确匹配目标 `realm_ghost_status` 当前行的 `revision.commit_id`（失配返回 `failed_precondition` 并零写入）。初始状态为 `active`，可单独暂停（`paused`），退役（`retired`）不可逆。展示、提及和 §8.2 具名审计均使用完整身份，不得用网关 Profile、Realm principal 或命名空间命中推断归属。

**显示名。** Bot 预览的可选 display_name 和签名请求、Ghost 创建、资料更新和当前状态统一按 display_text_256 验证。省略保持省略。非 NFC、U+FEFF、空串、全空白、换行、控制符、禁止的双向控制符及超过 256 码点均非法。Bot 构造端本地拒绝且不发送。Bot 签名预览的非规范字节按 [服务 HTTP §8.2](../sync/service-http-binding.md) 返回 401 http_signature_invalid，只有通过前置认证和安装门的显示名违规才在签发或占用请求槽前返回 422 schema_violation。其它入口按各自传输门和业务 Schema 拒绝，不裁剪、不自动规范化。

**唯一映射。** 治理站在创建事务中以 `(realm_id, protocol, external_instance_id, external_user_id)` 唯一绑定 Ghost，键不含 Applet 或 Service。换桥必须沿用原映射、状态和历史归因，不继承旧网关凭据或授权。创建及当前状态的 `external_ref` 只用 `external_user_id`，第三方用户精确查询及命中响应的 `external_ref` 只用 `external_id`。同一 `protocol`、`external_instance_id` 下两者逐字对应，禁止别名、双写、类型转换、裁剪或大小写折叠。上述载体中的实例和用户标识以及创建 Grant 命名空间中的实例均须为长度 1 至 256 的字符串，禁止 `ak:` 前缀。精确查询仍须独立验证披露资格；本规则不改变 location 查询。

**持钥与入群。** 不得为单个 Ghost 签发 DID／SCID、控制或恢复密钥、Device、会话、KeyPackage、Welcome、设备队列或 MLS 叶。每个获准 Bridge 安装在每个目标加密作用域仅使用一个明确授权的受管网关主体、一台设备和一个活跃叶。须验证该安装与网关的确切绑定，不能凭 Bot 身份、Service 签名或相同 AppletId 推断。网关是独立 provision 的受管 `bot` 角色，Ghost 的外部作者身份不进入受管角色集合。同一安装和作用域存在多个候选网关、已撤权或缺少确切换绑证据时，必须拒绝接纳；仅能使用经当前安装及独立授权验证得出的唯一网关、Device 和活跃叶。独立 E2EE 加入授权、入群证明、Device 持钥证明、MLS Add、Welcome 与消费、队列和恢复均针对该网关，沿用受管主体分支。不得要求 Ghost 本人签署加入或将其显示为独立持钥成员。

**代发与验签。** 业务 Event 的 `actor_id` 为完整 Ghost，`executed_by` 为实际网关的完整 Realm ActorId，另绑定 `applet_id` 和 `authorization_ref`。治理站在接纳时核验当前安装、Ghost 活跃状态、真实网关端点及精确绑定 `(realm_id, effective_scope, protocol, external_instance_id, external_location_id, strand_id)` 的代发授权。加密持久消息按 `ak.encryption.epoch_content_aead.v1` 逐条抽取 32 字节随机 `content_key_salt`。接收端从获胜的 `mls_roster_authority` 网关叶重建 `C_item.producer`，验证覆盖完整 `outer_event` 的 AAD 和 `producer_proof` 原签。按 §8 用 `producer_signer_fact_digest` 核对实际网关 Device 的历史签名事实，按原签 Event 的 `actor_id`、`executed_by`、`applet_id`、`authorization_ref` 核对代表关系。授权、来源或代表关系不能确定时必须拒绝。

**撤销。** 单个 Ghost 暂停或退役立即阻断该身份的新代发，保留其他合法 Ghost 的代发和历史归因。安装撤销或网关失权立即阻断该路径，在实际持钥范围移除网关叶并换钥，不为每个 Ghost 分别生成 Remove。已交付的密文和密钥不能因此收回。

## 2. 私有控制流

Station 按 `ak.operation_bundle.station.applet.v1` 与 `ak.operation_bundle.station.applet_install.v1` 各自登记的操作提供入口，未声明相应包时拒绝该入口。外部服务独立声明 `ak.profile.applet_service.v1` 及适用扩展；Station 的操作包、外部服务的声明都不能替代 Realm 当前策略与安装授权。未启用入口的消费站仍须保留合法复制的 Realm Actor 和 Ghost 作者。

从未接纳控制提交的 Realm 不实例化控制流，不构造空流头。首笔提交从位置 0 建链。卸载或退役不能清除已有链、原签事实、审批与恢复账本。按[权威提交日志](../sync/authority-commit-log.md)既有保留和合法交接要求保全，披露限制不授权删除。不可见的控制流头不证明控制流不存在。

`scope_ref` 与 `stream_ref` 增加同形 closed 分支 `{kind:"realm_control",realm_id}`。
每个 Realm 至多一个，所有本 Realm 的 Applet 主体共用；不产生新 RealmId、独立成员集、authority root 或任期。
这只是控制 Event 的归属与隔离流，**MUST NOT** 被当作消息、Blob、Call、MLS、KeyPackage、
Device 业务授权、Sidecar 创建或通用 capability 的 effective scope。
管理权限在所属 Realm 核验，不给此流通用 read／write grant。

首个成功的 `ak.realm.actor.create` 或 `ak.realm.ghost.create` 原子初始化此流，position=0、previous=null；没有另一个 stream.create
或 Realm genesis。并发首建在当前治理方锁内排序，只能有一个 position=0。
未初始化流不出现在 handoff heads；初始化后 **MUST** 永久保留流身份、head 与历史，最后一个主体退役也不删除。
治理换任继续原 position／predecessor；各流独立连续，不制造全 Realm 总序。

本流 Event 是 `durable_event` 与 reducer input，接受必须有真实 StreamCommit；不是 actor-private 无 Commit Event。
普通成员的 snapshot、scan、subscribe 和复制权不含此流。不得用成员资格、公开 Profile 或业务 Event
反推读取控制流的权利。本合同只提供 §8 的 exact 材料操作，不新增公共全流 scan。
向获准主体提供 exact 原件会暴露该原件的 position；不得宣称这种披露隐藏了所有活动量，或把过滤结果当无遗漏证明。

## 3. 接纳、权限与审批

`ak.realm.actor.create` 必须是本群当前获准安装的 Service 原签，携带与安装、创建范围和请求精确匹配的管理员显式授权及适用审批。核验 registration_ref、service_id、applet_id、有效期、配额、请求唯一性与每个端点的持钥证明。创建使用 expected_commit_id=null，禁止预选 bot_id。仅精确重试返回已接纳终局，异体、过期或未授权请求零写入。

### 3.1 轻量 Ghost 创建接纳（normative）

`ak.realm.ghost.create` 是安装批准、安装 Grant、Policy 和创建 Event 的唯一动作。旧 provision 动作退役。
`ak.profile.applet_bridge.v1` 的初始签发规则要求持显式、当前有效 `ak.realm.admin` 的 issuer，
向已接纳且明确请求该动作的 Bridge Service 签发具体 Grant。Grant subject 是完整 Service ActorId，
资源是该安装的精确 `{kind:"realm",realm_id}`。同一 `authority_control.applet_authority` 约束
MUST 绑定 `applet_id`、`executed_by`（该 Service）、`registration_epoch` 和
`ghost_external_namespace:{protocol,external_instance_id}`。禁止通配或跨安装复用。单纯 owner/admin 聚合、
注册声明、业务代发权限或 Bot 创建许可均不替代此 Grant。持续许可在其有效期及适用配额内逐次求值。

治理站 MUST 验证原签 Event 的 producer 是该 Service，验签方法来自当前 accepted registration。
payload 的 applet_id 和 authorization_ref MUST 分别等于 envelope 对应值，Grant 必须精确是
该 Event 引用的 Grant；不存在其他 Grant 搜索或 fallback。目标 Realm、Event 的
`{kind:"realm_control",realm_id}` 与 Grant 安装的 Realm 一致，外部身份的 protocol 和
external_instance_id 必须分别与 namespace 精确相等。Event 由 Service 自身签发，MUST NOT 携
`executed_by`；Grant 约束内仍必须携该字段。账号、Bot、Ghost、网关 Device 原签均不能代替 Service。
不得要求 Ghost 提供受管主体候选、DID 控制者证明或独立设备。此创建动作不授代发、资料更新或状态管理。

接纳时重核当前安装、registration 实例、Grant／依赖、期限、适用 Policy 和配额。无有效安装按
Applet 入口的 `applet_registration_unauthorized`／`applet_revoked` 区分；Grant、命名空间或执行主体
不匹配用 `capability_denied`，结构不符用 `schema_violation`，配额失败沿约束规范。
Policy 要求逐条审批时，使用现有 self Event submit 的 `EventAdmissionSubmission.approval_signatures`，
由具备显式 `ak.realm.admin` 资格的批准人签准精确已签 Event。消费时再核资格、目标、时窗和当前
Policy。缺少或无效的材料按既有审批失败规则拒绝。原 Applet transaction 不承载逐条审批签名；
在该入口命中逐条审批要求时拒绝该项，不得当作持续许可。两入口都执行同一创建 reducer。

治理站 MUST 在同一事务中写入真实 Event／Commit、唯一映射、初始 active 行及适用配额扣减、
审批消费。验证失败零业务写入。精确且可披露的原请求重试复用原 Commit 且不重复扣额；
另一 Event 争占同一外部元组返回 `duplicate_conflict`，不附其他安装的原件或状态。
`realm_control` 的使用仅限本事件的持久位置；Grant 的安装资源仍是 Realm。

## 4. Current、CAS 与派生

控制流仅归约一条 `realm_actor_state`，selector 为完整 ActorId。创建写入安装标识、服务与登记原件、profile（含 `display_name`、可选 `avatar_blob_ref` 及可选 `applet_interaction`）、active_endpoint_keys、control_generation="0"，治理与所有者状态均 active。`profile.applet_interaction` 缺省等价于 `"private"`；携带时 `effective_scope` MUST 精确等于 `{kind:"realm",realm_id}`，从缺省或 `"private"` 设为 `"public"` 时治理站在同一接纳锁内核验所属协作群当前 Applet 管理 Policy 的 `publish` 门。后续按同一行最新 StreamCommitId 严格比较 expected_commit_id，缺证、失配或溢出拒绝。未指定字段从前态保留。接纳、状态更新、旧凭据失效、排除屏障与投递入队在同一存储事务完成。

`ak.realm.actor.status.set` 的 governance 门仅由获授权管理员写，owner 门仅由现任 Service 原签写。两门均为 active 方有业务权，任一 paused 立即停权，任一 retired 为不可逆终态。停权、卸载、移除持钥端点或管理权变更立即撤销受影响会话、派生授权、排队交付及租约，并推进涉及旧活跃叶的每个作用域 key_access_revision，获胜 Remove 追平前禁止新应用密文。

## 5. Device、HTTP 与业务身份

受管 Bot 和桥接网关仅能以专用端点认证读取和确认自身作用域的 Welcome，禁止 Account 订阅。本地、复制及交接入口在写入前核端点与分支，非 `mls_welcome` 整批拒绝。混页或未知类型触发告警并隔离受损路径，整页不得处理、确认或无休止重拉。

Service 管理身份与 Bot 业务身份必须分离。业务原签来自当前 active_endpoint_keys 中唯一 device_id 对应的 Ed25519 键。历史和实时验证均核所属群、端点原件、管理世代及权限，协议中引用设备授权原件的位置使用引入该键的创建或更新 EventId。只允许所属协作群。Bot 与桥接网关不使用账号备份接口。私态永久遗失须换新端点重新入组，仅处理新授权范围内的后续消息。

## 6. 创建与控制更新签名

`ak.realm.actor.update` 省略 new_service_id 时由现任 Service 原签，只能更新 profile 或整体替换 active_endpoint_keys。新键逐一证明持有，device_id 与公钥分别去重，禁止用已撤销键充当新端点。持钥证明以 Ed25519 签署 UTF8("ak.realm_actor_endpoint_possession.v1\n") 与 RFC8785_JCS({scope_ref,kind,device_id,payload}) 的拼接。payload 排除各端点 possession_signature 与 new_service_acceptance_signature，以免签名循环。Service 原签覆盖含证明的完整 Event。撤销键不影响已接纳历史验签。

## 7. 管理 Service 转交

Bot 暂停或退役、设备删撤或轮换、管理换代、Applet 卸载或 runtime 围栏、成员移除均须在阻断本地接纳与出站的同一事务推进公开 realm 流的 current_key_access_revision。按[Signal 准入](../sync/signal.md)校验获胜提交覆盖该修订。Remove 前拒绝落后提交，Remove 后拒绝已移除叶。交接后仅当前治理站可作为受管 Signal 来源。

现任 Service 的更新和 owner 状态命令不得在 Event 上携业务 authorization_ref。治理站核验当前安装、注册实例、Service 原签和同一 Bot 的当前管理关系。仅在这两类私有原件的 ServiceHistoricalSigningKey 中，authorization_ref 记录该 Bot 的 realm_actor_state 前态来源 CommittedEventRef，必须属于本群控制流，且 commit_id 等于原签的 expected_commit_id。此来源不授予业务权限，不替代移交所需的治理许可。

带 new_service_id 的更新仅允许前态 owner_status 为 paused，现任 Service 原签申请移交给同 applet_id 下不同且已安装的有效 Service。management_authorization_grant_id 须来自本群治理方并精确绑定 bot_id 和 new_service_id。核验新端点集持钥证明及新服务 new_service_acceptance_signature。域标签 `ak.realm_actor_manager_acceptance_signature.v1` 加换行，拼接 RFC8785_JCS({expected_commit_id,bot_id,new_service_id,new_registration_event_id,next_control_generation,active_endpoint_keys})，由新登记服务签署。缺任一材料拒绝。

同锁重核所有条件，next_control_generation 必须恰为当前加一。单事务替换 service_id、registration_ref、端点集和管理世代，执行 §4 的撤权与排除，保留 paused，禁止继承旧会话。历史按世代与接纳位置保留服务、登记、端点键及验证方法绑定。跨 Applet 不允许移交。

## 8. Exact 控制材料与历史验签

`ak.self.realm_actor.material.read.resolve.v1` 仅允许当前获授权的精确目标读取。current 返回同一切面的状态行及来源，event 返回原件、提交和历史生产者事实，request_status 按原请求摘要核终局。治理站签署请求摘要、nonce、调用方、治理任期、权威头和短期有效窗口，接收端逐项核验并拒绝错目标、错代、超时与重放。历史验签不得以今日安装或今日键替代接纳时绑定。

### 8.1 Account 跨站私有审计材料读取（normative）

Account 调用自己的账号 Station 的 self material 入口。目标 Realm 在外站治理时，账号 Station **MUST** 使用
`ak.peer.realm_actor.material.read.resolve.v1`（`POST /_arkret/peer/realm-actors/material/resolve`）。closed 请求按顺序为
requester_account_id（完整 AccountId）、request（原 self material 请求），定义见
[peer_request](../../artifacts/schemas/realm-actor-material.schema.json#/$defs/peer_realm_actor_material_request_body)。不能向外站转发 bearer、
SessionGrant 或 DPoP，不能把服务器身份当作 Account，不能补造读 Event 或改用普通 scan。

账号 Station 先认证实际 Account 与当前 session／Device，从认证结果构造 requester_account_id，验证目标 Realm
当前治理链与目的站；按既有 S2S 场景签完整外层请求、operation、source／destination 与重放窗口。
治理 Station **MUST** 验证 requester_account_id.station_id 等于已认证 Source-Service-ID，且自身为目标 Realm
当前治理站。来源站只能声明本站 Account；授权求值主体是完整 AccountId，而不是承运 Service 或单独 principal_id。

治理站在同一 Realm cut 核精确 `{kind:realm_actor,actor_id}` 的 `ak.realm.actor.audit` 权限、生命周期、适用 Policy、
材料完整性及披露边界。管理权限、管理员标签或成员资格不隐含 audit。无目标与无权限同 not_found；私态未完整导入、
治理未决等不能签成功或 never_written，返回 unavailable。Account 同站读取执行相同审计检查。

Bot 与 Ghost 的 `current` 请求用 `selector` 指定单个选择器，成功响应以 `material.entry` 承载唯一对应的当前值和来源。两者均为对象。
成功响应复用本节原 outcome 与签名上下文。request_digest **MUST** 绑定内层 request，request_nonce 原样返回，
requester_actor_id 为来源站认证的完整 Account Actor；外层 requester 绑定由 S2S 请求签名负责。轻量 Ghost 请求使用 §8.2 的具名权限和披露门。当前治理任期、
控制流 head、结果原件与签名规则均不变。内层、外层请求及响应各最多 4 MiB；恰好一个同主体 selector 和最多
60 秒且不超过相关授权窗口的原预算继续适用。不得截断签名材料。

账号站交付前 **MUST** 验证治理链、治理方签名、实际 requester、目标、nonce、内层 request_digest、结果、任期与时窗，
并再次确认原 session／Device 有效。已观察到新治理任期或相关撤权时丢弃结果；无法确认则关闭。远端授权 cut 与本地
最终交付分别线性化，不宣称跨站原子事务。响应使用 no-store，不成为写权限租约。治理站负责供给 peer，账号站负责
消费；支持声明遵守 operation bundle 的全部可达规则。无法供给 peer 不得降级到外站 self 或副本推测。

本分支只承运真实 Account 已有的精确审计权限。`ak.self.realm_actor.material.read.resolve.v1` 只接受现任管理 Applet Service 的服务签名或经认证且具有目标对应 `ak.realm.actor.audit` 或 `ak.realm.ghost.audit` 权限的 Account。受管设备不能选择该操作，控制 Event 的作者资格须独立验证。
不新增列表、私钥读取或主体迁移，不改变普通 Account／组织／个人 Agent 的 DID、PCR 与设备规则。

### 8.2 轻量 Ghost 的具名审计（normative）

复用 §8 的 self／peer material 操作与签名上下文。Ghost 分支在请求和签名响应中携完整
`realm_ghost_id:{realm_id,ghost_id}`；只接受 `material_kind=current` 或
`material_kind=event`。current 请求恰含一个同 ID 的 `realm_ghost_status` selector。
event 请求携完整 `CommittedEventRef`，仅接受该 ID 对应的实际 Ghost 创建、资料更新或状态设置
原件。创建原件可独立于 current 读取；其目标按原接纳 EventId 派生，其余原件核 payload 的完整 ID。
禁止跨主体混读、查询全部及通过外部身份或裸 GhostId 搜索。

治理站在同一 cut 对已认证完整 Account 核具名 `ak.realm.ghost.audit` Grant，资源只接受
`{kind:"realm_ghost",realm_ghost_id}`，逐字段比较整个 ID 与当前治理 Realm，同时核授权生命周期
和适用 Policy。Bot audit、管理权、成员资格、Applet 安装或 transaction 回执不产生此权限。
同站执行相同门禁；跨站沿 §8.1 绑定实际 Account 并由当前治理站签发。账号站在交付前核响应和
真实会话／Device。已观察到相关撤权或新任期则丢弃结果，无法确认则关闭。

current 必有同 cut 的唯一 `present` 条目，带真实 `source_ref`，逐字匹配状态行 revision、所属
Realm 的 `realm_control` 和控制流 head 上界。创建后的 Ghost 缺当前行或缺来源原件时返回
`unavailable`，不得签 `never_written`。event 返回原 Event、原 Commit 与接纳时 producer fact。
外层签名继续绑定请求摘要、nonce、真实请求人、目标、任期、head 和时间窗口，最长 60 秒且受授权
窗口限制，使用 no-store。无权限、无目标或目标引用不属于该主体时统一呈现 `not_found`；
权威材料缺失或未完整导入时 `unavailable`。材料只证明具名返回的事实，不证明整段历史的完整性。

Applet transaction 成功或部分成功回执以 `committed_event_refs` 指向本次实际接纳的
`realm_control` 原件。该回执归受认证的提交方，只证明本次交易的接纳结果。
当前状态、创建原文和历史签名事实须通过上述 Station 授权读取。保留 §8–8.1 的 Bot 分支和撤权边界。

### 8.3 受管 Bot 公开表面按次披露（normative）

认证向量 `ak.vector.applet.command_discovery.v1` 覆盖本节。普通协作群成员通过既有 `ak.{self,peer}.current_state.read.exact.v1`（`stream_ref={kind:"realm",realm_id}`，`selector={kind:"applet_public_bot_surface",actor_id}`，定义见 [`exact-current-state-read.schema.json`](../../artifacts/schemas/exact-current-state-read.schema.json)）按已知完整 `ActorId.realm` 读取受管 Bot 的最小公开交互表面。治理站在同一只读权威切面核验：调用方为本协作群当前有效 `join` 的账号读者（拒绝 `DirectConversation`/PCR/Sidecar）；目标 Bot 当前 `member_state == "join"`；`realm_actor_state` 的 `owner_status` 与 `governance_status` 均为 `"active"` 且 `profile.applet_interaction` 对本群为 `"public"`；绑定的 `(applet_id, service_id, registration_ref)` 属于当前活跃安装实例（存在有效安装 parent Grant、未立起 `runtime` 围栏、声明 `ak.profile.applet_commands.v1` 且携带 `manifest.command_catalog`）；适用 Applet 管理 Policy 对 `serve` 未判定 `deny`；按是否未立起 `widget` 围栏且携带 `manifest.widget` 计算 `widget_commands_allowed`，过滤后的 `allowed_command_keys` 非空。全部成立时返回 `status="applet_public_bot_surface"` 闭合视图（`surface.profile` 仅承载 `display_name` 与可选 `avatar_blob_ref`）；任一条件不成立统一返回 `404 not_found`（严禁返回 `never_written` 或披露 `active_endpoint_keys`、`control_generation`、未公开／暂停主体与 `realm_control` 流头）。跨站成员由账号站 H 经 peer 精确读向当前 G 请求并核验当前治理权威、任期、流头及本地会话有效后交付。

## 9. 治理交接与验收

`ak.vector.realm_actor.contract.v1` 覆盖创建派生身份、管理方接受签名和精确材料。

治理交接必须完整导入控制流、状态行、历代服务与端点的签名事实、审批、领取账本和幂等终局后才可激活。不得导入 Applet 私钥或私有 MLS 状态。

## 10. 换钥与故障隔离

端点损毁不授予服务绕过 §6 或 §7 的权限。无法取得现任服务原签时只能停用旧身份并按 §3 另建新身份。旧主体不能阻塞其他主体的协作，已知失权的持钥叶仍须按 §4 排除。

## 11. MLS 领取与跨治理交接续跑

交接必须在同一切面迁移所有未到期 token（含已全页终结）的原序映射、原始期限、授权实例、去重账本、终态与未结容量预留。新治理站确认导入完整后方可激活，缺账不得接管。旧页下标的解释和按项释放语义不变。

本节只补充 Bot 与受管网关的 Device 分支。普通 Account／Agent 的账号所属 Station、领取／入群证明
与 consume 规则保持原合同。本节是 mls-keypackage-claim §1、encryption-and-audit §2.2 中固定账号 Station
规则的明确 Realm actor 分支；不能把“固定账号站”检查直接应用到 Realm actor，也不能全局删除该检查。

### 11.1 完整领取身份与原生授权

`keypackages_claim_request_body` 与 `peer_keypackages_claim_fields` 的 Realm target
使用 `target_actor_id`（完整 realm ActorId）与非空 `target_device_ids`；与 Account／Agent target
严格互斥。Realm requester 使用 `requester_actor_id`，其 `requester_authorization.kind=realm_device`，
仍携真实 requester_device_id、device_authorize_event_id、verification_method、signed_at 与 signature。
不得携 requester_account_id 或 Agent 身份；完整 ActorId 位于原 unsigned request 中，不能只签裸 principal。
Account Device 与 Agent 原分支不得携 Realm 身份字段；缺身份或混合分支必须拒绝。

任一端为 Realm actor 时，claim_kind 必须是 realm_membership；所属 RealmId 必须等于
intended_scope，实际 group／effective scope 只可为该 Realm。禁止个人 PCR、
DirectConversation、Sidecar 和 realm_control。原 requester 签名与服务请求签名覆盖完整 closed 请求及
现有 service_binding；新增字段不得从签名投影、request digest、幂等或限速键中排除。双方继续核真实
Device key、授权实例、generation、双 gate、manager、当前安装／grant、成员／邀请条件与 Policy。
同 Realm 并不自动授予读取、领取或加入权限。

Realm requester 核验外站普通 Account Device 时，使用 device-key-directory §1.2.1 的
`ak.peer.keys.read.lookup.v1` Realm requester 分支，由当前治理站签服务请求；只允许同 Realm 的
`mls_group_admission` 用途，目标仍为普通 Account Device。此扩展只闭合既有领取后的来源设备核验，
不新增 Bot 专用 MLS 权限或人工审批。普通成员客户端与 Realm Device 均沿用既有
`ak.mls.commit`、当前 membership 与 policy；MLS Add／Welcome 不替代成员准入或目标设备授权。

Realm target 的领取 CAS 权威是该 Realm 当时的 current governor。它在领取成功事务中从已验证治理状态
派生 `claim_authority_ref`，同时写入原 `peer_keypackage_claim_receipt` 与每条 `keypackage_claim_record.claim_attestation` 并纳入各自签名。
该引用复用 StreamCommit.authority_ref 类型，不由 requester 自报；必须能通过原 governance genesis／change
和连续 handoff 证明在 claimed_at 确实由 `claim_attestation.issuer_station_id`（等于 `receipt.destination_id`）治理该 Realm。Account／Agent target 的
receipt 与 `claim_attestation` 均不携该字段。首次领取必须将 exact request、receipt、claim records（含单条 `claim_attestation`）、当时的完整已验签发 Station
方法历史与原治理来源同时耐久保存；只保存一个 authority ID 或未签名 verified 标记不够。

### 11.2 分别验证领取与入群证明

Realm actor 的 Add 仍由有权 MLS 参与方生成并签署，治理 Station 不取得成员 secret 或代签。
实际接受该 Add 的治理 Station 在原接受事务内核验 exact claim、原 `claim_attestation`、原 receipt、授权实例、public MLS
transition、全部 Welcome 与 2 MiB 名册页预算，在同一接受事务将 `proposal_wire_base64url`、原签 `claim_attestation`（含原 `claim_authority_ref`）与原领取时冻结的 `claim_issuer_resolution` 原子写入历史名册。
不能由当下治理方重写领取日期、领取权威、`claim_attestation` 或原回执，也不能用当前允许代替 Add 接纳时的历史依据。

`roster_add_record` 统一保留原领取时签发的 `claim_attestation` 与完整验证并冻结的 `claim_issuer_resolution`（`service_id` 等于
`claim_attestation.issuer_station_id`，在 `claimed_at` 验原 `claim_attestation` 签名）；Add Commit 的流位置、epoch、Proposal 与接受后治理署名由治理 Station 的 `roster_manifest` 签名绑定。
正常 key 轮换不能以今日 DID key 替换原历史方法。Account／Agent
record 同样携 `claim_attestation` 与 `claim_issuer_resolution`，但不得携 Realm 专用 `claim_authority_ref`。所有实际存在的 record 字段均进入原 ordered records_digest 和 manifest 签名。

领取方与 Add 接受方（或后续 roster 签发方）不同，必须属于**同 Realm 已验证的连续治理历史**：原领取 `claim_authority_ref` 与 `claimed_at` 对应
旧治理方；Add Commit 的 `authority_ref` 及 `roster_manifest` 原签名与接受／签发截点对应当前治理方。治理方、own Station 和获准审计方
必须验证原 authority bundle／完整交接链及 exact Add 来源，缺失／分叉／错误 Realm／时点不符均拒绝。
新治理方还必须在激活前实际导入完整私有 claim ledger 与 `claim_issuer_resolution`，接受 Add 时锁内核 exact claim 尚有效且未被消费、
取消或绑定别的 Welcome。只验两份 Station 签名、只比较 ID、只持交接摘要，均不能代替这些检查。
相同签发 Station 也必须检查原领取与 Add 的治理来源，不能靠 core 相等忽略中间换任或原件冲突。

原领取完整历史随同私态交接，不能要求已退出的旧站在交接后再次在线签发新证明。受权 roster read 仅披露
该 record 的必要历史 `claim_issuer_resolution`；不披露完整 claim batch、私有移交 manifest、nonce、其它主体库存或私钥。
原 authority bundle 的签名承诺和来源验证不因此获得普通私态读取权。

普通客户端仍从已绑定的自己 Station（Realm Device 为当前已验证治理站）的认证 self 结果消费
`manifest_signing_key` 与 `claim_attestation_signing_key`，分别将原 verification_method 的无网络 core 投影绑定到
`manifest.governance_station_id` 与 `claim_attestation.issuer_station_id`；realm 分支允许两者分属同 Realm 不同任期的治理站。
两份历史签名、全名册 `claim_id` 唯一性、完整记录摘要、原请求 selector、Add Proposal／完整 ActorId／Device／`keypackage_ref`／leaf key 和 RFC MLS
验证仍全部独立执行。客户端不执行方法历史 verifier，也不因本合同接受第三方自报公钥；Station 必须先完成
上述历史治理验证。缺证时整份受权 roster 为 revision_unavailable，不能只返回容易验证的记录。

已有 2 MiB peer／完整 self 页双预算、每页最多8条与不能拆单条 record 的规则保持；计算边界必须包含
完整 `claim_issuer_resolution`、实际签名、所有引用及公钥投影。单条超限在 Add 接纳时即零写入拒绝，已存缺损仍整体 revision_unavailable，不截断历史、
不跳项或引入由 verification_method 猜路由的网络补证。realm record 的新增字段不得绕过 records_digest。

### 11.3 Consume、未知结果与连续交接

claim 接受后响应丢失时，继续使用原 peer claims/query 的 claim_request_token 与 request_digest 精确恢复。
若 Realm target 的目的站已经交接，请求发往当前治理方；若 Realm requester 的来源站也已交接，当前来源
治理方可凭该 original request 的完整 requester_actor_id、同 Realm 连续治理链及自己的实际导入请求账本
恢复结果。接收方从已移交的原请求核该资格；不能仅凭新 source 身份、相同 request_id 或相同 AppletId 放行。
原 source_id／destination_id／参与者签名／request digest 保持原字节，查询采用当前传输认证；这只恢复
已登记的精确结果，不允许旧 destination 的未知原请求在新站作为 fresh claim 执行。未知仍返回 unknown，
不得伪造 never_claimed、把未到期意图重造为新领取或凭过期 HTTP 凭据继续请求。

同一可交接 Realm 的 Device 作为请求者、外站普通 Account 作为收件人时，后继 G 可在首次 Add 复用旧治理任内成功取得的领取。激活前须完整验证并实际导入原请求及参与者签名、原响应、单条证明、H 在 `claimed_at` 的历史方法材料及相应来源 journal。保持请求者身份与原签 `source_station_id`。G 在 Add 接纳事务重核当前设备／成员／J、group、期限、本群消费槽和页预算。来源只按连续治理交接链认证旧任期；缺原件、错 Realm、缺链或旧站已无来源资格均拒绝。已知未终结结果仅恢复原尝试；已确认过期、撤销或换世代须先记录终态再以新资格领取。外站 H 继续保管其私有领取 ledger。
受权历史读取时，own Station 与独立审计者按 H 在 `claimed_at` 的历史方法验原证明，另核 Realm 请求者与原来源站在领取切面的治理资格，再核 `manifest.governance_station_id` 在 `issued_at` 的签发资格。合法交接时旧 source 与新 manifest 签发站可以不同。普通客户端按 §11.2 消费已核历史公钥并独立验原签。

Realm recipient 的 durable receipt 中 `recipient_id` 固定等于该 claim 原 receipt.destination_id，
表示历史领取权威；完整 recipient_actor_id 和 Device／authorization／claim／Welcome 绑定照旧。
它不是 HTTP 目的地。新的 consume 请求及结果恢复直达已验证当前治理 Station，以新鲜凭据按现有
HTTP 场景认证；不得为了适配新路由改写已经签署的 payload、请求摘要、claim_id 或旧回执。
Account／Agent 的 recipient_id 仍按原固定 Station 合同。

新治理方在同一接受事务核实际导入的原 claim、Welcome digest／binding、Device、当前 generation／撤销、
Realm scope、授权、原获胜 Add 严格早于 claim 期限及未终结状态。获胜后首次迟到 consume 按 mls-keypackage-claim §1.2.5 履行，交接不延长首次 Add 的期限；
已接受 exact consume 重试先核当前认证和披露权，再返回原首次 consume receipt 字节，不再次消费、
不重签原结果、不从当前投影补造过去成功。响应丢失不等于未执行，不能换 claim 或换请求来猜测结果。
新签发 consume receipt 由实际当前治理方签署，历史 recipient_id 仍指原 claim issuer。

已接受 Add／attestation／Welcome 在交接中保持原件；后继 governor 不重新接受历史 Add。
原 claim receipt、unsigned request、原历史方法、领取治理来源、未终结和终结 ledger、accepted Add／
attestation、Welcome 绑定、queue／ACK／cursor 与 consume 原结果都必须在同一冻结 cut 纳入实际导出、
导入与重新导出比对。management_private_state 的私有 canonical 导出包括这些域，即使某域为空也要
可验证；其现有加盐摘要由双签 handoff 覆盖，不新增公开库存面。

首次核销的签发记录、接受任期、签时方法历史与原签公钥 MUST 随原账本在同一 cut 受清单承诺，完整导出、导入、复验并在后续交接再导出。接管方须分别校验领取与核销来源，重建完整 F 并验原签，按原签发记录生成 self 两成员投影，不得要求旧站在线。例如 G1 领取、G2 核销、G3 激活后恢复时仍使用 G2 核销方法。同站换钥同理。该条不扩大 Human 或用户管理 Agent 的交接资格。

旧站冻结后不能接受新的 claim／Add／consume；新站实际完整导入并激活前不能接受。未迁入原件／
方法历史／ledger、重复消费、缺 Welcome 绑定、原权限失效或与当前 scope 不符均零效果拒绝。
多次交接保留原领取权威及全部连续交接证明，不把最近旧站冒充原签发者。治理转移本身不增删 MLS leaf、
不撤销合法 Device、不自动重新领取，不改变主体身份，也不豁免独立 MLS 安全收尾门。

具名验收为 RA-CLAIM-1 和 RA-HANDOFF-1～6：完整身份正反例、旧 claim／新 Add、已接受 Add 的后继读取、
consume 未知结果精确恢复、错误链／缺库存／过期／撤销零效果、连续交接与冻结竞态、普通账号回归及隐私预算。
schema／真实双签 KAT／参考状态机分别报告，不算真实数据库或双站生产联调通过。

端点交付确认须独立核验和持久化，按 `ak.vector.sync.delivery_ack.v1` 检查，账号游标推进不得替代交付确认。

受管端点与 Ghost 材料分别按 `ak.time_tolerance.realm_actor_material.v1`、`ak.time_tolerance.realm_ghost_material.v1` 核验有效期。接任签名时间按 `ak.time_tolerance.actor_new_service.v1` 校验。
