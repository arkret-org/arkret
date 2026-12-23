---
title: Service HTTP Binding
status: candidate
normative: true
stability: v1
updated: 2026-12-11
see_also:
  - authority-commit-log.md
  - service-api-schema.mdx
  - ../conformance/normative-language.md
---

# Service HTTP 绑定

规范关键字按[规范语言](../conformance/normative-language.md)解释。HTTP path、method、operation ID、request/response schema
和错误映射的唯一机器真相源是 `operation-registry.json`、`arkret-service-api.openapi.yaml` 和
`operations-error-mapping.json`。本页只规定 authority-commit 切换后的绑定边界，不维护一份并行端点全表。

**章节编号是稳定引用身份（normative）**：本页的编号小节都是正文，各自承载自己的完整义务。
编号是供其它领域页稳定引用的身份，不表达阅读顺序，MUST NOT 被理解为「只保留号、内容在别处」的占位别名。
引用本页某节即引用该节正文。

## 1. Surface 分层

响应绑定按调用身份分流。主人设备和 Agent Runtime 使用 SessionGrant 与 DPoP；发行方分支使用已登记的 owning Account Authority HTTP Message Signature、Source-Service-ID 与 Destination-Service-ID，签名覆盖调用方法与目标，由接收方按唯一 HTTP 绑定确定精确操作。目标 Agent 本身不提供发行方权限。三个成功投影的结构和当前授权验证见 [Agent key management §3.6](../identity/key-management.md#36-agent-key)。

- `/_arkret/gate/*` 是无 Realm 会话前置流程；它不能接纳 Realm Event。
- `/_arkret/self/*` 由已认证主体调用其登记的 own Station：Account 使用自己的 Account Station；Realm Actor 仅在明确登记的原生角色中直达所属 Realm 当前治理方，不伪造账号或授予一般 Service self 权。
- `/_arkret/peer/*` 只用于验证过的 Station-to-Station 转发、复制和计划 handoff。
- `/_arkret/open/*` 只返回明确登记的公开对象；返回 locator 不等于证明 authority。

所有非 `open` 端点必须在解析大型 body 之前执行身份、audience、重放窗口和字节上限检查。
未授权的 hidden Realm/Sidecar 必须使用不可枚举的统一失败形态。

HTTP 请求和 WebSocket 握手 MUST 在路由、认证和限流前丢弃外部 Forwarded、X-Forwarded-* 和 X-Real-IP。只有显式配置且经验证、先清洗再重写的代理可提供入口信息。按直连、静态配置或该代理确定外部 origin，签名目标无法重建时拒绝。DPoP htu 去掉 query 与 fragment，HTTP 消息签名独立重建各覆盖组件，禁止复用裁剪 URI。来源取可信边界观测地址，未确定时共用保守预算。

open resolve 和昂贵 gate 操作 MUST 在昂贵解析和在线签名前按可信来源、操作和全站并发上限准入。describe 的 rate_limit_policy 公布可见限额和退避，不公开内部池实时占用。耗尽时按操作限流，零签名且不可枚举。解析只缓存已验证的不可变前缀，成功断言必须重新绑定本次 request_nonce、当前任期、身份和 head，禁止公开 Human PCR。

## 2. HTTP 端点与 Event 提交

### 2.1 REST API 命名空间组织

`gate/self/peer/open/root/edge/find` 七个前缀表达认证与网络边界；`/_arkret/describe` 是独立的 server 元描述入口而非第八个 trust surface。路径和各 transport 命名见 [`api-conventions.md` §2.4.3／§2.4.4](./api-conventions.md)。这些前缀与入口不改变同一 operation 的 typed schema 和 authority-commit 语义。

#### 2.1.2 Account authentication

Account 认证和 session grant 在 gate/self 边界完成，不因其成功而绕过 Realm Event 的 authority commit。

### 2.2 端点契约规则

每个端点必须绑定唯一 operation ID、request/response schema、auth profile、body class 和错误集。

#### 2.2.2 Service authentication

Station-to-Station 请求必须绑定 exact source/destination service identity、operation ID、body digest 和重放窗口。

#### 2.2.3 Deployment-internal channel

公开 `/_arkret/*` 仅接受每项操作已登记的认证分支，部署内部凭据不得作为备用 Bearer 访问公开路由。独立部署的 Account Authority 与 Station 通过内部认证通道双向验证服务签名，不共享私钥或直接读取对方账本。

`peer_submit_request_body` 的 `authority_forward` 由 H 以 RFC 9421 服务签名覆盖完整正文。H 经人类设备或 Agent 会话受理时 MUST 在顶层附该请求已核验的 `session_anchor_at`，禁止添加到可复用活性证明、MIMI 设备证据或已提交复制。G 验签后按 [受限会话时间](../authz/constraint-schema.md#323-时钟体验与验收normative) 在本地接纳点求值。H 转发的起点不证明当前签发方时间；G 无本机发起的绑定采样时，须独立证明相对签发方的同步误差上界。仅实际认证分支与主体均证明无会话时才豁免。设限且来源不明或缺起点时返回 `403 capability_denied`。普通入群的领取证明与其历史解析在 Add 的 `mls_add_claim_sources` 内按[设备生命周期 §9.3](../crypto-media/device-lifecycle.md#93-普通-mls-join-admission-与补偿normative)验证。

同一 Station TCB 内部的函数、RPC、标准认证 provider API、journal 与 outbox 都是实现细节，不登记 canonical
operation，也不得借用 peer operation 假装成跨服务互操作。实现 MAY 为拆进程或拆库选择私有认证与恢复机制，
但其内部请求、receipt 和中间态不得进入 operation registry、HTTP binding、schema、fixture 或 conformance surface。

所有部署都必须在公开 operation 的边界上给出相同结果：current-device、generation、revocation pending、proof、
session/DPoP 与 intent 的判定 fail closed；成功的 Event、唯一 StreamCommit 与 terminal outcome 可 exact replay；
未知或不确定内部状态不得扩大公开信息。只有确实跨独立 service identity 与治理边界的调用才使用本章的
Station-to-Station binding。

#### 2.2.4 请求材料供给闭合（normative）

**供给闭合律：合同中出现的每一个"需要"，必须在 machine-readable 合同里有一个登记在案的
"从哪来"。** 对每个 operation 请求 schema 的必填输入，其来源 MUST 落在以下封闭集合之一，
不在集合内即为合同缺陷，release gate 拒绝：

1. **调用方自产**（client_local）——调用方本地生成或签署的材料：自签 detached-JWS /
   Data Integrity proof、本地密钥与密文、自由内容、协议参数、幂等键与 nonce、对自己所
   授权内容的摘要，以及**签发者就是调用方本人**的签名声明（如 join-policy 的
   applicant/reviewer receipt）；
2. **已登记供给**（supplied）——某已登记 operation 响应、或客户端经 sync 可达的 event
   payload，按 **`$def` 同一性**返回同一对象；仅当字段为**无 `$ref` 的内联标量**时才允许
   按**字段名逐字一致**供给（echo 纪律，见下），`$ref` 对象不得靠同名字段跨域冒充；
3. **带内绑定**（in-band binding）——开放对象仅当兄弟成员以 const 声明其封闭 schema 身份
   （`request_schema` 模式）、或以 `canonical_bytes_base64url` + digest 钉死字节时放行；
4. **结构面规则**（structural surface）——`ak.peer.*` / `ak.edge.*` 的提交方是服务器 /
   applet host，本地投影即来源；`ak.open.*` 是带外 handoff 面（二维码 / 外部协议），
   输入按定义来自 HTTP 合同之外；由 DID log 读取面按方法自有形态派生的引用
   （`did_generation_ref` 等）视为已供给；
5. **具名例外**——登记于
   [`tools/data/registries/request-material-supply-exemption-registry.json`](../../../../tools/data/registries/request-material-supply-exemption-registry.json)，
   disposition 封闭为 `external_form` / `open_finding` / `deferred_supply` 三值；
   `open_finding` / `deferred_supply` 行 MUST 引用 `arkret-work` 中仍存在的评审条目锚点，
   对应缺口闭合时 MUST 同变更删行；结构性类别 MUST NOT 以例外行承载——例外表只收
   逐条人工背书的个案。

配套规则：

- **无形状必填禁止**：`additionalProperties: true` 且无任何 shape 成员的必填对象，除非命中
  第 3 类带内绑定或具名例外（`external_form`），一律拒绝——散文描述不是形状。
- **echo 容器纪律**（002 / 010 落盘形态的提升）：读取面为下一步写入交付材料时，MUST 使用
  专用容器（如 `next_prepare_input` / `next_replace_input`），**成员名与写入面消费的字段
  逐字节一致**；时态语义由容器名承担，MUST NOT 引入改名映射。读取面缺料时**省略容器即
  "当前不可 author"**，MUST NOT 为此新增错误码或状态枚举。
- **交付形态选择指南**（non-normative）：验证方自持的状态快照优先不透明游标（CAS 载体）；
  对端签名事实优先返回完整签名对象使客户端可自行验证；跨信任域提交的证据 MUST 由服务器
  在 server-to-server 一跳承运（carrier 附带），客户端不亲手跨域搬运。
- **联合分支可构造性**：必填字段为 oneOf 联合时，**每一条**分支都必须整体可构造——分支
  可能由准入上下文钦定而非调用方自由选择，存在不可构造分支的联合按缺陷上报，确属可选
  分支的经具名例外承载。
- **FSM 入口闭合**：`transition_contracts` 每个 cell family MUST 恰好声明
  `initial_state` / `initial_states` / `template` 三者之一（键集封闭），且所有已声明状态
  MUST 从入口集经已登记 cell write 可达、所有 `allowed_transitions` MUST 有对应写入、
  const→const 写入 MUST 不越表——这是 OPEN-FLOW-PROTO-013 当初缺失的那道门。

机器门禁：`tools/artifact_lint` 的 `request_material_supply` 与 `fsm_reachability`，
随 release gate `--strict` 强制执行；例外表与本节双向绑定（门禁查表 + 反向校验行未失效）。

#### 2.2.5 Realm Actor 原生备份角色与供给（normative）

沿既有 keys/backups operation，不新增 backup resource GET、batch unlock、raw-R RPC 或另一个认证服务。
Account／Agent 原分支保持原 session／proof 合同；原生 Realm Actor 角色必须按 exact operation、完整 subject、
actual HTTP method/path 和已登记签名场景选择，混合 SessionGrant／DPoP、managed Device、control 或 Service
凭据必须拒绝。self URL 前缀不把原生 Realm Actor 伪装成 Account，也不授权任意 Service 使用 session 例外。

| 既有 operation | 新原生角色与边界 |
| --- | --- |
| ak.self.keys.backup.resource.replace.v1 | 真实 current managed Device；只 PUT 自己 exact scope 的 root-only native envelope，重核 authorization_binding、原 Device／device_generation、manager、双业务 gates、安装／scope/action、当前 MLS root、recipient 与 scoped series |
| ak.self.keys.backup.read.list.v1 | Device 的 query_kind=series_predecessor 只读本 Actor/exact scope/current selected series 当前 head（空 series 为空，禁 cursor／series_id／旧包枚举）；manager 仅 query_kind=archive_inventory 全量库存分支，后者 Device／Account／Agent 禁用 |
| ak.self.keys.backup.unlock_challenge.command.issue.v1 | current Device 的 series_predecessor 或 current manager Service 的 archive_recovery，按独立 closed native 请求签发单次 exact-object challenge |
| ak.self.keys.backup.command.unlock.v1 | 相同原生 role／purpose、完整 challenge 与真实签名；Device 仅完整当前 head＋最小 admission，Manager 已知单包 archive 为完整原包＋native_source，不返回私钥／R／活跃 MLS state |
| ak.edge.applet.transaction.command.submit.v1 | 沿既有 events[] 封闭入口提交真实 Service 原签 ak.key_backup.active_series 的 native realm_control 分支；已登记身份 create／begin／reset／manager.change 仍按各自原签入口，不新增 Service self/events Session 或 Bearer 权 |
| ak.self.realm_actor.material.read.resolve.v1 | Device 只新增 current 本 Actor recovery＋exact scope series 两公共 selector 和合格 bound next_prepare_input；event 保旧仅自身 exact authorize 原件，不加声明／series 控制原件读取 |

列表的规范响应为 schemas/keys-operations.schema.json#/$defs/keys_backups_list_response_body，按已验角色闭合
为原 Account／Agent keys_backups_page、原生 Device realm_actor_backup_series_head_response_body 或 Manager
realm_actor_archive_inventory_page；只有真正分页对象保留 Page 名称及 continuation 合同。unlock-challenge 使用
schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_response_body，原 Account／Agent
keys_backups_unlock_challenge 与原生 realm_actor_backup_unlock_challenge 分支互斥。unlock 使用
schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_response_body；不能用 bare KeyBackup 资源类型
替代跨角色响应。OpenAPI 的三操作均经各自 typed response-body 组件绑定同一 schema_ref，原 Page／Challenge
组件仍只表示原 closed Account／Agent 载体。

四个 native Device 备份操作仅作为 subject-only non-Event 执行 Controller 原签 DeviceAuthorize scope/action
上界，不要求或铸造 Service parent／terminal child 业务 grant；真实 Device／实例／generation／exact scope、当前
manager／registration／installation／consent／status／membership／MLS／Policy／quota 仍全部核验。该例外不授
其它操作或实际业务 Event 的 grant／审批权，见 [device-lifecycle §16.2](../crypto-media/device-lifecycle.md#162-已登记-operation-的配对消费normative)。

managed Device 的 RFC9421 场景绑定 Arkret-Managed-Device、operation、destination 和实际 target URI，body
存在时覆盖 content digest，PUT 还覆盖原幂等键。Service 的管理请求使用实际当前 manager Service 的独立签名、
source/destination 与重放窗口，不使用 Device key、裸 control 方法或自报 manager flag；每次重查原 manager
绑定／登记及该原生维护操作的权限，不以业务安装或普通 grant 冒充归档权。
原生 series Event 的 edge transaction standing-manager 分支须 current registration／manager、exact known scope、
recipient／refs／CAS 与 pending=null；拒 owner／governance 任一 retired 和 Realm terminal，但不以业务 active
install／grant、owner／governance paused 或 identity recovery disabled 阻断。该窄分支不放宽 Device PUT 或其它
Service 写入；Device PUT 仍完整核 current installation／consent／业务状态／scope/action／MLS epoch。
unlock proof 的 manager_ref／recovery_ref 与 requester Device／generation 属于本次当前资格，recipient_ref 则是
目标原包的历史 accepted 声明，独立历史验并与完整 signed envelope_digest 绑定，不强逼等于当前 recipient；
原 target authorization_binding／admission 仍全冻结。

原生设备列表查询的 `realm_actor_realm_id`、`realm_actor_principal_id` 与 `purpose` 必须同时出现。按 RealmActorId 的完整约束校验两分量并核对当前授权设备。与 Agent 单参 `realm_id` 和账号专属过滤条件互斥，半对、重复、错主体或混用均拒绝。
Device 按完整 Realm actor 身份锁定所属 Realm；series_predecessor 仅当前
head，禁止 cursor／limit／series_id／backup_kind／previous-series 枚举；Manager inventory 仅保适用 limit／cursor，
禁止 scope／series／backup_kind 子集筛选。两分支均禁止 agent_id 混用、
任意 JSON query string、partial／重复／未知键。SDK raw-pair parser 是唯一协议解析器，不能依赖框架静默丢弃
未知参数。manager-only archive_inventory 明确禁止 scope／series 子集过滤，以独立 typed page、冻结 cut、
确定排序及 inventory_digest 表达完整 first-PUT、scoped series 与原声明库存，见 content-history §3.2.5。

current material 仅在本次相同 Actor／Scope 的 recovery 和原生 scoped-series 两项完整、pending=null、原 Device／
device_generation／current series 同 cut 均有效时提供 optional non-null closed
next_prepare_input={authorization_binding,content_backup_recipient,active_series_id}。public native series current value 仅含
active_series_id、series_pointer_revision、manager_ref、recovery_ref、recipient_ref；完整 record／previous_series_ids／
inner proof 不给 Device，selector／source／revision 仍分别绑定完整 Actor／exact Scope／class 和原接受 ref。
Device 逐字 echo 该正式输入，不能从
嵌套 Event 猜坐标或自行重命名、拼装引用；否则无可 author 容器并沿既有不可用合同处理。Station 负责 current
reset→exact accepted begin 的来源验证，日常 Device 不回放控制历史。Device 的 material_kind=event 仅保留自身 exact
DeviceAuthorize，不能读取 current recipient／series、create／reset／manager.change／begin 的完整控制 Event，
防止其 creation_scope 等超出有限 scope 的资料泄漏。公共 metadata／typed 输入不冒充嵌套 Event
历史来源，不授 Actor DID／governance／signer 网络发现权。Nonce、request epoch、audience、签名和 reader 生命周期
全部保留；该容器不授 writer 资格，也不返回任何 secret。Manager full archive/source 仍保完整原件。

原生 root PUT 禁止 expires_at（含 null），head metadata 也无 expiry。已有 first-PUT 原包／source／索引／
固定结果与 coverage 不得被通用 expiry 过滤／清理隐藏或删除；保管与充分替代合同独立执行，Account／Agent
原 expiry 分支不变。

Device 的 head／unlock／PUT ACK 仅披露最小 signed admission；Station 独立验并保管完整原 first-PUT 权威，
本次 bound response 绑定原公钥后 Device 验真实包 Ed。禁止下发 sibling DeviceAuthorize／其它私密 scopes、
完整 native_source 或让 Device 自行网络发现 signer。Manager inventory／archive unlock 才按本 Actor custody
目的交付完整源，两角色响应必须封闭互斥，不接受 Device fullSource 参数。

manager.change 另签 content_backup_inventory_digest，并在 owner paused、同 Actor root namespace 锁内与治理方
当前持久全库存重算值比较；new-Service acceptance 的 content_backup_handover_digest 还绑定真正导入的私钥／
旧声明／库存和上述摘要。不能从 signed digest／本地 journal 推定完整保管，不为尚未 accepted 的新 recipient
伪造 PUT ACK 或引入 staging。首次 PUT、archive inventory、pointer、recipient、删除与结果保管共用明确原生 cut，
失败／并发丢方／丢响应不解除最后充分根义务；服务端不取得 archive private key。

### 2.3 幂等与不确定结果

exact Event retry 必须返回同一 committed outcome；同 Event ID 但 canonical bytes 不同必须
`duplicate_conflict` 且零写入。请求者在 response 丢失后重放原字节，不得重签或生成新幂等身份。

### 2.4 上传与二进制传输

Blob 和其它 binary operation 使用各自登记的 streaming/binary body contract，不与 Event submit 共用 JSON 上限。

Blob GET 的 `200` 返回完整字节，接受 Range 时以 `206` 返回区间字节及 `Content-Range`。同路径的 HEAD 成功返回 `200` 和获准披露的元数据，成功与错误均无正文。两个操作都由 Station 直接响应，禁止下载重定向和 `Location`，详见 [Blob §5](../crypto-media/media-and-blob.md#5-authenticated-download)。

#### 2.4.1 Content digest

> **引用别名（normative pointer）**：本节不独立新增义务；Content-Digest 的全部规范内容见
> [§8.2 Peer signature 与 content-digest](#82-peer-signature-与-content-digestnormative)。

### 2.6 Self 提交

`POST /_arkret/self/events` 接受
`authority-commit-operations.schema.json#/$defs/self_submit_request_body`，返回
`#/$defs/self_submit_response_body`。普通 `EventAdmissionSubmission` 与 MLS Commit 保持各自单提交合同；
`ordinary_realm_bootstrap` 是按 `contract-registry.json.realm_bootstrap_registry.ordinary_collaboration`
固定 slot 顺序、在同一治理 Station／Realm stream 上整体接纳或整体回滚的原子分支；
`direct_conversation_founding` 是恰四条有序 Event 的原子分支。内部补偿单元禁止 self 提交。所有 branch 共用 [authority-commit-log §5.1](./authority-commit-log.md#51-登记式原子单元normative) 登记式执行与重放规则，保留各自 typed shape。Account Station 必须先耐久保存 exact
producer-signed bytes，再解析 current authority bundle 并转发；没有验证到 authority-signed
`StreamCommit` 时不得返回 `committed` 或对其它成员 fanout。这里没有 schema 外的 `queued`／`forwarding`
success body。`wire_scope=actor_private_event` 的 kind 不经本 operation 接纳：MUST 以 `unsupported_event_kind` 零写入拒绝，
它们只走 [`../models/actor-private-effects.md` §2.1](../models/actor-private-effects.md#21-提交面normative) 登记的专用提交 operation。

`ordinary_realm_bootstrap` 以 UUIDv7 `idempotency_key` 与完整 caller-signed
`EventAdmissionSubmission[]` 提交；创建者加入后可选成对创建并指定默认讨论串，再可选末槽 `ak.mls.genesis`。仅此末槽必带 `mls_group_state_material`，其余槽位禁带。整包 JCS 不超过 8 MiB。共 n（7 至 12）条 Event 自位置 0 至 n−1 单独取得连续 StreamCommit，成功与
exact replay 均按原顺序返回同一批完整 source Commit，失败不产生部分成功。
安全事务的 `prepared_event_unit.request` 直接引用收窄到 `event` 字段的 `service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission`。
`security-transaction.schema.json#/$defs/prepared_event_unit` 内嵌使用，不是此
HTTP operation 的通用 batch 分支。以后若登记独立 Event 的便捷 batch，必须
另行定义逐项 outcome、无 staged 同批依赖与无整组原子性；本 operation 当前
不接受 caller 自选任意 Event 集合或 `atomic=true`。

旧 Seal-style 的 pending-control 查询、prepare/fence 与 submit 命令不属于 v1 公开 operation 或 HTTP binding；服务 MUST NOT 暴露这些路径作为第二套 Event 接纳、frontier 或设备撤销状态真相源。设备 `revocation_pending` 仍由 [device-lifecycle.md §5.5.3](../crypto-media/device-lifecycle.md) 的 durable proposal 与 covering StreamCommit command result 折叠，pairing/current-device gate 仍必须 fail closed；移除旧路由不得删除这些事实或改变本节正式 Event submit 的事务与幂等语义。

### 2.7 Peer 转发

`POST /_arkret/peer/events` 接受
`authority-commit-operations.schema.json#/$defs/peer_submit_request_body`，返回
`#/$defs/peer_submit_response_body`。它是唯一 peer Event ingress，但 body 不是语义含混的通用 batch：closed
`branch` 只允许下列三项，解析边界必须拒绝混支字段。

- `authority_forward`：携一条 exact `EventAdmissionSubmission` 或一份 MLS Commit submission，只允许已验证的
  forwarding Station 调用 exact current governance Station；仅后者执行首次 admission 并签发新
  `StreamCommit`。本分支另有本人 Device 来源成员 `producer_device_evidence`（`forward_account_device_signer_evidence`，内含闭合 6+1 字段 `endpoint_liveness_attestation`），其有无由
  Event 决定：实际签名方是 Account 且 proof fragment 为 `ak:device:` 时必带，其它情况禁带，MLS 以 Commit Event
  的 producer 为准；缺失或多余为 `schema_violation`。归属站 `H` 与治理站 `G` 首次接纳各自以本机截点按 `ak.time_tolerance.endpoint_attestation.v1` 校验签发、寿命和严格到期，非空链另验 `expires_at <= min_chain_cert_expires_at`，`G` 已知更晚撤权／`revocation_pending`／换代围栏无条件优先拒绝，并从 `(endpoint_bundle_id, device_authorize_event_id)` 恢复 7 项端点投影属性（[`../crypto-media/device-lifecycle.md` §8.2.2](../crypto-media/device-lifecycle.md)）；
  其它两支不得携带它。`event_submission`的Event是`ak.mls.genesis`时及每份Commit `mls_submission`均必带
  `mls_group_state_material`（原签Event所引两个Blob的原始字节），其它Event／atomic／replication禁带；
  治理Station核对内容寻址、RFC GroupInfo签名／external_pub及exact post-context／tree后在接纳事务内保存
  （[`../crypto-media/encryption-and-audit.md` §5.1.2](../crypto-media/encryption-and-audit.md)）。
  `mls_submission` 含跨站 recipient Welcome 时另按相对顺序一对一携 `mls_add_claim_sources[]`（每项为
  `{claim_attestation, claim_issuer_resolution}`），无跨站 Welcome 或其它分支禁带；该成员在构造
  `producer_device_evidence` 前冻结并纳入原 `forward_body_digest`，供治理 Station 在接纳事务离线验签、
  核重入 `target_membership_commit_id` 与 2 MiB 名册预算并原子冻结历史 Add 名册
  （[`../crypto-media/encryption-and-audit.md` §2.2.2](../crypto-media/encryption-and-audit.md)）。
  Agent runtime producer 改用正式 sibling `producer_agent_evidence`，human device/service producer 禁带；
  同携 Device 与 Agent 两类 producer evidence 或缺 required evidence 为 `schema_violation` 且零写入。实际 producer 以
  `executed_by`（存在时）否则 `actor_id` 为准，MLS 以 Commit Event 为准。其完整 AccountId、
  ASRE ref/key、完整 PCR 闭包、独立 controller gate 与历史服务方法按
  [`key-management.md` §3.6.1](../identity/key-management.md) 验证并在首接纳事务原子保留；
  compact state cache miss 为 `dependency_missing`，只能经同一 ingress 完整重交，不新增取回端点。
Realm Bot 或桥接网关直接由所属 Realm 当前治理方验证 realm_control 中的身份、控制、Device 与当前业务门；不得携跨站 Account 来源证明。普通 Account 的 producer_device_evidence 合同保持不变。历史复制只披露最小 realm_device fact，私有控制原件不进入成员 fanout。
  禁止首次转发补偿，只有当前 G 可内部执行原签预约。任何外站不得代签或凭提交的空叶声明触发减权。执行切面与获胜 Add 互斥，交接时完整迁移。
  仅实际 Human Account Device 生产且含登记 Epoch Content AEAD 槽的原 Event 按原顺序携 `content_backup_sources`，每条一份，审计配对逐条计。Agent 不携来源，无合格项可省略或携 []；
  - Direct 创世转发的请求字典和摘要遵循[双人会话 §5.6](../identity/contact-and-direct-conversation.md#56-联邦例外)。设备分支的单份 `producer_device_evidence` 以索引 0 引用唯一一项服务解析。验证引用时展开，但计算 `forward_body_digest` 时保留冻结的请求级字典，只移除嵌套的单份设备证明。Agent 分支禁止该解析表。两分支的 HTTP 签名、Content-Digest 和幂等输入仍覆盖完整紧凑请求。
  - 其余 `authority_forward` 在同一请求中按 `content_backup_sources` 数组顺序、再按 `producer_device_evidence` 枚举来源。各来源以零起始整数 `service_resolution_index` 引用请求顶层 `service_resolutions` 中的一份 `AuthenticatedServiceResolution`。无引用 MUST 省略表。最多两个备份来源和一个生产者，表长不超过三。按首次使用顺序连续编号，拒绝未用、越界、重复或乱序项。独立解析每项原生历史得到确切 `(service_id, version_id)`，同键只允许一份。版本不同不得合并，无法确定版本则拒绝。每个引用仍须分别核对所需服务、角色、签名时点、历史授权和原签。若一份材料不能同时证明所有引用，拒绝整批。独立的继任者、MLS 领取、复制及历史离线证据保留完整自包含材料。
  - 上述非 Direct 分支的 HTTP 签名和 Content-Digest 覆盖紧凑请求原文。计算 `forward_body_digest` 和稳定重试投影前 MUST 先移除表并将每个索引原位替换为完整对象，备份使用 `origin_resolution`，生产者使用 `service_resolution`。其后再按各分支删除规定的可刷新证明。下文及其他章节所称此类摘要的完整请求均指该展开结果，禁止直接签索引、尝试第二种原像或因生产者凭据刷新而改写已冻结来源。展开时以只读引用处理，计入原请求资源上限，不允许递归解析。
  这是独立原生根保管来源，按[content-history §3.1](../crypto-media/content-history.md#31-跨station的根保管来源normative)验证。
  先冻结此来源再签producer evidence；既有forward_body_digest包含该字段，不改签名投影或以signer证明代替保管。
- `committed_replication`：携 `replications[1..100]`；每项直接是
  `{event_submission: EventAdmissionSubmission, source_commit: StreamCommit}`，其中 `event_submission` 只能是
  `{event: 完整 source Event}`；`approval_signatures` MUST 省略，带该成员的 item 为 `schema_violation` 且零写入。
  `authority_forward` 首次准入仍将原提交中的审批证据送达治理 Station；治理 Station 在本地事务保留私密审计，
  复制接收方只依 Event／source Commit 与本机可验证的当前事实判定复制资格，不重审首次审批。
  source Event 为 `ak.mls.commit` 时可另携
  目标 service 托管的 recipient 的 `welcomes[]`（其它 kind 禁带），接收方在同一 replica 事务按本地 claim ledger 复核并入队
  （[`../crypto-media/encryption-and-audit.md` §2.2](../crypto-media/encryption-and-audit.md)）。`processing`、`committed_event`
  wrapper、`recipient_witnesses` 与 destination echo 均不存在。接收方逐项验证 event/commit/ref、source
  authority generation、同 stream 连续性；producer proof 只按 [`federation.md` §3](./federation.md) 的
  “非治理接收方以治理签名为准”核对自身一致与治理签名，不独立解析外站 human 设备 key；并只从自己已验证的 committed membership history／typed current
  projection 求值本机托管成员的 scope、history、reference disclosure 与 plaintext visibility；发送方字段不得
  充当 membership proof。依赖缺失时 fail closed。接收方只保存 exact source bytes，不得重做首次 admission、
  重签 Commit 或创建第二轮 fanout。response 的同序 `replication_outcomes[]` 只允许
  `{status:"stored"|"duplicate"}` 或 `{status:"rejected",reason_code}`；数组位置已绑定输入项，故不重复
  `index` 或 `committed_ref`，也不把 replica persistence 称为 `accepted` finality。
- `registered_atomic_unit`：只允许 registry 内的 Direct Conversation founding 与 membership compensation source-committed unit。
  整个 unit 要么 materialize、要么零写；不存在 per-item partial。DC dependency 缺口直接以顶层 `missing_dependencies` 数组（引用
  `direct_conversation_founding_missing_dependency_list`）承载有界 typed set，不使用外层 `details` 包装。

三支都使用 operation registry 登记的 `canonical_hash/full_body/retry_safe=true`。response 丢失时只能重放
逐字节相同完整 body，并返回原 branch outcome（包括逐项顺序与首次 `stored` 状态）；首次 `stored` 的同请求 exact replay MUST NOT 改报 `duplicate`。`duplicate` 仅表示另一个完整请求首次处理该项时已有相同 source Event / Commit。请求结果的耐久保存 MUST 与所表示的写入同事务；同 hash 异 body 为 `duplicate_conflict`。请求必须使用
service-to-service authentication 绑定 source/destination service identity、operation、body digest 与有界时间窗。
同一 replication request 内的 source coordinates 必须唯一；同一 stream 的项按 `stream_position` 严格升序，
不同 stream 的逐项连续性与失败互不回滚。重复 coordinates 或同 stream 乱序在处理任何项前拒绝整个 request。

### 2.8 普通消息的本地 authoring

普通 Message 唯一 authoring 路径为 SDK 本地构造、调用方原签、统一 Event submit。v1 不提供普通消息 remote prepare 操作、草稿 TTL／缓存、submit ticket 或逐消息 context 替代入口；薄客户端请求 Station 完整 unsigned draft 的可选能力已移除。Contact、设备配对和安全审批的独立 prepare 不受本条影响。

**输入供给闭合（normative）**：依 §2.2.4 与已有读取／同步供给，客户端 MUST 使用：

| 输入 | 唯一实际来源／检查 |
| --- | --- |
| 完整 actor／account／Station／device signer | 已认证本地会话与已接纳设备，切号 fence 拒绝迟到结果。 |
| Realm／Strand／effective scope | 自己 Station 的 accepted create／current state，经既有 `ak.self.current_state.read.exact.v1`、已授权 scan／snapshot／subscribe 与 accepted source 供给；不得由显示上下文、裸 ID 或字符串猜 Sidecar。 |
| Realm digest suite／canonical Event | 已认证 Realm 固定配置与 SDK 唯一 canonical 算法；不得平行重算公式。 |
| 普通 participant Direct ref | 既有 `ak.self.direct_conversation.read.resolve.v1` 的唯一 binding_event_id 与 current group state；provisional founder／repair 分支仍分别满足其已登记 authority。 |
| 私人目标与受众 | 由 SidecarView 及已验证的本 Realm 创世、主讨论或当前私人讨论取得。明文在请求建立时冻结受众摘要与修订，密文绑定本人本地 MLS 组与 epoch。首次公共入口私人请求指向主讨论，先关联再发送。旧请求不得换域或重签。 |
| 委派／Agent／Sidecar authorizing refs | 对应已登记 current／grant／resolver，按该域最小权限与原 scope 取材。 |
| payload／created_at／ciphertext／AAD | 调用方自产冻结，客户端本地 MLS 状态与 accepted public group state 绑定；Station 不提供私态或代加密。 |

任何分支缺真实供料时 MUST 等待／拒绝构造，不从旧 context 推导持续授权，也不新增逐消息 draft endpoint。`message-authoring.schema.json` 的共享 intent／content／encryption context 保留为本地 typed 载体；不构成 HTTP 请求。

该本地`message_encryption_context`按`scheme,effective_scope,sender_domain,producer,outer_event_digest`携带：
`scheme`复用canonical encrypted envelope的`encryption_profile`定义，并须等于正文和存在的metadata信封selector；
`producer`是实际已核native endpoint对应的完整ContentEndpoint，`sender_domain`是其Actor的canonical JSON。
`outer_event_digest = "sha256:" || lower_hex(SHA256(JCS(E)))`，其中E精确为完整原Event删除顶层
`event_id,payload,producer_proof`后的实际成员，不删除嵌套同名成员，不补缺席成员为null。
seal前MUST固定Event意图、Direct／委托／semantic refs、实际endpoint与各内容槽的fresh salt；不能先seal再另取时间或补参与者授权。
最终producer在本地派生Event ID及签名前MUST用同一Event serializer核对完整E摘要、scope、scheme与实际producer来源；
已冻结Direct引用按新读native current精确重验，变化、缺失或重复均拒绝，不能静默换绑密文。
正文和metadata的原群结果、root_ref与实际producer必须一致，但各自使用独立耐久fresh salt；
本地authoring必须拒绝跨槽复用content_key_salt，更改AAD或MIME不能消除K／nonce复用。
caller给出的producer／digest不构成native授权、当前设备资格、MLS membership或历史披露许可；这些门继续分别验证。
新scheme仍需既有closed registry/schema登记，不接受旧`mls_rfc9420`、未知selector、缺失字段或兼容降级。

**本地签名与耐久重试（normative）**：加密 scope 按 [encryption-and-audit §2.3](../crypto-media/encryption-and-audit.md) 先冻结 AAD 并本地加密，再构造 canonical Event，逐字段核对原意图和确切密文后原签。首次网络提交前 MUST 耐久冻结 exact signed Event、提交身份、密文及相应密码状态。unknown MUST 先按 [authority-commit-log](./authority-commit-log.md) 原 authority 终局规则恢复并重投原字节，MUST NOT 重加密、推进第二次 sender generation 或换签另一消息；后次请求失败不能证明前次未接纳。

**current 接纳门保持（normative）**：submit 事务独立校验 actor／设备、membership／grant／DM、scope 与 MLS key-access。确定没有 accepted Genesis／current group 的加密提交返回 `failed_precondition`，不可静默明文回退；current 暂不可读返回 `temporarily_unavailable`。已覆盖 current checkpoint 但 frozen epoch／group_state_event_id／key_access_revision 不符返回顶层 `epoch_mismatch`（409）；尚待 winning Commit 覆盖优先返回 `failed_precondition` + `epoch_update_required`。只有按终局规则确定允许重新 author 时才能获取当前本地 MLS state 后新尝试。历史 accepted Event／peer committed replication 按原历史 binding 验证，不套 current send gate。本地构造成功不是 accepted，位置与 StreamCommit 只由 current governor 接受事务产生。

## 3. 读取与同步

### 3.1 Stream scan

`POST /_arkret/self/streams/scan` 一次只扫描一条 caller 获准的 Realm 或 Sidecar stream。
request 指定 `stream_ref`、`limit` 与**恰好一个**位置参数——`after_position`（朝更新）或
`before_position`（朝更旧，历史回填）——方向由选用哪个参数给出，没有独立的方向字段；
两者同时出现或都不出现是 schema 违规，服务端 MUST NOT 代为选一个默认方向。取 `null` 分别表示
从该 caller 获准读取的最旧位置、从该 caller 获准读取的最新位置起，而不是物理流首与物理流头。
response 返回连续 StreamCommit 及其可见 Event。

**目标反枚举（normative）**：Self scan 先核认证会话及操作面资格。对具备调用资格的 caller，目标流不存在、不可见、异主、目标约束不符或已失去读取权，MUST 统一返回 HTTP 404 `not_found`。各目标拒绝使用相同错误类型、标题和非识别性 detail，不暴露流是否存在、类型或撤权原因。该规则覆盖普通、Sidecar 和私有控制流的首次扫描及每次续读。会话本身无调用资格时按既有会话级错误拒绝；授权区间存在且已扫完仍按正常空页合同返回。Peer scan 沿用其已登记的独立错误合同。

**边界是 caller 的允许区间，不是物理整流（normative）**：`truncated` 只表示所选方向上还有该 caller
获准读取的 Commit。扫到允许区间上端（`after_position`）或下端（`before_position`）时它必须为 false，
即使 Station 还持有该 caller 不获准读取的 Commit。不获准读取的历史 MUST NOT 置 `truncated`，
停在 floor 的一页 MUST NOT 当作截断呈现，`truncated` 也 MUST NOT 用来遮盖 floor 的存在。
`committed_events[]` 为空且 `truncated=false` 只表示该方向上该 caller 的允许区间已扫完，
不表示物理流为空、不存在或没有更多 Commit。

**floor 连续性 anchor（normative）**：扫到允许区间下端的每一页 MUST 携带 `readable_floor`
（`oldest_position`、该位置的 `floor_commit_id`、`floor_reason_code`），使受限成员不必拿到 position 0
就能把自己获准前缀的下边界绑定到已接受的链上。`floor_commit_id` 指向的 Commit 是唯一允许其
`previous_commit_id` 无法被该 caller 解析的可读 Commit。该 anchor 只证明获准前缀从哪里开始，
既不证明 Station 没有更早历史，也不证明 Station 没有更新的更新。只有该 caller 在这条流上
没有任何可读 Commit 时才省略它，那也是空 `committed_events[]` + `truncated=false` 唯一合法的情形。

**链校验在两个方向上是同一条等式（normative）**：页内与跨页都按相邻位置检查，而不是按数组下标——
position 较大那一行的 `previous_commit_id` 必须等于 position 较小那一行的 `commit_id`，
无论该邻居是数组的前一项还是后一项、来自本页还是上一页。倒序分页因此保留本页末行作为下一页的 anchor；
position 连续性按 ±1 检查，`readable_floor.oldest_position` 以下的缺失不是 gap。

逐页示例（物理流 0..12，该 caller 因 join floor 只获准 4..9，`limit=3`；`F` 表示
`readable_floor = {oldest_position: 4, floor_commit_id: C4, floor_reason_code 取成员加入这一档}`）：

| 请求 | 返回 position | `truncated` | `readable_floor` |
| --- | --- | --- | --- |
| `before_position: null` | 9, 8, 7 | `true` | `F`（可带） |
| `before_position: 7` | 6, 5, 4 | `false`（停在下端，不是截断） | `F`（必带） |
| `after_position: null` | 4, 5, 6 | `true` | `F`（必带，首行即下端） |
| `after_position: 9` | 空 | `false`（10..12 不获准，不置 `truncated`） | `F`（可带） |
| 该 caller 在本流无任何可读 Commit | 空 | `false` | 省略 |

该面**不使用 cursor**：单条 stream 内 `stream_position` 是严格 +1 全序，位置本身就是续传凭据，
续页由客户端取本批的最大 / 最小 `stream_position` 得到。响应不返回 `prev_cursor` / `next_cursor` /
`has_more`，服务端也不得在此接受 `ak:cursor:` 值（[`api-conventions.md` §7.2](./api-conventions.md)）。
目标 Realm policy 对该 caller 拒绝 Event disclosure，或该 Event 已按 retention 到期时，`CommittedEventView` 使用 closed withheld 分支
`{commit,event_disclosure:{status:"withheld"}}`；允许披露时使用 full 分支 `{commit,event}`，且
`event.event_id` MUST 等于 `commit.event_id`。不等则 caller MUST 拒绝该项，MUST NOT 二者取一或试图调和。
验证 Commit 不是 Event disclosure 判定；实现 MUST NOT 因为 caller 能验证 Commit 就交出完整 canonical
payload bytes。两种分支都只由既有 Commit 定位，不产生新的资源 ID、签名或存储对象；只有 full 分支可作 reducer 输入。

`POST /_arkret/peer/streams/scan` 使用相同 schema，但要求调用 Station 对该具体 stream 具有复制权。

必须同时给出 `event_id`、`commit_id`、`stream_ref` 与 `stream_position`。响应返回匹配的
`StreamCommit + Event`。调用方必须对缺项、任一字段不匹配、Commit 签名失败或 authority chain
不成立 fail closed。该操作用于 Directory 首次 ingest 等精确依赖验证，不得退化为按 Event ID
返回未提交 Event，也不得通过扫描另一条 stream 补齐。
获准 Realm stream 不自动授权 Sidecar stream。

#### 3.1.4 Typed current 读取

Typed current operation 只接受封闭 selector union。响应中的 revision 是最后影响该 typed row 的 Commit ID
与 stream position；不接受 caller 提供的通用 state key，也不暴露其它 stream head。

#### 3.1.5 Realm fanout delivery status（normative）

`GET /_arkret/self/committed-events/{event_id}/delivery-status`（`ak.self.committed_event.delivery_status.resource.get.v1`）通过路径参数 `event_id` 读取一个 caller-visible、已接受 Event 的完整 frozen target set。请求无消息体。DPoP 的 `htm` 为 `GET`，`htu` 绑定包含具体 EventId 的子资源 URI。服务 MUST 先执行与
该 Event 资源读取相同的可见性判定；未知与不可见统一返回 `not_found`。读取 MUST NOT 解析新 route、
推进 retry、改变 intent 状态或创建第二轮 fanout。

响应 `targets[]` 按唯一 `target_id` 的字节序严格递增。`target_id` 是 16–128 字符的稳定 opaque id，
MUST NOT 编码 service DID。状态封闭为 `pending_route`、`pending_delivery`、`delivered` 与
`cancelled_authority_lost`；前两者计入 consumer 派生的 pending count，后两者不计入。aggregate state
由 consumer 派生为“pending count 非零即 pending，否则 complete”，不得另设可漂移的服务端汇总字段。
`service_id` 仅当 caller 按当前 membership、history 与 plaintext visibility 可以读取至少一个产生该
target 的 joined-member ActorId routing projection 时出现，否则 MUST 省略。

`ak.self.events.command.submit.v1` 的当前 authority-commit outcome 只报告本地 commit／duplicate／拒绝；
它不承诺全部 remote target 已交付，也不重复返回 target 集或 pending count。需要投递进度的 consumer
MUST 使用本读取面，并把这里的完整 rows 作为派生 pending count 的唯一输入。

### 3.2 Snapshot + tail

首次 join、新设备和缓存修复使用 authority-signed typed snapshot，再从 snapshot 内每条获准
stream head 的下一 position 拉取 tail。Snapshot 通过 `page_digests[]` 承诺的分页状态行 typed current rows，不包含独立 current state chunk、通用 state root 或隐藏 stream
的 position。历史可见性仍由 join/history/retention policy 决定，不默认拉全历史。

### 3.3 站间操作

站间操作只允许 registry 已登记的操作；Event 转发、逐 stream 复制、authority 获取、计划 handoff 与本人 Watch 精确读取各按其 closed 合同执行。

`ak.peer.current_state.read.exact.v1` 使用 `POST /_arkret/peer/current-state/exact`，使用本人 strand_watch selector 和 exact 响应；来源 Account Station、current governor、同 cut 肯定未写入、handoff 完整导入与最终交付验证见 [Strand §8.3.1](../models/strand-and-message.md#831-跨站本人精确-watch-读取normative)。只使用 S2S 签名，不接受本人 session 凭证转发或 snapshot 缺项推断。

#### 3.3.1.1 Discovery 投影

Directory、Invite 和分享链接只能提供 `realm_id`、authority locator candidate 和必要的 bootstrap hint。
申请方 Account Station（及对应 Station 角色）必须向 candidate 请求 nonce-bound authority bundle，从 Realm genesis 连续验证 old→new handoff chain，
然后才接受 current authority 的 snapshot/tail。


### 3.3.3 Peer 权威复制

Peer 复制只交付已签 StreamCommit、exact Event、typed snapshot 和获准的当前投影。消费 Station
验证 authority chain 和逐 stream 连续性，不重做一份可导出不同 accepted 结果的本地治理判决。

## 4. Authority discovery 与更换

### 4.1 Nonce-bound bundle

`POST /_arkret/open/realm-authority-bundles/resolve` 返回 `realm-authority-bundle.schema.json`。响应必须绑定
request nonce、Realm genesis、连续 handoff records、current generation/service identity 和公开 Realm stream head。
locator、TLS endpoint 或 DID route 只用来找到候选服务，不作为治理权证明。Human PCR 的公开 bundle 请求按 PCR profile 的 pcr_governance_policy 返回不可区分的 `not_found`；其原生私有验证保持。普通 Realm 与已验证非 Human PCR 的合法最小材料不受影响，资格见 [authority-commit-log §8.1](./authority-commit-log.md#81-pcr-治理归属与交接资格normative)。

### 4.2 Planned handoff

`POST /_arkret/peer/realm-authority/handoff` 只安装 old/new Station 对同一 transition body 的双签 handoff。
transition body 绑定完整 typed snapshot digest 和全部适用项目流头（排除个人 Sidecar）的私有 manifest
digest。首次导入按[权威日志 §8](./authority-commit-log.md#8-治理-station-更换)走私有运维交付，不提供公开下载或单签安装请求。旧方在 change 提交的同一事务永久封写。新方完成逐域导入验证、签收、双签安装及耐久激活前不得启动任何 stream。精确重试重取原结果，不重复激活。

旧 authority 丢失且没有已完成 handoff 时，HTTP 层不定义 takeover、管理员自封或备份恢复写权。

## 5. MLS

MLS Genesis 与 Commit 仍是 producer-signed Event，由 current governance Station 接纳。客户端通过 `ak.self.events.command.submit.v1` 提交 `ak.mls.genesis`（单 Event 分支）或 `ak.mls.commit`（`client_mls_commit_submission`，基于 `mls-commit-submission.schema.json`）时，MUST 单轨内联携带 `mls_group_state_material`，将 exact Genesis／Commit Event、新 epoch 公开群状态字节及（Commit 所需的）所有 producer-signed Welcome delivery 作为一个原子请求提交，不经 `ak.self.blob.command.upload.v1` 预上传；
任一材料摘要不符（首次提交返 `digest_mismatch`）、delivery 缺失、超限、claim 不匹配或 proof 无效时整体零写入。

Commit 成功后立即成为 winning epoch，本站 recipient 的 Welcome 由治理 Station 的 recipient queue 耐久重试，跨站
recipient 的 Welcome 随 Commit 的 committed-replication item 投到其 Account Station；不等待接收者 ACK 才提交。Station 只验证 RFC 9420 公开 transition、roster、sender 和 `key_access_revision`，
不持有 MLS private group state。

### 5.1 MLS 运输

MLS private bytes 保持端到端加密；Station 只处理公开 transition 和 recipient-addressed Welcome ciphertext。

## 6. 错误与缓存

`ak.self.realm_join.command.prepare.v1` 对已获准披露的目标，在无法取得可验证 current governance Station、所有候选不可达，或候选材料不能形成唯一且一致的已验证 current authority 结论时，MUST 返回 `revision_unavailable`（503），不得生成 draft、预留 Event / Commit 或回退到 caller-selected Station。未知或不可见目标、无效 invitation 与不允许该 intent 的 join policy 仍按该 operation 的统一 `not_found`（404）；只有已验证 current pre-state 与 caller intent 不再匹配时才返回 `failed_precondition`（409）。网络或暂态失败不得伪造权威缺席、position 0 或默认 basis。

- `schema_violation`：closed schema、canonical encoding 或 typed ID 失败。
- 目标不是验证后的 current authority：使用已登记的 authority bundle 验证失败面，不输出未登记的顶层码。
- self 提交与 peer authority_forward 先认证、核披露资格并恢复已接纳原件。首次接纳同锁比较，权威依据不可得返回 `revision_unavailable`。已知 position、前驱、expected_commit_id、expected_state_digest、audience revision 或精确 Reaction 引用不匹配统一返回 `409 failed_precondition`，保留领域 reason_code，零写入。调用方重读获权前态后构造并重签新 Event。复制已提交事实不再执行首次准入。
- `revision_stale` 仅用于副本未追平显式读取屏障。`cas_conflict` 仅用于按操作登记的私有 CAS（账号私有资料、推送安装和 Agent 请求结算），共享流不得借此披露 current_entry。先验当前身份和披露资格。推送注册及注销仅按各自安装冲突合同返回修订，actor_private_events 按原 kind 及可见条目返回对应扩展。dismiss 仅向有权本人返回 account_data_key、current_revision 和当前整键 current_entry。self 与 peer 的 Agent 结算发生槽位 CAS 冲突且未能确认可返回终态时，只返回 409 cas_conflict 基础 Problem，禁带账号、修订、工作流和决定。不得自动重提，先按原授权精确回读。已有可返回终态仍按结算成功处理。
- `epoch_mismatch`：发送请求冻结的 MLS epoch／group-state／key-access revision 与已就绪的 current group 不符。
- `duplicate_conflict`：相同幂等身份或内容 ID 对应不同 canonical bytes。
- `temporarily_unavailable`：可安全 exact retry，且未产生 Commit。

包含授权结果、authority bundle、snapshot、Commit 或 Welcome 的响应默认 `Cache-Control: no-store`。
缓存的 public locator 必须遵循短 TTL，并在每次写入前重新验证 authority chain。

## 7. 非 HTTP 绑定

已登记到多个绑定的同一 operation MUST 保留等价的适用幂等机制、业务载荷上限、错误语义和权限。
各绑定仍执行各自登记的帧和传输限额。扩展绑定不得创造 HTTP 不具有的 accepted 状态、跨 stream
总序或更弱的 proof 验证。适用范围见 [Transport Bindings §3](./transport-bindings.md#3-binding-requirements)。

扩展 transport profile 负责定义其 method 或 topic 与已登记 `operation_id` 的映射。HTTP 专属操作仅通过 HTTP 提供。生成器和 lint 内部的 operation 集合必须是 canonical operation 集的子集。

## 8. HTTP Message Signature

Arkret 的 RFC 9421 HTTP Message Signature 有九个签名场景：一般 Station-to-Station 服务签名、
单跳 signal envelope peer relay、Applet transaction push 的逐次投递来源签名、客户端会话 PoP 出示，
MIMI provider-to-provider 服务签名、受管设备、呼叫邀请、同意状态读取和 Realm 主体控制。九者共用同一份 canonical 合同——[`contract-registry.json`](../../artifacts/registry/contract-registry.json)
的 `http_signature_contract_registry`。共同覆盖基线、各场景扩展项与其触发条件、必需 signature
parameters 与时效窗口数值都**只在那里编辑**；本页与其它正文、conformance profile、向量描述都是它的
投影，MUST NOT 各自维护自己的覆盖集数组或窗口常量。本节是这些投影的唯一正文归宿，
`signature_window_invalid` 的判据也在这里，MUST NOT 从本页其它编号小节重新推导。

### 8.1 覆盖集（normative）

凡按合同要求携带 RFC 9421 签名的请求，其 `Signature-Input` MUST 恰好解析到一个已登记的签名场景，
并覆盖该场景**对本次请求适用的全部必需项**。

- 覆盖集是**下界，不是闭集**：实现 MAY 额外覆盖其它组件；缺任何一个适用必需项 MUST 验签失败，
  返回 `http_signature_invalid`。
- `created` / `expires` / `nonce` 是 RFC 9421 signature parameters，不是覆盖项成员，MUST NOT 被写进覆盖集。
- RFC 9421 的有序组件列表仍用于构造基串并写入审计记录；本页给出的是**集合**语义，
  MUST NOT 被读成对顺序的额外协议要求。需要限定顺序时 MUST 另有明确合同。
- 五个场景共有的必需项由 canonical 合同的 `common_contract` 持有，并已逐条展开进下面
  每个场景块；本页不另列一份摘要清单，避免出现第二份可独立漂移的副本。
  签名覆盖的 `@method` 与 `@target-uri` 唯一确定接收方用于授权、幂等和审计的操作 ID。

一般 Station-to-Station 服务签名（`/_arkret/peer/*` 与其它登记的 service-to-service 面）
适用的必需项：

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

条件项的触发条件本身是合同的一部分：条件成立时该项就是必需项，漏签与漏签无条件项同罪。

各场景的适用操作、条件覆盖项及正文引用以场景登记为准。以下四项另有覆盖集块：
单跳 signal relay 见 [`signal.md` §4.2](./signal.md)，
Applet transaction push 见 [`../extensions/applet-integration.md` §7.3.1](../extensions/applet-integration.md)，
客户端会话 PoP 见 [`api-conventions.md` §3.2](./api-conventions.md)，
MIMI provider-to-provider 见 [`../extensions/mimi-interop.md` §5](../extensions/mimi-interop.md)。
跨部署 KeyPackage claim 的外层服务签名是本场景的一个实例，见
[`../crypto-media/device-lifecycle.md` §9.2.1](../crypto-media/device-lifecycle.md)。

五个场景的时效窗口是同一份，见 §8.3；canonical 合同**不提供**逐 operation 收紧机制。
新的窗口 MUST 登记为自己的场景，MUST NOT 只写在某一页正文里。

### 8.2 Peer signature 与 content-digest（normative）

接收方先验证 transport signature、DID freshness 和 trust relationship，再验证内层
Event/Commit/handoff proof。transport signature 只认证请求来源与传输完整性，
MUST NOT 替代任何一层内层 proof，也 MUST NOT 成为 Event authority。

带 body 的签名请求 MUST 按下列顺序处理，且顺序本身是规范性的：

1. sender MUST 把 `canonical_json(request_body)` 的结果**逐字节**作为 exact HTTP message content，
   且 MUST NOT 对其应用 `Content-Encoding`。
2. `Content-Digest` MUST 是 RFC 9530 结构化字段，且 MUST 恰好携带一个 `sha-256` member：
   `sha-256=:base64(SHA-256(exact_http_content_bytes)):`。多 member、其它算法 token
   或重复 member MUST 被拒绝。
3. receiver MUST 先对 exact HTTP content bytes 重算并校验 `Content-Digest`，
   **再**严格解析并确认收到的 wire 本身就是 canonical JSON，**最后**验证签名 transcript。
   receiver MUST NOT parse arbitrary JSON 之后只对 canonicalized value 求 digest——
   那会让非 canonical wire 通过校验。
4. 业务层从这些已校验的 bytes 内部计算任何 Arkret request digest；
   header 与 body 的交叉绑定（例如 `Source-Service-ID` 与 body 内 `source_id`）
   MUST 在验签通过后逐项比对，任一不一致 MUST fail closed。

无 body 的请求 MUST NOT 伪造 `Content-Digest` member；此时 `content-digest` 不是适用必需项。

**接收顺序。** 五个场景均先确定已开放的方法、路径及操作，执行头部边界。非流式 JSON 禁止 Content-Encoding（含 identity），返回 415 unsupported_content_encoding，优先于长度检查和读取。声明超限或有界流式计数超限立即停止并返回 413 payload_too_large。签名 JSON 必须逐字节规范，适用的更小操作上限也直接约束原始字节。不得先无界缓存。无正文操作不造摘要，流、Blob 与非签名操作保留各自合同。

1. 共享 self 操作只允许一种主体。Authorization 或 DPoP、Source-Service-ID、Arkret-Managed-Device、Arkret-Realm-Actor-Control 各为一组选择器，混组或共享入口无主体返回 401 unauthenticated。签名头不是独立主体。MIMI 的 Provider-ID 与服务头按同一场景绑定。专用操作只接受其登记凭据。
2. 会话按部署策略二选一、禁止降级或混用：默认部署与 AA gate 验证 `Authorization: DPoP` + `DPoP` proof；高安全部署受保护 `ak.self.*` HTTP 入口仅接受 `Authorization: Arkret-Session <grant>` + RFC 9421 `client_session_pop`（覆盖 `authorization`），拒绝 `DPoP` 头或 `Bearer`。两者均在入口限额内发起同一次 exact-token 内省取得 `session_public_key` 与 `cnf_jkt`；无效会话返回 401 `unauthenticated`，权威依赖暂不可达返回 503 `temporarily_unavailable`。高安全单签路径在内省后、验签与跨副本原子 nonce 占用完成前 MUST NOT 视作已认证或执行任何业务副作用；原始签名基串含凭据，MUST NOT 写入日志、错误或重放存储。
3. 签名路径缺 Signature 或 Signature-Input 返回 401 http_signature_required。检查单值、必需头、目的、签名结构、算法与场景覆盖集，错误返回 401 http_signature_invalid。时间参数按 §8.3 返回 401 signature_window_invalid。以上检查不依赖业务正文。随后按本节核原始摘要与规范 JSON，语法损坏、重复键、乱序、多余空白、非规范数字、非 NFC、流首 BOM、键值中原样或转义 U+FEFF 均返回 401 http_signature_invalid。通用 JSON 中间件不得抢先返回业务 400 或 422。
4. 除前述会话认证外，摘要和规范字节通过后才可按受签头、签名参数和既有可信绑定取钥。禁止从未认证正文选择密钥或查安装。权威依赖暂不可达返回 503 temporarily_unavailable，确证密钥无效或验签失败通常返回 401 http_signature_invalid。唯一的操作级例外是 [联邦提交](./federation.md) ak.peer.events.command.submit.v1，当前签名方法已撤销、无法解析、未获授权或密码学验签失败沿用 signature_invalid。该例外不改变缺签名、时间窗、摘要和规范字节错误的优先级，也不允许从历史幂等结果恢复权限。按场景核已认证主体的交叉绑定及披露资格，再校验业务 Schema（422 schema_violation）、重算 ID、验证内层 proof、授权及业务幂等。Bot 预览按 [Applet §7](../extensions/applet-integration.md) 先核作用域和 Service 再查安装。传输失败不得占用业务槽或修改业务状态。

### 8.3 时效窗口与重放（normative）

五个场景每次投递 MUST 新生成 16 字节密码学随机数，以无填充规范 base64url 编成唯一的带引号 `nonce` 参数。缺失、重复参数或解码再编码不一致按 §8.2 结构错误处理。验签和主体绑定成功后、业务幂等前，目的服务所有副本按认证签名主体、解析后的密钥标识与 nonce 原子占用，至少保留至 `min(expires - 1, created + 30)` 该整数秒结束。重复投递返回 401 `http_signature_invalid`，联邦提交的密码学例外不适用。存储未决返回 503 `temporarily_unavailable`，不得执行业务。重试保留业务键和原正文，重新签名。内层挑战不能替代该参数。

`created` / `expires` 的判据由 canonical 合同的 `ak.http_signature.freshness.v1` 持有，
**九个签名场景无一例外地共用这一份**。令 `now` 为接收方本次校验使用的当前 Unix 秒：

<!-- BEGIN ak-http-signature-freshness ak.http_signature.freshness.v1 -->
- `created` 与 `expires` MUST 同时存在且为整数 UNIX 秒；缺失或类型不合法即失败。
- `0 < expires - created ≤ 300` 秒。
- `|created - now| ≤ 30` 秒，前后边界均包含。
- `now < expires`；到达 `expires` 即过期，MUST NOT 为 `expires` 另加 skew 宽限。
<!-- END ak-http-signature-freshness -->

`created`、`expires` 和本机核验时刻均按整数 Unix 秒比较，先分别取整，不对毫秒差再取整。三项 MUST 同时满足，任一不满足返回 `signature_window_invalid`。边界判定由
`ak.vector.service.http_signature_freshness_window_boundaries.v1` 钉死：
上限与两侧偏差边界取等号时接受、越界一秒即拒绝，寿命为零或为负拒绝，
到达 `expires` 即拒绝，replay cache evict 后的逐字节重放仍由时间检查拒绝，
缺参或非整数参数在任何比较之前失败。

**v1 不设逐 operation 的窗口收紧，也没有登记这种机制**：曾有两处更短的寿命上限
（单跳 signal relay 与跨站设备目录取材）只写在各自页面的正文里，没有记录过理由，
现已取消，两条链路改用本节这一份。理由是 transport 签名时效只限制**这一跳被截获的
已签请求还能用多久**，它不承担、也无法承担业务新鲜度与重放判据：Signal 的旧包边界由
已签 envelope 的 `sent_at` / `expires_at`、class TTL、current membership／scope 与
recipient 的去重共同执行；跨站目录取材的新鲜度由 attestation、generation、状态与
有效期判断，短寿命签名证明不了目录响应仍然新鲜。把这些职责压给一个没有依据的
transport 上限，只会在时钟偏移与排队耗时下把合法请求判死。
将来若某个面确需不同窗口，MUST 登记为**自己的场景**（连同 profile、正文块与投影），
MUST NOT 以逐 operation 例外或某一页的散文常量存在。

- 上限 300 秒是**签名可以声明的寿命上限**，不是「服务器承诺接受每份签名五分钟」：
  `created` 的 ±30 秒规则会更早拒绝一份旧签名。
- 重放 cache 独立执行，与本节的时间检查并列。cache eviction MUST NOT 使过期签名重新有效，
  也 MUST NOT 豁免 §8.1 的覆盖检查——落在窗口外的逐字节重放即便 cache 已 evict，
  仍 MUST 因 `created` / `expires` 校验失败而拒绝。
- 每次投递都是一份**新的** transport signature；它与内层 immutable Event 的重签是两件事，
  业务 exact retry 仍遵守其自身合同（见 [`api-conventions.md` §6](./api-conventions.md)）。

### 8.4 DPoP 新鲜度是独立合同（normative）

RFC 9449 DPoP proof 只有 `iat`，没有 `expires` parameter，因此它 **MUST NOT** 继承 §8.3 的
`created` / `expires` 算法；「与联邦面同口径」不适用于 DPoP。DPoP 的判据由 canonical 合同的
`ak.dpop.freshness.v1` 独立持有：

<!-- BEGIN ak-http-signature-freshness ak.dpop.freshness.v1 -->
- 接受条件为 `now - iat` 落在 `[-30, 30]` 秒内，前后边界均包含。
- `jti` MUST 至少保留 60 秒，且该保留时长 MUST NOT 短于 `iat` 接受窗口的总跨度，
  否则仍可接受的 proof 会在其 `jti` 被遗忘后被重放。
<!-- END ak-http-signature-freshness -->

对 `iat` 和本机核验时刻分别取整数 Unix 秒后再比较。防重放记录必须覆盖最后一个仍可接受的完整整数秒。
同一判断的窗口与重放占用 MUST 使用同一应用时钟参数。跨机数据库不得另取自身 UTC 决定记录是否过期。
保留期内 `jti` 重复 MUST fail closed，即使 `iat` 仍在窗口内。DPoP 与 RFC 9421 PoP
共用同一把 grant-binding key（见 [`api-conventions.md` §3.3](./api-conventions.md)），
但**共用密钥不合并合同**：两份 profile 的数值 MUST NOT 互相代入。

## 9. 生成索引（informative）

本节的表格由 operation registry 生成，不承载独立义务；编号只是本页内的稳定身份，规范内容以被引用的 registry 与 schema 为准。

### 9.1 字段级 Schema 索引

`contract-registry.json` 的 `operation_registry` 登记 HTTP 方法、路径、确切 operation ID 和消息 Schema。`http_openapi` 登记各操作的参数、安全方案及响应属性。`artifact_pipeline.py generate` 生成 OpenAPI 与下方索引，发布门检查两份投影。参数的完整约束以 OpenAPI 与其引用的 Schema 为准。

#### 9.1.1 Binding completeness index

<!-- BEGIN GENERATED OPERATION FIELD TABLE -->
| Operation | HTTP | Required | Optional | Constraints |
| --- | --- | --- | --- | --- |
| `ak.edge.applet.actor.read.resolve.v1` | `POST /_arkret/edge/applets/actors/resolve` | - | - | request_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_actor_resolve_request_body; response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_actor_view |
| `ak.edge.applet.authority_material.read.resolve.v1` | `POST /_arkret/edge/applets/{applet_id}/authority-material/resolve` | `applet_id` (path) | - | request_schema_ref=schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_request_body; response_schema_ref=schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_response_body |
| `ak.edge.applet.configuration.command.execute.v1` | `POST /_arkret/edge/applets/configurations/execute` | - | - | request_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_request_body; response_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_response_body |
| `ak.edge.applet.ghost.read.resolve.v1` | `GET /_arkret/edge/applets/ghosts/resolve` | `applet_id` (query), `realm_id` (query), `protocol` (query), `external_id` (query), `instance_id` (query) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_ghost_lookup_response_body |
| `ak.edge.applet.protocol.resource.get.v1` | `GET /_arkret/edge/applets/protocols/{protocol}` | `protocol` (path) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_protocol_metadata |
| `ak.edge.applet.read.describe.v1` | `GET /_arkret/edge/applets/describe` | - | - | response_schema_ref=schemas/service-describe.schema.json |
| `ak.edge.applet.read.ping.v1` | `GET /_arkret/edge/applets/ping` | - | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_ping_response_body |
| `ak.edge.applet.realm.read.resolve.v1` | `GET /_arkret/edge/applets/realms/{realm_id_or_alias}` | `realm_id_or_alias` (path) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_realm_view |
| `ak.edge.applet.third_party_location.read.resolve.v1` | `GET /_arkret/edge/applets/third-party-locations/resolve` | `protocol` (query), `external_id` (query) | `instance_id` (query) | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_location_view |
| `ak.edge.applet.transaction.command.submit.v1` | `POST /_arkret/edge/applets/transactions` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_request_body; response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_response_body |
| `ak.edge.capture_blob.command.upload.v1` | `POST /_arkret/edge/capture-blobs/upload` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/blob-operations.schema.json#/$defs/capture_blob_upload_request_body; response_schema_ref=schemas/blob-operations.schema.json#/$defs/blob_upload_response_body |
| `ak.edge.push.command.notify.v1` | `POST /_arkret/edge/push/notify` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/push-operations.schema.json#/$defs/push_notify_request_body; response_schema_ref=schemas/push-operations.schema.json#/$defs/push_notify_response_body |
| `ak.edge.push.device_registration.command.register.v1` | `POST /_arkret/edge/push/device-registrations/register` | - | - | request_schema_ref=schemas/push-operations.schema.json#/$defs/push_register_device_request_body; response_schema_ref=schemas/push-operations.schema.json#/$defs/push_register_device_response_body |
| `ak.edge.push.device_registration.command.unregister.v1` | `POST /_arkret/edge/push/device-registrations/unregister` | - | - | request_schema_ref=schemas/push-operations.schema.json#/$defs/push_unregister_device_request_body |
| `ak.edge.push.registration.command.apply.v1` | `POST /_arkret/edge/push/registrations/apply` | - | - | request_schema_ref=schemas/push-operations.schema.json#/$defs/push_registration_handoff_request_body; response_schema_ref=schemas/push-operations.schema.json#/$defs/push_registration_handoff_response_body |
| `ak.find.directory.read.describe.v1` | `GET /_arkret/find/directory/describe` | - | - | response_schema_ref=schemas/service-describe.schema.json |
| `ak.find.directory.realm.read.resolve.v1` | `POST /_arkret/find/directory/realms/resolve` | - | - | request_schema_ref=schemas/directory-operations.schema.json#/$defs/directory_resolve_realm_request_body; response_schema_ref=schemas/directory-operations.schema.json#/$defs/public_realm_directory_entry |
| `ak.find.directory.realm.read.search.v1` | `POST /_arkret/find/directory/realms/search` | - | - | request_schema_ref=schemas/directory-operations.schema.json#/$defs/directory_search_realms_request_body; response_schema_ref=schemas/directory-operations.schema.json#/$defs/directory_realm_search_response_body |
| `ak.gate.account.authentication_handoff.exchange.create.v1` | `POST /_arkret/gate/account/authentication-handoffs` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_handoff_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_handoff_response_body |
| `ak.gate.account.command.logout.v1` | `POST /_arkret/gate/account/logout` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/AccountLogoutRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/AccountLogoutResponseBody |
| `ak.gate.account.command.register.v1` | `POST /_arkret/gate/account/register` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_register_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_register_response_body |
| `ak.gate.account.device_pairing.command.approve.v1` | `POST /_arkret/gate/account/device-pairings/approve` | - | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/account_device_pair_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/account_device_pair_response_body |
| `ak.gate.account.device_pairing.command.claim_code.v1` | `POST /_arkret/gate/account/device-pairings/claim-code` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_response_body |
| `ak.gate.account.device_pairing.command.create.v1` | `POST /_arkret/gate/account/device-pairings` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_create_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_create_response_body |
| `ak.gate.account.erasure_request.command.create.v1` | `POST /_arkret/gate/account/erasure-requests` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body |
| `ak.gate.account.erasure_request.command.recover.v1` | `POST /_arkret/gate/account/erasure-requests/recover` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_recover_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body |
| `ak.gate.account.erasure_request.resource.get.v1` | `GET /_arkret/gate/account/erasure-requests/{request_id}` | `request_id` (path) | - | response_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_status_response_body |
| `ak.gate.account.identity_creation.command.abandon.v1` | `POST /_arkret/gate/account/identity-creations/abandon` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/identity_abandonment_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/identity_abandonment_response_body |
| `ak.gate.account.read.onboarding.v1` | `GET /_arkret/gate/account/onboarding` | - | - | response_schema_ref=schemas/account-operations.schema.json#/$defs/account_onboarding_state |
| `ak.gate.account.recovery_completion_grant.command.issue.v1` | `POST /_arkret/gate/account/recovery-completion-grants/issue` | - | - | request_schema_ref=schemas/recovery-authority.schema.json#/$defs/recovery_completion_grant_request_body; response_schema_ref=schemas/recovery-authority.schema.json#/$defs/issue_recovery_completion_grant_response_body |
| `ak.gate.account.recovery_policy_approval.command.issue.v1` | `POST /_arkret/gate/account/recovery-policy-approvals` | - | - | request_schema_ref=schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval_request_body; response_schema_ref=schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval |
| `ak.gate.account.security_rotation_approval.command.issue.v1` | `POST /_arkret/gate/account/security-rotation-approvals` | - | - | request_schema_ref=schemas/security-transaction.schema.json#/$defs/security_rotation_approval_request_body; response_schema_ref=schemas/security-transaction.schema.json#/$defs/security_rotation_aa_approval |
| `ak.gate.account.session_grant.command.issue.v1` | `POST /_arkret/gate/account/session-grants` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SessionGrantRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody |
| `ak.gate.account.session_grant.command.refresh.v1` | `POST /_arkret/gate/account/session-grants/refresh` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SessionGrantRefreshRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody |
| `ak.gate.account.session_grant.command.revoke.v1` | `POST /_arkret/gate/account/session-grants/revoke` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/session_revoke_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/session_revoke_response_body |
| `ak.gate.station.endpoint_reconfirmation.command.exchange.v1` | `POST /_arkret/gate/station/endpoint-reconfirmations/exchange` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_exchange_request_body; response_schema_ref=schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body |
| `ak.open.device_pairing.read.resolve.v1` | `POST /_arkret/open/device-pairings/resolve` | - | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_resolve_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_resolve_response_body |
| `ak.open.device_pairing.read.status.v1` | `POST /_arkret/open/device-pairings/status` | - | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_status_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_status_response_body |
| `ak.open.invite_locator.read.resolve.v1` | `POST /_arkret/open/invite-locators/resolve` | - | - | request_schema_ref=schemas/principal-locator.schema.json#/$defs/principal_locator_resolve_request_body; response_schema_ref=schemas/principal-locator.schema.json |
| `ak.open.mimi.identifier.read.lookup.v1` | `POST /_arkret/open/mimi/identifiers/lookup` | `Provider-ID` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_identifier_query_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_identifier_query_response_body |
| `ak.open.mimi.provider_directory.resource.get.v1` | `GET /_arkret/open/mimi/provider-directory` | - | - | response_schema_ref=schemas/mimi-interop.schema.json |
| `ak.open.principal.resolution.resource.get.v1` | `GET /_arkret/open/principals/{principal_id}/resolution` | `principal_id` (path), `station_id` (query) | - | response_schema_ref=schemas/identity-resolution.schema.json#/$defs/public_principal_resolution |
| `ak.open.realm_authority_bundle.read.resolve.v1` | `POST /_arkret/open/realm-authority-bundles/resolve` | - | - | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/realm_authority_bundle_request_body; response_schema_ref=schemas/realm-authority-bundle.schema.json |
| `ak.open.service.resolution.resource.get.v1` | `GET /_arkret/open/services/{service_id}/resolution` | `service_id` (path) | - | response_schema_ref=schemas/identity-resolution.schema.json#/$defs/authenticated_service_resolution |
| `ak.peer.account_status.command.submit.v1` | `POST /_arkret/peer/account-status` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_publication; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_publication_response_body |
| `ak.peer.account_status.read.resolve.v1` | `POST /_arkret/peer/account-status/resolve` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_resolve_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_resolve_response_body |
| `ak.peer.agent.action_request.command.settle.v1` | `POST /_arkret/peer/agent-action-requests/settle` | - | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_settle_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_decision |
| `ak.peer.applet.configuration.command.submit.v1` | `POST /_arkret/peer/applets/{applet_id}/configurations` | `applet_id` (path) | - | request_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/peer_applet_configuration_request_body; response_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_response_body |
| `ak.peer.call.invitation.command.relay.v1` | `POST /_arkret/peer/calls/invitations/relay` | - | - | request_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/send_request_body; response_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/send_response_body |
| `ak.peer.call.invitation_admission.read.resolve.v1` | `POST /_arkret/peer/calls/invitations/admission/resolve` | - | - | request_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/admission_request_body; response_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/admission_decision |
| `ak.peer.call.media_token.exchange.issue.v1` | `POST /_arkret/peer/calls/media-tokens/issue` | - | - | request_schema_ref=schemas/media-operations.schema.json#/$defs/peer_call_media_token_request_body; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeResponseBody |
| `ak.peer.committed_event.read.scan.v1` | `POST /_arkret/peer/streams/scan` | - | - | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_request_body; response_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body |
| `ak.peer.consent.command.proxy.v1` | `POST /_arkret/peer/consents/proxy` | - | - | request_schema_ref=schemas/consent-private-operations.schema.json#/$defs/proxy_request_body; response_schema_ref=schemas/consent-private-operations.schema.json#/$defs/proxy_response_body |
| `ak.peer.consent.command.request.v1` | `POST /_arkret/peer/consents/request` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/consent-operations.schema.json#/$defs/peer_consent_request_body; response_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_request_response_body |
| `ak.peer.consent.effect.command.publish.v1` | `POST /_arkret/peer/consents/effects/publish` | - | - | request_schema_ref=schemas/consent-private-operations.schema.json#/$defs/effects_publish_request_body; response_schema_ref=schemas/consent-private-operations.schema.json#/$defs/effects_publish_response_body |
| `ak.peer.consent.read.current.v1` | `POST /_arkret/peer/consents/current` | - | - | request_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_current_read_request_body; response_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_current_read_response_body |
| `ak.peer.contact.command.submit.v1` | `POST /_arkret/peer/contacts` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/peer_contact_submit_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/peer_contact_submit_response_body |
| `ak.peer.current_state.read.exact.v1` | `POST /_arkret/peer/current-state/exact` | - | - | request_schema_ref=schemas/exact-current-state-read.schema.json#/$defs/peer_exact_current_state_read_request_body; response_schema_ref=schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body |
| `ak.peer.erasure_receipt.command.submit.v1` | `POST /_arkret/peer/erasure-receipts` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/erasure-receipt.schema.json; response_schema_ref=schemas/erasure-receipt-operations.schema.json#/$defs/erasure_receipt_submit_response_body |
| `ak.peer.erasure_receipt.resource.get.v1` | `GET /_arkret/peer/erasure-receipts/{receipt_id}` | `receipt_id` (path) | - | response_schema_ref=schemas/erasure-receipt.schema.json |
| `ak.peer.events.command.submit.v1` | `POST /_arkret/peer/events` | - | `Idempotency-Key` (header) | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body; response_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/peer_submit_response_body |
| `ak.peer.invites.command.submit.v1` | `POST /_arkret/peer/invites` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/invite-delivery-request.schema.json; response_schema_ref=schemas/invite-delivery-request.schema.json#/$defs/invite_delivery_response_body |
| `ak.peer.keys.keypackage_claim.read.resolve.v1` | `POST /_arkret/peer/keys/keypackage-claims/resolve` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_query_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_query_response_body |
| `ak.peer.keys.keypackages.command.claim.v1` | `POST /_arkret/peer/keys/keypackages/claim` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_command_response_body |
| `ak.peer.keys.read.lookup.v1` | `POST /_arkret/peer/keys/lookup` | - | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/peer_keys_query_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/peer_keys_query_response_body |
| `ak.peer.mimi.consent.command.request.v1` | `POST /_arkret/peer/mimi/consents/request` | `Idempotency-Key` (header), `Provider-ID` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_response_body |
| `ak.peer.mimi.consent.command.update.v1` | `POST /_arkret/peer/mimi/consents/update` | `Provider-ID` (header), `Idempotency-Key` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_update_consent_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_update_consent_response_body |
| `ak.peer.mimi.key_material.exchange.request.v1` | `POST /_arkret/peer/mimi/key-material/request` | `Idempotency-Key` (header), `Provider-ID` (header), `MIMI-Room-URI` (header) | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_command_response_body |
| `ak.peer.mimi.media.command.proxy_download.v1` | `POST /_arkret/peer/mimi/media/proxy-download` | `Provider-ID` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_proxy_download_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_proxy_download_response_body |
| `ak.peer.mimi.message.command.submit.v1` | `POST /_arkret/peer/mimi/strands/{strand_id}/messages` | `strand_id` (path), `Provider-ID` (header), `MIMI-Room-URI` (header), `Idempotency-Key` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_response_body |
| `ak.peer.mimi.strand.command.notify.v1` | `POST /_arkret/peer/mimi/strands/{strand_id}/notify` | `strand_id` (path), `Provider-ID` (header), `MIMI-Room-URI` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_notify_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_notify_response_body |
| `ak.peer.mimi.strand.command.update.v1` | `POST /_arkret/peer/mimi/strands/{strand_id}/update` | `strand_id` (path), `Provider-ID` (header), `MIMI-Room-URI` (header), `Idempotency-Key` (header) | - | request_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_room_update_request_body; response_schema_ref=schemas/mimi-operations.schema.json#/$defs/mimi_room_update_response_body |
| `ak.peer.mls.claim_finality.read.resolve.v1` | `POST /_arkret/peer/mls/claim-finality/resolve` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_claim_finality_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_claim_finality_response_body |
| `ak.peer.mls.first_leaf.command.reconcile.v1` | `POST /_arkret/peer/mls/first-leaves/reconcile` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf |
| `ak.peer.mls.group_state_material.read.resolve.v1` | `POST /_arkret/peer/mls/group-state-material/resolve` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialResponseBody |
| `ak.peer.mls.join_finality.read.resolve.v1` | `POST /_arkret/peer/mls/join-finality/resolve` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_join_finality_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_join_finality_response_body |
| `ak.peer.mls.recovery_scope.command.reconcile.v1` | `POST /_arkret/peer/mls/recovery-scopes/reconcile` | - | - | request_schema_ref=schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_source; response_schema_ref=schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body |
| `ak.peer.mls.removal_target.read.resolve.v1` | `POST /_arkret/peer/mls/removal-targets/resolve` | - | - | request_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_request_body; response_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_response_body |
| `ak.peer.mls.roster_authority.read.resolve.v1` | `POST /_arkret/peer/mls/roster-authority/resolve` | - | - | request_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_roster_authority_read_request_body; response_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/roster_read_response_body |
| `ak.peer.realm_actor.material.read.resolve.v1` | `POST /_arkret/peer/realm-actors/material/resolve` | - | - | request_schema_ref=schemas/realm-actor-material.schema.json#/$defs/peer_realm_actor_material_request_body; response_schema_ref=schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_response_body |
| `ak.peer.realm_authority.command.handoff.v1` | `POST /_arkret/peer/realm-authority/handoff` | - | - | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/realm_authority_handoff_request_body; response_schema_ref=schemas/realm-authority-handoff.schema.json |
| `ak.peer.realm_join.read.bootstrap.v1` | `POST /_arkret/peer/realm-joins/bootstrap` | - | - | request_schema_ref=schemas/realm-join-intake.schema.json#/$defs/peer_bootstrap_request_body; response_schema_ref=schemas/realm-join-intake.schema.json#/$defs/peer_bootstrap_response_body |
| `ak.peer.realm_join.read.preview.v1` | `POST /_arkret/peer/realm-joins/preview` | - | - | request_schema_ref=schemas/realm-join-intake.schema.json#/$defs/peer_preview_request_body; response_schema_ref=schemas/realm-join-intake.schema.json#/$defs/peer_preview_response_body |
| `ak.peer.signal.command.relay.v1` | `POST /_arkret/peer/signals/relay` | - | - | request_schema_ref=schemas/signal-relay.schema.json |
| `ak.root.identity.did_operation.command.submit.v1` | `POST /_arkret/root/identity/did-operations` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DidOperationSubmitRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DidOperationSubmitResponseBody |
| `ak.root.identity.document.read.resolve.v1` | `GET /_arkret/root/identity/documents/resolve` | `did` (query) | - | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/IdentityDocumentView |
| `ak.root.identity.log.read.list.v1` | `GET /_arkret/root/identity/logs` | `did` (query) | `cursor` (query), `limit` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/IdentityLogListResponseBody |
| `ak.root.identity.organization_registration.command.ensure.v1` | `POST /_arkret/root/identity/organization-registrations/ensure` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationEnsureRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody |
| `ak.root.identity.organization_registration.command.prepare.v1` | `POST /_arkret/root/identity/organization-registrations/prepare` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationChallengeRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationChallenge |
| `ak.root.identity.organization_registration.command.revoke.v1` | `POST /_arkret/root/identity/organization-registrations/revoke` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationRevokeRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody |
| `ak.root.identity.organization_registration.resource.get.v1` | `GET /_arkret/root/identity/organization-registrations/{organization_id}` | `organization_id` (path) | - | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody |
| `ak.root.identity.read.describe.v1` | `GET /_arkret/root/identity/describe` | - | - | response_schema_ref=schemas/service-describe.schema.json |
| `ak.root.identity.read.resolve.v1` | `POST /_arkret/root/identity/resolve` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/IdentityResolveRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/IdentityResolveResponseBody |
| `ak.root.identity.receipt.read.list.v1` | `GET /_arkret/root/identity/receipts` | `did` (query) | `version_id` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/IdentityReceiptListResponseBody |
| `ak.root.identity.service_registration.command.ensure.v1` | `POST /_arkret/root/identity/service-registrations/ensure` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationEnsureRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResponseBody |
| `ak.root.identity.service_registration.read.resolve.v1` | `POST /_arkret/root/identity/service-registrations/resolve` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResolveRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResponseBody |
| `ak.self.account.current_principal.resource.get.v1` | `GET /_arkret/self/account/current-principal` | - | - | response_schema_ref=schemas/identity-resolution.schema.json#/$defs/current_principal_response_body |
| `ak.self.account.read.viewer.v1` | `GET /_arkret/self/account/viewer` | - | - | response_schema_ref=schemas/account-operations.schema.json#/$defs/account_view |
| `ak.self.account.stream.subscribe.v1` | `POST /_arkret/self/account/subscribe` | - | `X-Arkret-Wait-For` (header) | request_schema_ref=schemas/account-subscribe-frame.schema.json#/$defs/account_subscribe_parameters; response_schema_ref=schemas/account-subscribe-frame.schema.json |
| `ak.self.account_data.entry.command.dismiss.v1` | `POST /_arkret/self/account-data/entries/dismiss` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/account-data-operations.schema.json#/$defs/station_cas_entry_dismiss_request_body |
| `ak.self.account_data.read.list.v1` | `GET /_arkret/self/account-data` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/account-data-operations.schema.json#/$defs/account_data_page |
| `ak.self.account_data.resource.get.v1` | `GET /_arkret/self/account-data/{account_data_key}` | `account_data_key` (path) | - | response_schema_ref=schemas/account-data-operations.schema.json#/$defs/account_data_entry |
| `ak.self.actor_private_events.command.submit.v1` | `POST /_arkret/self/actor-private-events` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitResponseBody |
| `ak.self.actor_profile.read.resolve.v1` | `POST /_arkret/self/actor-profiles/resolve` | - | - | request_schema_ref=schemas/actor-profile-operations.schema.json#/$defs/resolve_request_body; response_schema_ref=schemas/actor-profile-operations.schema.json#/$defs/resolve_response_body |
| `ak.self.agent.action_request.command.settle.v1` | `POST /_arkret/self/agent-action-requests/settle` | - | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_settle_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_decision |
| `ak.self.agent.action_request.read.list.v1` | `GET /_arkret/self/agent-action-requests` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_page |
| `ak.self.agent.command.provision.v1` | `POST /_arkret/self/agents` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_provision_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_provision_response_body |
| `ak.self.agent.participation.resource.get.v1` | `GET /_arkret/self/agents/{agent_id}/participation` | `agent_id` (path) | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_participation_response_body |
| `ak.self.agent.read.list.v1` | `GET /_arkret/self/agents` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_page |
| `ak.self.agent.resource.get.v1` | `GET /_arkret/self/agents/{agent_id}` | `agent_id` (path) | - | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_get_response_body |
| `ak.self.applet.command.install.v1` | `POST /_arkret/self/applets/install` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_install_request_body; response_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_install_response_body |
| `ak.self.applet.command.revoke.v1` | `POST /_arkret/self/applets/{applet_id}/revoke` | `applet_id` (path), `Idempotency-Key` (header) | - | request_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_revoke_request_body; response_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_revoke_response_body |
| `ak.self.applet.configuration.command.submit.v1` | `POST /_arkret/self/applets/{applet_id}/configurations` | `applet_id` (path) | - | request_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_request_body; response_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_response_body |
| `ak.self.applet.install.read.preview.v1` | `POST /_arkret/self/applets/install/preview` | - | - | request_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_install_prepare_request_body; response_schema_ref=schemas/applet-install-authoring.schema.json#/$defs/install_prepare_response_body |
| `ak.self.applet.revoke.read.preview.v1` | `POST /_arkret/self/applets/{applet_id}/revoke/preview` | `applet_id` (path) | - | request_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_revoke_preview_request_body; response_schema_ref=schemas/applet-install-operations.schema.json#/$defs/applet_revoke_preview_response_body |
| `ak.self.authz.effective_grant.read.resolve.v1` | `POST /_arkret/self/authz/effective-grants/resolve` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/EffectiveGrantsRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/EffectiveGrantSnapshot |
| `ak.self.blob.command.presign.v1` | `POST /_arkret/self/blobs/presign` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/BlobPresignRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/BlobPresignResponseBody |
| `ak.self.blob.command.upload.v1` | `POST /_arkret/self/blobs/upload` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/blob-operations.schema.json#/$defs/blob_upload_request_body; response_schema_ref=schemas/blob-operations.schema.json#/$defs/blob_upload_response_body |
| `ak.self.blob.resource.get.v1` | `GET /_arkret/self/blobs/{blob_ref}` | `blob_ref` (path) | `presign` (query), `Range` (header), `X-Arkret-Wait-For` (header) | registry-declared non-JSON or shared binding |
| `ak.self.blob.resource.head.v1` | `HEAD /_arkret/self/blobs/{blob_ref}` | `blob_ref` (path) | `presign` (query), `X-Arkret-Wait-For` (header) | registry-declared non-JSON or shared binding |
| `ak.self.call.ice_configuration.read.resolve.v1` | `POST /_arkret/self/calls/ice-configurations/resolve` | - | - | request_schema_ref=schemas/media-operations.schema.json#/$defs/media_ice_configuration_request_body; response_schema_ref=schemas/media-ice-configuration-response-body.schema.json |
| `ak.self.call.invitation.command.send.v1` | `POST /_arkret/self/calls/invitations` | - | - | request_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/send_request_body; response_schema_ref=schemas/call-invitation-operations.schema.json#/$defs/send_response_body |
| `ak.self.call.media_token.exchange.issue.v1` | `POST /_arkret/self/calls/media-tokens/issue` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeResponseBody |
| `ak.self.committed_event.delivery_status.resource.get.v1` | `GET /_arkret/self/committed-events/{event_id}/delivery-status` | `event_id` (path) | - | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/EventDeliveryStatusResponseBody |
| `ak.self.committed_event.read.scan.v1` | `POST /_arkret/self/streams/scan` | - | `include_authority_signatures` (query) | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/stream_scan_request_body; response_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/stream_scan_response_body |
| `ak.self.committed_event.resource.get.v1` | `GET /_arkret/self/committed-events/{event_id}` | `event_id` (path) | `include_payload` (query), `include_authority_signatures` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView |
| `ak.self.committed_event.stream.subscribe.v1` | `POST /_arkret/self/committed-events/subscribe` | - | - | request_schema_ref=schemas/committed-event-subscribe-frame.schema.json#/$defs/events_subscribe_parameters; response_schema_ref=schemas/committed-event-subscribe-frame.schema.json |
| `ak.self.consent.command.request.v1` | `POST /_arkret/self/consents/request` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_request_request_body; response_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_request_response_body |
| `ak.self.consent.read.current.v1` | `POST /_arkret/self/consents/current` | - | - | request_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_current_read_request_body; response_schema_ref=schemas/consent-operations.schema.json#/$defs/self_consent_current_read_response_body |
| `ak.self.consent.read.list.v1` | `GET /_arkret/self/consents` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/consent-operations.schema.json#/$defs/consent_page |
| `ak.self.contact.command.reject.v1` | `POST /_arkret/self/contacts/reject` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_reject_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_reject_response_body |
| `ak.self.contact.command.request.v1` | `POST /_arkret/self/contacts/request` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_request_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_request_response_body |
| `ak.self.contact.command.respond.v1` | `POST /_arkret/self/contacts/respond` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_accept_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_respond_response_body |
| `ak.self.contact.command.tombstone.v1` | `POST /_arkret/self/contacts/tombstone` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_tombstone_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_tombstone_response_body |
| `ak.self.contact.prestate.read.resolve.v1` | `POST /_arkret/self/contacts/prestate/resolve` | - | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_prestate_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_prestate_response_body |
| `ak.self.contact.read.list.v1` | `GET /_arkret/self/contacts` | - | `state` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_page |
| `ak.self.contact.scope.command.update.v1` | `POST /_arkret/self/contacts/scope/update` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_scope_update_request_body; response_schema_ref=schemas/contact-operations.schema.json#/$defs/contact_scope_update_response_body |
| `ak.self.current_state.read.exact.v1` | `POST /_arkret/self/current-state/exact` | - | - | request_schema_ref=schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_request_body; response_schema_ref=schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body |
| `ak.self.device_messages.command.ack.v1` | `POST /_arkret/self/device-messages/ack` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesAcknowledgementRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesAcknowledgementResponseBody |
| `ak.self.device_messages.command.send.v1` | `POST /_arkret/self/device-messages` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesSendRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesSendResponseBody |
| `ak.self.device_messages.read.list.v1` | `GET /_arkret/self/device-messages` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesGetResponseBody |
| `ak.self.direct_conversation.read.resolve.v1` | `POST /_arkret/self/direct-conversations/resolve` | - | - | request_schema_ref=schemas/direct-conversation-operations.schema.json#/$defs/direct_conversation_resolve_request_body; response_schema_ref=schemas/direct-conversation-operations.schema.json#/$defs/direct_conversation_resolve_response_body |
| `ak.self.endpoint_reconfirmation.command.register.v1` | `POST /_arkret/self/endpoint-reconfirmations/register` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_register_request_body; response_schema_ref=schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body |
| `ak.self.events.command.submit.v1` | `POST /_arkret/self/events` | - | `Idempotency-Key` (header) | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body; response_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/self_submit_response_body |
| `ak.self.identity.resolution_audit.read.list.v1` | `POST /_arkret/self/identity/resolution-audits/list` | - | - | request_schema_ref=schemas/identity-resolution.schema.json#/$defs/principal_resolution_audit_request_body; response_schema_ref=schemas/identity-resolution.schema.json#/$defs/principal_resolution_audit_evidence |
| `ak.self.invite_locator.command.issue.v1` | `POST /_arkret/self/invite-locators` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/principal-locator.schema.json#/$defs/invite_locator_issue_request_body; response_schema_ref=schemas/principal-locator.schema.json#/$defs/invite_locator_issue_response_body |
| `ak.self.invite_locator.command.revoke.v1` | `POST /_arkret/self/invite-locators/revoke` | - | - | request_schema_ref=schemas/principal-locator.schema.json#/$defs/invite_locator_revoke_request_body; response_schema_ref=schemas/principal-locator.schema.json#/$defs/invite_locator_revoke_response_body |
| `ak.self.invite_locator.read.list.v1` | `GET /_arkret/self/invite-locators` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/principal-locator.schema.json#/$defs/invite_locator_list_response_body |
| `ak.self.invite_receive_policy.resource.get.v1` | `GET /_arkret/self/invite-receive-policy` | - | - | response_schema_ref=schemas/invite-receive-policy.schema.json |
| `ak.self.invite_receive_policy.resource.replace.v1` | `PUT /_arkret/self/invite-receive-policy` | - | - | request_schema_ref=schemas/invite-receive-policy.schema.json; response_schema_ref=schemas/invite-receive-policy.schema.json#/$defs/replace_response_body |
| `ak.self.invites.command.dispatch.v1` | `POST /_arkret/self/invites/dispatch` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/invite-delivery-request.schema.json#/$defs/self_invite_dispatch_request_body; response_schema_ref=schemas/invite-delivery-request.schema.json#/$defs/invite_delivery_response_body |
| `ak.self.keys.backup.command.erase.v1` | `POST /_arkret/self/keys/backups/{backup_id}/erase` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_delete_request_body |
| `ak.self.keys.backup.command.unlock.v1` | `POST /_arkret/self/keys/backups/{backup_id}/unlock` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_response_body |
| `ak.self.keys.backup.delete_challenge.command.issue.v1` | `POST /_arkret/self/keys/backups/{backup_id}/delete-challenges` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_issue_delete_challenge_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_delete_challenge |
| `ak.self.keys.backup.read.list.v1` | `GET /_arkret/self/keys/backups` | - | `series_id` (query), `backup_kind` (query), `cursor` (query), `limit` (query), `realm_actor_realm_id` (query), `realm_actor_principal_id` (query), `query_kind` (query), `realm_id` (query) | response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_list_response_body |
| `ak.self.keys.backup.resource.replace.v1` | `PUT /_arkret/self/keys/backups/{backup_id}` | `backup_id` (path), `Idempotency-Key` (header) | - | request_schema_ref=schemas/key-backup.schema.json#/$defs/upload; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_replace_response_body |
| `ak.self.keys.backup.unlock_challenge.command.issue.v1` | `POST /_arkret/self/keys/backups/{backup_id}/unlock-challenges` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_response_body |
| `ak.self.keys.keypackage_claim.read.resolve.v1` | `POST /_arkret/self/keys/keypackage-claims/resolve` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_query_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_response_body |
| `ak.self.keys.keypackage_disposal.read.resolve.v1` | `POST /_arkret/self/keys/keypackage-disposals/resolve` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackage_disposal_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackage_disposal_response_body |
| `ak.self.keys.keypackages.command.claim.v1` | `POST /_arkret/self/keys/keypackages/claim` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_response_body |
| `ak.self.keys.keypackages.command.consume.v1` | `POST /_arkret/self/keys/keypackages/consume` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/recipient_mls_durable_receipt; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_consume_response_body |
| `ak.self.keys.keypackages.command.revoke.v1` | `POST /_arkret/self/keys/keypackages/revoke` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_revoke_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_revoke_response_body |
| `ak.self.keys.keypackages.command.upload.v1` | `POST /_arkret/self/keys/keypackages/upload` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_upload_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/keypackages_upload_response_body |
| `ak.self.keys.read.lookup.v1` | `POST /_arkret/self/keys/lookup` | - | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_query_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_query_response_body |
| `ak.self.media_service_binding.read.resolve.v1` | `POST /_arkret/self/media-service-bindings/resolve` | - | - | request_schema_ref=schemas/media-service-binding-operations.schema.json#/$defs/media_service_binding_request_body; response_schema_ref=schemas/media-service-binding-operations.schema.json#/$defs/media_service_binding_response_body |
| `ak.self.mls.content_recovery.resource.get.v1` | `GET /_arkret/self/mls/content-recoveries/{authorization_event_id}` | `authorization_event_id` (path) | - | response_schema_ref=schemas/content-encryption.schema.json#/$defs/recovery_preparation |
| `ak.self.mls.first_leaf.command.reconcile.v1` | `POST /_arkret/self/mls/first-leaves/reconcile` | - | - | request_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf_request_body; response_schema_ref=schemas/keypackage-operations.schema.json#/$defs/mls_first_leaf |
| `ak.self.mls.group_state_material.read.resolve.v1` | `POST /_arkret/self/mls/group-state-material/resolve` | - | - | request_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_member_group_state_material_read_request_body; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialResponseBody |
| `ak.self.mls.recovery_scope.command.reconcile.v1` | `POST /_arkret/self/mls/recovery-scopes/reconcile` | - | - | request_schema_ref=schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_request_body; response_schema_ref=schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body |
| `ak.self.mls.removal_target.read.resolve.v1` | `POST /_arkret/self/mls/removal-targets/resolve` | - | - | request_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_request_body; response_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_response_body |
| `ak.self.mls.roster_authority.read.resolve.v1` | `POST /_arkret/self/mls/roster-authority/resolve` | - | - | request_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/mls_member_roster_authority_read_request_body; response_schema_ref=schemas/mls-roster-authority.schema.json#/$defs/self_roster_read_response_body |
| `ak.self.read_cursor.read.list.v1` | `GET /_arkret/self/read-cursors` | - | `realm_id` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/read-cursor-operations.schema.json#/$defs/read_cursor_page |
| `ak.self.realm_actor.material.read.resolve.v1` | `POST /_arkret/self/realm-actors/material/resolve` | - | - | request_schema_ref=schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_request_body; response_schema_ref=schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_response_body |
| `ak.self.realm_join.command.prepare.v1` | `POST /_arkret/self/realm-joins/prepare` | - | - | request_schema_ref=schemas/realm-join-intake.schema.json#/$defs/self_prepare_request_body; response_schema_ref=schemas/realm-join-intake.schema.json#/$defs/self_prepare_response_body |
| `ak.self.realm_join.read.preview.v1` | `POST /_arkret/self/realm-joins/preview` | - | - | request_schema_ref=schemas/realm-join-intake.schema.json#/$defs/self_preview_request_body; response_schema_ref=schemas/realm-join-intake.schema.json#/$defs/self_preview_response_body |
| `ak.self.realm_link.read.list.v1` | `GET /_arkret/self/realms/{realm_id}/links` | `realm_id` (path) | `direction` (query), `allowed_link_kinds` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/realm-link-operations.schema.json#/$defs/realm_link_page |
| `ak.self.realm_organization.read.list.v1` | `GET /_arkret/self/realms/{realm_id}/organizations` | `realm_id` (path) | `cursor` (query), `limit` (query) | response_schema_ref=schemas/realm-organization-operations.schema.json#/$defs/realm_organization_relationship_page |
| `ak.self.realm_state_snapshot.head.read.resolve.v1` | `POST /_arkret/self/realm-state-snapshots/head/resolve` | - | - | request_schema_ref=schemas/authority-commit-operations.schema.json#/$defs/snapshot_head_request_body; response_schema_ref=schemas/realm-state-snapshot.schema.json#/$defs/self_snapshot_first_response_body |
| `ak.self.realm_state_snapshot.resource.get.v1` | `GET /_arkret/self/realm-state-snapshots/{snapshot_id}` | `snapshot_id` (path) | `include_authority_signatures` (query), `cursor` (query) | response_schema_ref=schemas/realm-state-snapshot.schema.json#/$defs/self_snapshot_read_response_body |
| `ak.self.realm_stream.read.list.v1` | `GET /_arkret/self/realms/{realm_id}/streams` | `realm_id` (path) | `cursor` (query), `limit` (query) | response_schema_ref=schemas/realm-read-operations.schema.json#/$defs/realm_stream_page |
| `ak.self.recovery_policy.resource.get.v1` | `GET /_arkret/self/recovery-policy` | - | `principal_id` (query) | response_schema_ref=schemas/recovery-policy.schema.json#/$defs/recovery_policy_status_view |
| `ak.self.recovery_session.command.create.v1` | `POST /_arkret/self/recovery-sessions` | - | - | request_schema_ref=schemas/recovery-session.schema.json#/$defs/recovery_session_create_request_body; response_schema_ref=schemas/recovery-session.schema.json#/$defs/recovery_session_state |
| `ak.self.recovery_session.proof.command.submit.v1` | `POST /_arkret/self/recovery-sessions/{recovery_session_id}/proofs` | `recovery_session_id` (path) | - | request_schema_ref=schemas/recovery-session.schema.json#/$defs/recovery_session_proof_submit_request_body; response_schema_ref=schemas/recovery-session.schema.json#/$defs/recovery_session_proof_submit_response_body |
| `ak.self.recovery_session.resource.get.v1` | `GET /_arkret/self/recovery-sessions/{recovery_session_id}` | `recovery_session_id` (path) | - | response_schema_ref=schemas/recovery-session.schema.json#/$defs/recovery_session_state |
| `ak.self.security_transaction.command.continue.v1` | `POST /_arkret/self/security-transactions/{transaction_id}/continue` | `transaction_id` (path) | - | request_schema_ref=schemas/security-transaction.schema.json#/$defs/security_transaction_continue_request_body; response_schema_ref=schemas/security-transaction.schema.json |
| `ak.self.security_transaction.command.create.v1` | `POST /_arkret/self/security-transactions` | - | - | request_schema_ref=schemas/security-transaction.schema.json#/$defs/security_transaction_create_request_body; response_schema_ref=schemas/security-transaction.schema.json#/$defs/security_transaction_create_response_body |
| `ak.self.security_transaction.resource.get.v1` | `GET /_arkret/self/security-transactions/{transaction_id}` | `transaction_id` (path) | - | response_schema_ref=schemas/security-transaction.schema.json |
| `ak.self.sidecar.command.ensure.v1` | `POST /_arkret/self/sidecars/ensure` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/principal-operations.schema.json#/$defs/sidecar_ensure_request_body; response_schema_ref=schemas/principal-operations.schema.json#/$defs/sidecar_ensure_response_body |
| `ak.self.sidecar.read.list.v1` | `GET /_arkret/self/sidecars` | - | `source_realm_id` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/sidecar_page |
| `ak.self.sidecar.resource.get.v1` | `GET /_arkret/self/sidecars/{realm_id}` | `realm_id` (path) | - | response_schema_ref=schemas/agent-operations.schema.json#/$defs/sidecar_view |
| `ak.self.signal.command.send.v1` | `POST /_arkret/self/signals` | - | - | request_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SignalBatchSubmitRequestBody; response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SignalBatchSubmitResponseBody |
| `ak.self.signal.stream.subscribe.v1` | `GET /_arkret/self/signals/subscribe` | - | - | response_schema_ref=schemas/signal-stream-frame.schema.json |
| `ak.self.signer_keys.read.resolve.v1` | `POST /_arkret/self/signer-keys/resolve` | - | - | request_schema_ref=schemas/signer-key-operations.schema.json#/$defs/query_request_body; response_schema_ref=schemas/signer-key-operations.schema.json#/$defs/query_response_body |
| `ak.self.space.read.list.v1` | `GET /_arkret/self/realms/{realm_id}/spaces` | `realm_id` (path) | `include_terminal` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/SpacePage |
| `ak.self.strand.read.list.v1` | `GET /_arkret/self/realms/{realm_id}/strands` | `realm_id` (path) | `include_terminal` (query), `cursor` (query), `limit` (query) | response_schema_ref=schemas/service-operation-dtos.schema.json#/$defs/StrandPage |
| `ak.server.read.describe.v1` | `GET /_arkret/describe` | - | `service_kind` (query) | response_schema_ref=schemas/service-describe.schema.json |
<!-- END GENERATED OPERATION FIELD TABLE -->

本节本地 authoring 的具名向量：`ak.vector.message.local_authoring.v1`，见正式 vector registry。

**跨时钟判定（normative）** 依[时钟注册表](../../artifacts/registry/contract-registry.json)按场景执行。寿命、重放缓存、传播期限和实际生效窗口独立，偏差不得延长有效期。

- `created`（http_signature）使用 `ak.time_tolerance.http_signature.v1`。
- `iat`（dpop）使用 `ak.time_tolerance.dpop.v1`。
