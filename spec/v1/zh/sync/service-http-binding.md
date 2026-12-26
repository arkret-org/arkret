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

响应绑定按调用身份分流。主人设备和 Agent Runtime 使用 SessionGrant 与 DPoP；发行方分支使用已登记的 owning Account Authority HTTP Message Signature、Source-Service-ID 与 Destination-Service-ID，签名覆盖调用方法与目标，由接收方按唯一 HTTP 绑定确定精确操作。目标 Agent 本身不提供发行方权限。

`ak.self.agent.resource.get.v1` 的服务分支复用 §8 的 `service_to_service.v1`。接收方 H 先核目的为本服务，按已验证服务历史、签署时有效的 assertionMethod 和已登记的专用方法核来源及签名。跨域签入两侧信任域头，同域省略。独立服务 DID 和同一 DID 下获准的专用方法均可，禁止硬编码本地 DID 或方法片段。此入口不接受共享 Bearer。任一来源或目的服务头与 Authorization、DPoP 或受管设备身份混带，直接裸 401 unauthenticated，禁止回退。签名缺失、无效、越窗按 §8 先行拒绝，跨域未获准为 403 capability_denied。

仅发行方可指定单个 `authorization_event_id`。查询串重复或非法返回 400 query_invalid，合法参数用于主人或运行端会话时在读投影前返回 400 param_invalid。验签通过后，未获发行方资格与目标不可见同为 404 not_found。三个成功投影的结构和当前授权验证见 [`agent-key-lifecycle.md` §1](../identity/agent-key-lifecycle.md#1-agent-key)。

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

`peer_submit_request_body` 的 `authority_forward` 由 H 以 RFC 9421 服务签名覆盖完整正文。H 经人类设备或 Agent 会话受理时 MUST 在顶层附该请求已核验的 `session_anchor_at`，禁止添加到可复用活性证明、MIMI 设备证据或已提交复制。G 验签后按 [受限会话时间](../authz/constraint-schema.md#323-时钟体验与验收normative) 在本地接纳点求值。H 转发的起点不证明当前签发方时间；G 无本机发起的绑定采样时，须独立证明相对签发方的同步误差上界。仅实际认证分支与主体均证明无会话时才豁免。设限且来源不明或缺起点时返回 `403 capability_denied`。普通入群的领取证明与其历史解析在 Add 的 `mls_add_claim_sources` 内按[`mls-keypackage-claim.md` §1.3](../crypto-media/mls-keypackage-claim.md#13-普通-mls-join-admission-与首叶许可接替normative)验证。

同一 Station TCB 内部的函数、RPC、标准认证 provider API、journal 与 outbox 都是实现细节，不登记 canonical
operation，也不得借用 peer operation 假装成跨服务互操作。实现 MAY 为拆进程或拆库选择私有认证与恢复机制，
但其内部请求、receipt 和中间态不得进入 operation registry、HTTP binding、schema、fixture 或 conformance surface。

所有部署都必须在公开 operation 的边界上给出相同结果：current-device、generation、proof、
session/DPoP 与 intent 的判定 fail closed；成功的 Event、唯一 StreamCommit 与 terminal outcome 可 exact replay；
未知或不确定内部状态不得扩大公开信息。只有确实跨独立 service identity 与治理边界的调用才使用本章的
Station-to-Station binding。

#### 2.2.4 请求材料供给闭合（normative）

**供给闭合律：合同中出现的每一个"需要"，必须在 machine-readable 合同里有一个登记在案的
"从哪来"。** 对每个 operation 请求 schema 的必填输入，其来源 MUST 落在以下封闭集合之一，
不在集合内即为合同缺陷，release gate 拒绝：

1. **调用方自产**（client_local）——调用方本地生成或签署的材料：自签 Ed25519 裸签名 /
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

#### 2.2.5 跨持久服务协调关系登记与闭合演进边界（normative）

当一个已登记公开 `/_arkret/*` 入口操作（`entry_operation`）在服务端处理或后台耐久收敛过程中，需要跨越独立持久服务角色与身份边界调用一个或多个已登记公开 `/_arkret/*` 下游操作（`sub_operations`）时，该跨服务协调边 **MUST** 在 `contract-registry.json#/operation_registry/coordination_relations` 中闭合登记（并原样投影至 `operation-registry.json`）：

- **必须登记的跨持久服务协调范围**：凡跨越独立持久服务职责的 `/_arkret/*` 服务端协调边——包括 `Account Authority ↔ Identity Registry`（注册期 DID 创世提交）、`Account Authority ↔ Station`（PCR 创世准入、配对批准 Event 提交、`AccountStatusRecord` 与物理擦除回执收敛）、`Station ↔ Account Authority`（恢复安全事务完结时的权威账号状态校验）、`Station ↔ Push Gateway`（推送安装交接与盲化唤醒派发）、`Station ↔ Applet Service`（受管配置同步执行与撤销/事务耐久外发）、`Station ↔ Media Service`（通话媒体焦点凭证签发中继）以及 `Station ↔ Peer Station`（跨站治理转发、已提交复制、入群准备预览与 Agent 动作结算）——无论是请求内同步联调（`execution_coupling: "synchronous_inline"`）还是本地事务落盘后的耐久 outbox 异步收敛（`execution_coupling: "durable_outbox_async"`），均 MUST 逐条登记唯一 `ak.coordination_relation.<domain>.<action>.v1` 记录。
- **单条记录的闭合字段与错误翻译**：每条 `coordination_relations` 记录 MUST 闭合声明 `relation`、`entry_service_kind`、`target_service_kind`、`entry_operation`、`sub_operations[]`、`execution_coupling`、`request_receipt_binding`、`durable_owner`、`fence_transition`、`crash_recovery_owner`、`terminal_success_boundary` 与非空 `error_translations[]`。其中 `entry_operation` 与 `sub_operations[]` MUST 分别属于 `entry_service_kind` 与 `target_service_kind` 已登记提供的 `/_arkret/*` 操作；每条 `error_translations[]` 的下游与入口 `(HTTP status, error_code, reason_code?)` 及 `recovery_class` 均 MUST 在 `error-code-registry.json` 与 `operations-error-mapping.json` 中真实可达，由 `tools/artifact_lint` 机械核验。
- **严格排除的内部通道与客户端编排边界**：§2.2.3 所述的同一 TCB 内部函数、私有存储事务以及不暴露为公开 `/_arkret/*` 操作的部署内认证内省通道，**MUST NOT** 混入 `coordination_relations`；由客户端 SDK 自行串联多次独立 HTTP 请求的多步流程属于客户端编排，也不登记为服务端 `coordination_relations`。
- **闭合 `body_class` 与不可变 `.v1` 演进**：每条公开 operation 均 MUST 声明闭合 `body_class`（`non_streaming_json` / `streaming_ndjson` / `binary_stream`），且所有请求体与只读响应/视图 DTO（`*View`、`*Page`、`*ResponseBody`）均无例外执行 `additionalProperties: false`；`v1.0.0` 冻结后的增量能力演进严格遵循 [`api-conventions.md` §11.3](./api-conventions.md#113-v100-冻结后的不可变-v1-符号与零例外闭合-schema-演进合同normative)，通过 `ServiceDescribe` 能力协商引入新符号而非原地改写已发布的 `.v1` DTO。

**擦除协调。** 以下四条关系均为 station 到 station 的 `durable_outbox_async`。完整方向、责任方及错误翻译见[操作注册表](../../artifacts/registry/operation-registry.json)的 coordination_relations。入口成功只确认申请已冻结、状态已接纳或 Event 已提交。错误翻译只供后台恢复与告警分派，不改写已返回的 202、已生效状态或已签 StreamCommit。

| 入口 | 持久责任及调用方向 |
| --- | --- |
| `ak.gate.account.erasure_request.command.create.v1` | O 发布原签状态给 H，经本章 §3.3 取齐 H 的受签快照并封口，再向全部应收站提交主回执。 |
| `ak.peer.account_status.command.submit.v1` | 缺前驱向 O 解析连续记录。仅 H 向冻结的各站复制原状态。非源站独立核权后将本地结果单跳提交 O。 |
| `ak.self.events.command.submit.v1` | G 本地准入撤回或裁剪事件并签发提交后，向受影响站扇出主回执。 |
| `ak.peer.events.command.submit.v1` | authority_forward 在 G 准入后同样扇出。committed_replication 在副本站经 committed_event 扫描补链、独立核权，核实当前治理站后单跳提交反馈。 |

提交统一使用 `ak.peer.erasure_receipt.command.submit.v1`。该操作不得通过直接或间接协调调用触发任何写入型下游操作。`ak.peer.erasure_receipt.resource.get.v1` 只可按已知 `(issuer_id, receipt_id)` 授权取回，不能发现未知原件。持久交付、重试与隔离遵循[跨站擦除](../models/realm-and-space.md)。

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
`direct_conversation_founding` 是恰五条有序 Event 的原子分支。所有 branch 共用 [authority-commit-log §5.1](./authority-commit-log.md#51-登记式原子单元normative) 登记式执行与重放规则，保留各自 typed shape。Account Station 必须先耐久保存 exact
producer-signed bytes，再解析 current authority bundle 并转发；没有验证到 authority-signed
`StreamCommit` 时不得返回 `committed` 或对其它成员 fanout。这里没有 schema 外的 `queued`／`forwarding`
success body。`wire_scope=actor_private_event` 的 kind 不经本 operation 接纳：MUST 以 `unsupported_event_kind` 零写入拒绝，
它们只走 [`../models/actor-private-effects.md` §2.1](../models/actor-private-effects.md#21-提交面normative) 登记的专用提交 operation。

`ordinary_realm_bootstrap` 以 UUIDv7 `idempotency_key` 与完整 caller-signed
`EventAdmissionSubmission[]` 提交；创建者加入后可选创建默认讨论串，若创建则槽 2 的设置必须显式引用该讨论串，再可选末槽 `ak.mls.genesis`。仅此末槽必带 `mls_group_state_material`，其余槽位禁带。整包 JCS 不超过 8 MiB。共 n（4 至 7）条 Event 自位置 0 至 n−1 单独取得连续 StreamCommit，成功与
exact replay 均按原顺序返回同一批完整 source Commit，失败不产生部分成功。
安全事务的 `prepared_event_unit.request` 直接引用收窄到 `event` 字段的 `service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission`。
`security-transaction.schema.json#/$defs/prepared_event_unit` 内嵌使用，不是此
HTTP operation 的通用 batch 分支。以后若登记独立 Event 的便捷 batch，必须
另行定义逐项 outcome、无 staged 同批依赖与无整组原子性；本 operation 当前
不接受 caller 自选任意 Event 集合或 `atomic=true`。

服务 MUST NOT 在已登记的公开 operation 与 HTTP binding 之外暴露未登记的待决控制查询或分段预留提交路径作为第二套 Event 接纳、流进度或设备撤销状态真相源。设备吊销按[终局记录](../crypto-media/device-lifecycle.md)即时执行。

### 2.7 Peer 转发

`POST /_arkret/peer/events` 接受
`authority-commit-operations.schema.json#/$defs/peer_submit_request_body`，返回
`#/$defs/peer_submit_response_body`。它是唯一 peer Event ingress，但 body 不是语义含混的通用 batch：closed
`branch` 只允许下列三项，解析边界必须拒绝混支字段。

- `authority_forward`：携一条 exact `EventAdmissionSubmission` 或一份 MLS Commit submission，只允许已验证的
  forwarding Station 调用 exact current governance Station；仅后者执行首次 admission 并签发新
  `StreamCommit`。本分支另有本人 Device 来源成员 `producer_device_evidence`（`forward_account_device_signer_evidence`，内含闭合 6+1 字段 `endpoint_liveness_attestation`），其有无由
  Event 决定：实际签名方是 Account 且 proof fragment 为 `ak:device:` 时必带，其它情况禁带，MLS 以 Commit Event
  的 producer 为准；缺失或多余为 `schema_violation`。归属站 `H` 与治理站 `G` 首次接纳各自以本机截点按 `ak.time_tolerance.endpoint_attestation.v1` 校验签发、寿命和严格到期，非空链另验 `expires_at <= min_chain_cert_expires_at`，`G` 已知更晚撤权／换代围栏无条件优先拒绝，并从 `(endpoint_bundle_ref, device_authorize_event_id)` 恢复 7 项端点投影属性（[`../crypto-media/device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative)）；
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
  [`agent-key-lifecycle.md` §1.1](../identity/agent-key-lifecycle.md#11-agent-runtime-授权与-sessionnormative) 验证并在首接纳事务原子保留；
  compact state cache miss 为 `dependency_missing`，只能经同一 ingress 完整重交，不新增取回端点。
Realm Bot 或桥接网关直接由所属 Realm 当前治理方验证 realm_control 中的身份、控制、Device 与当前业务门；不得携跨站 Account 来源证明。普通 Account 的 producer_device_evidence 合同保持不变。历史复制只披露最小 realm_device fact，私有控制原件不进入成员 fanout。
  - Direct 创世转发的请求字典和摘要遵循[双人会话 §5.6](../identity/contact-and-direct-conversation.md#56-联邦例外)。设备分支的单份 `producer_device_evidence` 以索引 0 引用唯一一项服务解析。验证引用时展开，但计算 `forward_body_digest` 时保留冻结的请求级字典，只移除嵌套的单份设备证明。Agent 分支禁止该解析表。两分支的 HTTP 签名、Content-Digest 和幂等输入仍覆盖完整紧凑请求。
  - 单生产者 `authority_forward` 无 `mls_add_claim_sources` 时，`endpoint_auth_bundles` 至多一项，未缓存时必须携带所需生产者原件。独立继任者证明与 Direct 创世仍按各自合同。含跨站来源的多收件人 Add 和多事件扫描页保留多项字典能力。按[联邦 §4.1](./federation.md)逐个载体测量，纯排除另核[外层 2,097,152 字节上限](../crypto-media/encryption-and-audit.md)，完整请求仍限 8,388,608 字节。
  - 对于 `authority_forward`，普通或 Direct 创立单元中存在 `producer_device_evidence` 时，顶层 MUST 携带唯一的 `producer_service_resolution`（`AuthenticatedServiceResolution`），否则 MUST 省略。按原生历史确定 `(service_id, version_id)`，逐次核对服务、角色、签名时点、历史授权和原签。无法确定版本或验证失败时拒绝。独立的继任者、MLS 领取、复制及历史离线证据保留完整自包含材料。
  - 上述非 Direct 分支的 HTTP 签名和 Content-Digest 覆盖紧凑请求原文。计算 `forward_body_digest` 和稳定重试投影前 MUST 先移除表并将每个索引原位替换为完整对象，生产者使用 `service_resolution`。其后再按各分支删除规定的可刷新证明。下文及其他章节所称此类摘要的完整请求均指该展开结果，禁止直接签索引、尝试第二种原像或因生产者凭据刷新而改写已冻结来源。展开时以只读引用处理，计入原请求资源上限，不允许递归解析。
- `committed_replication`：携 `replications[1..100]`；每项直接是
  `{event_submission: EventAdmissionSubmission, source_commit: StreamCommit}`，其中 `event_submission` 只能是
  `{event: 完整 source Event}`；`approval_signatures` MUST 省略，带该成员的 item 为 `schema_violation` 且零写入。
  `authority_forward` 首次准入仍将原提交中的审批证据送达治理 Station；治理 Station 在本地事务保留私密审计，
  复制接收方只依 Event／source Commit 与本机可验证的当前事实判定复制资格，不重审首次审批。
  按 [联邦 §4.1.1](./federation.md) 另携适用的 `producer_signer_fact`、仅发本人归属站的 `join_grant`，以及 MLS Commit 必携的 `genesis_event_id` 与目标站应收的全部 `welcomes[]`。适用时同事务复核 claim 并入队。`processing`、`committed_event`
  wrapper、`recipient_witnesses` 与 destination echo 均不存在。接收方逐项验证 event/commit/ref、source
  authority generation、同 stream 连续性；按 [联邦 §3](./federation.md) 独立验治理签名、历史签署者事实及原签，不查外站当前设备目录。按已验成员历史及当前投影核可见性，未锚定终止收存按联邦 §4.1.1 的两阶段私有封口处理。发送方字段不得
  充当 membership proof。依赖缺失时 fail closed。接收方只保存 exact source bytes，不得重做首次 admission、
  重签 Commit 或创建第二轮 fanout。response 的同序 `replication_outcomes[]` 只允许
  `{status:"stored"|"duplicate"}` 或 `{status:"rejected",reason_code}`；数组位置已绑定输入项，故不重复
  `index` 或 `committed_ref`，也不把 replica persistence 称为 `accepted` finality。
- `registered_atomic_unit`：只允许 registry 内的 Direct Conversation founding source-committed unit。
  整个 unit 要么 materialize、要么零写；不存在 per-item partial。DC dependency 缺口直接以顶层 `missing_dependencies` 数组（引用
  `direct_conversation_founding_missing_dependency_list`）承载有界 typed set，不使用外层 `details` 包装。

三支的传输摘要均覆盖完整正文。`authority_forward` 与 `registered_atomic_unit` 丢答时仍按 `canonical_hash/full_body/retry_safe=true` 重放完整请求。`committed_replication` 的 8 MiB 有序批次仅作传输，按 [联邦 §4.1.1](./federation.md) 逐项绑定 K_item 与 item_canonical_hash，重验后仅重投未确认且有权项。响应只对应当次请求。首次成功结果与写入同事务保存，保留期内换批恢复首次终局，首次 stored 不改报 duplicate。请求必须使用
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
| 普通 participant Direct ref | 既有 `ak.self.direct_conversation.read.resolve.v1` 在 `found` 时返回的唯一 Direct 绑定与 current group state；provisional founder／repair 分支仍分别满足其已登记 authority。 |
| 私人目标与受众 | 由 SidecarView 及已验证的本 Realm 创世、主讨论或当前私人讨论取得。请求建立时冻结获准端点，密文绑定本人本地 MLS 组与 epoch。首次公共入口私人请求指向主讨论，先关联再发送。旧请求不得换域或重签。 |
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

**current 接纳门保持（normative）**：submit 事务独立校验 actor／设备、membership／grant／DM、scope 与 MLS key-access。确定没有 accepted Genesis／current group 的加密提交返回 `failed_precondition`，不可静默明文回退；current 暂不可读返回 `temporarily_unavailable`。已覆盖 current checkpoint 但 frozen epoch／group_state_event_id／key_access_revision 不符返回 `409 failed_precondition` 与 `epoch_mismatch`；同切面发送端授权通过后，已持钥成员失权而尚待 winning Commit 覆盖时优先返回 `409 failed_precondition` 与 `epoch_update_required`（`await_external_gate`），单纯待入树或冷备份延迟不得触发。只有按终局规则确定允许重新 author 时才能获取当前本地 MLS state 后新尝试。历史 accepted Event／peer committed replication 按原历史 binding 验证，不套 current send gate。本地构造成功不是 accepted，位置与 StreamCommit 只由 current governor 接受事务产生。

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

响应 `targets[]` 按唯一 `delivery_target_key` 的字节序严格递增。`delivery_target_key` 是 16–128 字符的稳定 opaque id，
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

**擦除应收站快照。** `ak.peer.account_status.erasure_peers.read.resolve.v1` 使用 `POST /_arkret/peer/account-status/erasure-peers/resolve`。仅账号权威 O 可向原归属站 H 读取[账号生命周期 §3.1](../identity/account-lifecycle.md)的冻结切片。按顺序处理如下。

1. 按 §8 验签、信任域和目的服务 H，校验闭合请求 account_authority_id、account_id、account_status_record_id 与可选 cursor。查快照前核验完整账号所属站为 H、本地确有该账号与所述权威的绑定且 Source-Service-ID 等于该权威。任一失败同返 `404 not_found`。
2. 合法来源遇 H 尚未接纳 erasure_pending，返 `409 failed_precondition`，不得据此假设空集。若已接纳另一记录号，同状态码及类型加 `account_status_record_fork`。暂不可达返 `503 temporarily_unavailable`。
3. 首页省略 cursor。续页绑定签名来源、目的、operation、账号权威、完整 AccountId、状态记录号及 peers_digest。沿用[游标校验顺序](./client-sync.md)，语法非法为 `400 invalid_request` 与 `cursor_invalid`。仅本操作对合法过期返回 `410 stream_resync_required` 与 `cursor_expired`，有效期内未知或绑定失配返回 `403 capability_denied` 与 `cursor_context_mismatch`，均不得重发原游标。丢弃失效游标，从首页重新取证。
4. 每页原样携带同一 manifest、从零开始的 page_index、至多 256 项 peers 和 has_more。仅非末页在 has_more 前携带 next_cursor。末页禁止空页，唯独空表固定为一页空数组。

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
权威包的 Realm 标识只取自必填原签 `current_assertion.realm_id`。验证方 MUST 独立核对请求目标、Genesis Event 派生的 Realm、Genesis Commit、每次交接与当前流头的 Realm 均与该标识一致。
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

按[入群预检 §7.1](./invite-addressing.md)执行。普通预览不传 `intent`，不返回 409。`ak.self.realm_join.command.prepare.v1` 用新鲜 nonce 核验权威包，向现任 G 的 `ak.peer.realm_join.read.preview.v1` 原样传递意图。同站在相同权威切面执行。G 先核可见性、来源、封禁、主体硬门、既有链接使用和意图入口规则，失败统一 404 not_found 与固定时序分桶。仅获准意图的成员前态不符或主动退出冷却未结束返回 409 failed_precondition。H 不得猜测前态。获准披露但无法验证唯一现任 G 或候选全部不可达时，prepare 返回 503 revision_unavailable，不生成草稿、不预留位置、不回退到指定候选。

- `schema_violation`：closed schema、canonical encoding 或 typed ID 失败。
- 目标不是验证后的 current authority：使用已登记的 authority bundle 验证失败面，不输出未登记的顶层码。
- self 提交与 peer authority_forward 先认证、核披露资格并恢复已接纳原件。首次接纳同锁比较，权威依据不可得返回 `revision_unavailable`。已知 position、前驱、expected_commit_id、audience revision 或精确 Reaction 引用不匹配统一返回 `409 failed_precondition`，保留领域 reason_code，仅无专属原因的 Commit 比较失配使用 `commit_revision_mismatch`，零写入。调用方重读获权前态后构造并重签新 Event。复制已提交事实不再执行首次准入。
- `revision_stale` 仅用于副本未追平显式读取屏障。`cas_conflict` 仅用于按操作登记的私有 CAS（账号私有资料、Agent 参与度、推送安装和 Agent 请求结算），共享流不得借此披露 current_entry。先验当前身份和披露资格。推送注册及注销仅按各自安装冲突合同返回修订，actor_private_events 按原 kind 及可见条目返回对应扩展。dismiss 仅向有权本人返回 account_data_key、current_revision 和当前整键 current_entry。self 与 peer 的 Agent 结算发生槽位 CAS 冲突且未能确认可返回终态时，只返回 409 cas_conflict 基础 Problem，禁带账号、修订、工作流和决定。不得自动重提，先按原授权精确回读。已有可返回终态仍按结算成功处理。
- `409 failed_precondition` 的 `epoch_mismatch` 仅用于发送请求冻结的 MLS epoch／group-state／key-access revision 与已就绪的 current group 不符。
- `duplicate_conflict`：相同幂等身份或内容 ID 对应不同 canonical bytes。
- `temporarily_unavailable`：可安全 exact retry，且未产生 Commit。

包含授权结果、authority bundle、snapshot、Commit 或 Welcome 的响应默认 `Cache-Control: no-store`。
缓存的 public locator 必须遵循短 TTL，并在每次写入前重新验证 authority chain。

## 7. 非 HTTP 绑定

已登记到多个绑定的同一 operation MUST 保留等价的适用幂等机制、业务载荷上限、错误语义和权限。
各绑定仍执行各自登记的帧和传输限额。扩展绑定不得创造 HTTP 不具有的 accepted 状态、跨 stream
总序或更弱的 proof 验证。适用范围见 [Transport Bindings §3](./transport-bindings.md#3-binding-requirements)。

扩展 transport profile 负责定义其 method 或 topic 与已登记 `operation` 的映射。HTTP 专属操作仅通过 HTTP 提供。生成器和 lint 内部的 operation 集合必须是 canonical operation 集的子集。

## 8. HTTP Message Signature

RFC 9421 只有四个规范机器签名场景，唯一登记见[合同注册表](../../artifacts/registry/contract-registry.json)的 `http_signature_contract_registry.scenarios`。

- `service_to_service.v1` 覆盖一般站间服务、目录与根身份、Signal 单跳中继、Applet 管理与交易、MIMI、通话与同意状态、KeyPackage、快照及 Blob 服务读取。现任 Applet Service 直连治理站提交受管事件或读取私有材料也使用此场景。
- `client_session_pop.v1` 只用于高安全部署下受保护的 `ak.self.*` 会话请求。
- `applet_managed_device.v1` 只用于受管 Bot 或桥接网关设备获准直连的业务操作，不授予控制材料读取资格。
- `push_gateway_delivery.v1` 仅用于向 Push Gateway 投递通知与安装交接。

共同覆盖基线、各场景扩展项与其触发条件、必需 signature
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
- 四个场景共有的必需项由 canonical 合同的 `common_contract` 持有，并已逐条展开进下面
  每个场景块；本页不另列一份摘要清单，避免出现第二份可独立漂移的副本。
  签名覆盖的 `@method` 与 `@target-uri` 唯一确定接收方用于授权、幂等和审计的操作 ID。

`ak.peer.account_status.erasure_peers.read.resolve.v1` 属于 `ak.http_signature.scenario.service_to_service.v1`，必须签署方法、完整目标 URI、authority、正文摘要及源和目的服务标识。跨域时另签双向信任域。不得以部署共享凭据调用。

一般 Station-to-Station 服务签名（`/_arkret/peer/*` 与其它登记的 service-to-service 面）
适用的必需项：

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- 发行方读取 Agent 并指定授权事件时还须覆盖 `@query`，不得用去掉查询串的 URI 替代。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

条件项的触发条件本身是合同的一部分：条件成立时该项就是必需项，漏签与漏签无条件项同罪。

各场景的适用操作、条件覆盖项及正文引用以场景登记为准。以下四项另有覆盖集块：
单跳 signal relay 见 [`signal.md` §4.2](./signal.md)，
Applet transaction push 见 [`../extensions/applet-integration.md` §7.3.1](../extensions/applet-integration.md)，
客户端会话 PoP 见 [`api-conventions.md` §3.2](./api-conventions.md)，
MIMI provider-to-provider 见 [`../extensions/mimi-interop.md` §5](../extensions/mimi-interop.md)。
跨部署 KeyPackage claim 的外层服务签名使用一般站间服务场景，见
[`../crypto-media/mls-keypackage-claim.md` §1.2.1](../crypto-media/mls-keypackage-claim.md#121-双重授权与签名-transcript)。

四个场景的时效窗口是同一份，见 §8.3；canonical 合同**不提供**逐 operation 收紧机制。
新的窗口 MUST 登记为自己的场景，MUST NOT 只写在某一页正文里。

### 8.2 Peer signature 与 content-digest（normative）

接收方先验证 transport signature、DID freshness 和 trust relationship，再验证内层
Event/Commit/handoff proof。transport signature 只认证请求来源与传输完整性，
MUST NOT 替代任何一层内层 proof，也 MUST NOT 成为 Event authority。

**跨站精确读取的响应来源。** 对 `ak.peer.current_state.read.exact.v1`，发起站 H 按 RFC 9421 覆盖请求方法、目标、`Source-Service-ID = H`、`Destination-Service-ID = G_auth` 和 `Content-Digest`。G_auth 验证签名及 `requester_account_id.station_id == H`。请求签名不认证响应方。

H 在采信任何 200 正文前 MUST 独立验证创世原件和连续双签交接链，固定当任治理站及代际 (G_auth, gen_auth)，从该站已验证的 DID 文档和 ServiceRegistration 解析精确的 station HTTPS 端点，并确认响应直接来自本次对该端点完成 TLS 服务端证书验证的同一受保护连接。禁止凭客户端提示、裸主机名、异端点或响应头自报认定来源。

G_auth SHOULD 在 200 响应附单个 `Source-Service-ID`，值为自身 DidCoreId。此头仅检查一致性，缺席合法。若出现，按头名大小写不敏感合计 MUST 仅一条，值为合法 DidCoreId 且逐字节等于 G_auth。回显 H、旧站或第三方、逗号拼接、非法值或重复（即使同值）一律拒绝。通道通过后另核正文 `governance_generation == gen_auth` 和相应选择器的当前切面约束。任一阶段失败均为 `revision_unavailable`，补扫时整页零写入，交接时按[联邦补扫](./federation.md)重定位。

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

**接收顺序。** 四个场景均先确定已开放的方法、路径及操作，执行头部边界。非流式 JSON 禁止 Content-Encoding（含 identity），返回 `415 invalid_request` 与 `reason_code=unsupported_content_encoding`，优先于长度检查和读取。声明超限或有界流式计数超限立即停止并返回 413 payload_too_large。签名 JSON 必须逐字节规范，适用的更小操作上限也直接约束原始字节。不得先无界缓存。无正文操作不造摘要，流、Blob 与非签名操作保留各自合同。

1. 所有 HTTP 入口按下列主体选择规则检查，先于业务 JSON 解析、安装查询、传输 nonce 与业务幂等占槽。此处拒绝均零占槽、零业务写入。
   - 头名不区分大小写。会话或网关组由 Authorization 或 DPoP 选择，服务组由 Source-Service-ID 选择，受管设备组由 Arkret-Managed-Device 选择。目标站头不选择主体。Provider-ID、MIMI-Room-URI、信任域头随服务场景绑定。Signature 和 Signature-Input 只承载证明。
   - 先拒绝未登记或已废止的 Arkret-* 或 X-Arkret-* 认证选择头，即使同时携带合法证明也返回裸 401 unauthenticated，恢复类别为 reauthenticate_or_recover。已登记的 X-Arkret-Wait-For 只表达因果等待。混用头部组或使用该操作 security 未允许的组（包括向公开入口提交认证头）同样拒绝，禁止回退。仅 Blob get 和 head 接受 presign 查询选择器。与 Authorization 同现按 [Blob 读取](../crypto-media/media-and-blob.md)返回 400 invalid_request 与 param_invalid，与服务或受管设备组同现返回裸 401。
   - 仅 security 为空数组的公开操作和设备配对 resolve 的匿名分支允许无凭据。Agent 首签的 agent_key_proof 分支及交接兑换按各自合同验证 DPoP。受保护的多分支入口未选主体、非签名入口缺凭据或仅携签名而无主体均为裸 401 unauthenticated。唯一签名入口缺签名，或已选签名场景缺签名头，按第 3 步处理。
   - 内层 realm_control 作者资格须独立验证 Event 原签、当前安装、具名权限与审批、前态 CAS、端点持钥证明及适用的管理移交签名。传输证明只绑定请求来源。
2. 会话按部署策略二选一、禁止降级或混用：默认部署与 AA gate 验证 `Authorization: DPoP` + `DPoP` proof；高安全部署受保护 `ak.self.*` HTTP 入口仅接受 `Authorization: Arkret-Session <grant>` + RFC 9421 `client_session_pop`（覆盖 `authorization`），拒绝 `DPoP` 头或 `Bearer`。两者均在入口限额内发起同一次 exact-token 内省取得 `session_public_key` 与 `cnf_jkt`；无效会话返回 401 `unauthenticated`，权威依赖暂不可达返回 503 `temporarily_unavailable`。高安全单签路径在内省后、验签与跨副本原子 nonce 占用完成前 MUST NOT 视作已认证或执行任何业务副作用；原始签名基串含凭据，MUST NOT 写入日志、错误或重放存储。
3. 签名路径缺 Signature 或 Signature-Input 返回 401 http_signature_required。检查单值、必需头、目的、签名结构、算法与场景覆盖集，错误返回 401 http_signature_invalid。时间参数按 §8.3 返回 401 signature_window_invalid。以上检查不依赖业务正文。随后按本节核原始摘要与规范 JSON，语法损坏、重复键、乱序、多余空白、非规范数字、非 NFC、流首 BOM、键值中原样或转义 U+FEFF 均返回 401 http_signature_invalid。通用 JSON 中间件不得抢先返回业务 400 或 422。
4. 除前述会话认证外，摘要和规范字节通过后才可按受签头、签名参数和既有可信绑定取钥。禁止从未认证正文选择密钥或查安装。权威依赖暂不可达返回 503 temporarily_unavailable，确证密钥无效或验签失败通常返回 401 http_signature_invalid。唯一的操作级例外是 [联邦提交](./federation.md) ak.peer.events.command.submit.v1，当前签名方法已撤销、无法解析、未获授权或密码学验签失败沿用 signature_invalid。该例外不改变缺签名、时间窗、摘要和规范字节错误的优先级，也不允许从历史幂等结果恢复权限。按场景核已认证主体的交叉绑定及披露资格，再校验业务 Schema（422 schema_violation）、重算 ID、验证内层 proof、授权及业务幂等。Bot 预览按 [Applet §7](../extensions/applet-integration.md) 先核作用域和 Service 再查安装。传输失败不得占用业务槽或修改业务状态。

共享原因只取 `http_projection.http_message_signature_bindings`。显式 HttpMessageSignature 分支须与签名场景操作并集一致。高安全策略只在前缀 `ak.self.` 且含 SessionGrantAuth 的操作启用会话单签。两者可达性取并集，恢复行按实际签名模式分开。默认 DPoP、预签名和其它无签名分支均不挂载签名恢复。联邦提交的裸验签特例不覆盖前置结构、摘要、窗口或 nonce 拒绝。

本节的三项签名失败名称均为必填 `reason_code`。按[错误分派](./api-conventions.md)核对 HTTP 401 的基础 `type`、原因与恢复类别，禁止解析 `detail`。缺签名（含纯 bearer）使用 `unauthenticated + http_signature_required` 和 `reauthenticate_or_recover`，验证错误使用 `signature_invalid + http_signature_invalid` 和 `fail_terminal_no_retry`，两者均禁止自动重提。时效错误使用 `auth_expired + signature_window_invalid` 和 `refresh_auth_and_retry`。这些失败不占业务幂等键或对象标识，不执行 PSI、出站代理或安装状态披露。

### 8.3 时效窗口与重放（normative）

四个场景每次投递 MUST 新生成 16 字节密码学随机数，以无填充规范 base64url 编成唯一的带引号 `nonce` 参数。缺失、重复参数或解码再编码不一致按 §8.2 结构错误处理。验签和主体绑定成功后、业务幂等前，目的服务所有副本按认证签名主体、解析后的密钥标识与 nonce 原子占用，至少保留至 `min(expires - 1, created + 30)` 该整数秒结束。重复投递返回 401 `http_signature_invalid`，联邦提交的密码学例外不适用。存储未决返回 503 `temporarily_unavailable`，不得执行业务。重试保留业务键和原正文，重新签名。内层挑战不能替代该参数。

仅超窗允许一次自动重提。服务、Provider、Applet、受管设备与 Realm 无 SessionGrant 时禁止调用会话刷新。校时后用当前有效 Ed25519 密钥、新 16 字节 CSPRNG nonce 与合法整数秒 `created`、`expires` 重签相同规范字节。保持业务身份、`Idempotency-Key`、`object_id` 和 Applet 的 `stable_delivery_authentication_binding`、`delivery_authentication_record_digest`。无法保持则停止。MIMI lookup、notify、proxy_download 虽无幂等键，窗口失败先于业务执行，仍适用一次限制。

仅完整 JSON Problem 同时给出 401、`auth_expired`、`signature_window_invalid` 和 `refresh_auth_and_retry` 时允许重签。拒绝不占传输 nonce。无会话 `http_signature` 禁止刷新会话。高安全 `session_http_signature` 的 grant 仍有效时只用绑定密钥重签外层。若本地已完成轮换，须核有效后继的同链、主体、受众、端点与所需授权，仅用后继重签外层。恰好到期或已过期且无有效后继，或已撤销、失权时停止自动重提，走完整重新认证与 issue，禁止以过期前驱首次轮换。恢复会话不能轮换。禁止重签内层 `Event.producer_proof`，原业务键不变。合计最多自动重提一次，再失败立即停止并报告时钟或排队故障。

`created` / `expires` 的判据由 canonical 合同的 `ak.http_signature.freshness.v1` 持有，
**四个签名场景无一例外地共用这一份**。令 `now` 为接收方本次校验使用的当前 Unix 秒：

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

擦除回执按签发者和回执号定位，必填查询参数 `issuer_id` 参与受签 `@target-uri`，不得推断或退回裸 ID。

<!-- BEGIN GENERATED OPERATION FIELD TABLE -->
| Operation | HTTP | Required | Optional | Constraints |
| --- | --- | --- | --- | --- |
| `ak.edge.applet.actor.read.resolve.v1` | `POST /_arkret/edge/applets/actors/resolve` | - | - | request_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_actor_resolve_request_body; response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_actor_view |
| `ak.edge.applet.authority_material.read.resolve.v1` | `POST /_arkret/edge/applets/{applet_id}/authority-material/resolve` | `applet_id` (path) | - | request_schema_ref=schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_request_body; response_schema_ref=schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_response_body |
| `ak.edge.applet.configuration.command.execute.v1` | `POST /_arkret/edge/applets/configurations/execute` | - | - | request_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_request_body; response_schema_ref=schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_response_body |
| `ak.edge.applet.ghost.read.resolve.v1` | `GET /_arkret/edge/applets/ghosts/resolve` | `applet_id` (query), `realm_id` (query), `protocol` (query), `external_id` (query), `external_instance_id` (query) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_ghost_lookup_response_body |
| `ak.edge.applet.protocol.resource.get.v1` | `GET /_arkret/edge/applets/protocols/{protocol}` | `protocol` (path) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_protocol_metadata |
| `ak.edge.applet.read.describe.v1` | `GET /_arkret/edge/applets/describe` | - | - | response_schema_ref=schemas/service-describe.schema.json |
| `ak.edge.applet.read.ping.v1` | `GET /_arkret/edge/applets/ping` | - | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_ping_response_body |
| `ak.edge.applet.realm.read.resolve.v1` | `GET /_arkret/edge/applets/realms/{realm_id_or_alias}` | `realm_id_or_alias` (path) | - | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_realm_view |
| `ak.edge.applet.third_party_location.read.resolve.v1` | `GET /_arkret/edge/applets/third-party-locations/resolve` | `protocol` (query), `external_id` (query) | `external_instance_id` (query) | response_schema_ref=schemas/applet-edge-operations.schema.json#/$defs/applet_location_view |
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
| `ak.gate.account.device_pairing.command.approve.v1` | `POST /_arkret/gate/account/device-pairings/approve` | - | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/account_device_pair_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/account_device_pair_response_body |
| `ak.gate.account.device_pairing.command.claim_code.v1` | `POST /_arkret/gate/account/device-pairings/claim-code` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_response_body |
| `ak.gate.account.device_pairing.command.create.v1` | `POST /_arkret/gate/account/device-pairings` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_create_request_body; response_schema_ref=schemas/device-pairing.schema.json#/$defs/device_pairing_create_response_body |
| `ak.gate.account.device_revoke_approval.command.issue.v1` | `POST /_arkret/gate/account/device-revoke-approvals` | - | - | request_schema_ref=schemas/security-transaction.schema.json#/$defs/device_revoke_approval_request_body; response_schema_ref=schemas/security-transaction.schema.json#/$defs/device_revoke_approval |
| `ak.gate.account.erasure_request.command.create.v1` | `POST /_arkret/gate/account/erasure-requests` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body |
| `ak.gate.account.erasure_request.command.recover.v1` | `POST /_arkret/gate/account/erasure-requests/recover` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_recover_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body |
| `ak.gate.account.erasure_request.resource.get.v1` | `GET /_arkret/gate/account/erasure-requests/{request_id}` | `request_id` (path) | - | response_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_status_response_body |
| `ak.gate.account.identity_creation.command.abandon.v1` | `POST /_arkret/gate/account/identity-creations/abandon` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/identity_abandonment_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/identity_abandonment_response_body |
| `ak.gate.account.read.onboarding.v1` | `GET /_arkret/gate/account/onboarding` | - | - | response_schema_ref=schemas/account-operations.schema.json#/$defs/account_onboarding_state |
| `ak.gate.account.recovery_completion_grant.command.issue.v1` | `POST /_arkret/gate/account/recovery-completion-grants/issue` | - | - | request_schema_ref=schemas/recovery-authority.schema.json#/$defs/recovery_completion_grant_request_body; response_schema_ref=schemas/recovery-authority.schema.json#/$defs/issue_recovery_completion_grant_response_body |
| `ak.gate.account.recovery_policy_approval.command.issue.v1` | `POST /_arkret/gate/account/recovery-policy-approvals` | - | - | request_schema_ref=schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval_request_body; response_schema_ref=schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval |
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
| `ak.peer.account_status.erasure_peers.read.resolve.v1` | `POST /_arkret/peer/account-status/erasure-peers/resolve` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_peers_resolve_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_erasure_peers_resolve_response_body |
| `ak.peer.account_status.read.resolve.v1` | `POST /_arkret/peer/account-status/resolve` | - | - | request_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_resolve_request_body; response_schema_ref=schemas/account-operations.schema.json#/$defs/account_status_resolve_response_body |
| `ak.peer.agent.action_request.command.settle.v1` | `POST /_arkret/peer/agent-action-requests/settle` | - | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/peer_agent_action_request_settle_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_decision |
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
| `ak.peer.erasure_receipt.resource.get.v1` | `GET /_arkret/peer/erasure-receipts/{receipt_id}` | `receipt_id` (path), `issuer_id` (query) | - | response_schema_ref=schemas/erasure-receipt.schema.json |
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
| `ak.self.agent.action_request.command.settle.v1` | `POST /_arkret/self/agent-action-requests/settle` | - | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/self_agent_action_request_settle_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_decision |
| `ak.self.agent.action_request.read.list.v1` | `GET /_arkret/self/agent-action-requests` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_action_request_page |
| `ak.self.agent.command.provision.v1` | `POST /_arkret/self/agents` | `Idempotency-Key` (header) | - | request_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_provision_request_body; response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_provision_response_body |
| `ak.self.agent.participation.resource.get.v1` | `GET /_arkret/self/agents/{agent_id}/participation` | `agent_id` (path) | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_participation_response_body |
| `ak.self.agent.read.list.v1` | `GET /_arkret/self/agents` | - | `cursor` (query), `limit` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_page |
| `ak.self.agent.resource.get.v1` | `GET /_arkret/self/agents/{agent_id}` | `agent_id` (path) | `authorization_event_id` (query) | response_schema_ref=schemas/agent-operations.schema.json#/$defs/agent_get_response_body |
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
| `ak.self.keys.backup.command.erase.v1` | `POST /_arkret/self/keys/backups/erase` | - | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_erase_request_body |
| `ak.self.keys.backup.command.unlock.v1` | `POST /_arkret/self/keys/backups/{backup_id}/unlock` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_response_body |
| `ak.self.keys.backup.delete_challenge.command.issue.v1` | `POST /_arkret/self/keys/backups/{backup_id}/delete-challenges` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_issue_delete_challenge_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_delete_challenge |
| `ak.self.keys.backup.read.list.v1` | `GET /_arkret/self/keys/backups` | - | `series_id` (query), `backup_kind` (query), `cursor` (query), `limit` (query), `realm_id` (query) | response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_list_response_body |
| `ak.self.keys.backup.resource.replace.v1` | `PUT /_arkret/self/keys/backups/{backup_id}` | `backup_id` (path), `Idempotency-Key` (header) | - | request_schema_ref=schemas/key-backup.schema.json#/$defs/upload; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_replace_response_body |
| `ak.self.keys.backup.unlock_challenge.command.issue.v1` | `POST /_arkret/self/keys/backups/{backup_id}/unlock-challenges` | `backup_id` (path) | - | request_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_request_body; response_schema_ref=schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_challenge |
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
| `ak.self.realm.content.read.search.v1` | `POST /_arkret/self/realms/{realm_id}/search` | `realm_id` (path) | - | request_schema_ref=schemas/query.schema.json#/$defs/search_request_body; response_schema_ref=schemas/query.schema.json#/$defs/search_response_body |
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
| `ak.self.security_transaction.command.create.v1` | `POST /_arkret/self/security-transactions` | - | - | request_schema_ref=schemas/security-transaction.schema.json#/$defs/recovery_create_request_body; response_schema_ref=schemas/security-transaction.schema.json#/$defs/recovery_create_response_body |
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
