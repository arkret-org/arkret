---
title: Service Surface And Bootstrap
status: candidate
normative: true
stability: v1
updated: 2026-12-11
see_also:
  - service-http-binding.md
  - authority-commit-log.md
  - federation.md
  - current-state.md
  - ../conformance/normative-language.md
---

## 0. 规范语言

本文中的规范关键字按 [normative-language.md](../conformance/normative-language.md) 解释。字段级请求、响应、认证和错误合同以 [service-http-binding.md](./service-http-binding.md) 与 canonical operation registry 为准；本文只定义服务角色和跨 surface 不变量。

## 1. 目标（Goals）

Arkret v1 定义可互操作的 identity、authority commit、account sync、snapshot、Directory、Blob 与 invite surface。producer-signed Event 只有在其所属 Realm/Sidecar stream 的**当前治理 Station**签发 `StreamCommit` 后才成为共享 accepted 事实。

Realm 与每个 Sidecar 各有独立 stream；不存在 Realm 总链或跨 stream position。Account-private 数据、DeviceMessage、Signal 和 Blob bytes 不进入这些 stream。

## 2. 基本原则

### 2.1 DID Document 只做发现，不直接承载全部状态

DID method state 用于解析稳定 `did_core_id`、service identity、verification method 与 HTTPS endpoint。Realm current state、member、capability、MLS epoch、通知或 inbox 不写入 DID Document。

### 2.2 治理 Station 是每条 Realm stream 的唯一提交权威

- producer Event 是内容与用户意图的真实性来源；
- 当前治理 Station 是 admission、顺序、finality、复制和 current projection 的唯一权威；
- `StreamCommit` 绑定 exact Event、stream、position 和同 stream predecessor；
- 消费 Station验证 producer proof 自身一致、authority chain、commit signature 与逐 stream 连续性；外站 human 设备的授权以治理 Station 的 StreamCommit 为准（[`federation.md` §3](./federation.md)），本站托管账号的 producer 仍按本地 PCR 验签；
- Directory、invite、cache 和 mirror 只提供 locator，不能产生或替代 authority。

治理 Station可能审查、扣留或停止写入，因此 v1 明确接受单权威的可用性与治理信任代价。协议不再要求客户端交叉验证 authority-commit、StreamCommit、current state root、actor chain 或 fixed reducer semantics。

### 2.3 接口必须天然支持幂等重试

同一 Event canonical bytes 以 `event_id` 幂等；同一 committed 结果以 `commit_id` 幂等。相同 Event ID 对应不同 bytes、相同 stream position 对应不同有效 Commit，均为安全故障并 fail closed。网络失败后 caller 重放 exact request，不重新签 Event。

### 2.4 服务必须公布自己的实现 profile

`ServiceDescribe` 公布 `protocol_version`、supported operation bundles、features、schema profiles、limits 与 transport。固定 v1 reducer/digest 语义不是 Realm 可选择 profile；服务只能广告 operation registry 中当前存在的操作。

### 2.5 核心角色、Station capability 与可选服务

| 角色 | 职责 |
| --- | --- |
| Account Station | 认证本地账号，保存 signed draft，转发到 current authority，向自己的客户端提供 trusted current/sync。 |
| Realm governance Station | 对 Realm 与每个 Sidecar 的独立 stream 分配 position、签 StreamCommit、执行 typed reducer、生成 snapshot 与复制 outbox。 |
| Consumer Station | 验证 authority chain/Commit 连续性并向本地成员提供获准结果。 |
| Directory | 返回 discovery projection 与 authority locator；不执行 join，不选择 authority。 |
| Blob/Media/Push 等 | 仅在各自委托边界工作，不取得 Realm commit authority。 |

一个 Station 可以同时承担多个角色，但每个请求的 service identity、Realm authority generation 和 operation contract必须明确。

#### 2.5.1 Account Authority 与认证方法发现

Account Authority 是 Station 的账号准入逻辑入口，不是独立 Realm authority。Passkey、OIDC、SSO 等 provider 只提供认证输入；它们不能签 StreamCommit。账号恢复、session、device 与本地 draft queue 不改变 Realm 的 current governance Station。

### 2.6 Service DID 权威入口与路由解析（normative）

服务调用方 MUST 验证 `did_core_id` 对应的 method-native 当前状态、唯一 `ArkretService` entry、`service_kind` 和 canonical HTTPS endpoint。缓存、邀请和 Directory 行都是 locator。

Station MAY 按 media-service-binding §2.1 兼任媒体 credential issuer；此时验证和 Describe 仍选择真实 station 角色，并继续独立核 Realm 当前 assignment、媒体 profile／backend sub-profile 与已登记 token operation bundle。此职责不新增 service_kind 或独立 Service DID，不允许把 station route 重标为 media_service，也不改变媒体传输拓扑。

Realm authority 还必须验证 genesis 的 generation-0 service、连续 old→new handoff chain、已观察最高 generation 的防回滚约束，以及目标 service 对 caller nonce 的短期 `current_assertion`。只有这一 bundle 验证成功后，endpoint 才可作为 current governance Station。

在线消费 MUST 按 [时间总表](../conformance/scalability-constraints.md#22-protocol-level-time-tolerancesnormative) 的 `ak.time_tolerance.realm_current_assertion.v1` 核对本次 Realm、新 nonce、签发时间、票面寿命、严格截止与请求单调预算。不得复用旧响应或由此放宽路由与密钥的授权窗口。部署内设备门按 `ak.time_tolerance.private_current_device.v1` 独立验证，非空委托链的肯定响应必须提供最早证书截止且响应不得晚于它，锚设备空链或拒绝响应允许缺省。

`current_assertion.signature` 使用 `ak.realm_authority_current_assertion_signature.v1`。其 unsigned projection 是从
closed `current_assertion` 删除 `signature` 后的全部实际存在成员，包括 `nonce`、`expires_at`，以及允许为 `null` 的
`last_handoff_id`；缺席成员不得补 `null`。验证方对该投影作 RFC 8785 JCS 与 SHA-256，重建签名输入中的 `signed_digest`，
再验证 `UTF8(context + "\n")` 与五成员 signature envelope JCS 串接后的 Ed25519 签名。authority basis 必须证明
`current_generation/current_service_id` 与已验证 genesis→handoff chain 得出的 current governance Station 完全相同，
并证明 `verification_method` 是该 Station 的 service signing key；自报 method 不能自行授权。

### 2.7 Device-pairing 分离部署边界（normative）

客户端 MUST 从原账号 Station 已验证的 HTTP JSON base 保留部署前缀并追加一次 `/_arkret/gate/station/endpoint-reconfirmations/exchange`。该职责属于 ak.profile.station.v1。gate_account_base_url 只派生账号 gate，禁止用于此交换。误投不得回退或经账号权威代理，不共享 PCR 状态或凭据。

device-pairing 的 open 两项及 bootstrap 共用已接纳的 Station HTTP JSON base，保留路径。已接纳描述给出的 `gate_account_base_url` 已含完整的账号 gate 路径，去除可选尾斜杠后 create、claim、approve 分别只追加一次 `/device-pairings`、`/device-pairings/claim-code`、`/device-pairings/approve`。DPoP 的 htu 绑定实际目的 URI。分离主机或同源不同路径同样适用，不另开 open 面。Account Authority 是 Station 内部职责，不取得独立
`service_kind` 或 Service DID；分离部署时，Station 按 [`service-http-binding.md` §2.2.3](./service-http-binding.md#223-deployment-internal-channel)
的部署内私有通道，把 `ak.open.device_pairing.read.resolve.v1`（匿名返回 `device_pairing_bootstrap`，已认证同账号活跃设备只读预览返回 `{bootstrap, target_proof, candidate_pop}`）、
`ak.open.device_pairing.read.status.v1` 两项 open operation 以及 `ak.gate.account.device_pairing.command.create.v1`、
`ak.gate.account.device_pairing.command.claim_code.v1` 两项 gate operation 的已登记 canonical DTO 原样代理给 Account
Authority。该通道不登记任何 operation，代理范围只限这四项 operation 的请求与响应转交，不扩大 Station 的写入职责。
创建双证明冻结与短码认领（含保留至批准设备 `device_authorize_event_id` 失效／撤销的最小认领去重键）由 Account Authority 作唯一业务裁决和耐久写入；承载相应
gate 路由的 Station 角色 endpoint 只能在实际挂载并代理到该 Authority 时广告对应配对 operation bundle。其它 Station endpoint 不得仅凭共同 Station 身份广告此 bundle。
Account Authority 是 pending、abuse、admission fence 与 terminal outcome 的唯一 durable owner；Station 不拥有 pairing
业务状态，不得维护第二份可写 ledger、从 proxy response 推导另一份状态，或让客户端改打 internal origin。

`approve.v1`（`pair_device`）的 `ak.device.authorize` 仍由批准设备签署，以 owning Station 的 PCR 授权提交账本为唯一终局提交点。
跨进程三断点（PCR 提交前、提交后回填前、回包前）通过部署内持久独占意图与回执恢复，规范不以共享数据库或跨库单事务作为隐含前提，亦零新增公开两阶段协调协议；
对外只要求公开 operation 边界上的结果：成功的 Event、唯一 StreamCommit 与 terminal outcome 可 exact replay，
未决期或内部状态不确定时返回 `temporarily_unavailable`，恢复后补齐原结果且至多产生一次授权提交。

## 3. 通用服务描述接口

所有可发现服务提供 `GET /_arkret/describe`。根 Describe 是固定的 HTTP/JSON 发现操作，其可达性由本节和 operation registry 直接登记。响应只广告本部署真实实现的业务 bundle，集合可以为空。独立挂载的目录和 Applet 子端点继续使用各自的子服务 Describe。HTTP/JSON 是 v1 core binding。其它 transport 对其已登记的 operation 保留相应的认证、授权、幂等、分页、错误和流控语义，适用范围见 [Transport Bindings §3](./transport-bindings.md#3-binding-requirements)。

### 3.0 Describe response claim levels

描述信息分为协议固定能力、部署声明能力和运行时可用性。Describe 不能证明某服务是某 Realm 的 current authority；authority 身份只能由 `RealmAuthorityBundle` 证明。

响应形状由 [`service-describe.schema.json`](../../artifacts/schemas/service-describe.schema.json) 封闭定义，
其中三个字段承载**不同强度**的断言，实现与下游 MUST 明确区分，MUST NOT 互相替代：

- `supported_operation_bundles` 只表示 **wire 可达性**：业务可达性来自展开后的 `(operation, binding_kind)` 并集。它不构成任何 profile claim。`surface_class` 的 core/extension/deployment_local 等 tier
  只用于文档与 lint，不隐含任何 operation 可达；endpoint 必须实际实现其广告 bundle 的全部成员。
- `supported_features` 表示服务**有实现代码**，但不一定通过 conformance verification。构建 conformance
  matrix 的工具 MUST 把它视为严格弱于 `supported_profiles`。
- `supported_profiles` 是**当前构建与本角色 endpoint 唯一的完整 profile 自声明集合**。每一项 MUST 满足该
  profile 的全部适用要求；只实现了一部分时 MUST 只在 `supported_features` 中声明。profile activation、前置
  依赖与自声明 badge MUST 只从此集合求值。

`verified_profiles` 只**补充独立验证证据**，不单独激活任何 profile：其每个 `profile` MUST 唯一，且 MUST
属于 `supported_profiles`；不满足时接收方 MUST 拒绝该 Describe。每项 MUST 携带独立验证证据（verification
run 标识、artifact digest 与获取位置、verifier identity、签名与时间戳）。缺少验证证据 MUST NOT 被解读为
"部分实现"，实现也 MUST NOT 保留一份平行的 claimed 数组。`service_kind` 只选择 role overlay，**不**自动
产生任何 profile claim。

**日历 profile 的可执行前提（normative）**：服务声明 `ak.profile.calendar_event.v1` 或
`ak.profile.calendar_notification_dispatch.v1` 中任一项时，describe 的 `calendar_tzdb_versions` MUST 非空，
且其每一项 MUST 是已登记的 IANA TZDB release tag，代表该服务**确实能执行**的 release。签名 schedule 的
`tzdb_version` 不在该集合中时，服务 MUST 以 `calendar_tzdb_mismatch` fail closed 或把该 instant 投影为
unresolved，MUST NOT 回退到相邻或更新的 release。空集合或无法执行的 tag 使该 profile 声明非法。

#### 3.0.1 Bundle 展开与 transport 求交

实现先将固定根 Describe 和 canonical bundle 成员合并，再与调用方和服务共同支持的 transport 求交。求交为空即不支持，不得静默替换另一个 operation。

同一 `service_kind` 的 bundle 只在显式登记包含关系时 MAY 共享 `(operation, binding_kind)`。包含方的可选 `included_operation_bundle_ids` MUST 是非空、无重复、规范排序的已登记 current-v1 bundle ID 集合；每个被包含 bundle MUST 属于同一 `service_kind`，且其非空成员集合 MUST 是包含方成员集合的严格子集，operation 与 binding 均逐项精确匹配。包含关系 MUST 无环；未声明包含关系、部分相交或成员集合完全相同的同角色 bundle MUST 拒绝。经上述合法关系传递包含的 bundle 同样属于已声明包含关系。

广告包含方表示其全部显式 `members` 可达，但不会替调用方完成其它 profile 或完整业务闭环的验证。广告被包含方不表示包含方、其它成员、profile 或完整流程可用；客户端 MUST 继续仅按实际广告 bundle 的成员 union 求值。包含关系不改变任何 operation 的认证、授权、状态或绑定合同。

### 3.1 Identity Resolution Surface

v1 不设立独立的外部 Identity Registry 服务角色或 `/_arkret/*` 通用 S2S 注册表接口；DID method-native 状态在各站点（如 `coland`/`coauth`）部署内实现并按方法标准通过 HTTPS 发布，与 Realm Event finality 解耦：

#### 3.1.1 能力与策略边界

Station 的本地 DID 解析策略只消费内置已登记 method adapter（`did:webvh:1.0`、`did:web:1`、`did:key:1`），不接入第三方外部 DID 平台。

#### 3.1.2 获取当前 DID Document

验证方通过方法定义的标准 HTTPS 载体取得并独立验证当前 method state；携带的旧文档或单纯 TLS 可达性不构成 freshness。已接纳主体的公开最小解析投影通过 `ak.open.principal.resolution.resource.get.v1` 与 `ak.open.service.resolution.resource.get.v1` 提供。

#### 3.1.3 获取 DID 日志

`did:webvh:1.0` 托管方按 DIF 标准 HTTPS 路径直接发布连续原生 `did.jsonl` 日志；无历史的方法（`did:web`）显式声明无历史信任限制。

#### 3.1.4 站内 DID 托管写入

同一逻辑 Station 部署内 Account Authority（如 `coauth`）与所属 Station（如 `coland`）之间的 `did:webvh` 发布与更新走部署内互信私有接口，不定义为公开跨服务协议操作，也不产生 StreamCommit。

#### 3.1.5 获取 witness 证明

`did:webvh:1.0` 见证证明通过与 `did.jsonl` 同源路径分离发布的标准 `did-witness.json` 提供，仅证明见证者对方法版本的签名观察，不证明 Realm admission。

#### 3.1.6 写入确认建议

高保证部署可以按 deployment profile 要求 method-native 多见证策略；这不恢复 Realm 的分布式共识。

## 4. Events API

Events API 接收 producer-signed Event，并返回 authority commit 状态。`queued` / `forwarding` 只是本地队列状态；只有有效 `StreamCommit` 才是共享 `committed`。

### 4.1 描述 Events API

Describe 至少声明 self submit/read/subscribe 能力；承担 federation 的 Station另声明 peer submit、per-stream scan 和 committed exact resolve。每个 stream selector 都是 closed `stream_ref`，Sidecar position 不得通过 Realm stream 暴露。

### 4.2 提交 Event

`ak.self.events.command.submit.v1` 使用 endpoint-specific closed union：普通 `EventAdmissionSubmission` 与 MLS
Commit 是单提交；Direct Conversation founding 是五 Event 原子 unit；普通建群使用 self 专用原子单元。Account Station 验证本地 session 与 producer
proof，随后把 exact bytes 交给已验证 current authority；未取得 authority-signed `StreamCommit` 不得自行报告
`committed`。founding success 只返回五个连续 source Commit；第五个 Commit 的 `committed_at` 是唯一接受时间，
不返回第二张 receipt 或虚构的逐项 partial。

`ak.peer.events.command.submit.v1` 是同一路径上的三分支 closed union：`authority_forward` 只把普通 Event／MLS／Direct 专用创世
提交交给 current governance Station 首次接纳，跨站 human 设备 producer 由本分支的 `producer_device_evidence`
承载设备证据（[`../crypto-media/device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative)），转发Genesis或Commit另必携`mls_group_state_material`，其它Event及atomic／replication禁带；`committed_replication`携完整source Event、source
`StreamCommit`，`ak.mls.commit` 另携目标 service 托管 recipient 的 `welcomes[]`，接收方从自己的已验证 committed history 求值接收资格，并以
`stored|duplicate|rejected` 同序逐项保存副本；wire 不携 membership witness、per-item mode、destination、
输入 index 或 source-coordinate echo；
`registered_atomic_unit` 只接纳已登记的 DC founding，并整组 materialize 或零写。
后两支不签新 Commit、不产生第二轮 fanout；ordinary forward success 返回 schema 中的 Commit，不额外返回 Event。

### 4.3 获取单个 Event

`ak.self.committed_event.resource.get.v1` 返回调用方可见的 committed Event 及其 Commit 坐标。不可见与不存在保持不可区分。


### 4.4 Realm 导航分页

Space、Strand、跨 Realm Link 和 Realm Organization 列表均为可读当前投影。每页默认最多 500 项，`limit` 只接受 1 到 500 的整数。服务在每次分页均重新核对读取授权，并从当前可见集合按键继续。Space、Strand 使用各自的规范 ID。Link 使用目标 Realm ID、链接种类、来源 Realm ID 的元组。Organization 使用组织 ID、关系或声明提示的元组，两个集合共用一页额度。

`cursor` 只能用于本次操作、完整调用者、服务、Realm 和相同过滤条件。服务按规范字节顺序严格从游标记录的最后一项之后继续，按 [API 约定](./api-conventions.md) 设置 `has_more` 和 `next_cursor`。游标是否可用取决于其原始失效时间和当前授权。已翻页期间的新增或撤销反映在各页当前可见结果。Space 和 Strand 的 `total_count` 报告本次读取时全部匹配的当前条目数。

### 4.5 列出 / 回填 Event

`ak.self.committed_event.read.scan.v1` 与 `ak.peer.committed_event.read.scan.v1` 按**单个获准 stream**的连续 position 分页。每页不得把多个 Sidecar 拼成 Realm 总序，也不得用隐藏 stream 的 position gap 暗示其活动。历史可见性、membership join floor 和 retention 可以裁剪可读起点。

### 4.6 获取 stream head

每条获准 stream 以 `{head_commit_id, next_position}` 表示当前进度。公开 authority bundle只披露 Realm stream head；个人 Sidecar heads 仅供 H 的获权私有读取，禁止进入项目 snapshot 或 handoff manifest。

## 5. Account Aggregate / Snapshot Surface

Account aggregate 是自己的 Station提供的受信投影。它可以聚合多个 Realm，但必须保留每条 Realm/Sidecar stream 的独立 cursor/position；聚合 cursor 只是 Station-local resume token，不是 StreamCommit predecessor。

### 5.1 Account 自服务与描述

viewer、profile、account subscribe 与 cursor revoke 只作用于已认证账号。Profile Event若属于 PCR Realm，同样必须由其 current authority commit；Account-private preference 则继续使用自身的 Station-local合同。

### 5.2 snapshot 入口

`ak.self.realm_state_snapshot.head.read.resolve.v1` 返回 [清单首包](../conformance/realm-state-snapshot-schema.md)，附第 0 页或取得该页的游标。按 ID 的 GET 读取原切面或续页。每次完整响应最多 8 MiB，签名覆盖同切面的页摘要、总行数、可见 heads 和 floors。安装前不得推进状态水位，安装后也不得推进聊天历史下载水位。

#### Snapshot exact read

`ak.self.realm_state_snapshot.resource.get.v1` 按 exact `realm_id` 与 `snapshot_id` 取回先前已向同一认证账号披露的**原完整签名对象**。响应复用上述 closed schema，两个 ID 必须与请求逐字相等；读取时重新检查该账号当前对 Realm 及 snapshot 中每项 row、head、floor 的披露权限。snapshot ID 不是授权凭据，不得向另一账号转发、按当前状态重造同名对象、重签或以当前 `/head` 替换。原件不可用时按单流隔离合同恢复。

### 5.3 Event / StreamCommit 状态与确定性 current

Event 状态只区分本地 queued/forwarding 与 authority 的 committed/rejected。领域 current state 由治理 Station 按 commit 顺序执行对应 typed reducer 产生，并带来源 `commit_id`、`stream_ref`、`stream_position` 和领域 revision。客户端不得从 timeline 最后一个同 kind Event 推测 current state。

`ak.self.current_state.read.exact.v1` 是 authenticated、非枚举的 exact-current 入口。请求只允许
`relation {primary_conflict_domain}`、`moderation_state {target_ref}`、
`actor_profile_realm_override {actor_profile_id}`、`agent_action_request_decision`、`strand_watch`、`message_revision`、`agent_interaction {agent_account_id}`、`capability_grant`、`calendar_schedule_source`、`policy`、`applet_registration`、`member_join_origin {actor_id}` 与 `member_cleanup_basis {actor_id}` 等封闭 selector；字段以 exact-current-state-read Schema 为准。最后一类仅用[永久失效清理](./current-state.md)专属无流头结果，self 与 peer 同门，仅绑定原群、选择器、现任期及原加入 J。其余响应把
`realm_id`、当前 `governance_generation`、该 selector 的 `effective_stream_head` 与同一 durable cut 的
`present {current_state}` 或 `never_written {selector}` 绑定。`current_state` 为该 selector 对应的正式 current 类型，并携 exact `CurrentRevision`。Realm 的 relation、agent_interaction、agent_action_request_decision、strand_watch、policy、applet_registration 和 actor_profile_realm_override 可在各自披露门内返回权威 never_written；member_join_origin 仅限 Human 设备按 [当前状态 §2.3](./current-state.md) 查本次有效加入，获准归属只在 present 与 current_state 同层返回。grant、moderation 与 calendar 只返回有权读取的已存在结果。Agent mode 的读取
须已有获授权 exact Agent 身份来源，不能用 guessed AccountId 枚举私人参与。权限不足、不可见、外 Realm 与未知 selector
统一返回 `not_found`，不得用 `never_written` 泄漏存在性；authority/current basis 暂时不可确认时返回
`revision_unavailable`。snapshot omission、本地 raw Event 顺序、超时或旧 generation 都不证明 never-written。
`never_written` 允许 Relation create 据此签 `expected_commit_id=null`，或 Agent mode 首写省略
`expected_commit_id`／确认默认私人模式；Relation update/tombstone 与
moderation lift 必须取得 `present`。任何 CAS 冲突都要求重新读取、重新确认并重签，不能静默复用旧 Event bytes。

### 5.4 明文与服务信任

MLS 未激活的 scope 是明文 scope，治理 Station可见内容；这必须向用户披露。MLS 激活后治理 Station仍可见 sender、scope、时间、大小、routing 和 group churn，但不持有 group secret。Directory、Push 与未授权投影服务不得接收正文。

Sidecar 固定要求独立 MLS，未完成激活／readiness 不提供明文业务降级。Realm 明文服务名单的唯一作者、
exact scope 授权与合法内容交付的组合，以及不授予 Sidecar / account-private 读取或历史密钥的边界，
统一见 [`scope-settings.md` §5](../governance/scope-settings.md#5-明文服务的跨-scope-适用边界)。

## 6. Search / Projection Semantics

搜索、inbox、notification 与 View 默认是 own-Station 或客户端派生结果。任何远端投影都必须标明其来源 committed refs 与可见性边界，且不能成为 authority。

### 6.1 结构化查询形状

查询复用 registry 的 closed request/response schema；服务不得增加 caller-controlled state key、reducer 或 authority selector。

### 6.2 Strand Discussion / Context Projection

Discussion 投影按 typed Strand/Message current 生成；跨 stream 引用不产生跨 stream 顺序。

### 6.3 Inbox / Notification Projection

通知是提示。客户端收到后仍从 own Station读取对应 Commit/current state。

### 6.4 全文搜索

搜索范围不得超过 caller 当前可见的 committed plaintext或本地已解密内容。

### 6.5 明文搜索边界

第三方索引明文需要显式 policy 委托；MLS ciphertext 不得通过搜索 surface 解密。

## 7. Blob Surface

Blob surface 管理 bytes，不判断 Realm Event accepted。

### 7.1 上传 blob

上传返回内容摘要引用；引用进入 Event 后仍需 authority commit。

### 7.2 查询 blob 头信息

metadata 查询遵守引用 Event 的当前访问控制。

### 7.3 下载 blob

下载授权不授予其它 Event、stream 或历史读取权。

## 8. Directory Surface

Directory 提供公开 Realm 元数据的三项只读操作。可索引范围、过期和不可枚举规则见 [Directory 专项规范](../discovery/discovery-directory.md)。

### 8.1 描述 directory

Describe 公布公开目录的读取能力和限制。

### 8.2 搜索 Realm

`search_realms` 只返回仍有效的公开 Realm 元数据。

### 8.3 精确解析 Realm

`resolve_realm` 按 Realm ID 返回同一范围内的元数据。调用方使用 locator 时，须向当前治理 Station 独立验证权威。

## 9. MIMI Provider Facade Surface（extension profile）

MIMI facade 只映射已注册互操作 operation，不取得 Arkret authority。

## 10. Capability / Invite Surface

Invite 与 capability 是 typed Event或专用 delivery object。Invite携带的 service 是 locator；join 必须提交给 current authority。无已完成 handoff时，旧 authority永久丢失不会触发自动 takeover。

## 10.1 Agent Surface

Agent 继续使用自身 producer key、controller authorization 和 Account Station认证。治理 Station不能代签 Agent Event。

## 11. Realm Bootstrap Strand

新加入者自己的 Station从当前治理 Station取得 nonce-bound authority bundle、签名 typed snapshot 与获准 stream tails。默认不从邀请人 Station、genesis Station或任意 member Station拉全历史。`since_join`、与 retention floor 必须在 snapshot/history floor 中体现。

## 12. 新鲜度与多服务并存

多个 locator 可以并存，但 carrier MUST 直接使用 `ak.schema.realm_join_candidate.v1` 的同一个 closed core：1..8 项、按 `service_id` UTF-8 bytes 严格升序且该 id 语义唯一；同 id 的任何表示冲突令整组 fail closed。locator 不复制 Realm 或时间成员，Directory、invite 与 join intake 分别从 enclosing container 取得 scope/freshness。一个 Realm generation 只有一个 current governance Station。看到更高 generation 后不得回滚；互斥 handoff、相同 generation 不同 cut 或 authority equivocation 必须冻结相关 Realm/stream。

## 13. 传输安全与密文

所有 service-to-service 请求验证 service identity、TLS、HTTP Message Signature、audience、逐次新签的 nonce、expiry 和跨副本 replay（按 service-http-binding §8.3）。Transport protection 不替代 producer proof、StreamCommit 或 MLS。

## 14. 防滥用与配额机制 (Anti-Spam & Quota)

限速和配额可以拒绝新请求，但不能改写已 committed history。

### 14.1 存储责任与 Blob Quota

配额按 Station/Realm policy执行；Blob bytes 与 Realm log分别核算。

### 14.2 写频率控制 (Rate Limiting)

retryable throttle 不产生 pending Realm state；重试必须复用 exact Event。

## 15. 设计决定

v1 选择单治理 Station、逐 Realm/Sidecar 独立 authority stream，以实现简单、可判定的顺序、撤销、bootstrap 与 handoff。代价是 authority 的审查权与写可用性单点；Base v1 不提供自动选主或 Byzantine 共识。

## 16. HTTP/JSON Binding

全部 canonical path、method、schema 与 error mapping 见 [service-http-binding.md](./service-http-binding.md)。

## 17. 线级互操作要求

实现 MUST 验证 Event/Commit/authority chain；逐 stream 检查 position/predecessor；拒绝跨 stream predecessor；不暴露隐藏 stream gap；只广告 operation registry 的 active operation；并在 snapshot、scan、resolve、handoff 与 MLS transaction 上保持同一 committed 坐标。

<a id="deployment-bundles"></a>

### 按实际部署声明操作包

Station 的 core_base 只覆盖基础入口。账号引导、擦除、会话注销与吊销、设备配对批准分别由承担相应职责的受理端声明 account_gate_onboarding、account_gate_erasure、account_gate_session_revocation、account_gate_pairing_approval。包的完整标识和操作绑定以 operation-registry.json 的 operation_bundles 为准。不得从基础包推导出账号权威资格。

Station 的 media_relay 提供通话邀请与凭据转交，call_ice 提供 ICE 解析。实际受理 peer 凭据签发的 Station 声明 media_issuer，独立媒体服务声明 token_issuer。仅转交的一方不因此获得签发权。录制与转写须另验服务指派和捕获资格。Station 或 Blob Node 按角色分别声明 blob_storage 与可选的 blob_presign。上传、读取、元数据查询不推导出预签或 tus 续传。声明方须按实际挂载逐项核对成员与传输，缺任一成员不得声明该包。

### 部署职责与最小声明

`profiles/conformance-profiles.json` 中 `operation_requirements` 与继承项构成基础职责。仅在部署承担对应职责时展开 `conditional_operation_requirements`，其中 `provide` 列出本角色提供的包，`consume` 列出本角色调用的包，`operations` 列出仅使用包中个别操作时的有向要求。按原列表核查同角色同方向的重复成员，再分别核对声明与实际实现的双向差集。任何未解析包、空证据、缺项或额外授权均不得通过该角色验收。不同角色共址仍分别验收。

普通 Station 公开指定的账号权威入口。只有承担 `account_authority` 的一侧提供 Gate 操作。私有请求归属站提供 self 列表和封口，消费治理站 peer 封口。治理站提供 peer 封口。Agent Runtime 的 11 项 self 操作均为出站调用。MIMI 角色按其完整九项包验收。媒体转发、ICE、令牌签发、Blob 存储和预签分别声明。媒体服务启用 `capture` 时还须能向 Station 上传捕获原件并提交事件，未启用时不要求这两条出站链。
