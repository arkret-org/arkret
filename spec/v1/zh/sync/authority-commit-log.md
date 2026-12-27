---
title: Authority Commit Log
status: candidate
normative: true
stability: v1
updated: 2026-09-16
see_also:
  - ../conformance/normative-language.md
  - federation.md
  - client-sync.md
---

# 权威提交日志

本章的逐 stream 连续性、私有 handoff head 清单与公开 bundle 不泄漏规则由
`ak.vector.authority_commit.independent_streams.v1` 覆盖。三类必须拒绝的情形各有可执行负例向量：
断链与 position 跳号由 `ak.vector.authority_commit.stream_continuity_negative.v1` 覆盖；同一
`(stream_ref, governance_generation, stream_position)` 上的双 Commit 冻结由
`ak.vector.authority_commit.equivocation_freeze.v1` 覆盖；planned handoff 生效后旧 Station 的写入拒绝由
`ak.vector.authority_commit.post_handoff_write_rejected.v1` 覆盖。

本章定义 Arkret v1 共享流的接纳、排序与恢复规则，以及适用的 Realm 复制与治理方更换协议。规范关键字按[规范语言](../conformance/normative-language.md)解释。

普通协作 Realm 交接库存包含 [当前及可恢复入群依据与身份处置](./current-state.md#23-本次加入来源normative)，按原治理任期逐项重建，不能用派生索引证明全集。

## 1. 单治理方、多个可见性 stream

每条流在任一时刻恰有一个签发权威。Realm 的当前治理 Station 维护 Realm stream 和适用的私有控制流。个人 Sidecar 自创世起由主人归属站 H 独立治理。主人 PCR 提供账号、设备和恢复资格依据。创建及后续活动只推进私人流，来源项目及其治理站 G 不接收私人流或其 head。

各独立 stream 彼此没有全局 position，也没有跨 stream 总序。实现可在内部使用同一数据库 WAL，但不得把内部序号暴露为协议顺序。这样，无权读取某个 Sidecar 的主体不会从 Realm-wide position 缺口推断隐藏活动。

Realm membership、policy 和 authority 变更只提交到 Realm stream。治理 Station 在处理 Realm 私有控制流 Event 时，必须先在内部读取已经提交的 Realm current state；该授权 revision 是接纳事务内部输入，不是 producer 可提供或替换的证明。

## 2. Producer Event

共享 Event 是 closed producer-signed object，只含：

`event_id, kind, realm_id?, scope_ref, actor_id, executed_by?, authorization_ref?, applet_id?, external_ref?, created_at, semantic_refs?, payload, producer_proof`。

Event 根成员由 [Event Envelope Schema](../../artifacts/schemas/event-envelope.schema.json) 封闭定义。业务引用放入已登记的 semantic_refs，作用域由 scope_ref 表达。

Event 不指向“上一个 Event”。producer 可能离线签名，且多个 producer 会并发；让 Event 绑定 head 会导致合法排队请求因其它写先提交而重签，MLS 请求甚至需要重建密码材料。最终顺序只能由接纳方分配。

## 3. StreamCommit 与逐 stream 单链

治理 Station 验证 Event 的 canonical ID、producer proof、current authorization、typed payload、领域不变量和 current target revision 后，在同一事务中写入 Event、领域状态、outbox 与 `StreamCommit`。

一条 `StreamCommit` 恰好接纳一条 Event：`event_id` 与 `stream_position` 都是单值。多条 Event 的原子性是**事务级**的——治理 Station 在同一个接纳事务内接纳整组 Event，并为每条各自签发同一 stream 上连续的 StreamCommit；不存在覆盖多条 Event 的单张 Commit。

`StreamCommit` 的唯一流定位符是 `stream_ref`。普通 Realm 为 `{kind:"realm",realm_id}`，私有控制流为 `{kind:"realm_control",realm_id}`，个人 Sidecar 使用自身的 Realm 流。Commit 顶层不再携带 realm_id。不能用来源项目、主人 PCR、裸位置或任期代替流。Sidecar 流由归属站 H 按独立流号签发，治理任期固定为 `"0"`，项目治理交接不变更该流的签发权。跨流引用核完整提交、位置、所属流和原签权威。

Sidecar Realm 位置 0 为本人签署的 `ak.realm.create`，位置 1 为同批主讨论创建。提交以本 Realm 创世 EventId 为 authority_ref，按 H 当时有效服务密钥验签，任期恒为 0。换钥不改变权威。后入端仅披露核验创世、讨论及签名所需证明，不得扩大业务历史。

每个 `StreamCommit` 必须携带 `stream_ref`、`stream_position` 与 `previous_commit_id`：

`StreamCommit.signature` 使用 `ak.stream_commit_signature.v1`。Sidecar 按上段核验 H。Realm 与私有控制流的签名方必须是
`governance_generation` 对应、且由已验证 genesis→handoff authority chain 授权的治理 Station service signing
key；`verification_method` 必须属于该 exact service identity。按 [`encoding.md` §3.3](../conformance/encoding.md) 的四域统一规则，验证方从完整 Commit 删除 `commit_id` 与 `signature`，对其余实际存在
成员作 RFC 8785 JCS，重算核心摘要（算法由完整类型化 `commit_id` 唯一确定并与之逐字节相等），再以
`UTF8("ak.stream_commit_signature.v1\n") || RFC8785_JCS({context,signature_algorithm,verification_method,signed_digest,created_at})`
为 Ed25519 输入（线路信封省略重复 `signed_digest`）。验证方必须先逐字核对 `commit_id` 与重算核心摘要，再按所属流的权威依据解析 key；不得信任未核 ID 或仅按自报 `verification_method` 选 key。

- `stream_ref` 必须由 Event 的 effective scope 和注册 kind 派生，caller 不得选择；
- 每条 stream 的 position 从 0 开始严格加一，`stream_position` 是闭合的 JSON 安全整数 `0..9007199254740991`（见 [规范编码 §2](../conformance/encoding.md#2-canonical-json)）；入站在任何浮点转换和签名规范化前 MUST 拒绝越界，分配下一个位置时 MUST 先检查完整单条提交或 §5.1 原子多提交单元所需的连续区间均不超过 `9007199254740991`，位置耗尽时拒绝且零写入，不得四舍五入、回绕、重置或改用双表示；
- 同一条 `stream_ref` 上 `stream_position > 0` 时，`committed_at >= previous_commit.committed_at`（单调不减，含治理交接 handoff 承接前驱下界）；
- 写入时在流锁内取治理站当前 UTC 与该流前驱提交时刻的最大值作为 `committed_at`，无前驱仅取本机 UTC。交接沿用已验证前驱。MUST NOT 用外站或客户端的证明、审批、证书时间推高提交时间，亦不得等待墙钟追平。收件预检后须在最终提交点重核资格、截止和信号窗口，不通过则整笔零写入。历史回放用原截点。流序与在线快照分别遵循 `ak.time_tolerance.stream_order.v1`、`ak.time_tolerance.realm_snapshot.v1`；
- 任期历史签发资格按 `ak.time_tolerance.authority_term.v1` 的闭区间校验，含冻结等号。冻结后立即拒绝新业务写入；
- position 0 的 `previous_commit_id` 必须为 null；
- 其它 position 必须引用同一 stream 的 position - 1 Commit；
- predecessor 不得引用另一 Realm 或 Sidecar stream；
- `commit_id` 是按[规范编码 §3.1](../conformance/encoding.md)排除 `commit_id` 与 `signature` 后闭合正文的内容寻址标识 `ak:stream_commit:<44-char-base64url-no-pad>`。原签通过经验证的核心摘要间接绑定 `commit_id`，不再次把 `commit_id` 加入签名原像；
- signature 只能由 `governance_generation` 对应的治理 Station service key 产生。

`governance_generation` 是**治理 Station 任期代次**，只由已接受的 `ak.realm.governance_station.change` 递增，其 `payload.expected_governance_generation` 就是对该计数器的 CAS。它与 authority-root current state 的 `authority_generation`（授权委派代次，只由 `ak.realm.authority.reset` 递增）是两个不同的计数器，MUST NOT 互相替代；一次 planned handoff 不改变任何 grant 的有效性。

同一 governing Station 对多个 Realm 执行 [`../governance/join-policy.md` §4](../governance/join-policy.md) 的
`parent_membership` gate 时，接纳事务必须按 RealmId canonical bytes 排序锁定每个 Realm 的 current authority tenure
`(service_id, governance_generation)`、目标 policy／link rows 与 source authoritative `member_state` lookup。各 Realm 的
`governance_generation` 只须分别为 current，数值不得跨 Realm 比较；`authority_generation` 也不能替代它。只有全部 tenure
的 `service_id` 相同且所有依赖处于同一内部原子事务 cut 时才能继续。同 Station 的分库实现若不能形成该 cut，必须
fail closed，不能以 saga、cache 或 snapshot 近似。

source membership、target link 或任一 Realm handoff 与 join 并发时，统一锁序给出唯一线性结果：依赖变更先提交则 join
零写入失败；join 先提交则该次 admission 有效，后续 source change 不追溯撤销目标 membership。handoff 后必须从新 tenure
rows 重新判断 co-governance；旧 generation 的内存 projection 不得继续授权。

同一个 Event 最多有一个 successful Commit。exact retry 返回同一 Commit；拒绝和暂不可用不占 position。同一 `(stream_ref, governance_generation, stream_position)` 上出现两个不同但签名有效的 Commit 是治理方 equivocation，消费方必须冻结该 Realm 的相关 stream，不得自动选 winner。

## 4. 写入状态

Account Station 对本地提交只可报告 `queued`、`forwarding`、`committed` 或明确失败。没有取得当前治理 Station 的有效 `StreamCommit` 时，不得报告 accepted、更新共享 current 或向其它成员 fanout。

治理 Station 一次请求只返回：

- `committed`：新 Commit；
- `duplicate`：同一 Event 的已有 Commit；
- `rejected`：确定性拒绝；
- `retryable_unavailable`：尚未产生共享事实，可用 exact Event 重试。

协议没有共享 pending、Ack、defer、StreamCommit prepare 或 closure 阶段。

普通 `ak.mls.commit` 的本地恢复 MUST 绑定完整冻结 Event 与 exact retry unit。客户端只有取得现有受权载体的确定性治理拒绝、且该结果排除同 Event 早先已接纳及仍在处理的成功尝试时，才 MAY 释放 exact own pending candidate。治理 `rejected` 的生产者 MUST 在相同 Event 的幂等／接纳互斥边界内查重；已有 Commit MUST 返回原 Commit，不能后来改报 rejected。不存在这种排他终局语义的响应只能保留 unknown，不能依据标签或 HTTP 状态猜测。

零写入语义 Problem（包括 `failed_precondition`／`governance_binding_mismatch`）只证明该次处理未写入，不能证明早先丢响应尝试未成功。请求层400/422、transport failure、权限丢失、不可见／not_found、retryable/unavailable MUST NOT 释放候选。已有受权 exact Event 读取或 exact retry 可以恢复原 accepted Commit；读取缺失不证明全局未接纳。不新增普通 Commit 查询面、共享 pending 或 Genesis wire。unknown MUST 耐久保留原冻结提交字节、重试身份、candidate bytes／身份及恢复 checkpoint，重启不得重签、重加密或恢复 pre-authoring snapshot。

本地拒绝恢复 MUST 先耐久记录绑定 exact Event 的终局证据与清理意图，再只清 exact own candidate 并耐久保存密码状态，最后完成队列终止与 staged checkpoint retirement；实现 MAY 以一个本地原子事务完成，否则各阶段 MUST 幂等恢复。MUST 保持已安装 epoch、application ratchet、Signal nonce 和其它 candidate；候选不匹配时不得误删。清理后崩溃重启须从耐久清理结果续接，不能重新安装冻结的旧 pending checkpoint。已取得 accepted Commit 时 MUST 保留成功事实，迟到请求错误不得覆盖；与排他拒绝冲突的受权结果 MUST 保留证据、停止破坏性清理，不按到达顺序选终局。

## 5. Typed reducer 与并发

共享状态按同一 stream 的 Commit position 顺序执行 typed reducer。协议不提供 current state key、通用 CRDT、deterministic projection、rank、dot、通用 predicate 或 state-root DSL。

阶段、默认 Strand 和 Watch 的签名业务值前置条件 MUST 在接纳事务锁定权威结果后比较，允许 A→B→A 和无关字段变化。不得把值转换为客户端观察过的版本。前态未决返回 `revision_unavailable`，失配返回 `failed_precondition`，均零提交且投影不变。纪要等签入精确版本的条件仍比较指定槽版本。

默认后提交的合法 typed Event 覆盖同一 target 的旧 current。单权威流 `CurrentState` 的单值与对象生命周期变更（含 `ak.strand.archive` / `ak.strand.restore` 的 `strand_state_transition_payload` 与 `ak.space.archive` / `ak.space.restore` 的 `space_state_transition_payload`）统一以 `expected_commit_id` 作为唯一默认并发 CAS 前置条件（编辑 `Strand.tracks.synthesis` 正文时叠加独立槽位 `expected_synthesis_commit_id`；具名多目标 guard 按各自名称），只与锁定 exact current row 的 covering Commit ID 相等比较。读侧 revision 仍为 `{commit_id, stream_position}`，Commit ID 的内容地址已唯一绑定 position；写条件不重复该坐标。比较失败时整个请求 rejected（`failed_precondition`），不产生 Commit。非 Commit ID 形态的并发前置条件严格封闭在既有专用领域：账号私有键值槽按 key 计数的 `expected_server_revision`、看板位置／排序与列表保序重排的 `expected_position` / `expected_rank` / `expected_list_snapshot_digest`，以及邀请与受管生命周期状态机的显式源状态断言 `expected_state` / `expected_status`；不要将它们与单权威流 `expected_commit_id` 混用。

跨 stream 不提供原子提交。跨 Realm/Sidecar 工作流使用 exact committed ref、幂等 saga 和明确补偿 Event。

`exact committed ref` 是闭合四元组 `event_id + commit_id + stream_ref + stream_position`。
消费 Station 与独立审计 verifier 仍必须验证 Commit 签名与 authority chain；普通客户端按
[`server-trusted-results.md` §2.1](./server-trusted-results.md#21-普通客户端消费既有治理结果normative)
消费自己的已认证 Station 验证后转达的原件，不重放方法历史。caller-supplied Event、仅 Event ID、猜测性 scan
或脱离已验证读取结果的 ref 都不是已接纳证明。该合同只解析各自 stream 内的位置，不建立任何跨 stream 顺序。

### 5.1 登记式原子单元（normative）

对应向量：`ak.vector.state.registered_atomic_units.v1`。

公共入口复用 `ak.self.events.command.submit.v1` 与 `ak.peer.events.command.submit.v1`，不增加通用事务端点。
`contract-registry.json.atomic_unit_registry` 是可接纳单元、typed request、顺序来源、转发及复制范围的唯一登记。
caller MUST 选择已登记 closed branch，MUST NOT 提交任意 `events[]`、`atomic=true`、自选 predicate、步骤或跨 stream 计划。
普通 Realm bootstrap、Direct Conversation founding 保留原 typed shape、专有授权和重放 fence；
MLS Commit + Welcome 保留专用合同。共享执行框架 MUST NOT 把「共用事务机制」解释成这些业务可以互换参数。

共同接纳规则：治理 Station 在任何效果前固定完整 canonical unit bytes；锁定 current authority、唯一 Realm／effective stream
及全部适用 current 授权依据；逐 slot 验证 Event ID／digest、完整 actor、实际 producer proof、当前设备／Agent／controller／
Applet 与两层 approval，并执行该单元登记的 staged 依赖和业务 CAS。所有 Event、逐 Event 连续 StreamCommit、typed current／
durable fact、必要私密审计、完整请求与原 outcome、outbox MUST 在同一事务耐久提交；失败 MUST 零写入且不占 position。
只有登记的 staged 依赖可使用同 unit 前一 slot，不能从 caller 数组推导任意依赖或先提交部分效果。
每个单元只有一个 indivisible outcome，无 per-item partial；不新增 unit-level acceptance receipt。

完整 canonical 请求的 exact retry MUST 返回第一次记录的接纳原件与结果，不能重新运行 reducer、CAS 或 fanout；
既有 outcome 的 `status:duplicate` 标记可按其登记 schema 返回，除该重放标记外原 Commit／业务结果必须逐字保持；
不同 bytes 复用同一登记的业务 fence MUST `duplicate_conflict`。原结果和 fence 是耐久事实，不是短期 HTTP cache。
transport-only producer evidence 刷新不改变内层 signed unit；peer 外层 `canonical_hash/full_body` replay 与内层 unit fence
分别核对，外层不同不能授权内层再次接纳。存储中已出现部分 unit、原结果或 fence 未决时 MUST `revision_unavailable`，
不能把缺记录当成首次写。恢复／handoff 必须保留可验证原件、完整 unit 接纳关系、业务 fence 与适用私密审计；
尚不能重建原 outcome 时只可失败关闭，MUST NOT 重新执行。

所有公共多 Event 单元 MUST 处于同一治理 Station 和同一条流；
读取父 Realm current 的授权 cut 不产生跨 stream Event 原子性。跨 stream／跨站工作流继续使用 committed ref、幂等恢复与明确补偿。
Recovery 是 durable workflow，不能包装成单笔「全部回滚」的 Event 单元或通用 Saga DSL。

`authority_forward` 首次接纳只收单 Event、MLS Commit 或 Direct 专用创世转发。
其它既有 self-only 单元不能因此被转发。`registered_atomic_unit` 是已 source-committed 单元的整体复制：
接收方验证原 source Commit／proof／signer fact、顺序与本机披露资格，整体保存／物化或零写；不重审首次 approval、
不重签 Commit、不产生第二轮 fanout。回传 source acceptance outcome 仅描述原治理站事实，不是接收方新增 finality。

## 6. 读取、验证与完整性边界

消费 Station 与独立审计者对每条获准 stream 独立验证以下六项。普通客户端的原件、
账号/cut/连续性检查及独立 producer/MLS 验证按 `server-trusted-results.md` §2.1；不能把 Station
治理历史职责强加给普通客户端，也不能免除 Station 的任何一项验证：

1. Realm 与私有控制流按创世和连续交接链核对任期，Sidecar 按 §3 核对本流创世、H 与固定任期；
2. Commit signature 和 content-addressed ID 正确；
3. position 连续且 predecessor 等于本地 head；
4. `event_id` 对应 exact Event ID；
5. Event producer proof 正确；
6. `stream_ref` 必须是按 Event 的有效作用域与种类派生的确切流，Sidecar 仅取本 Realm 的 realm_id。

向原申请人确认一次本人敲门、普通本人 leave 或重激活本人 cleanup 时，适用[治理结果 §2.1](./server-trusted-results.md)的精确提交合同。该结果不构成对获准 stream 的读取或安装，不能作为第 3 项的前驱；已有本人已锚定成员区间的终止仍须完成上述验证及安装。

消费方只能证明自己获准读取的 stream 没有缺口。它不能、也不得要求证明无权查看的 Sidecar 是否完整；这是一条明确的隐私边界。治理 Station 仍可在接纳前扣留 Event，因此 base v1 不提供独立 omission proof。

## 7. Snapshot 与 join bootstrap

Snapshot 是当前治理 Station 签署的 closed `realm-state-snapshot.schema.json` 对象：通过 `page_digests[]` 承诺的分页状态行 是可见范围内的 current state rows，并与 `governance_generation`、调用方获准的全部 `visible_stream_heads[]`、`retention_and_history_floor` 取自同一 durable cut。它不含另一个 `sections`／`chunk_digests` wire 层、独立 typed-current chunk/tree、state root、StreamCommit、fixed reducer semantics 或稀疏 Merkle proof。签名确认当前治理方对这份 materialization 负责；它不证明隐藏 stream 不存在，也不构成独立 omission proof。

加入流程必须为：

1. invite、分享链接、邀请人 Station 或 Directory 提供 `realm_id` 和 authority locator candidate；
2. 申请人的 Account Station 取得并验证 genesis Event/Commit、完整连续 handoff chain 和当前方 nonce-bound assertion；
   普通客户端只经自己的已认证 Station 发起准备并消费既有结果，不选择外站或执行方法历史；
3. join Event 经自己的 Account Station 转发到已验证的当前治理 Station；
4. 只有 membership Commit 成功后才获得可见性；
5. 申请人的 Station 从当前治理 Station 拉取签名 Snapshot 和获准 stream 的 tail。

不得默认从邀请人 Station、初始治理 Station 或 genesis 开始拉取全部 Event。历史范围必须同时受 `history_access`、join position、retention 和 MLS epoch 可读性限制。

**创世原件的成员站保管（normative）**：既有 `ak.peer.realm_join.read.bootstrap.v1` 响应在
`authority_bundle` 后携可选 `producer_signer_fact`，只对应 bundle 中的 exact Genesis Event／Commit。
原 Genesis Commit 有 `producer_signer_fact_digest` 时 MUST 恰携治理方原耐久准入档案中的该 fact；
无 digest 时 MUST 省略，禁止 null、额外或 sibling fact。缺原件／原 fact 返回既有不可用结果，
不能以 current Device key、今日来源或重签代替。服务仍先核认证成员 Station、完整 AccountId、
exact 当前有效 join 和现有披露门；此字段不加入公开 `RealmAuthorityBundle`，不开放 Human PCR。
成员站 MUST 核原 Event／Commit content ID、治理链与签名、fact digest、历史 producer Ed 签名及
exact Realm／scope 绑定，再在安装 bootstrap 锚点的同一事务保管原创世 Event／Commit 和原 fact。
该窄保管不重放 Genesis reducer、不推进／回退 head、不降低 history floor，也不取得其它 pre-join
业务原件、PCR 历史或新写权限。精确创世读取仍重查 current membership 与披露门；普通客户端沿
自己 Station 的既有原件／signer-key 入口按 [server-trusted-results §5.6](./server-trusted-results.md#56-按次-current-与精确历史签名公钥)
的精确创世成员来源独立验 producer，不能自行执行治理发现或使用裸 verified。

**创世证书包。** 首包只服务已验成员快照。治理站在接纳创世或合法私有交接导入时封存原签署事实 F 和所引原包。没有引用时不交付包。F 有 endpoint_bundle_ref 时，仅当本次首包请求的 `known_endpoint_bundle_refs` 精确包含该引用才省略包，否则必须返回单项 `endpoint_auth_bundles`。必要的原件缺失或摘要不符，返回 503 temporarily_unavailable 与 revision_unavailable。不得换用新证书、去掉摘要或改签。

成员站在持久化前逐项验证以下事实。

1. 验证从创世至现任的治理链、current_assertion 的 nonce 与签名、创世 Event 和 Commit 的内容地址及任期零治理原签。
2. 核对 F 的出现条件与 `SHA-256(RFC8785_JCS(F))`。F 有引用时按[联邦首包](./federation.md)核对字典是否恰好覆盖。已声明缓存却缺原件也须拒绝。
3. 对原包重算内容地址 ID（`0x01 || SHA-256(RFC8785_JCS(bundle)) == endpoint_bundle_ref == F.endpoint_bundle_ref`），按 `F` 的闭合分支执行[端点验链](../crypto-media/device-key-directory.md)：
   - `account_device_historical_signer_fact`（Human 设备）：`F.accepted_at` 保持原设备授权 PCR `StreamCommit.committed_at`（禁止改写为业务提交时间或重新签发原件；同站创世 `F.actor.account_id.station_id == genesis_governor` MUST 满足 `F.accepted_at <= genesis_commit.committed_at`，跨站私聊创世转发 MUST 满足 `ak.time_tolerance.content_fact.v1` 相对 `genesis_commit.committed_at` 的上界）。先在原授权历史截点 `F.accepted_at` 完整执行 `VerifyUserAuthBundle`，再独立核验同一 `bundle` 的所属世代与委托证书链在创世业务接纳截点 `genesis_commit.committed_at` 仍处于有效窗口内（每跳满足生效容差且严格早于 `expires_at`）；
   - `agent_runtime_historical_signer_fact`（Owned Agent 运行端）：MUST 满足 `F.accepted_at == genesis_commit.committed_at`，并在该截点完整执行 `VerifyUserAuthBundle`；
   - 核对完整账号、方法与导出 32 字节 Ed25519 公钥均与 `F` 逐字节一致，并用导出公钥验证原始 `authority_bundle.genesis_event.producer_proof`。创世接纳后的设备撤销、自然过期或更高世代恢复不否定历史原签，本地若已先归档同一账号更高世代或更新恢复策略包，仅比对公共前缀一致性（同代异锚或同版异策失败关闭），历史验签绝不授予任何当前实时写权。
4. 核快照所有页与签名、可见流头覆盖本次 opening join Commit，retention_and_history_floor 精确等于该次加入的 expected_floor。

全部成功后，在同一事务保管新增已验原包、创世原件与事实、快照物化状态及 replica_stream_anchors。任一步失败不得新增缓存、写入创世、推进锚点或改变待锚定状态。不得重放创世 reducer、降低 readable_floor 或解锁入群前业务历史。

## 8. 治理 Station 更换

仅旧治理站 G0 在线的普通 Collaboration 和已验证独立组织来源的 Organization PCR 可按 §§8.1–8.2 交接。同一 Station DID 换机不进入本流程。准备期只有 G0 可写，可随时取消。双方 MUST 先核当前控制者授权、任期、逐流头、候选 G1 身份与角色、保密条件、容量及全部适用域的导出、验证和导入能力。只用模拟材料演练，禁止预传真实业务原件、私账或密钥。预检失败零效果。

G0 按统一锁序锁定全部适用流与关联私态，重核准备条件，在同一耐久事务接纳 controller 原签的 `ak.realm.governance_station.change` 为 Realm 流最后提交并永久封写旧任期。断电恢复时两者必须同时存在或同时未发生。未提交仍由 G0 唯一写入。已提交则从冻结切面生成 Snapshot，固定唯一 handoff_id、双方、连续任期、原变更及提交、逐流最终头、快照与适用私态承诺，G0 按下述投影签名。重启只续同一交接，拒绝异体、撤回、超时解冻、替换目标和备份接管。

G1 经既有私有运维通道隔离暂存，按原输入幂等续传，逐域验证原件、承诺与实际耐久导入结果。普通协作群还须通过 private_state 逐项核验[账号资格处置](../identity/account-lifecycle.md)的完整目标、原加入 J、首次永久作废依据、未结状态与已结清理结果，重启同验。按原任期原件重建，不移交账号权威，不开放已关闭的来源查询。逐项核对消息去重、Watch 空值、撤权、恢复账和适用的私有管理清单，缺项或结果未知保持停写。完整后耐久保存唯一 acceptance 和激活依据。签后安装前双方仍停写。仅双签安装并耐久激活后 G1 可写，逐流承接冻结头，不变更原账号、Realm、历史、授权或 MLS 组。丢回执时精确重试返回原结果，G0 永不重开。无法证明唯一写权时停止相应写入，按披露权限明示最后已证位置与未知原因。永久缺证只能只读或显式另建独立后继 Realm，后继不继承旧身份、位置或 MLS 组。

项目交接不导出个人 Sidecar 的头、通话标识、私有捕获包、Agent 本地准入资料、媒体租约或成员 MLS 私态。G0 封写起 H 保留独立私人流与本人有权只读的历史，暂停依赖该项目的私人协作。须验证 G1 激活、补齐连续项目提交并重核来源名单和加密下限后才可恢复。迟到的旧任期批次证明不能续期。项目自身通话随父流交接已接纳公开证据、名册、换钥修订与未结段原始计时依据。G1 按原时间和新任期重核，G0 封写后不得续租或签发超时结论。

handoff 的旧方 `ak.realm_authority_handoff_old_signature.v1` 与新方
`ak.realm_authority_handoff_new_acceptance_signature.v1` 共享同一个核心 unsigned projection：从完整 handoff 同时删除
`handoff_id`、`old_authority_signature` 和 `new_authority_acceptance_signature`，除此之外保留全部实际存在成员。按 [`encoding.md` §3.3](../conformance/encoding.md) 的四域统一规则，两者从完整类型化 `handoff_id` 唯一确定算法并重算同一核心摘要注入签名信封（线路信封省略重复 `signed_digest`）；旧方 key 必须属于 `from_generation/from_service_id` 在冻结 cut 上仍为 current 的治理
Station，新方 key 必须属于 `to_generation/to_service_id`，且只能在完整验证并导入 frozen handoff 后签 acceptance。
两者分别用自己的 context prefix 与完整五成员 signature envelope 按本章 §3 的相同 RFC 8785 JCS、SHA-256、Ed25519
构造签名；验证方独立重算投影、核心摘要、prefix 和签名输入，且不得互换 old/new context 或 key，旧方冻结与新方导入完成的先后不得改变。

Handoff 必须绑定：连续 generation、旧/新 service identity、change Event、Realm-stream final change Commit、全部 `final_stream_heads` 的 canonical digest、Snapshot ID/digest，以及旧方和新方签名。

Watch 交接 MUST 保留全部已写 selector 的 durable current，包括带 revision 的 `value:null`，并完整验证其 accepted 来源与同 cut reducer 物化；新治理站只有完成该证明后才可通过本人 exact read 肯定返回 `never_written`。成员 snapshot 缺项不证明从未写入；完整性与交付规则见 [Strand §8.3.1](../models/strand-and-message.md#831-跨站本人精确-watch-读取normative)。

content-history §10.1的scope恢复私有账本必须随合法Realm handoff完整导入：稳定I／nonce、两组计数与摘要承诺、原签清单证明、已接纳的两份完整有序数组及逐项永久封禁（未确认暂存页不交接）、pending及原终局、首次来源／历史methods、永久endpoint fence、各episode临时业务屏障与交付去重记录。新方须在激活前实际验证导入；历史proof保持原字节，新方只能以当前任期签独立fresh交付确认。公开handoff链不代替逐目标native import；缺项不得激活或伪报完成。本义务不改变§8.1／§8.2的交接资格，不迁Human／用户管理Agent PCR或Direct。

同理，G0 持久维护的 `(controller_actor_id, realm_id, request_event_id)` 统一 Agent 动作请求终态裁决账本（同时包含 `approved` 与 `closed_expired` 两类终态，对应 `agent_action_request_decision` current state）MUST 纳入 `RealmAuthorityHandoff` 的 `private_state`（计入 `private_state_digest`）完整移交 G1，并由 G1 在签署 acceptance 与激活前逐条验真导入，确保 G1 激活后既不会遗忘 `approved`／`closed_expired` 终态，也不会将已结请求误判为 `never_written`。`G0 -> G1` 交接在途期间，H 在收口本地待办或重发过期结算（`agent.action_request.command.settle.v1`）前 MUST 等待 G1 激活完毕，并对当前 G 先执行 `current_state.read.exact` 回读确认（见 [`../authz/constraint-schema.md` §9.2.6](../authz/constraint-schema.md#926-三种审批形状的边界normative)）。 封写、导入激活与 G 的批准及私账封口共用治理锁序。私账必须覆盖同一流头下的新增封口，原样移交首次时间与决定，封口不得补造 StreamCommit、revision 或在账本、交接材料及日志中补存未披露的 request_id。

同理，获准交接的普通 Collaboration（及符合 §8.1 资格的独立 Organization PCR）在 `G0` 冻结切面持有的**事件分支硬擦除传播追踪账本**（[跨站擦除 §2.6.2](../models/realm-and-space.md)）MUST 一并纳入同一 `private_state`（计入 `private_state_digest`）完整移交 `G1`：包含每笔已提交撤回／裁剪触发的原始 `t_start`（交接绝不重置七日传播计时窗）、冻结的 `AffectedPeers` 与逐站必留下界 `B_origin(R)`、`G0` 自身已封存的原签执行回执，以及封写切面前 `G0` 已验签接纳的全部对端 `ErasureReceipt` 原件（含已被解除保留后继取代的阻断原件 `H1`）。`G0` 一旦封写即停止接纳新的事件单跳反馈（未决期返 `503 revision_unavailable`，交接生效后返 `409 erasure_feedback_origin_superseded`），确保切面后在途或迟到反馈不落入 `G0` 死角而直接改投 `G1`。`G1` 在签署 acceptance 与激活前 MUST 逐张独立重验迁入回执的原签、触发引用、清单一致性与必留下界；若 `G1` 自身原本处于该触发的 `AffectedPeers` 中，激活事务将 `G1` 本地已封存的终态回执或零义务证明直接并入传播账本结清（零自发网络包），并对封写前已迁入、重启后又由副本站改投重送的同 `(issuer_id, receipt_id)` 原字节幂等返回 `200 duplicate`。

新 generation 在每条已有 stream 上的第一个 Commit 必须以前一 generation 导入的该 stream final head 为 predecessor。旧方在 handoff 生效后永久拒绝新写；新方在未完整导入前不得启动。

### 8.1 PCR 治理归属与交接资格（normative）

**Human PCR 固定于账号 Station。** 对已完整验证并接纳的 Human 注册创世，genesis `governance_station_id` MUST 等于创世 actor 的完整 `AccountId.station_id`，之后始终由该逻辑 Station 身份治理。Human 来源由已验证的 `purpose=principal_control`、`registration_anchor` 接纳、完整 ordered genesis unit 与 accepted receipt 共同证明；仅字段缺席、purpose、profile、DID 拼写、调用方角色标签或 current 投影均不能证明来源。该来源与完整 Account／inception PCR 永久绑定，后续委托、恢复、身份 resolution 更新或路由变化均不能将其改判为 Organization。

Human PCR MUST NOT 接纳 `ak.realm.governance_station.change`；旧方冻结／导出交接、新方导入／签 acceptance／激活以及 authority bundle/current assertion 消费均须执行同一资格门。即使 controller、旧／新 Station 都签名、私态完整或新旧 Service 恰好同属企业，也 MUST 在改变任何 Event、Commit、head、generation、私态或通知前以 `failed_precondition` 零效果拒绝。未知或未验证来源保持 unresolved，不得回落到普通 Realm 或可迁移主体。不能先冻结 Human 再以“迁入尚未完成”长期停用它。

固定的是 Station DID core 身份，不是机器、进程、数据库、endpoint 或某一 signing key。同一 Station 的合法部署迁移、endpoint／key 更新仍按原身份与服务证据验证，不创建 handoff、不推进治理任期；账号认证、设备 current、pairing、session、recovery、KeyPackage 与 Consent 仍在 owning Station TCB 的同一权威边界内，可拆进程／库，但不能拆成第二个业务 writer。只比较 Account 字段仍不足以验证 Commit、当前设备或请求权限。Station 永久停止后的 Human Account／PCR 不跨站延续，见 [`account-lifecycle.md` §2](../identity/account-lifecycle.md#2-分层)。

**用户管理的 Agent PCR 同样固定于原账号 Station。** Agent 的独立 DID／PCR 不授予独立治理迁移能力。accepted `purpose=agent_control` genesis、原 controller PCR 的 accepted provision、Agent／controller 的完整 AccountId 与 inception PCR MUST 绑定同一 Station；之后 PCR governor MUST 始终等于该 Station，`governance_generation` MUST 为0，治理 handoff 历史 MUST 为空。controller 委派、组织所有者、owner grant、旧／新 Station 双签、DID update、runtime 重配或恢复均不能解除此约束。change admission、freeze、handoff export／import、acceptance、activation、foreign current authority 和 separated-governor private proxy／publication MUST 在任何持久化效果前以 `failed_precondition` 零效果拒绝。不能先冻结 Agent 再等待远端导入。合法 generation-0 的最小 authority bundle／历史 producer evidence 按原已登记披露门验证；不套用 Human 独有的公开 bundle 全禁，也不授予 Agent Human Device／Consent／session 能力。Agent portable authority 的专用闭合 bundle 只携 realm_id 与原 Station 方法历史，创世原件只取 state.pcr_genesis_event 和 state.commits[0]，不再携 `authority_transitions` 成员；所有 Commit 均为同一 Station 的 generation0，原件和历史 key 按各自签名时刻验证。

**Organization 与普通 Collaboration 保留共享 planned handoff。** Organization 必须证明 accepted organization-governed `delegated_pcr_genesis` 与独立组织权威，不能以用户管理 Agent、组织管理员会话或 Human 创世改标签取得资格。独立 Organization PCR 按当前 controller、generation/head CAS、旧方在线、完整冻结导入和双签门执行；其完整 AccountId 的 `station_id` 仍是 hosting 身份，PCR 治理交接不迁移该 Account。Realm Bot／Ghost 没有独立 PCR，其 realm_control 流、current、原签证据、审批与领取 ledger 随所属 Realm 完整交接，按 [Realm 主体 §9](../extensions/realm-actors.md#9-治理交接与验收) 执行。交接不更换 inception Realm／PCR ID、AccountId、既有 Event／Commit 或 MLS group，不递增 authority-root 委派代次，也不改变原 Grant／Revoke 的效力。普通 Collaboration 的共享 handoff 保留。

**Direct Conversation 的治理 Station 自 accepted genesis 起终身固定，禁止跨 Station 治理交接**；该限制覆盖建联、materialization 与 bound 后的全部阶段，不是暂未实现的可选能力。current controller、双方 participant 或旧／新 Station 的合法签名均不能授权该变更。change admission、冻结、交接导出／导入、acceptance 与 activation 必须在任何持久化效果前以 failed_precondition 零效果拒绝；authority bundle／history verifier 必须拒绝非空 handoff chain、非零 generation 或不同于 genesis 的 governor。普通 generation-0 Direct authority bundle 与历史原件验证保留，不能照搬 Human PCR 的公开 bundle 禁止。保持同一 Station DID core 身份的 endpoint、key 或部署更新不属于治理交接，不推进任期；本规则不新增逐消息在线探测、A/B 恢复或替代坐标。机器合同为既有 PCR profile 的 `pcr_governance_policy`；allowlist 并集不是每种主体的接纳许可。

Human 的 PCR genesis／Commit／current assertion MUST NOT 经 `ak.open.realm_authority_bundle.read.resolve.v1` 公开披露；该入口按既有反枚举合同返回不可区分的 `not_found`。其原生私有验证仍核 accepted genesis、原签名与当前授权，不新增公共发现或 PCR 历史面。

以下 PCR handoff／hosting 代理规则只适用于上述已验证且满足交接门的独立 Organization PCR；Human 和用户管理的 Agent PCR 均不得用于此分支，亦不开放任意账号跨 Station 替换。公开 authority bundle 另按各主体既有披露门执行。

Organization 的公开 authority chain MUST 先按 identity-did §8 独立验证原 genesis 的
`organization_genesis_signer_fact`，并核原 `genesis_commit.producer_signer_fact_digest`；在首次 G
尚未受信任前，不能仅用其自签 Commit 证明组织选择。bundle 在 `genesis_commit` 后只增加单个
optional、非 null 的 `producer_signer_fact`；Organization 必携其原 Genesis 分支，所有非 Organization
bundle MUST 省略整个成员。其唯一目标由现 `genesis_event`／`genesis_commit` 给出，不增加数组、
排序、Entry target 或其它 Commit 坐标。该公共新增成员不改变其它主体既有披露门。

已独立建立 oldG 后，后续 change 仍验证原 Event 内容 ID、oldG 原 Commit、连续 generation／
final head 与新旧双方 handoff 签名；不公开或重审 change 私审批／Org method history。
oldG 对其 native first admission 的完整权限判断负责；公开链验证不冒充独立 change producer Ed
或完整私有导入验证。获准交接双方仍 MUST 独立核完整原 producer／accepted evidence，并保留
私审批、current basis、nonce 与原 outcome。原 private `historical_signer_facts` Entry 全集不因此缩减。

公开 `RealmAuthorityBundle` 对 PCR 只提供最小权威证书链：genesis Event／Commit、仅 Organization 原 Genesis 的专用 `producer_signer_fact`、治理变更 Event／Commit、双签 handoff 与 nonce-bound current assertion。对应 kind 的该项外露必须在 PCR exposure registry 显式登记。它不授予 PCR membership、普通历史 scan、完整 Snapshot 或任何 Consent／设备／恢复内容读取权；私有 frozen stream head 清单与迁入材料仍只交给已验证的交接参与方。未经独立信任的候选地址只是 locator hint。

旧方冻结点必须同时阻止新的控制 Event 与相关 native 私有接受事务；只冻结 Commit 而让 quota、去重或 delivery CAS 继续前进，不构成完整 handoff。完整迁入必须保留所有当前与历史来源、精确重试结果、撤权 tombstone、高水位、未完成私有事务及其业务 fence，不能从成员可读 floor、缺项 Snapshot 或当前设备 key 重建。新方必须对本地导入状态与旧方冻结材料作完整性比较，并在同一激活事务中建立唯一接受位置；任一缺项或未知域都保持不可用，不能签 acceptance。

获准交接的 Organization PCR 与其他合法 Realm 共用唯一 `private_state` manifest 及 `private_state_digest`。Human／用户管理的 Agent PCR 不允许交接。组织持有人与 inception PCR 的一致性必须在私有导入核验，不能通过省略清单隐藏缺失的控制权依据。

私有导出与传输仍是既有操作式迁入，不新增公开下载面或普通 peer scan 权。双方必须验证其格式、完整持有者范围及所有 native 域，比较实际耐久导入／重新导出的 canonical 状态与原 state_digest，并同时验证全部 canonical Event／Commit／current／历史签署事实。单独持有相同 manifest、字节文件、Snapshot 或声称导入完成的 flag 均不足以激活。格式或域不受支持时必须在旧方冻结前报告不可迁移；新方发现任何缺项、未知格式、冲突或摘要不等则零激活。导出不得含旧 Station 的全站 signing key；quota 等 holder-private keyed state 必须独立耐久、完整迁移，不能因治理 key 轮换／handoff 换盐而重置同源额度或去重。

Consent current、撤销导致的 holder-private quarantine 更新，以及依赖 Consent 的最终 private delivery CAS 必须归属于同一个 PCR authority 原子接受边界。hosting Station 代理时不得分拆此事务，不得用预检或短期允许回执在自己的独立数据库完成最终写入。其展示／同步副本不得成为第二个授权账本；受权读取、通知、代理命令与最终交付仍须使用正式登记的 exact carrier，并绑定完整 holder Account、当前治理任期及实际请求。未完成这些载体的实现必须在交接前拒绝启动该能力，不能以交接后的永久功能缺失冒称完成。

旧方永久丢失且没有完成 handoff 时，不允许自动选主、管理员自封或从备份恢复同一 Realm 的写权。可验证缓存保持只读；需要继续协作时创建显式 successor Realm，新的 Realm 不继承旧 position 或 MLS group：

- **自包含离线可验证导出归档（`ak.schema.portable_export_archive.v1`，normative）**：客户端与 Station 本地导出的跨实现便携归档 MUST 符合闭合 Schema [`portable-export-archive.schema.json`](../../artifacts/schemas/portable-export-archive.schema.json)，包含 `exported_by_account_id`、`exported_at`、按作用域组织的 `scopes[]`（每项含 `authority_bundle`、可选最新已验证 `latest_snapshot`、连续原签 `committed_events[]` 及其配套 `historical_signer_facts[]`），以及内容寻址 `blobs[]`（`{blob_ref, size_bytes, archive_path}`）。若导出端额外附带本机已解密的便于离线审阅材料，MUST 仅放入与 `committed_events[]` 严格物理隔离的 `local_decrypted_views[]`，且每条记录固定携带 `"authoritative": false`（不得伪造或混入原签 `Event` / `StreamCommit`）。任何离线校验器或归档阅读器 MUST 独立校验 `RealmAuthorityBundle` 治理链、逐条 `StreamCommit` 连续性与签名、原签 `EventId` 与 `producer_proof`（结合 `historical_signer_facts`）以及全部 `blobs[]` 内容摘要；`local_decrypted_views[]` 永远只作导出账号本地非权威参考视图，不得作为他方导入或协议状态真相依据。
- **显式新建普通协作后继群的非权威历史来源锚点（`historical_predecessor_ref`，normative）**：当原普通协作群因治理站永久损毁或迁移归档而由用户显式另建全新普通协作群（**仅限** `RealmGenesis.purpose == "collaboration"`；`principal_control`、`agent_control`、`direct_conversation` 与 `sidecar` 携带该字段 MUST 以 `422 schema_violation` 零写入拒绝）时，`ak.realm.create` 的 `RealmGenesis` MAY 携带闭合可选字段 `historical_predecessor_ref = {predecessor_realm_id, frozen_at_commit_id, predecessor_snapshot_id?}`（要求 `predecessor_realm_id != realm_id`，并只读投影至物化 `Realm.historical_predecessor_ref`，不携带任何平行摘要镜像）。该字段**严格仅为创建者单方声明的非权威来源元数据**：新群独立派生全新 `realm_id`、从 `stream_position = 0` 与 `governance_generation = 0` 起步并独立建立全新 MLS 群组，**零继承**前驱群的治理权威、成员资格、Capability Grant、流位置、会话状态或任何密钥材料；前驱群成员须经标准显式邀请与准入重新加入。客户端若本地未持有经密码学完整验证、覆盖 `(predecessor_realm_id, frozen_at_commit_id)` 的历史缓存或 `portable_export_archive`，UI MUST 明确展示“未验证前驱来源声明”警示，严禁仅凭该创世字段将新群渲染为原群的受信任延续；若用户显式确认从已验证归档挑选历史 `Space` / `Strand` 重建工作结构，客户端只能在用户确认后以新签名创建事件逐条提交，并在本地维护 `predecessor_object_ref -> new_object_id` 对照表，不得在服务端合成跨群身份映射或隐式搬运历史写权。

### 8.2 迁移与交接边界总表（normative）

本节是全协议的迁移分类边界。下表的“可交接”只指改变 **governance Station DID core 身份**；部署搬迁、DID 方法原生迁址、runtime 换端与本地状态恢复分别按各自合同执行，MUST NOT 因共用“迁移／handoff／恢复”字样而相互授予权限。未知类别 MUST fail closed，不能从独立 DID、独立 PCR、备份可读或合法签名推导可迁移性。

| 对象／动作 | 跨 Station 治理／身份迁移 | 必须保持的边界 |
| --- | --- | --- |
| 同一 Station 的机器、机房、数据库、endpoint、方法原生 key 更新 | 可按原服务身份运维搬迁；不属于治理交接 | Station DID core 不变，所有原权威与唯一 writer 连续；不推进 governance generation，不生成 Realm handoff |
| 完整 AccountId 与账号认证、设备／session／recovery | 不可迁到另一 Station 并继承原账号 | 相同 principal 在另一 Station 是新 Account；不继承原 PCR、membership、grant、owner、recovery 或历史作者身份 |
| 账号／Agent 参与其它 Station 治理的 Realm，或联邦转发／复制 | 只按既有已登记的准入、授权和联邦合同执行；不属于账号／PCR 迁移 | 原 Account Station、controller 与 PCR 不变；目标治理方只接纳获权 scope 的 Event，不接管来源账号。原职责内确需的current／selection来源缺失时拒绝对应业务，不因本表新增远端自治能力或G读取H私PCR的义务；portable producer evidence只证明原来源签名与授权，不变为任意recipient census |
| Human PCR | 不可独立交接 | accepted 注册来源、Account Station、genesis governor 与 current governor 一致；generation0；公开 bundle 仍按 Human 专有禁止规则 |
| 用户管理的 Agent PCR | 不可独立交接 | 原 accepted provision、Agent／controller 完整 Account pair 与 PCR 同站；generation0；换 runtime／controller 委派不改变治理站 |
| 独立组织权威创建的 Organization PCR | 仅在 §8.1 验证独立 accepted 组织来源后可计划交接 | PCR governor 可改变，hosting AccountId 不变；组织管理登录／普通 SSO／用户 Agent 不产生资格；全部 native 私态与原件必须完整导入 |
| 普通 Collaboration Realm | 可按 §8 计划交接 | 旧方在线、current controller、generation／head CAS、全状态冻结导入、双签；原 Realm ID、stream、成员授权和 MLS group 不变 |
| Direct Conversation Realm（全部创建／materialization／bound 阶段） | 不可交接 | accepted genesis governor 固定、generation0；participant／root／双站签名不能解锁 |
| 项目 Space／Strand 内容 | 随所属项目合法交接 | 携带项目原件、head、floor 和必要公开 MLS 来源。 |
| 个人 Sidecar | 固定在主人的账号 Station H | 项目交接清单及接受回执不得包含其标识、私聊、MLS、备份或关联。 |
| Realm Bot／Ghost 及 realm_control | 无独立 Account／PCR 可迁；随所属 Realm 的合法交接延续治理 | Bot 与网关保留完整 Realm ActorId、原 Applet／DID／Device 归属，Ghost 保留完整 realm_ghost_id、唯一映射与状态；控制流、原签事实、current、审批／恢复 ledger 完整迁入；Applet 私钥与成员 MLS 私态不随治理交接搬运 |
| Agent runtime 换进程／设备／主机及密钥替换 | 可按 current controller 与运行密钥授权合同重新接入；不迁 Agent PCR | 不改变 Agent Account、controller Station 或 PCR governor；旧授权不能复活；新端仍需当前授权及原能力边界 |
| 客户端本地密钥／MLS 状态备份与恢复 | 仅按对应密钥／备份合同转移本端已合法持有的状态 | 不转移服务端写权；仅按content-history.md恢复获权专用内容根，不克隆原始MLS私态，不授予membership／Device／Agent权限；Realm handoff 永不携成员 private MLS state |
| DID 方法原生 key 轮换／恢复／portable relocation | 仅按该方法与角色已登记合同执行；不等价于账号或治理迁移 | 不改 AccountId.station_id，不重判 Human／Agent 来源，不继承旧账号权限；服务 endpoint hint 不是 current governor 授权 |
| Handle／authority domain 变更或重新绑定 | 可按 [Handle 合同](../identity/identity-handles.md) 更新可读标签和 claim | 不改完整 AccountId、历史作者或 membership；新持有者不继承旧持有者授权 |
| Realm owner／admin／组织关系或 Applet manager 转交、authority reset | 仅按各自原签／current／CAS 合同改变控制或授权 | 不等于 Station 交接；新 owner 不成为用户 Agent 的 controller；不自动加入 Sidecar、不取得旧 MLS secrets；reset 与 owner transfer 的授权失效范围分别求值 |
| 已接受消息／对象 scope、历史、membership／grant 向另一 Realm 或 Account 搬运 | 不可改写原件归属或自动继承权限 | 离线归档统一使用 `ak.schema.portable_export_archive.v1`（`local_decrypted_views[].authoritative=false` 与原签链严格隔离）；导出／导入、mirror、Realm link 或显式新建 `purpose="collaboration"` 后继群的 `historical_predecessor_ref` 均不改变原作者、scope 或历史访问边界，也不继承治理权、成员、Capability、流位置或 MLS 群组；新业务对象／加入／授权仍须各自合法接纳 |
| Push Gateway registration handoff、controller-device HPKE content handoff | 仅按各自登记合同交付精确路由或候选内容 | 不搬迁账号或 PCR，不转交用户 session／授权账本，不扩大接收者资格；保留原来源、终局撤销与幂等约束 |
| 媒体 P2P→SFU、ICE restart／TURN allocation 或传输连接变化 | 仅按媒体／传输合同切换路径 | 不改治理站、成员或内容权限；不产生未登记的 in-session focus migration、自动治理选主或失效凭据续权 |
| 外部 Agent protocol 的任务／会话 handoff、登录 authentication handoff、recovery secret handoff | 各自登记的任务转交／凭据消费／密钥换代；不属于 PCR 治理交接 | 不产生账号搬迁、PCR handoff、自动选主或新业务 capability；不得复用其 proof 为治理转移授权 |

只有上表明确允许的治理对象可进入 §8 的 planned handoff。可交接的对象也没有旧站永久失联后的自动选主／接管；未完成合法交接时只能按既有规则保持只读或创建显式 successor，MUST NOT 继承旧写权／position／MLS group。既有共享算法、carrier 或事件 allowlist 的可复用性不是新增迁移需求的依据。任何后续新增迁移能力 MUST 先在本表与其主体的机器 policy 明确对象、旧新权威、身份不变量、状态范围和零效果拒绝边界，再定义实现；MUST NOT 先扩建远程代理／证明链来反向制造需求。

## 9. MLS 边界

治理 Station 只跟踪 MLS 公开状态，不持有成员 secret。共享 Event 只保留 `ak.mls.genesis` 与 `ak.mls.commit`。Proposal 内联于 Commit；Welcome 是 recipient delivery；KeyPackage/claim 是专用 ledger；失败是本地诊断。

每个 MLS effective scope 属于其对应 Realm 或 Sidecar stream。`key_access_revision` 只由该 scope stream 上使成员失去当前密钥资格且须排除旧密钥的 membership Event 在同一事务加一；endpoint authorization 与 policy 变化不推进它，已撤销 endpoint 的发送由 send gate 同 cut 拒绝。encrypted application Event 的 epoch、group state ref 和 key-access revision 必须都等于 current，否则拒绝。

Add 使用 `MlsCommitSubmission` 原子提交 Commit Event 和全部 producer-signed Welcome deliveries。治理 Station 在同一事务中提交 Commit、更新 public state、写本站 recipient queues 和 outbox；跨站 recipient 的 Welcome 写入指向其 routing service 的 outbox intent，随 Commit 的 committed-replication item 由成员站在同一 replica 事务按本地 claim ledger 复核入队；任一本站可判定的 Welcome 无效则零写入。Handoff 迁移 public tree、epoch、revision、claim 状态和 Welcome queues，但不迁移任何成员 private MLS state。
Realm actor 的 claim 原签发方与交接后的 Add 接受方可以不同，必须按
[Realm actors §11](../extensions/realm-actors.md#11-mls-领取与跨治理交接续跑)
分别验证原签名、两份历史方法、领取来源和同 Realm 连续交接；原件、claim／consume ledger、Welcome 绑定及结果
全部实际导入后才可激活。management 私有导出及其现有双签加盐摘要覆盖这些域，不公开私态。

## Account Device signer fact commitment and transfer (Normative)

原StreamCommit在committed_at后signature前 MAY 有 producer_signer_fact_digest；普通 Human Account Device、Realm Device 与 Applet Service 业务接纳 MUST 携带；Realm 控制事件按原作者使用 Service 或治理者 Account Device 的私有 fact，PCR 不存在 MLS 恢复握手；业务 scope 的恢复提交按 [content-history §9.1](../crypto-media/content-history.md) 核原生 Device fact，其它既有 producer/PCR native 分支保持原规则。字段可省仅对应没有此类 signer fact 的协议分支。摘要为 SHA256(RFC8785_JCS(historical_producer_signer_fact))；该联合严格采用 `authority-commit-operations.schema.json` 登记的 Account Device、Service、Realm Device、Agent runtime、organization_genesis 与 call_service_historical_signer_fact 等闭合分支；Organization 原生 Genesis MUST 使用其专用分支，不借其它角色的普通 fact；原 Human Account Device 的字段、编码和摘要不变。Realm Device 使用独立 realm_device fact，不得借用 Account Device 形状；控制流原签 fact 的私有披露边界仍按 [Realm 主体 §8](../extensions/realm-actors.md#8-exact-控制材料与历史验签) 执行，摘要本身不授予控制原件读取权。fact不含业务targetCommitId/position；Event内容ID先固定，fact准备后入Commit，最终所有字段设完才按现 content-ID规则排commit_id/signature重算ID，再按[规范编码 §3.1](../conformance/encoding.md)重算同时排除 commit_id 和 signature 的核心摘要（保留已存在的 producer_signer_fact_digest），对绑定此摘要的五成员签名信封作域分离原签。MUST NOT 改字段后保留旧ID/签名，也不得把fact targetCommitId塞回摘要造成环。原proof context与版本不变。

原immutable fact MUST 与原accepted Commit同寿命持久保留；v1不删除accepted Commit。retention/redaction/withheld只改变合法披露，不补造或替换原事实，也不允许带隐藏row metadata。

每个启用 MLS 接纳时间下界的 Realm，计划 handoff 双签必须包含冻结的 `mls_admission_floor_at`。新站须完整承接获胜 claim 索引、原件、私有准入及复制义务并原子安装不低于该值的时间下界，才能签发新 Add 或否定终局。缺证保持该范围停写。

交接必须按同一冻结切面迁移全部带摘要的 Commit、原始 signer fact 与合法私有审计依据。逐条以已冻结的 Commit 和原件确定应有集合。缺失、多余、重复、坐标或摘要不符均拒绝。全量历史属于私有包，公开交接只携加盐承诺。

本段 Commit／fact 全集不以正文是否仍在或普通成员披露分支决定；原 target、fact digest、治理任期／原历史 method 与签名、
完整逐流链及原来源的适用核验始终必需。仍保有 Full Event 时，双方 MUST 保持其完整原 envelope／producer proof、
exact Event／Commit 绑定及原 native 接受来源／适用业务检查，不以 current key 或旧方声明代替。
仅对 §10 与历史 §3.2 允许已合法删除、且不是必保来源依赖的普通旧正文，MUST 核原 Commit／fact 承诺、
适用历史签署来源与受原双签保护的完整保留库存；不存在 Event preimage 时不能重验或声称已重验该 producer proof，
也不能从 Snapshot 补造正文／原签。此条件不裁剪 C／F、不免除必保 Genesis／治理 change、完整 unit 或其它 native 原来源，
不授予新的首次 admission、历史披露或 source 缺失豁免；相关主体资格与 §8.1 的原 producer／accepted evidence 门保持。

交接的双签投影只排除两个签名字段，保留交接 ID 与必填的私态摘要。非空私态仅出现在私有交接请求中，作为 handoff 的同级字段；公开交接及公开 authority bundle 不含私态。接纳方重算私态摘要并验证双签。

本条款复用检验向量 `ak.vector.signer_key.historical_commit_coordinate.v1`；签名字节夹具仅证明密码学转录，不替代原接纳事务与实际交接验证。

普通成员获准读取 exact Applet Service Event 后，self signer query 的 `historical_event` / `service` selector MUST 只披露该原件在接纳时冻结的 ServiceHistoricalSigningKey 和原 Commit committed_at。该 key 按 public_key_base64url、applet_id、registration_epoch、registration_ref、authorization_ref、effective_scope 顺序闭合；后两引用分别为原 accepted registration 与原 installation capability grant 创建事件的完整 committed coordinate，effective_scope 为该 Event 的已核安装 scope。历史 target 必须由该可读原 Event/Commit 构造；查询不可借这些引用读取隐藏原件。current Service selector 禁止。缺材料、错 target、错 scope、非 Service actor、未获准读取均只返回 unavailable，不得用 current DID key 或 runtime completion 补出历史答案。

治理 Station MUST 在接受事务同一 authority/registration/installation/grant 锁定截点重核原 Service DID epoch、原 producer Ed25519 proof、method、grant 约束及 scope，并逐字比较签 Commit 前准备的最小 fact。Service fact 依次含 event_id、actor（actual_signer 的完整 Service actor）、verification_method、key、accepted_at；accepted_at 是原目标 Commit 的 committed_at，fact 内不得含目标 Commit 坐标，以免摘要循环。原 Commit 摘要、fact 与 canonical Event 同事务冻结。peer replication、peer scan 与 planned handoff 的原 producer_signer_fact/inventory 使用该已登记闭合联合，逐项核原治理签名、原 fact digest 与原 producer proof，复制原字节，不重新按当前 key/安装状态授权。普通 Applet 创建、问责记录仍保原读取权限；最小公钥投影不包含 private runtime fixed set、私钥、控制 Realm 历史或私有 Profile 内容。

**通话服务原签事实（normative）**：接纳的原生治理站失权逐腿离会、通话超时、捕获强制 stopped 与失权或超时 failed（均省略 media_assignment_ref）以及受指派的非 Applet 媒体服务受权录制／转写 ready、failed 原件 MUST 携 call_service_historical_signer_fact 摘要。该闭合 fact 固定 kind=call_service，冻结原 event_id、实际 Service Actor、verification_method、key、accepted_at；accepted_at 等于获胜 StreamCommit.committed_at。key 只包含原验证的 32 字节 Ed25519 公钥、接纳治理任期，以及适用时的 exact ak.realm.settings.update 分配 media_assignment_ref；仅当前治理 Station 在其原生失权清退、捕获强停、失败或超时权限内签署时省略后者。治理 Station 在首次接纳时独立核验原 DID 方法、公钥与 Event proof，并在接纳事务重验受权主体、作用域、原权限来源和适用前态，不得把转运站 HTTP 身份用作原签者，亦不得用当前公钥补造历史事实。原 Event、fact 和承诺 SHA256(RFC8785_JCS(fact)) 的获胜 Commit 原子冻结；事实不含目标 Commit 坐标。peer committed_replication、peer_stream_scan 和合法 handoff 保留同一事实并验原签、摘要与原提交坐标，不扩张披露或交接资格。Applet 安装授权原件仍使用独立既有 Service fact。

## 10. Applet 管理私态的既有交接

治理恢复仅接受同切面完整私有运维状态及权威历史。计划交接须先核验双签承诺覆盖的 `private_state_digest` 及导入后重导出的 `private_state.state_digest`，沿用五字段清单。每次签署接纳回执、激活治理写权、冷启动恢复、管理 Policy 新建或 CAS 更新及依赖策略的受管业务准入前，独立核验以下条件。

1. Realm 治理流及关联治理流从位置 0 到冻结 `final_head` 或当前 head 的 StreamCommit 链连续。每条已接纳 `ak.policy.set` 的完整原签 Event 均须保留并通过验签，禁止按保留期裁剪。
2. 对所有管理 Policy 逐 ID 按 `expected_commit_id` 重建唯一链。终态与未过滤 `current_policy` 行在 `(policy_id, policy_kind, current_commit_id, current_stream_position, value)` 上逐项双射相等，每族至多 6 个。缺行、多行、断链、分叉、签名或摘要不符均拒绝，摘要匹配不能替代重放。
3. 仅有成员快照、私有材料不全或重放失败时，不得激活治理或执行上述写入。保持交接未激活或返回 `revision_unavailable`，整笔零写入，不向无权调用人披露隐藏 ID 或数量。

每次合法交接 MUST 携 `private_state_digest = SHA256(JCS(private_state))`。私有请求 MUST 携
`private_state`（realm_id、governance_generation、final_stream_heads_digest、nonce、state_digest），前三项须等于旧任期冻结切面。
状态为空仍携同类加盐承诺，不能按Applet安装／review存在与否决定外露。两份现handoff签名覆盖新承诺，nonce至少128bit CSPRNG。
state_digest 绑定完整冻结配置、原始事件与 Commit 链、历史签名事实、来源、已消费批准、终态、配额、nonce 与精确恢复结果
的canonical私有导出；双方以实际完整导入／重新导出比较，缺项／未知保持不可激活，不只比较manifest。

**普通 Collaboration 的有限保留库存（normative）**：同一完整 opaque operational export 及其 `state_digest`
还 MUST 绑定本 Realm 在冻结 cut 实际应保有的有限治理库存：全部 stream 从 position0 到各自 final head 的原
StreamCommit 链、仍应保有的完整原 Event envelope（含原 `producer_proof`）、Commit-bound 历史 signer fact／必要原来源，
以及完整治理范围同 cut current、history floor、tombstone／高水位与其不可从 current 推导的原生接受／业务 fence。
来源集合必须受原 Realm、stream、accepted source 与实际 owning 域限定，不能按整个 Actor 或所有含 realm_id 的本地表导出。
同一完整原件只收一次并以不可变身份关联；只有既有承诺实际覆盖被省略的全部原字段时才可复用其绑定，仍须实际耐久导入并重新导出比较。
Event ID 的原像不含 `producer_proof`，因此 ID 列表不等价于完整原 envelope，不得省掉原 proof、改用 current key 或补造历史签名。

本库存 MUST 同时覆盖旧方实际承担、交接后仍须履行的内容／Blob／密文保管和适用 retention／legal hold 的最小原依据、
原字节与来源／引用／分类绑定；本来由已登记合同下独立合法 custodian 持续履行的保管，保留其真实原绑定与可用性，
不复制不属本治理库存的私态或凭一个 URL／元数据假称已保管。freeze 的一致 cut MUST 稳定本库存的实际 writer，
包括 native 接受、固定结果／未决意图，以及会改变保留集合或保管义务的 GC、retention、hold 和适用 source fence；
仅冻结 Commit 但允许这些状态继续变化不构成完整导出。此条不新增通用 hold／删除权、外部保管权限或全 Station 导出。

按[历史 §3.2](../governance/history-visibility.md#32-retention-不裁剪-commit-链normative)，retention 不裁剪原 accepted Commit 链；
已依法删除且不再是必保来源依赖的普通旧 Event 正文无须重建。成员 readable floor、缺项 Snapshot 或 `withheld` 读取标记
均不证明原件已合法删除，也不允许省略仍须保管的原件／义务；沿实际 retention owner 在同 cut 固定真实集合，
不新增永久删除证明 ledger。完整授权覆盖的同 cut Snapshot MAY 作为 typed current 的安装基线，
从各 stream 的已验 head 后连续运行 reducer；可由它确定性重建的纯索引无需另存副本，不能因此要求对合法缺失正文全量重放。
该等价不替代完整 Commit 链、原 signer fact、完整 unit 原 outcome／fence、nonce／quota、root custody 或其它独立 native 私态。
专用 scope recovery 的原生预留／episode／inventory／cleanup 及交付账本仍按 §8 和 content-history §10.1 实际完整迁入；
普通 MLS retry 投影不能代替它。真实非空的必需域缺失、未知或格式不受支持，仍须在旧方冻结前报告不可迁移，不能冒空集合。

上述完整库存继续使用现 `state_digest = SHA256(RFC8785_JCS(canonical export))`，现五字段 manifest 的完整 JCS 摘要
继续作为 `private_state_digest`，由 §8 两份原 handoff 签名覆盖；不新增每正文摘要、manifest 成员、HTTP、版本或平行账本。
此承诺固定旧治理方对真实 frozen 库存的责任，并防止传输删漏或导入遗漏被冒充为合法缺席；不提供对恶意旧治理方的独立 omission proof。
新方必须独立验原件、实际完整导入／重新导出比对，并核完整头／fact／current 覆盖后才签 acceptance，按原 generation／head CAS 激活唯一 writer。
普通 Realm 交接不转移 H 的 Account、Human／用户管理 Agent PCR、Device current、session／pairing、hosting transport journal，
也不导入旧／新 Station 身份私钥或成员 private MLS state；原 Realm 历史 producer 证据不变成本地账号／设备资格。
本条不改变 §8.1／§8.2 的主体资格，Organization PCR 仍须独立满足原组织来源及 PCR 私态合同。

同一 `private_state` opaque operational export MUST 包含本 Realm 每条已 accepted `ak.realm.owner.transfer` 的实际 successor W1 完整 evidence 及其 exact Event／StreamCommit 关联；从 W1 完整原像重算并核对本次 wrapper ref，B proof／intent 则从 exact 原 Event 重建核验，不要求再存冗余镜像。该有限稳定投影属于同一个 state_digest 全集，不能误放入只覆盖实际作者 A 的 historical_signer_facts，也不能仅按 realm_control 的收集范围漏掉它；不要求导出／比较数据库全行、本地 PK 或本地接收元数据。完整导出／导入／重新导出比较必须拒绝缺项、多项、冲突或来源不明。目标先经 Full 原件装入 Event 时，仅能在 exact Event／Commit 相同时填原 null evidence，或对完全相等 W1 作 no-op；非空不同必须失败关闭，不能因原件已存在而忽略证据，也不得覆盖为后来的 W2。缺集不得签 handoff acceptance／激活；备份恢复遵守同一原件绑定。此载体不公开 PCR 正文、B 证据或新 snapshot 字段，不提供新的成员历史 key 查询，也不新增 authority ledger。
同一完整私有导出还 MUST 有限覆盖本 Realm 中实际首次接纳／终局拒绝的完整普通 MLS submission 的最小原重试记录：
完整实际 producer namespace、operation、原 retry key、完整原件 canonical hash、原 status／outcome 及原时间。
来源 MUST 绑定 exact 原 Event；拒绝没有 StreamCommit 时仍保留其原 Event／终态依赖，不能因只 join accepted Commit 而漏集。
接收方 MUST 按本 Realm 的不可变 source identity 验证和重映射本地坐标，实际完整导入／重新导出比较；
缺项、跨 Realm、冲突或无法证明终局的 queued 输入保持不可激活。不得按整个 actor 导出其它 Realm／普通私有缓存，
也不得为旧 Event-only 原件伪造从未存在的 retry key。本段普通 MLS retry 投影不复制专用 content recovery 的独立原生 episode／inventory ledger；后者仍按 §8 与 content-history §10.1 的独立 owning 域履行完整交接。

最小 canonical 重试结果的保留 MUST 随其实际 source：共享 canonical Event 仍按原 Realm retention 保留时，
不得因通用短期缓存 GC 或仅因作者账号终态而删除配套的最小去重／原结果事实；这不授权保留额外私密请求材料。
真正属于账号的未共享私有 source、origin journal 与普通镜像缓存，仍按既有 Account 终态／retention 的明确所有权删除；
source 被合法删除时其依赖结果可一并删除。本条不创造删除权限、永久保留义务或账号跨站迁移例外。

origin hosting Station 的 forward journal 只保存其实际冻结的完整原 submission 与收到并验证的治理终局 outcome，
不成为第二个 governance ledger，也不把接纳凭证当成 replica／current／read-ready。
精确原件及当前 producer／recovery 身份门通过后，journal 中的实际 terminal outcome 可原样恢复；
不得合成 duplicate、用本地 Err／暂态 forwarding status 伪造 G 终局，或因今日 epoch、业务权限与旧 Blob 缺失重算已完成结果。
若治理响应丢失且 journal 尚无 terminal outcome，普通完整 MLS（无 `recovery_source`、actual producer 为完整 Account）
MUST 在当前 transport 认证／授权下，以实际冻结的完整 peer 原件去除两种动态 producer evidence，执行同一 carrier 的纯原结果查询。
G MUST 先核闭合静态 shape／inner unit／真实 public material 与 authenticated source 精确等于原 Account Station，再查完整原 key／hash／outcome。
命中只返回原终局；不存在完整终局时 MUST 返回既有 `not_found` 且零新写，绝不能落入首次接纳。
除下述普通 MLS 缺票补交外，已终局 Event 换 key 或完整原件冲突仍为 `duplicate_conflict`，不能以 Event-only 结果替代完整 unit。
普通 MLS 的缺票是一次提交尝试的可恢复拒绝。G 在同一 Event 的接纳互斥边界内先查完整原结果，
仅当无获胜 Commit，且其余接纳门均满足、[首个失败审批层](../authz/constraint-schema.md)已证实门槛可达而有效票不足时，返回既有 `claim_required` Problem，
`reason_code=approval_required`。持久记录该尝试的原 key、完整 hash、原拒绝结果和补交比较摘要；
业务写入、nonce 消费及成功审计均为零。比较摘要覆盖原提交去除 `approval_signatures` 后的全部成员（客户端保留原内联静态 `mls_group_state_material`；peer 绑定顶层原静态 `mls_group_state_material` 与已认证真实来源，排除可刷新的动态证据）。
门槛不可达（409 `approval_quorum_unsatisfiable`）和策略或资格暂不可核验（503 `revision_unavailable`）不得留下补票比较记录，也不写业务状态、不消费审批 nonce、不生成成功审计。
该最小记录按本节随原 source 完整交接。仅原 key 和完整 hash 命中可恢复该次拒绝，包括后续补交成功之后。

客户端和转发站必须保留原 pending candidate。只有从已认证 G 对精确冻结尝试收到或查回上述缺票结果，
才可用新 key 及补齐的票再次提交同一原签 Event、原 Welcomes 与原静态材料，重新冻结提交并生成相应转发证据。
转发站只有验证并持久保存该原始缺票答复后，才能向 self 调用方传回该可补交结果；本地错误不得合成为该答复。
G 串行核对原尝试、来源、补交比较摘要和当前全部接纳条件。并发补交至多一次成功。
同 key 改票（包括换序）或改材料、换 key 改原件或改原静态 `mls_group_state_material`／来源、获胜后尝试建立新 key 均为 `duplicate_conflict`；首次提交（未命中既有幂等键或终局 Event）若材料与签名引用摘要不符仍按 §5.1.2 返回 `digest_mismatch`。
未确认结果、连接中断和普通 `not_found` 均不得开启补票，须按本节先恢复或重送冻结原尝试。
成功 key 精确重放恢复原结果，包括审批人后来失权或票已过期时；不复验当前 quorum，不再次消费 nonce 或投递 Welcome。
普通请求错误或别的终局拒绝不具有这个补票权限。

两种动态 evidence 的缺失只允许上述结果查询；正常首次接纳仍必须逐项通过原 presence、freshness、当前 producer 与 business／UOW 门。
H 只有收到该明确 `not_found` 后，才可重跑原 Self producer／session-key 与 live current 门，并只刷新既有动态 evidence，
复用原真实 material、原 Commit／Welcomes／retry key 及其不变 canonical business body 后提交。
不同合法 holder 可读取同 Account 原已完成结果，不因此获得首次提交另一已撤销 Device 原件的许可；允许携同 Account 仍有效 Device 的真实原签提交，不新增 session Device 与 Event Device 相等的限制。
H 已知撤销后，旧证据即使未过期也不能当作 current 门；网络、认证、shape、hash 冲突或数据库错误不得触发通用 second-send。
不得用 Event／Commit scan 单独推导完整 MLS 接纳；专用 content recovery source 不适用此普通查询用途。
所有 MLS 首发前必须耐久冻结实际 peer material；未终局继续原 current admission 门，不造占位 material 或延期证明。
实际 terminal outcome 已冻结后，不再需要继续发送的大 transport material 可按原保留规则清理；保留原请求身份与原结果即可。
第一次成功路径仍履行原 replica materialization 合同；恢复 authority outcome 不宣称本地可读，未完成的 replica 安装须独立继续或报告不可用。

公开authority bundle只携加盐承诺，无manifest、私态或下载面。该增补不是PCR资格例外，不允许Human／用户管理Agent PCR handoff。
旧任期活动批准superseded、terminal／consumed结果唯一恢复，详见[Applet来源§5](../extensions/applet-management-source.md#5-交接与完整性)。


Agent恢复公开握手的原生最小signer fact及独立owning-Station recovery_source按content-history §9.1保留，并绑定实际字段producer_signer_fact_digest；不得使用未登记的producer_fact_digest别名或披露controller私有scope。

### 计划交接的捕获排空与故障边界

准备冻结时在与捕获 Start 相同的本地串行化边界先停开新段，释放本地锁后排空活跃和封存中的段。不得跨站持锁等待。排空失败则放弃本次计划交接，不得跳过封写或替任激活。首次封存必须严格早于原 Stop 的 StreamCommit.committed_at 加 120000 ms，119999 ms 仍可核验，120000 ms 必须拒绝。换任、重试和换钥均不顺延。孤儿制品仅可在检查引用、保留期和 legal hold 后回收。

原治理站先原子封写定格，再按原双签流程移交激活。原站在封写后物理损毁或拒交私态时，公开摘要不能恢复缺失的私态。缺少交接证据时保持停写，禁止仅凭超时推选第二写者。此时可用性取决于完整可信备份或原站恢复。

### 内容来源的提交与回放

下表的 RealmActor 原生回执只按[首次 PUT 原件](../crypto-media/content-history.md)核对，无 StreamCommit，表中的提交指原生耐久接纳。其余在线证明入站按收件时间预验。提交与历史验证分别按下列场景在原提交截点核验签发未来界与严格截止，MUST NOT 以今日墙钟淘汰已接纳事实。

| 来源 | 提交 | 历史重放 |
| --- | --- | --- |
| ContentRecoverySource.attested_at | `ak.time_tolerance.content_recovery_commit.v1` | `ak.time_tolerance.content_recovery_replay.v1` |
| ContentRecoveryScopeCleanupSource.attested_at | `ak.time_tolerance.content_cleanup_commit.v1` | `ak.time_tolerance.content_cleanup_replay.v1` |
| ContentScopeRetirementDeliveryAttestation.attested_at | `ak.time_tolerance.content_delivery_commit.v1` | `ak.time_tolerance.content_delivery_replay.v1` |
