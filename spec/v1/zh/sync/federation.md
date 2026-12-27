---
title: Station Federation and Authority Replication
status: candidate
normative: true
stability: v1
updated: 2026-12-02
see_also:
  - ../conformance/normative-language.md
  - authority-commit-log.md
  - service-http-binding.md
---

# Station 联邦与权威复制

规范关键字按[规范语言](../conformance/normative-language.md)解释。

Arkret v1 的每条 Realm 或 Sidecar stream 由其 current governance Station 唯一接纳 Event，并通过连续 StreamCommit
chain 提供完整性与顺序。每个 Realm 在某一 authority generation 只有一个 current governance Station。

**章节编号是稳定引用身份（normative）**：本页的编号小节都是正文，各自承载自己的完整义务。
编号是供其它领域页稳定引用的身份，不表达阅读顺序，MUST NOT 被理解为「只保留号、内容在别处」的占位别名。
引用本页某节即引用该节正文。

## 1. 信任边界

Peer request 使用 service-to-service authentication，绑定 source/destination service DID、operation、body digest、
created/expires 和 nonce。Transport authentication 只证明请求来源；Event producer proof、StreamCommit proof、authority
handoff proof 必须分别验证。

## 2. 设计原则

成员的 Account Station 可耐久排队 exact producer-signed Event，然后转发给已验证的 current governance Station。
转发方不得修改 Event、补签、先行 accepted 或向其它成员 fanout。只有 authority 签发的 StreamCommit
才能产生共享 finality。

## 3. 复制

项目复制单元是一条具体 Realm stream 中连续的 `(StreamCommit, Event)` 序列。调用方对
每条 stream 单独授权和分页，必须验证：

1. authority generation 与已验证的 genesis/handoff chain 一致；
2. position 从请求起点严格递增；
3. `previous_commit_id` 只引用同 stream 的直接前驱；
4. Commit/Event ID 有效，并按下文“非治理接收方验证治理排序与用户原签”验证 producer proof 与治理签名；
5. response 不携带调用方不可见的其它 stream head。

**非治理接收方验证治理排序与用户原签（normative）**：接收 `committed_replication` 的成员 Station、接收邀请投递的
Station，以及其它非治理的 committed Event 消费方，MUST NOT 为验签查询外站 current human 设备 key 或
PCR history（不调用 peer 设备目录、不要求 `producer_device_evidence`）。它们验证以下各项：

1. producer proof 自身一致：`event_digest` 覆盖 exact canonical Event bytes；`verification_method` 的 bare DID
   经已登记 adapter 投影后等于实际签名方（有 `executed_by` 时取它，否则取 `actor_id`）的 principal；human
   设备的 fragment 逐字等于完整 `device_id`；
2. 治理 Station 签发的 `StreamCommit` 签名有效，且该 Station 在已验证的 authority chain（genesis／handoff）中是
   该 Commit 所在 generation 当时的 current governance Station；
3. `StreamCommit` 与 Event 的 ref、position、`previous_commit_id` 连续性按上文第 1–3 项核对。
4. 普通 Human Account Device Full Event MUST 按本文 Account Device historical signer fact transport 核原不可变 fact、
   `producer_signer_fact_digest` 与原 Event Ed；仅治理签名和 proof 自身一致不能替代该检查。旧原件缺原
   digest／fact 时保持 Unavailable，不从当前目录、snapshot 或新签名补材。

producer 设备的授权由接纳它的治理 Station 负责（[`../crypto-media/device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative)），
其 `StreamCommit` 即是对这次授权判定与所选原 fact 的签名承诺。producer 恰为本站托管账号时，接收方也 MUST
使用原不可变历史事实，不能以今天的 PCR `device_authorization`／`device_generation` 改写它；
native PCR 和 Agent producer 保持各自完整证据规则。Human 本人 PCR 的 MLS 恢复提交按 [content-history §9.1](../crypto-media/content-history.md) 在归属站私有冻结设备事实，不进入普通协作 Realm 的站际 signer fact 披露。
排序信任边界见 `ak.vector.federation.non_governance_receiver_trusts_governance_commit.v1`。对人类和自有 Agent，authority_forward、committed_replication 与定向 `ak.peer.invites.command.submit.v1` 必须按[端点授权](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative)交付原件。G 在准入前、非治理站在任何副本或持有人写入前和客户端在消费前必须独立复算原 fact 摘要与 `endpoint_bundle_ref`：对 Human 设备事实（`account_device_historical_signer_fact`，`accepted_at` 恒为原设备授权 PCR 提交时间，同站满足 `accepted_at <= covering_commit.committed_at`、跨站满足 `ak.time_tolerance.content_fact.v1`）在原授权历史切点 `producer_signer_fact.accepted_at` 静态验真用户授权链并独立核验覆盖业务提交 `covering_commit.committed_at` 时证书链仍在有效窗口内；对自有 Agent 运行端事实（`agent_runtime_historical_signer_fact`）核对 `producer_signer_fact.accepted_at == covering_commit.committed_at` 并在该切点静态验真用户授权链；随后使用导出公钥验证原 Event.producer_proof。对 G 的信任仅覆盖提交和排序，绝不替代用户锚定的设备授权链验证。原 H 转发材料不外发不免除此义务。任何缺证、包引用不符或公钥不一致均不得安装、提交、绑定一次性引介码、写入持有人状态或推进游标。

消费 Station 可以投影和缓存 current state，但不能用本地重放产生另一种 accepted 判决。

peer MUST NOT 把按 actor 聚合的 Event 计数或跨 stream 的聚合位置当作独立 stream 的 StreamCommit head、复制权、visibility 或 readable floor。
补缺和恢复使用已登记的 `ak.peer.committed_event.read.scan.v1`，对每条获准 stream 分别验证
`stream_ref`、`stream_position`、Commit 链与可读边界。

peer MUST NOT 通过跨 Realm／actor
query、仅凭 Event ID／digest 的 resolve，或 `actor_seq` sibling oracle 代替逐流复制和精确依赖验证。
Directory 首次 ingest 所需的依赖 MUST 以同一条获准 stream 中的 exact
`(event_id, commit_id, stream_ref, stream_position)` 及相符的 StreamCommit + Event 验证；
本规则不撤销已登记的 `ak.peer.events.command.submit.v1` 的 `POST peer/events`，也不放宽
其接纳、来源证明或可见性门禁。

### 3.2 服务签名验证

服务签名先于任何内层对象处理，但不替代 Event/Commit proof。

**撤销后的幂等重放（normative）**：`ak.peer.events.command.submit.v1` 的 closed 三分支请求均先验当前 RFC 9421 peer service 签名与当前 service DID key。签名方法已撤销、无法解析、当前 key 不获授权或 cryptographic signature 验证失败时返回 `signature_invalid`；`created` / `expires` 缺失或不满足 [service-http-binding.md §8.3](./service-http-binding.md) 共享时效窗口时返回 `signature_window_invalid`。时效检查同样先于幂等结果查询，不得查看幂等缓存后返回 `stored`、`duplicate` 或 `historical_only`；已接纳的旧 Event/Commit 不被撤回。当前签名有效但 Realm 的 origin service binding 已移除时返回 `capability_denied`。每次投递按 [HTTP §8.3](./service-http-binding.md) 生成新 nonce 并重新签名。重复 nonce 在业务幂等前拒绝。通过当前 transport、schema 和本轮授权后，`authority_forward` 与 `registered_atomic_unit` 按完整请求、已认证主体与方法、幂等键及授权依据核对原结果。`committed_replication` 则逐项核对身份与完整规范字节，按 §4.1.1 恢复首次耐久成功结果。授权依据变化必须重新求值。`dependency_missing` 仅表示该位置未完成，补齐后可在新批次内单独重试。幂等键和历史缓存均不是当前认证或历史读取许可。v1 peer submit 不提供撤销密钥的历史诊断成功分支。

### 3.4 Peer policy

Peer allow/deny 只控制转发与复制入口，不能授予 governance authority。

## 4. 完整性与故障

成员可见性不是独立的 kind 白名单：每条 Event MUST 同时满足其已登记 source scope、kind-specific private-material / disclosure 合同以及 membership、scope、history、reference 与 canonical payload / plaintext checks。`ak.identity.accountability_grant` 与 `ak.realm.actor.create` 按各自 kind 存储合同持有；Realm 成员资格、Profile 关联或 managed actor membership 不自动授予源 Event / 控制 stream 读取或复制权。专用 profile / authority evidence 披露只按其 closed 合同提供材料，不开放底层控制 stream 或扩张 fanout。某 kind 已获准作为共享 Realm Event 披露时，实现不得因未登记的本地 kind 白名单丢弃合法 replication 或 scan row。

消费方可以证明自己获准的某条 stream 从已知 head 到新 head 连续，但不能证明 authority 在接纳前
没有审查或扣留 Event。同一 `(stream_ref, governance_generation, stream_position)` 上，两份 Commit 的正文各自通过内容寻址、治理授权和签名验证，且 `commit_id` 不同，才构成此位置双签的证据。消费方必须冻结该 stream 并进入人工审计，base v1 不自动选定任何一方。重复收到同一 Commit、同一正文的有效签名封装不同，或两条独立 stream 的 Commit 不可比较，都不触发此规则。

Authority 离线时可继续读已缓存字节，但整个 Realm 不能生成新 committed Event。

### 群的停写范围与恢复职责（normative）

这里的治理站 G 是当前有权为该 Realm 签署 Commit 的 Station。H 是成员的归属站。即使两种角色运行在同一台机器，接纳依据也按角色区分。以下规则约束新写入。历史读取、重试已接纳的原请求、治理修复和密钥领取各自继续执行原授权。

| 已核实的情况 | 暂停范围 | 恢复条件 |
| --- | --- | --- |
| G 整体离线，或失去签名、唯一写权、完成耐久提交的能力 | 该 Realm 无新 Commit。成员站可保留待提交意图，不得向用户报告已发送成功。仍有权读取的缓存标明最后已验证的位置。 | 原治理身份恢复后按下述步骤续写。v1 不要求 G 离线期间持续可写，不授权成员站投票接管。 |
| 故障只损坏一条 stream 或一个密钥范围的必要原件 | 停止依赖该原件的写入；共享治理根、权限或提交顺序也不可信时，扩大到所有实际依赖它的写入。双签冻结该 stream，进入人工审计。 | 用原签 Commit、连续前缀和权威本地记录修复；双签不得由重启、超时或选较高位置自动解除。已终止的原群不能复活。 |
| 普通成员设备、H、其账号管理服务或复制路由不可用 | 仅该主体需新鲜来源的操作、投往 H 的副本或该端领取等待。G 继续接纳其他健康成员的合规操作。 | H 恢复后按原幂等身份补送、重查实际接收资格；迟到结果不能撤销后来生效的禁入。各目标独立调度和核算积压，复用已提交原件并保存按目标追补所需的授权和幂等信息，隔离慢目标的重试资源并在本地容量耗尽前告警；不能因一站慢就阻塞其他目标或静默删除应投副本。若 G 本身不能完成本地原子写入，按第一行处理。 |
| 明文群剔除成员 | 在同一接纳切面取消该成员资格带来的新写、读取和投递权限，历史仍按现行读取策略。其他人继续写。 | 生效无需当事人、H 或全部成员确认。历史已披露字节不能召回。 |
| 加密范围要排除旧密钥持有者，而安全的新周期尚未建立，或 G 缺少证明安全所需的本群原件 | 仅暂停该范围新增的受影响密文及使用该密钥的业务。继续接纳合法撤权、修复握手、原件同步；不得降级为明文。没有能提交换钥的合格端时持续暂停。 | 按[加密发送门](../crypto-media/encryption-and-audit.md)核实新树、旧准入禁入及其他未决排除；同一事务更新发送判断。 |
| 仅新增成员、某人个人备份或另一群的恢复待办、某个 Welcome 队列满、个别人缺签名来源 | 只延迟新增端取得密钥、当事人完整恢复、包含该 Welcome 的原子提交，或确需该来源的特定操作。无关成员的已安全密钥周期继续使用。 | 缺件由原权威补齐。合法修复可拆出纯 Remove 优先提交。不可拆分已经签好的原子提交或把不完整名册当完整。 |
| 通话媒体服务器故障、审批人失联 | 分别影响本次通话媒体、需要该审批的动作。群文字、其他媒体会话及无关治理动作继续。 | 按现有通话合同重建通话，或等审批策略规定的合格签名。单次动作失败不能生成 Realm 终态。 |

**谁核实什么。** H 核实自己账户的设备、签名、撤权世代、恢复和个人根备份，按已有合同只为指定主体、动作和目的地提供有权签发的来源。G 核实来源签发者、权限、对象绑定、适用时间及防重放，再以本群的成员资格、政策、已接纳的树和提交顺序决定本群效果。G 不查询外站私有 PCR、恢复总清单、备份库或私钥，不用远端超时推断注销或撤权，也不要求所有 H 的在线健康证明。收到经过认证但越权或绑定错误的声明时只拒绝相应输入；若本群已有独立证据表明密钥不安全，仍执行该范围的隔离。只有持有相应私有 MLS 状态且获准的端能签换钥，Station 不冒充成员。发送者本次业务自身依法必须附的证据仍须具备。

**G 重启后的顺序。** 在首次新写前，G MUST 从耐久记录确认自身当前治理身份、任期与唯一写权，排除已冻结交接或终态，恢复相关 stream 的连续已签 head、接纳结果与去重索引、权限和撤权、当前 MLS 树、永久禁入和未完成投递。可以从已验证快照加连续尾部重建投影，不能单靠快照时间、对端声称的最新位置或较短本地前缀覆盖已接纳结果。G MUST 自动重放可验证的原件、恢复可安全判定的范围、重试尚可完成的投递，并对缺件或无合格换钥端的确切范围报告故障。未能排除回退、双写或旧密钥访问时维持对应范围停写。成员站在断连时记录的发言、踢人或审批意图没有本群接纳效力；重新连接后按 G 的提交顺序、当时权限和当前基线裁决。已提交但回执丢失时，按原幂等合同返回同一获胜结果；未提交的请求重新核当前权限与基线。恢复不需要所有成员上线、补完复制或个人备份。计划交接仍遵循[治理交接资格](./authority-commit-log.md)。

### 4.1 Event forwarding

**受管 Applet 历史。** 副本 MUST 核实 committed_at 有效任期的治理站签名、历史事实 JCS 的 SHA-256 承诺及事实公钥下的 Event 原签。对有 group_state_ref 的受管网关，按该历史 MLS 树独立核对实际签名主体唯一活跃叶及相同签名公钥。Ghost 创建 EventId 重标所得 GhostId、Realm、protocol、external_instance_id 须与原签身份及频道逐项相等。

按 applet_admission 精确取回同 Realm 早于业务位置的公开登记、parent 和适用的 child 原件，独立验管理员历史设备签名、对应 epoch 的 Service 原签、登记创世连续性及至业务位置前无撤销。按 Applet §4b、§9.1 核父子窄化、终端深度零、仅 bot 与完整频道绑定，变更还须核同频道目标。不可用当前安装反推。all_history_for_current_members 从加入快照前回扫时仍须验历史原件与完整公开治理区间，缺证不得接受；since_join 不因此开放更早历史。

互通验收 MUST 覆盖同 epoch 重装阻断旧 child、换桥和换钥后旧原件仍可验证、快照前回扫、双网关拒绝及无外部用户标识或摘要泄漏。

Event forwarding 始终保留 exact producer bytes，并只将 current authority 的 Commit 视为 accepted。
`authority_forward` 是首次准入到治理 Station 的路径：若原 `EventAdmissionSubmission` 带
`approval_signatures[]`，转发时 MUST 保留该证据供治理 Station 验证；成员站的
`committed_replication` 则遵守 §4.1.1 的私密证据剥离规则。
普通 Collaboration Realm 已激活 MLS 时，Human 直接加入须由本人先签成员 Event，再绑定原签摘要、端点与有效期签一次分配的 `mls_join_keypackage_grant`。H 耐久绑定原件与幂等身份后向 G 转发，原 `event_submission.mls_join_keypackage_grant` 纳入 `forward_body_digest`。敲门不携许可。`authority_locator_hints` 仅用于 self 寻址，转发及复制均禁带。G 锁内复核后同事务接纳 J、冻结许可、使用索引与复制意图。仅目标 H 的复制项另携获胜 `join_grant`。H 核对原许可并持久保存 J 后才开放单次槽，提交者凭已验 J 与精确目标领包，无需本人私件。H 收到已获胜 Add 的复制按 mls-keypackage-claim §1.2.5 核准入时刻与原绑定，端点离线不阻止入队。


转发`ak.mls.genesis`的event_submission或`ak.mls.commit`的mls_submission时，`authority_forward`另必携
`mls_group_state_material`：原签Event所引GroupInfo与ratchet tree两个Blob的原始字节。
治理Station核对内容寻址、RFC签名／external_pub及exact post-context／tree后与winning Commit原子保存；
其它 Event、原子单元和复制分支禁带顶层材料。Direct 首次创世转发只在第五槽内联 Genesis 材料（规则见
[`../crypto-media/encryption-and-audit.md` §5.1.2](../crypto-media/encryption-and-audit.md)）。
转发 `ak.mls.commit` 的 `mls_submission` 且 `welcomes[]` 中包含跨站 recipient（其权威路由站不是当前治理 Station）时，`authority_forward` 另 MUST 携带 `mls_add_claim_sources[]`，按这些跨站 Welcome 在 `welcomes[]` 中的精确相对顺序一对一提供 `{claim_attestation, claim_issuer_resolution}`，来源数组与 `welcomes[]` 同为最多 1,000 条；无跨站 Welcome、纯 Remove／Update 或其它分支均 MUST 省略。来源在构造 `producer_device_evidence` 之前冻结并纳入既有 `forward_body_digest`；治理 Station 在接纳事务内离线验签、核对 `target_membership_commit_id`（普通 Human 首次入群及重新入群必带）与 2 MiB 名册页预算，并与获胜 Commit 原子冻结完整历史名册原件（[`../crypto-media/encryption-and-audit.md` §2.2.2](../crypto-media/encryption-and-audit.md)）。

**跨站真实 Account Device producer（normative）**：transport 认证不证明 producer 设备授权，治理 Station 也没有 producer
account Station 的 PCR。因此 producer 是 Human Account Device 且其 `account_id.station_id` 不是治理 Station 时，
`ak.peer.events.command.submit.v1` 的 `authority_forward` 的单 Event／MLS 分支中实际由外站 Account Device 原签时 MUST 携带 `producer_device_evidence`，其它 producer
MUST NOT 携带；同站接纳读取本地 PCR，不携带证据。forwarding Station 在每次转发尝试前从自己 live gate 的同一
耐久 cut 重验原生授权。只有同一授权实例在 §8.2 有效窗内的普通活性签名可以复用。每个 Event 的 `event_authorization`、本次请求的 `producer_service_resolution` 与完整转发签名均须独立绑定。先持久化对象与引用再发送；设备已不可用时不转发。
治理 Station 在首次写入前核对已认证 `Source-Service-ID` 与实际 producer 的账号站一致，从本请求的 `producer_service_resolution` 验证原站历史及活性签名，独立验证用户授权链、原授权窗口、活性时限、撤权与世代围栏，核对事件授权坐标、目标、转发摘要及 producer／proof fragment／签名 key 的逐字
绑定；任一失败零写入。exact 重复的 Event 先返回原 outcome 再检查证据时效；完整 evidence 与 ref 在接纳事务内
持久化，仅供审计，历史 replay 以 `StreamCommit` 与治理权威链为准。origin 逐原签 pair 验每个实际 scope／action；governor 独立核真实 managed provenance 与当前业务门，不能从 Applet 标签或裸 fact 推导授权。一般目录／current-query 与最小历史 fact 的披露合同不扩大。完整规则与错误码见
[`../crypto-media/device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative)，正负例由
[`ak.vector.federation.authority_forward_producer_device_evidence.v1`](../../artifacts/registry/vector-registry.json) 固定。

**通话超时边界**：通话自动超时仅以当前治理 Station 的原生接纳路径签署与落账；authority_forward 不为指派媒体服务承载这类首次接纳。peer 只按既有规则复制获准的原件、Commit 与历史签名事实。当前媒体指派、HTTP 签名或历史查询结果不能授予该写入权。

Owner-transfer 的独立 successor 不借 primary producer 来源：仅该 kind 的 authority_forward 单 Event 另必携 `successor_device_evidence`。原作者 OwnStation 通过既有 peer keys lookup 的有限 `realm_owner_transfer_acceptance` purpose 取得 C 原签 intent-bound 当前观察，G 按 [`device-key-directory.md` §1.2.1](../crypto-media/device-key-directory.md#121-跨站-peer-设备目录查询normative) 独立核完整来源与最后接纳 deadline。fresh sibling 排除稳定业务 digest，HTTP 完整 body 仍全部认证；原 B proof／A Event 不变、accepted 原件／私有 C 证据不可覆盖。C 不是外层作者，现 actual-producer historical fact/query 不被扩充为 B key 查询。

Realm Bot 或桥接网关直接由所属 Realm 当前治理方验证 realm_control 中的身份、控制、Device 与当前业务门；不得携跨站 Account 来源证明。普通 Account 的 producer_device_evidence 合同保持不变。历史复制只披露最小 realm_device fact，私有控制原件不进入成员 fanout。

**身份载体硬限（normative）。** 各站 MUST 对每一处引用按 RFC 8785 JCS UTF-8 独立检查 `x-arkret-max-canonical-bytes`，含全部成员名、引号及标点。下列上限同时适用于历史名册、恢复来源和转主证据中复用的对应载体。超限返回 `payload_too_large`，整笔零写入，不得截断、跳过历史或免验签名。

| 载体 | 最大字节数 |
| --- | ---: |
| `normalized_did_document` | 262,144 |
| `authenticated_service_resolution`（含方法历史和规范化文档） | 1,376,256 |
| `endpoint_auth_bundles` 每个 `bundle_entry` | 262,144 |
| `producer_device_evidence` 的 `forward_account_device_signer_evidence` | 65,536 |
| `producer_agent_evidence` 的 `agent_producer_evidence`（含 `authority_resolution`） | 1,802,240 |

H 在加入、提交资格变更、治理交接以及 Station DID 方法发布或轮换前 MUST 确认自身方法历史、托管设备与 Agent 仍能产生合规证明且满足[纯排除外层预算](../crypto-media/encryption-and-audit.md)。超限不得以该身份执行跨站生产者职责。

#### 4.1.1 Realm fanout 目标集合与持久 intent（normative）

**成员站创世首包。** `ak.peer.realm_join.read.bootstrap.v1` 先验服务签名、来源等于 member_account_id.station_id、目标为允许引导的非私有 Realm，并在当前快照切面重验完整成员账号和 membership_commit_id 仍对应有效 opening join。Human／Agent PCR 与 Sidecar 均禁止。仅通过上述门的首包快照请求可带 `known_endpoint_bundle_refs`，只声明已完成静态验链的缓存，不增加披露权。冷站省略。数组限 1 至 64 项，按 UTF-8 字节严格升序且唯一。空数组、null、乱序、重复或错支均为 422 schema_violation。

仅含 authority_bundle 和 snapshot 的首包按[创世原件合同](./authority-commit-log.md)交付原事实。该事实有用户锚定引用且未明确缓存时，`endpoint_auth_bundles` 必须恰含一个匹配原包，每项规范字节不超过 262,144，首包总预算不超过 8,388,608 字节。无事实、无引用或已声明缓存时必须省略，禁止夹带其他成员或历史事件的包。content_intent 与 snapshot_id、cursor、governance_generation 续页请求禁带缓存声明，对应响应禁带字典。公开 RealmAuthorityBundle、入群前 prepare 和双方 preview 均不增加此披露。

首次接受本地 Actor 所签 Event 的 Station 是该 Event 实时 push 的唯一编排方；通过 peer 接收面收到该 Event 的 remote Station MUST 验证、持久化并服务其本地成员，但 MUST NOT 因该次 peer ingress 再创建第二轮实时 fanout。缺失副本通过 frontier probe、pull、backfill 或 snapshot 修复，不能靠接收方无界转广播。

**跨任期补扫与撤回存根。** 成员站在每页 `ak.peer.committed_event.read.scan.v1` 前 MUST 从创世原件及连续、双签的 `RealmAuthorityHandoff` 链验证并固定当前治理站和代际 `(G_auth, gen_auth)`。本页扫描及所需的全部精确读只能发往 G_auth。页内每个历史提交按自己的 `gen_commit = commit.governance_generation <= gen_auth` 核验，按交接链中该任期的治理公钥验证 StreamCommit 签名与前驱连续性，按原生产者的历史签名材料验证原 Event 及适用的 `historical_producer_signer_fact`。

可见的 `ak.message.redact` 或指向 `ak:event:` 的 `ak.redaction` 缺少因 withheld 扣留的同流前态时，成员站 MUST 按原目标调用 `ak.peer.current_state.read.exact.v1`，禁止查询历史存根。对 `present` 结果同时核验：

1. 请求由 H 签署 `Source-Service-ID = H`、`Destination-Service-ID = G_auth`。先按 [HTTP 绑定 §8.2](./service-http-binding.md#82-peer-signature-与-content-digestnormative) 核验治理束、G_auth 的已认证精确 station 端点与本次受保护连接。可选的响应头 `Source-Service-ID` 缺席合法，出现时只接受单个与 G_auth 完全相同的 DidCoreId，禁止重复及逗号多值。通过后另核响应外层 `governance_generation == gen_auth`。历史提交可早于本任期，禁止以 gen_commit 代替 gen_auth。
2. `effective_stream_head.stream_ref` 等于历史提交流，`current_state.selector` 为精确的 `{kind: "object_redaction", target_ref}`，存根的 Message 或 Event 主键等于 target_ref。
3. `commit.stream_position <= current_state.revision.stream_position <= effective_stream_head.stream_position`。修订与回放提交同位时，两者 commit_id 必须逐字节相等。
4. `assertions` 含原签事件的 `<event_id>:0`，该点的 value 与原签 event.payload 逐字段相等。已核验的当前存根仅作为最小保留基线，后续回放幂等收紧，禁止复活已删除字段。游标只跟随逐条核验的扫描提交推进，严禁跳至基线修订位置。

任一核验失败或 not_found，以 `revision_unavailable` 丢弃整页，零写入。若补取时治理站冻结、返回 revision_unavailable、代际变化或本地确认更新交接束，必须先刷新并验证完整交接链，从最后持久提交位置向新治理站重新扫描；新 readable_floor 已越过该位置时转为最新获授权 `RealmStateSnapshot` 引导，禁止原地无限重试。权威站首次接纳仍须验证原件。

对 Realm 共享 Event，发送方 MUST 从同一 accepted Realm view 取所有未撤销的 effective joined member ActorId，按 [`../models/common-fields.md`](../models/common-fields.md) §4.2 的封闭规则投影 routing service，排除本机并按 service `did_core_id` 去重。多个成员由同一 remote service 托管时只创建一份 Event transaction。bot、service、archive 或 search projection 若要持有 Realm Event，必须成为显式 joined ActorId，并受 membership、capability、E2EE 与 canonical payload／plaintext visibility 约束；已知 peer、allowlist、mirror、resolver 或部署拓扑都不自动取得内容。只有至少一个本机托管成员被授权取得该 Event 的**完整 canonical bytes** 时，其 remote Station 才进入 committed-replication target set。无权取得完整 Event 的成员不建立 canonical replica；授权读取面可返回 `CommittedEventView` 的 withheld 分支，但它不得进入 canonical Event store 或 reducer。E2EE ciphertext 的 canonical 持有权不自动授予 Station plaintext key 或本地 caller 明文读取权。

**终止托管成员资格的 membership Event（normative）**：使某成员由 effective joined 变为非 joined 的 membership Event（本人或管理员提交的 `ak.member.state{leave|ban}`）被接纳后，该成员在同一 accepted Realm view 里已不是 joined，上文目标集不会包含只因它而持有本 stream 的 Station。发送方 MUST 在事件前该成员为 effective joined 时，为该 Event 额外创建一份指向该成员 routing service（排除本机、按 service 去重）的 intent，其 basis 是 `(realm_id, member_actor_id, 本 Event 的 ref)`；每次实际发送前 G 在同一权威切面核验完整成员身份当前非 effective joined、该 ref 仍是终结其最近一次在册区间的确切提交 L（此后从未有新的有效 join）、路由仍等于冻结目标且 L 本身满足作用域、留存与规范负载披露门。未结清前保护履约所需原件。后续 ban → leave、leave → ban、leave → knock、knock → leave 或 ban 不替换 L，也不创建新的终止依据。不能借 L 投递其后的任何事件。新加入或 L 本身失权即废止旧依据，只有所有依据均失效才取消该项。除下述私有收存外，接收方按事件前状态重验本机托管成员资格（该 `member_actor_id` 在本地为 joined），并要求它是持有 head 的直接后继；保存后以 reducer 推进 membership 与账号摘要。此后该成员不再构成持有依据，本 Station 若再无其它 joined 托管成员，即不再是该 stream 后继 Commit 的目标。已锚定 H 依据该成员调用 `ak.peer.committed_event.read.scan.v1` 时按同一重验条件，仅可在最近在册区间起点至 L（含）之间补齐获准行或 Withheld 链节点，不得越过 L。

**普通 Collaboration Realm 的本人终止原件收存（normative）。** 原账号站 H 在已认证的普通 `committed_replication` 单项中，可收存由现任治理站 G 投递、原治理任期接纳的本人普通 `ak.member.state{leave}`。H MUST 验证现任来源、原治理链与签发公钥、Event／Commit 的完整性与坐标、Commit 承诺的历史 Human Device 签名事实，并逐项匹配 H 曾实际转发的冻结 self／peer 原请求、签名、作者、完整账号、设备、Realm 与成员目标。仅单笔普通本人 leave 和按[当前状态 §2.3](./current-state.md)精确匹配 J 的重激活本人 cleanup 可用。后者仅在原托管区间仍需封口时按同一合同收存，永久失效不重新开流或扩展投递集；额外审批、委托、代签、聚合或附带 MLS 材料均不适用。已知竞争原件或矛盾前后继按既有冲突处理。self 成功响应、孤立 ID 或传输 ACK 均不能结束 peer 投递。

H 在同一耐久事务中核实该范围的复制资格。已有需要安装本项的成员区间（含同站其他托管成员）必须走普通连续复制。仅缺本人开流或本人开流尚待锚定时，H 可私有保存完整 Event、Commit 和原签名事实，按账号、stream 及获胜位置记录终止边界，撤销该人该位置以前尚待锚定的开流及其临时成员资格，永久阻止对应旧世代 Welcome 交付；成功提交后才可返回既有 `stored`，精确重送按下文逐项账本恢复首次终局。回执仅结束 G 对这一项的投递。私有收存不推进 stream head／floor 或 current，不产生读取历史、公钥、群内容或新领取资格，也不得作为已安装副本供查询。未知资格或缺原件时维持原失败。迟到的旧 join、缓存快照、进程重启均不得重开已封口的世代。后来的合法 join 独立开流，其他账号及其投递义务独立求值。仍有正常复制义务时，早先的私有收存不能代替实际安装。[本人提交确认 §2.1](./server-trusted-results.md)

**普通 Collaboration Realm 未锚定成员的治理终止收存（normative）。** G 仅为确实终止既有 joined 资格的 `leave` 或 `ban` 向目标完整 AccountId 的原归属站 H 创建终止依据。拒绝 knock、对未入群者的 ban 及已无披露权的历史项不适用。本人转发确认仍按上段。管理员移除不要求 H 曾转发请求，也不产生本人成功回执。H 验证现任 G 的服务认证、治理链和原任期、StreamCommit 原签、完整 Event、坐标、RealmId 及目标完整账号和托管站。按 §3 核对 `producer_signer_fact_digest` 与 `producer_signer_fact` 的必备性、摘要和原签，按 [AK-INV-004](../security/guarantees.md) 核具体事件允许的生产者类型，不重做首次管理准入。未知治理区间、已知前驱矛盾、错目标或缺证均不得封口。

H 在同一流锁内先核分叉，再分两阶段处理本批已通过上述核验的治理终止项 L，位置记为 p：

1. 在对本批各项判定连续安装义务前，先按本批全部已验真的历史下界证据判定旧区间是否关闭。已有应连续覆盖 p 的已锚定共享区间时必须走连续复制，缺前驱回 `dependency_missing` 并补扫。否则，对未开流或仅持有 p 前未锚定前缀的目标，按账号幂等持久化私有封口 `(target_account_id, stream_ref, governance_generation, stream_position, commit_id, canonical_bytes)`。同事务撤销该账号早于 p 的临时开流、暂存许可和待入树领包资格，永久失效旧世代未交付 Welcome。未见加入 J 时仅记录截至 p 的封口界，不补造 J。同事务还须精确封口本站所有 agent_controller_binding 绑定于该主人被终结加入世代的待锚定自有 Agent，禁止合成 Agent 成员事件或扩张披露。不得清除无关账号或 p 之后的新加入。

   在第二阶段前，H 还须处理同批已验真的新加入 J′。禁止 join → join，因此同账号位置更大的有效 J′ 足以证明更早的在册世代已结束。仅有旧待锚定开流，或旧区间仅由该账号维持且没有其他托管成员覆盖间隙时，原子封口旧世代及其精确绑定的待锚定 Agent，撤销临时资格、许可、领包槽与旧 Welcome。如有旧锚点则关闭旧区间，仅留最后已验证历史。将该账号待锚定起点推进到 J′ 并按下文重新 bootstrap。不得把更晚开流当成较早终止项的未决前驱；其他成员仍覆盖间隙时保持连续安装义务。

2. 本批所有合法私有封口完成后才逐项求回执。若同站仍有其他托管账号持有早于 p 且未被自身终止封口的活跃未锚定加入，保留目标私账，返回 `rejected`／`dependency_missing`，不得写共享流或站级完成回执。该账号锚定后若切面早于 p，重投须补扫缺口并连续安装 L。若其也已封口，或本无这样的账号，首次私有收存完成即记 `stored`。同批或先后抵达的多个终止各自封口，无须先取得前项成功回执。

私有封口不推进共享 head、readable_floor 或 CurrentState，不授予扫描、单取、发言或本人确认权。迟到 J、旧 self 回执、旧切面快照及重启均不得复活已封口的资格或 Welcome。新合法加入独立验签开流。后续独立成立的连续安装义务仍须实际安装，私账不能充当前驱。

若 J′ 又被终止，最新在册区间的终止项 L′ 可直接封口所有更早待锚定开流。若旧区间仅由该账号维持，受权补扫所证 readable_floor.oldest_position > head + 1 且无其他成员覆盖间隙，关闭旧区间并私有收存 L′，不得跨空洞拼链。bootstrap、快照续页、exact 的 404、鉴权失败、超时及本地时钟均不能证明终止、替代世代或解除其他待锚定成员的守卫。仅接受完整已核治理链、原签提交和成员原件及适用的生产者事实；同位原签异文保全双证并永久冻结。

**离站副本与 Realm 终态（normative）**：在安装最后一名 effective joined 托管成员的终止 membership Commit 的同一耐久事务内，接收站 MUST 关闭该 stream 的 live 复制、普通写入代理与实时投影资格；重启、旧 route、迟到 fanout 或历史 backfill 不得恢复资格。同时，在安装任意托管成员的终止 membership Commit（`leave`／`ban`）或新的有效 join Commit 的同一耐久事务内，接收站 MUST 将该成员在该 Realm 下早于当前有效成员世代的未交付 `MlsWelcomeDelivery` 置为永久不可交付终态，防止退群或退群重入后旧世代 Welcome 继续交付；G 断连期间仅延迟尚未到达的新副本同步，不阻塞 H 本地队列中其他健康群与设备消息的正常交付。迟到的 committed replication 必须先核原签、目标及原 claim 绑定。对同身份同字节的已确认或永久失效 Welcome 幂等保留终态；回执按下文首次终局账本求值，同身份变更字节沿原冲突规则拒绝。首次补到且已由副本证明属终止成员世代或旧端点时，在保存合法 Commit replica 的同一事务内只登记该 Welcome 的失效终态及去重依据；复制准入所需的原签或 claim 绑定复核失败时沿既有受限审计处理。只有复制准入成立、实际输出所需的本地资格依据尚缺时才暂缓。两者均不阻止保存合法 Commit replica。已有获授权缓存可以按历史政策读取，但 MUST 标明最后已验证状态而非当前 live 状态。该关闭是 membership authority loss，不是 Realm terminal，MUST NOT 合成 terminal Event、终态标签或 successor。重新取得资格只按既有合法 join／bootstrap 合同处理。后续 Realm 终态 Event 的目标集合、冻结 basis 重验、缺口恢复与接收连续性均无特殊豁免；仍有另一名具资格托管成员的站继续按普通规则接收。hard erasure receipt 走独立已登记载体，不受此 Event 复制截止替代。

以上边界由 `ak.vector.federation.terminal_replication_authority.v1` 固定；fixture 不替代真实源站 fanout 与接收事务验收。

面向单个成员的 to-device、push、KeyPackage、邀请或其它 direct rail 只使用该成员 ActorId 投影出的 exact routing service，MUST NOT 扩张为 Realm fanout。发送方对目标集合中的每个 distinct service MUST 创建独立、持久的 outbox intent；本地 Event 的 accepted 状态、按 service DID 去重后的完整目标集合与全部 outbox intents MUST 在同一 durable transaction 中提交。任一写入失败时整个事务回滚。

目标暂时缺少 verified route **不得**拒绝已经通过 admission 的本地 Event，也不得返回 `service_unavailable` 来撤销本地 acceptance。该目标必须以 `pending_route` 状态原子写入；已有 verified route 但尚未收到 peer 成功响应的目标写为 `pending_delivery`。两种 pending 状态都必须跨重启恢复、按同一 idempotency key 重试，并在超过部署运维阈值后告警；只要冻结的接收 authority 仍有效，就不得因 TTL、尝试次数、dead-letter 上限、cache eviction 或进程重启静默终止义务。

每个 intent MUST 在**发送方本地 durable outbox metadata** 冻结 `target_service_id`，以及使它获得投递 authority 的非空 `fanout_authorization_basis` 集。每个 basis 是完整三元组 `(realm_id, member_actor_id: ActorId, membership_event_ref)`，不是其中任意一个字段。每次真正发送前，发送方 MUST 在同一当前 accepted Realm view 中验证一个 basis 的全部条件同时成立：完整 ActorId 仍是 effective joined、其 effective membership Event ref 与冻结值逐字相等、`route(member_actor_id)` 等于 intent 的冻结 target service，并且该 Event 的 scope、history、reference disclosure、canonical payload 与 plaintext policy 仍允许发送。只有至少一个完整 basis 通过全部条件，目标才仍有权接收；这是 tuple 内 AND、tuple 间 OR，MUST NOT 跨两个 basis 拼凑条件，也 MUST NOT 把恒定的 ActorId routing projection、可达 endpoint 或 service resolution 当成独立授权依据。全部 basis 失效时 intent MUST 原子进入 terminal `cancelled_authority_lost` 且绝不发送。capability、install 或 policy 撤销若使全部 frozen basis 不再满足 scope / history / disclosure 条件，同样 MUST `cancelled_authority_lost`；此规则以本节 §4.1.1 为准，不撤销既有 accepted Event / Commit。

同一 service DID 的 endpoint/record 更新只刷新 transport route，MUST NOT 改变冻结 basis、target identity 或原幂等键。AccountId 的 Station 分量变化意味着另一完整 ActorId，不是旧 intent 的 route 更新；之后同一 principal 以新 AccountId、其它 ActorId 或新 membership Event 重新加入，只能影响新 intent，MUST NOT 复活或重定向旧 intent。多个 frozen members 共享同一 service 时，一个成员退出不影响其它仍完整有效的 basis。

慢站按目标独立重试。仅同一目标、同流、同冻结授权集合且可从共享原件完整重放的连续投递，可只存已确认前缀和未确认区间边界，保留逐项幂等身份。缺口、授权改变、成员世代切换、首次开流或专属 Welcome 必须分段。发送前复核每段授权，只有全部依据失效时才记 cancelled_authority_lost。重启后不得向新加入世代补旧 Welcome。私有材料单独计量、限额和告警，为撤权、去重和本地接纳预留独立容量。

续传须保留连续 StreamCommit 链及必要原件，按本节分别交付有权原件或受限链节点。留存到期前若无法合法替代，继续保留必要原件。禁止以快照代替送达、跨缺口确认或将最新头当作已连续安装。H 的 head_freshness 仅证明已授权项目的最新位置，缺口只暂停依赖该来源的新私人协作，补齐后按中间实际撤权重算准入，不扫描私人流或阻塞其它项目。

durable outbox 必须使用 `ak.peer.events.command.submit.v1` 的 `committed_replication` 分支。每项沿用
`EventAdmissionSubmission` 与 source-signed `StreamCommit` 结构，但前者只能是 `{event}`；该 Event
MUST 是完整、逐字不变的 source canonical Event。
`approval_signatures` MUST 省略，即使首次准入的 source submission
带有该字段也一样。治理 Station 在本地 accepted-at 私密审计中保留原提交及审批证据；
复制目标不得取得审批证据，也不得以缺少它为由重做首次准入或拒绝已验证的 Event／Commit。
source Event 是 `ak.mls.commit` 时，每条 `committed_replication` item 必携 `genesis_event_id`，由治理
Station 在原 accepted Commit 同一事务从该 effective scope、`mls_group_id` 的 exact accepted Genesis
provenance 冻结；其它 kind 禁带。该字段在 canonical peer body 中被已认证治理 Station 的请求签名覆盖，
outbox 重试只能逐字重发该项。recipient 在同一 replica transaction 核对来源、Commit 的 scope／group／epoch、
已持有的 immutable group provenance（若有）与该 ref 一致，保存为该 group 的 immutable ref；缺失、
错误、与已持有 ref 冲突或重复投递改变 ref 时失败关闭并零写，不能从 Commit 的
`base_group_state_event_id`、当前 tree 或 group id 推断 Genesis。source Event 是 `ak.mls.commit` 且目标 service 托管该
Commit 的 Welcome recipient 时，另携这些 recipient 的全部 exact `MlsWelcomeDelivery`（`welcomes[]`，由治理 Station 在
接纳事务内写入该 intent；其它 kind 禁带），成员站在同一 replica 事务内按本地 claim ledger 复核（含 `target_membership_commit_id` 若存在）并入队
（[`../crypto-media/encryption-and-audit.md` §2.2](../crypto-media/encryption-and-audit.md)）。`fanout_authorization_basis`
是发送方投递义务状态，**不得进入 peer body**。接收方只从 authenticated source/destination、source Event／Commit、已验证 committed
membership history 与 typed current projection重新验证 commit/event/ref、source authority generation、连续性、
本机托管成员资格与 history/reference/plaintext visibility；sender claim 不能成为授权事实。所需 membership、
authority chain、predecessor 或 history floor 缺失时 MUST `dependency_missing` 并零写该项，唯上文明确允许先落盘的私有终止封口除外。

**成员站 bootstrap（normative）**：开流的唯一例外是本项本身就是本机托管成员自己的有效 join（Realm stream 的 `ak.member.state{join}`
、定向 invite 的 `ak.invite.accept` 或链接的 `ak.realm_invite_link.accept`），且事件前本 Station 在该 stream 上没有 joined 托管成员：本 Station 尚未持有该
stream，或已按上文同账号新世代替代规则关闭旧区间，或持有的 stream 止于其最后一名托管成员的终止 Commit（上文「终止托管成员资格的 membership Event」）。接收方只验证
source Commit 签名、适用的历史 signer fact、authority generation 与 Event 绑定（不要求前驱连续，也不按事件前状态重验本机托管成员资格），原子保存 Event、Commit 与派生 membership，并把该 stream 标为**待锚定**：待锚定期间
本地对该 stream 的读取 MUST `temporarily_unavailable`，除上述私有终止收存与同账号新加入替代外，后续普通 replica 的可见性重验 MUST `dependency_missing`。
接收方随即以该 join 的 Commit 调用 `ak.peer.realm_join.read.bootstrap.v1`，按已验证 authority chain 验证返回
snapshot 的签名与 generation、`retention_and_history_floor` 在本 stream 上等于该 join 位置、本 stream 的
visible head 不低于该 join 位置——这就是「前缀」证据；然后把 snapshot 的 全部已验分页状态行 原子装入本地
typed current（锚定在 snapshot head），以 `ak.peer.committed_event.read.scan.v1` 补齐 join 之后直至 advertised
head 的 Commit（snapshot head 及之前的行只作连续性与 canonical 持有，不再推进 current），之后每条 replica 以同一组
typed reducer 推进本地 current，并据此完成本节的接收方重验。本地 current 是投影，不产生新的 accepted 判决。
已持有该 stream 时（托管成员全部离开后再加入），装入 snapshot typed current 即整体替换旧 current；此前持有的行保持
原样，只作 canonical 持有，不推进 current，也不构成复制权。连续性从该 join 重新起算：终止 Commit 与该 join 之间的
位置与首次开流时 join 之前的位置相同，本 Station 对其没有复制权，不补齐，也不按下文「Withheld 链节点」拉取。
Snapshot 只包含同一 accepted cut 中该 Account 有权读取的流与 current；各流分别验证可读起点。
需要多 Event 的 bootstrap 仍使用 registered atomic unit。上述一般单项 bootstrap 的首次开流前缀仍以该 join
位置为 floor。本段不把 Direct Conversation
五项 founding 拆成五个单项 bootstrap，也不扩张一般首次开流或 rejoin 的前缀权限。

**已完成原子单元 materialization 后的 Snapshot 刷新（normative）**：成员站已经完成 registered atomic unit
materialization 后，刷新治理 Snapshot 应保留该 caller 依 history-visibility §3.1 已证明的 canonical history floor。
在 `since_join` 下，只有该 caller 的当前有效 join Commit 与 position 0 属于同一已登记、已接受原子单元，
并有该单元完整已接受原件与连续 StreamCommit 链证明时，才保留创始成员 floor 0：普通 Realm bootstrap 创建者，
或 Direct Conversation founding 五项中对应完整 Actor 的初始成员。不得仅凭 Realm purpose、成员名称、低位置或
缓存的旧创始身份降低 floor；当前 join 被 rejoin 替代时仍以该当前 join 为 floor。原件缺失或单元证明不完整时，
继续适用现有缺依赖与 history/current membership 门。

此类已完成原子 materialization 的刷新不得为套用一般单项 bootstrap 前缀而把已证明合法的 floor 0 改写为
join position，或删除同单元中原本合法的 current rows。仍须验证治理 Snapshot 签名、tenure/generation、完整
caller/stream scope、当前有效 join、原子单元证明、visible heads 与连续前缀，并要求待发布 Snapshot 与该 Account
完整 current cut 一致。不新增读取操作、DTO、其它 stream 权限或跨 stream 位置比较；不改变一般首次单项 bootstrap、
一般 rejoin 的原规则。

**Withheld 链节点（normative）**：同一 stream 上本机托管成员无权取得完整 bytes 的位置不会进入本 Station 的
目标集，其后继的 `previous_commit_id` 因而指向本地未持有的位置。接收方对该项仍 MUST `dependency_missing` 零写入，
并 MUST 以 `ak.peer.committed_event.read.scan.v1` 拉取缺口：scan 对这些位置返回的 withheld 行（经已验证 authority
chain 验签、带 `event_id` 的 `StreamCommit`，不带 Event bytes）作为**仅用于连续性的链节点**保存——它推进持有
head 并参与 `previous_commit_id` 核对，但 MUST NOT 进入 canonical Event store、reducer、dedupe 或
`proof.event_digest` 重算，本地读取面对它同样只返回 withheld 分支。发送方对 `dependency_missing` 保留该项原件与逐项身份，按当前披露权
正常重试；该位置尚无首次耐久终局，已验证缺口补齐后同一 Commit 即可 `stored`，不重新写入同请求已经成功的位置。
每次仍先验当前 transport、origin binding 与复制权；复制截止线之后的缺口不构成新的历史权限。已有幂等记录及首次耐久成功结果的至少24小时保留下限不变（api-conventions §6.1／§6.2）；committed replication 本身仍不携带 withheld 项
（[`../models/relation.md` §4.5](../models/relation.md)）。
接收方只保存 exact source bytes，**不得**重做首次 admission、重签 `StreamCommit` 或创建第二轮 fanout。

**普通复制的逐项幂等与调度（normative）。** 外层是每次独立认证的传输批次，限 1..100 项、完整正文不超过 8 MiB。重试身份为 `K_item = (source_service_id, target_service_id, stream_ref, governance_generation, stream_position, source_commit.commit_id)`，绑定 `item_canonical_hash`（单项完整 JCS 的 SHA-256，包括 Event、source_commit 和适用的 genesis_event_id、welcomes、producer_signer_fact、join_grant）。不得裁剪、替换或重签原件。以上均是本地账本数据。

G 每次发网前按目标分流、按位置升序重验待投项。确证所有冻结依据均失效时原子取消，永不再发该项字节，迟到响应不能改写取消终态。没有已知有效依据且尚不能确定全部失效时，暂停该项和同流全部后继，不阻塞其他流。至少一项完整依据有效即可组包。先前的 `dependency_missing` 不表示授权未知，不得阻塞已知有权的后继终止项。超出预算时按序连续分批发送。

同一 request 的 `replications[]` 内 source coordinates 必须唯一；同一 stream 的项按 `stream_position` 严格升序，
receiver 按数组顺序验证。重复 coordinates 或同 stream 乱序在处理任何项前拒绝整个 request；不同 stream 的
连续性与失败互不回滚。外层认证、大小、Schema 或批次结构错误整包零写。H 逐项重验当前披露权，在流锁内优先检查同位有效异文：同一流、任期、位置有不同 commit_id 或不同原件的有效治理签名时，按 AK-INV-002 保留双证、告警并永久冻结该流。同一 Commit 的附属材料冲突（含变更 genesis_event_id）返回 `duplicate_conflict`，该项零写。

H 按本站作用域内的 K_item 在同一耐久事务记录 item_canonical_hash、`first_terminal_status`（stored 或 duplicate）、`storage_mode`（continuous_stream 或 private_termination_seal）及 Welcome 绑定、入队、ACK 或永久失效状态。开流加入原件须保留待锚定标志，流内保存本身不证明锚定。终局记录至少保留 24 小时，遵守 [API §6.1](./api-conventions.md)。这不缩短封口、分叉证据及 Welcome 去重和失效记录的独立保留义务。

- 尚无终局的缺依赖项在补齐后首次成功落盘记 `stored`。仅有私有封口且同站仍有待锚定前缀时按上文暂缓站级终局。
- 首次复制前已由 bootstrap 或 scan 连续安装相同原件时，幂等补齐合法有效且尚未入队的 Welcome 后记 `duplicate`。
- 保留期内同项同字节即使换批次、换下标，仍恢复首次终局，首次 `stored` 不改报 `duplicate`。不得重复归约或复活已 ACK、已撤权的 Welcome。私有收存成功仅结束该投递，不得阻止独立的共享流补扫。

只有经过 transport 认证、schema 校验和本轮授权求值后，对应数组位置在同序
`replication_outcomes[]` 中得到 `status="stored"|"duplicate"`，source 才能把该 Event / destination intent 置为 terminal
`delivered`。`rejected` 保持 pending 或按 reason 的确定性策略终止；HTTP 2xx、顶层 branch、写入 socket、
`sent_at`、attempt count、batch receipt 都不是逐项 delivery evidence。此处没有顶层
`accepted[]`／`duplicate[]`，也不得把 replica persistence 称为新的 accepted finality。`pending_route`、
`pending_delivery`、`delivered`、`cancelled_authority_lost` 是 Realm Event fanout 的封闭 target 状态；其中前两者
计入 pending，后两者不再欠投递。本地 canonical acceptance 不表示所有 remote target 已交付；source 当前没有
未结 fanout intent 也不表示 destination 当前仍持有 Event 或 Realm 历史完整。

`replication_outcomes[]` 与输入等长、同序，数组位置已经唯一关联输入项；每行只携
`status`，拒绝时再携 `reason_code`。`index`、`committed_ref`、destination 或其它 request echo 都不增加验证或
幂等能力，MUST NOT 出现。G 只按该次精确请求的有序列表关联已认证响应，下标不得跨请求沿用。失答、无法唯一关联或结果数量不符时不据此确认任何项。已确认项立即结清，后续只重组未终结且当前有权的项。

target 状态的读取面 MUST 不泄露成员拓扑：未知 Event 与不可见 Event 使用同一 `not_found`，且只有调用者按当前 Realm membership / history / plaintext visibility 规则可读取产生该 target 的 joined-member ActorId routing projection 时，对应 row 才可携带 service 身份。

### 4.5 Stream replication

扫描请求一次只覆盖一条获准 stream。

#### 4.5.1 查询抗枚举

未知、未授权、隐藏 stream 和超出 retention 的起点使用统一最小披露失败。

#### 4.5.3 有界分页

每页同时受 item count 和 canonical byte 上限约束，cursor 绑定 exact stream 与 caller。

#### 4.5.4 项目头新鲜度

H 与 G 同站时，新建与每项协作均在同一权威切面裁决，无缓存宽限。异站时，H 只将本地至少有一个活跃成员客户端或运行端已激活项目视图的普通项目纳入刷新池。最后一个会话退出即停。按站对固定节拍合并项目，刷新间隔宜短于单调预算并预留有界抖动和传输耗时。浏览项目与使用私人流共用该节拍。私人创建、聊天、通话起止和重试不得触发额外请求或改变批次。该机制不隐藏项目在线时长或进出刷新池的长期相关性。

1. H 使用原站际签名和 `POST /_arkret/peer/streams/scan`，按 `project_head_query` 发送 `query_kind="head_freshness"`、一次性随机 16 字节无填充 base64url `request_nonce` 与按 UTF-8 字节序升序排列的不重复 `realm_ids`。每批 1 至 256 个普通项目。请求与响应的未压缩 JSON UTF-8 分别不得超过 16 KiB、64 KiB。超量分批，禁止夹带 Sidecar 标识、成员或业务动作。
2. G 在求值切面逐项核对当前治理任期和 H 的复制接收资格，按原顺序逐项返回最新已接纳 StreamCommit 的 Realm、任期、位置和 ID。无权、不存在、非普通项目或本端非当前权威时，均只回该 ID 与 `status="restricted"`。不返回 Event、游标或签名者材料。G 将 H 的完整 Station ID、请求随机数、求值时间、到期时间与整组结果绑定为 `project_head_freshness`。按既有 detached-object signature 规则只排除 signature，以 `ak.project_head_freshness_signature.v1` 为域由 G 当前授权服务密钥签名一次。
3. H 先验站对、未消费的随机数、签名、时间及一一对应的有序集合。批次不可信时不更新。每个可见项独立核原治理链与高水位，持久记录任期、位置和 Commit ID。回退、同位分叉、旧任期、缺口、受限项、策略或成员材料不全时，只暂停该项目。新鲜 head 不能代替有序复制。追至该位置并核连续性后，才可按同一串行切面放行。超过并发或重试预算不能续期。
4. G 每次按新 `request_nonce` 重新求值。H 按[协议时间总表](../conformance/scalability-constraints.md)的 `ak.time_tolerance.project_head_freshness.v1` 核对 G 的 `evaluated_at`、签名寿命与本机截止。H 自发送前开始单调计时，验签并一次性消费该批次随机数。收件时的剩余可用时间取本机预算减往返耗时、签名寿命减往返耗时、`expires_at` 减本机收件时间、各上游剩余量的最小值。非正即拒。每次复用必须仍在此本机单调截止及原墙钟截止之前。过期即停，缓存、转发和重启不续时。时钟回退或基准丢失时暂停至下次可信求值。交接冻结立即废止旧任期证明。H 本地撤权立即生效。

## 5. Authority discovery 与 handoff

Invite、Directory、DID route 和缓存 endpoint 只提供 locator candidate。治理身份由 Realm genesis 和连续的 old→new
双签 handoff chain 证明。

计划 handoff 仅适用于 [迁移边界总表](./authority-commit-log.md#82-迁移与交接边界总表normative) 允许的治理对象；Human／用户管理 Agent PCR 与 Direct 均不得进入。计划 handoff 前，new Station 必须导入 typed snapshot、所有 stream heads/tails、idempotency index、outbox 和公开
MLS state。Handoff transition 绑定私有 full-stream-head manifest digest，但公开 bundle 只暴露 Realm stream head。
旧方在 cut 后永久拒写，新方从每条 stream 的各自直接后继位置开始。

没有完成 handoff 且旧方永久丢失时，同一 Realm 不允许自动选主或备份 takeover；只能保持可验证只读，
或创建新 successor Realm。

### 5.0 Authority locator

Locator 是候选网络位置，不是 authority proof。

### 5.3 Authority bundle

Bundle 从 genesis 起返回连续 generation chain 和 current Station。

#### 5.3.1 有界加入引导（normative）

Invite 和 Directory 只携带 locator candidate；申请方 Account Station（或对应校验 Station）必须自行请求并验证 nonce-bound bundle，并仅向客户端交付经验证的准备上下文（`self_prepare_response_body` 含 `request_id`、`authority_bundle` 与 `mls_activated`，不另设外层重复 `realm_stream_head`）。

## 6. 隐私

个人 Sidecar 的唯一治理站是用户归属站 H；站际链不得传递其创建记录、握手、密文、历史、队列或恢复材料。来源项目的治理站 G 只取得项目实际访问或发布所需事实。复制 API 对隐藏 stream 的存在、head、position 与 timing 均保持相同的拒绝行为。

### 6.3 DID route privacy

DID route 更新不得泄露隐藏 stream inventory，也不得取代已签 handoff。

## 8. 失败归一化

### 8.5 Failure normalization

错误响应必须避免区分 hidden/nonexistent/unauthorized Realm 或 Sidecar。

## Account Device historical signer fact transport (Normative)

committed_replication 每项按 Schema 携带适用的 producer_signer_fact。当原sourceCommit有producer_signer_fact_digest时 MUST 恰携一份fact；缺digest禁带fact，原Event仍完整逐字不变，approval_signatures、完整producer_device_evidence/Service audit闭包仍不复制。Direct 五槽原子复制复用相同嵌套载体，含末槽单叶 Genesis。各事实与五项原件同事务安装，公开群状态材料按摘要解析，不内联复制。local governor 的 Human Account Device／Realm Device 普通业务来源同样必须按已登记的 account_device／realm_device 分支冻结并运输；不得因未走authority_forward而缺供材，也不得据此披露私有 realm_control 原件或位置。


现 ak.peer.committed_event.read.scan.v1 专用peer_stream_scan_response_body保committed_events/readable_floor/truncated顺序，最后required producer_signer_facts。每个合法Full且按生产者类别及用途必须携带事实的 Account Device、Realm Device 或 Service row恰一有序 `historical_producer_signer_fact`，顺序与页内对应 Full 行的 stream_position 严格 1:1 一致，目标四坐标直接由配对的原 Commit/Event 行导出，不再套外层 `{target, producer_signer_fact}` 包装；其它Full producer、withheld/redacted、不可读 row 禁带。缺/重/额外/sibling/隐藏rowfacts整页零安装。扫描请求RFC9421签名不认证response metadata；消费者 MUST 独立验原GovCommit内容ID/签名/治理chain和factdigest、原Event Ed及合法披露，不能因请求signed或transport success便标verified。

membership bootstrap从现签名snapshot＋获准stream tail补材，coldscan/backfill与后续普通replication沿同一原件/fact验证；snapshot current不替代原事实，无第三客户端target来源。self scan/AccountSubscribe wire形状不变，Station只在服务面验证并retain后供既有历史query。不能保留任何可安装Full Event/Commit却绕过fact检查的peer/bootstrap补材支路。

现 `ak.peer.invites.command.submit.v1` 的定向加入前通知复用 `invite_delivery_request.producer_signer_fact`（紧随原 `invite_commit`），并在请求末尾必携单元素字典 `invite_delivery_request.endpoint_auth_bundles`（`minItems=1`、`maxItems=1`）。定向账号 Invite 只能由 Human Account Device 原签。原 Commit MUST 携带摘要；单向 peer 投递无缓存协商往返，请求 MUST 恰携同事务保留的原 fact 及与其 `endpoint_bundle_ref` 精确对应的唯一原 `EndpointAuthBundle`（单项规范 JCS 不超过 262,144 字节，整包请求不超过 8,388,608 字节）。发送方从首次准入归档读取原 fact 与原包，不采用 current key、今日时间或重新签名；归档缺原 fact／原包时在落箱或发送前以 `temporarily_unavailable` 失败关闭，超预算时在冻结发件箱前以 `payload_too_large` 拒绝。接收方免除的是原站实时活性重验与入群前 Realm 成员闭包扫描，但在任何一次性引介码绑定、持有人配额或私有状态写入前，MUST 独立验证原治理 chain、Commit 内容 ID／治理签名、fact digest、`endpoint_auth_bundles` 唯一条目的 `0x01 || SHA-256(JCS(bundle)) == endpoint_bundle_ref == producer_signer_fact.endpoint_bundle_ref`、历史切点 `producer_signer_fact.accepted_at` 上的静态 `VerifyUserAuthBundle`、导出公钥与 fact 一致及原 Event Ed，再按既有 exact invitee AccountId、Destination Station、invitation binding 与私有 receive policy 门处理；缺包、多包、错引用、超预算、目的站不符或验签失败均零写入拒绝（缺治理依赖返回 `temporarily_unavailable`，结构／字典违规返回 `schema_violation`，超限返回 `payload_too_large`，密码学或授权链失配返回 `signature_invalid`）。该最小来源元数据与单条设备用户授权链仅向既有 exact invitee AccountId 的 Station 定向披露，不夹带其它设备或成员历史，不授予 Realm 成员身份、PCR history、其它 stream 或第三方查询权限。邀请未接受的接收方 MUST NOT 借 peer scan 获取 fact 或授权包。self dispatch wire 不变，本地已接受分支可复用本站准入归档中的原事实与原包。验证通过后接收站仅可将不可变 `EndpointAuthBundle` 存入站点静态包归档；`producer_signer_fact` 与 `endpoint_auth_bundles` 均不进入 holder invite delivery typed current value，也不成为客户端的新 target 来源。设备事后轮换或撤权不改变历史已接纳原签事实；跨站重试在邀请 `expires_at <= now` 后不得物化过期条目。

原body/per-result/query/page预算不扩大；peer scan不足预算缩连续prefix，不跳position，replication减batch。Direct registered五项超预算全拒不得partial；原floor/history/membership/MLS/reference disclosure gates全保留。Outbox从原事务持久fact逐字构造，发送时原fanout basis仍需合法；source fact不延长投递权。

本条款复用检验向量 `ak.vector.signer_key.historical_commit_coordinate.v1`；签名字节夹具仅证明密码学转录，不替代原接纳事务与实际交接验证。

Realm Device 业务复制沿相同 Commit digest 检查，原 fact 必须是 realm_device 分支；其 key 来自接纳时所属治理方冻结的控制状态，不读取 foreign Account evidence，不公开 realm_control 流。

### Owned Agent 的成员资格联动

本面 MUST 执行 [Actor 的同切面失权规则](../models/actor.md)。新复制与旧 outbox 实发均须排除失权 Agent 的 basis。仅在同站仍有其他独立完整有效 basis 时继续对应投递。发送 controller 自身终止事件的特殊授权不延伸给 Agent，禁止以派生失权伪造 Agent membership Event。

### 通话失权离会的复制

对治理站原生签署的孤立 roster leave，副本和离线独立验证者按接纳时任期核验 call_service 历史原签、Commit 绑定、无 media_assignment_ref、原名册修订及精确端点。禁止将该分支用于 join 或组合写。失权材料只在治理站留存，副本不得据此索取私人证据。普通客户端继续按已绑定本站的可信结果消费，不新增独立审计职责。

### 跨站提交响应与终局拒绝

`ak.peer.events.command.submit.v1` 请求保留原签绑定的 `submission_kind`。响应禁止该键。发送端须按请求类型核对唯一的响应分支，`authority_forward`、`committed_replication`、`registered_atomic_unit` 分别要求 `response_body`、`replication_outcomes`、`outcome`。缺失、混合或错配均不得确认成功。

本域 Event 提交与跨站转发中，原签 `scope_ref` 与目标权威作用域不符时返回 `failed_precondition` 和 `scope_ref_mismatch`，零写入。该 EventId 终局 `no_retry`，发件箱必须停止重投。业务仍需执行时须读取目标的真实作用域并构造、重签新 Event。录制状态转换的 `recording_state_transition_invalid` 同样不得重投，须按[捕获状态机](../crypto-media/call-state.md)重新读取当前状态。
