---
title: Scalability Constraints
status: candidate
normative: true
stability: v1
updated: 2026-12-02
see_also:
  - ../sync/authority-commit-log.md
  - ../sync/service-http-binding.md
  - encoding.md
---

## 0. 规范语言

本文关键字按 [normative-language.md](./normative-language.md) 解释。具体 schema 中更小的上限优先；实现不得放宽本文硬上限。

## 1. 目标

本文件限制 parser、authority admission、逐 stream 复制、snapshot、projection 与 MLS transaction 的最坏成本。

## 2. 通用 Wire 上限

| 项 | v1 硬上限 | 规则 |
| --- | ---: | --- |
| canonical Event | 1 MiB | 超限 `payload_too_large`；大正文/附件走 Blob。 |
| canonical StreamCommit | 256 KiB | Commit 不复制 Event payload、state root或 reducer effects。 |
| 非流式 JSON request/response | 8 MiB | operation registry 标为 non-streaming JSON 时适用。 |
| 非流式 HTTP message content | 16 MiB | 完整解析/JCS 前停止读取。 |
| 单 header value / aggregate | 8 KiB / 32 KiB | 专用字段可更小。 |
| path + query | 8 KiB | 大 selector 使用注册的 POST body。 |
| Event `semantic_refs[]` | 128 | typed business refs；不存在 predecessor/actor-chain refs。 |
| 一次 authority submit | 1 Event | v1 不定义通用 Event batch原子提交。 |
| stream scan page | 1,000 Commits | 一次仅一个 `stream_ref`。 |
| authority generation | unsigned 64-bit | 严格单调；不能回滚。 |
| stream position | unsigned 64-bit | 每条 Realm/Sidecar stream各自从 0 连续递增。 |
| canonical JSON/CBOR嵌套深度 | 64 | 超限 `structure_depth_exceeded`。 |
| deterministic CBOR单 map/array项数 | 65,536 | 解码器在分配前检查。 |
| Cursor 解码体 | 4 KiB（4,096 字节，含等号） | 计入完整 canonical JSON 的 UTF-8 字节，包括服务私有字段。前缀与 base64url 编码开销另计；各 transport 仍执行自身更小的上限。 |

### 2.1 三层大小边界（normative）

Event canonical bytes、operation canonical body、HTTP wire bytes 是三个独立测量对象，三项上限同时成立。

#### 2.1.1 Event（1 MiB）

测量完整 producer-signed Event canonical JSON。Event没有 `unsigned`、`producer_revision`、`hlc`、`domain_refs`、`commit_authorization_state`、`commit_base`、`preconditions`、`expected_commit_id` 或 `requirements`。

#### 2.1.2 JSON operation canonical body（8 MiB）

在 schema validation 前执行有界 parse，在需要 transcript/JCS时再测 canonical body。更小 operation上限优先。跨站 MLS 转发按完整正文计入 base64url 材料、Event 与生产者证据；超过本预算时以 `payload_too_large` 拒绝，正文在预算内才执行材料成员校验。

#### 2.1.3 HTTP wire message content（16 MiB）

去除 HTTP transfer framing 后按 message content 字节计数。非流式 JSON 的 wire 上限包含等号；Content-Length 超出上限时在读正文前拒绝，无可用长度时增量计数，发现再多一个字节即停止并返回 `payload_too_large`。未超限仍须通过独立的 canonical body 与 Event 检查。

#### 2.1.4 Content-Encoding（normative）

对于 `body_class=non_streaming_json`，request 与 response 的 `Content-Encoding` MUST 缺席。收到带此 header 的请求（包括 identity），在适用的头部校验与无需正文的认证之后、长度预检及读取或解压正文之前，MUST 返回 HTTP 415 `unsupported_content_encoding`。流式与 Blob 适用各自 binding；见 §2.1.7。

#### 2.1.5 二维 batch 与 pagination（normative）

同时限制 item count 与 bytes。加入下一项会超过任一上限时，按 operation 的合同分页或拒绝，不得截断单个原子 item。

#### 2.1.6 固定值与 Describe（normative）

协议硬上限不能由 Describe放宽；部署可以声明更小值。

#### 2.1.7 Streaming 与 binary 例外（normative）

流与 Blob使用各自 frame/chunk上限；例外不改变单 Event/Commit限制。

#### 2.1.8 实现顺序（normative）

先执行头部、编码和长度边界并有界计数。RFC 9421 签名操作按照 [服务 HTTP §8.2](../sync/service-http-binding.md) 在业务 Schema 前核验摘要、规范字节和传输签名。普通 JSON 仍按有界解析与 JCS 计数处理。随后检查业务 Schema、canonical ID、producer proof 和 authority admission。

#### 2.1.9 错误语义（normative）

确定超限返回 `payload_too_large` 或 schema定义的 `limit_exceeded`；暂时资源不足使用 retryable错误，不创建 Realm pending state。

#### 2.1.10 明确否决

不得通过截断 refs、拆分一个 StreamCommit、把多个 stream合成总 position或接受部分 MLS Commit+Welcome事务来规避上限。

### 2.2 Protocol-level time tolerances（normative）

协议级时钟容差的唯一机器真源是
[`contract-registry.json#protocol_time_tolerance_registry`](../../artifacts/registry/contract-registry.json)。
实现 MUST 按场景标识读取容差，不得从本页、某份 schema description 或 fixture 私自复制数值。
容差条目只定义量值；方向由场景单独定义：

- `ak.time_tolerance.approval_approved_at.v1` 是单侧 future guard，只拒绝超过未来上界的
  `approved_at`，不得据此给过去时刻增加宽限；
- `ak.time_tolerance.temporal_constraint.v1` 对未来的 `not_before` 与过去的 `expires_at`
  使用同一量值，边界包含在可接受区间内；
- `ak.time_tolerance.blob_presign_ttl.v1` 对未来的 `issued_at` 与过去的 `expires_at`
  使用其独立的短窗口量值，边界包含在可接受区间内。

设备候选签发、证书签发、复确认、端点活性、领取请求及策略重发分别见[设备生命周期](../crypto-media/device-lifecycle.md)。账户证明和擦除申请取回分别见[DID](../identity/identity-did.md)与[账号生命周期](../identity/account-lifecycle.md)。[HTTP 签名与 DPoP](../sync/service-http-binding.md)比较整数秒，注册表中的毫秒向量检验归一化比较，不允许小数秒上网。[WebSocket 挑战](../sync/websocket-binding.md)不附加偏差。

部署参数（例如 `revocation_index_propagation_max_ms`）不是协议时钟容差，MUST 显式声明，
不得把上述任一量值当作未声明部署参数的隐式缺省值。
Blob presign 的撤销判定按 [Blob §5.4.3.1](../crypto-media/media-and-blob.md#5431-撤销判定与交付点normative)
使用当前权威状态，部署传播窗口不得用于放行。

## 3. 授权与 Capability 上限

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| Event `semantic_refs[role=authorized_by]` | 64 | 只携带业务所需 exact refs；current authority仍在 commit位置求值。 |
| capability constraints | schema定义，默认≤64 | 未知 critical constraint fail closed。 |
| join policy gates | 16 | gate id唯一。 |
| authority handoff chain item | 每代 1 | generation严格+1；同代互斥项为安全故障。 |

授权缓存必须绑定 current authority generation与领域 revision。相关 committed state变化后立即失效。

## 4. Authority commit 上限

Authority commit 预算如下：

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| 单 stream并发 head CAS | 1 winner | 相同 predecessor并发提交只有一个成功。 |
| 单个治理任期内同一 stream、同一位置的有效 Commit | 1 | 两份不同的有效 Commit 构成治理站双签；冻结范围见[联邦故障规则](../sync/federation.md#4-完整性与故障)。 |
| 私人 Sidecar 数 | 部署配额 | 由主人 H 按完整 AccountId 原子计数，不按来源 Realm 或跨站累计。并发创建不得超额，暂停、转独用及来源失联不释放，首次不可逆终态仅释放一次并保留唯一性记录。 |
| Realm State Snapshot 单次响应 | 8 MiB | 完整响应含外层证据与游标。entries 数组另限 4 MiB。 |
| snapshot manifest streams | 可见集合基数 | 同项目的业务流及获准控制流，独立私人快照仅一条。逐流精确匹配，页数不得替代首包验算。 |
| handoff manifest streams | 可合法交接的完整集合 | 私有传输覆盖全部 stream heads，不公开隐藏 stream。 |

### 4.1 Realm Snapshot 硬容量预算

每笔候选提交在同一可串行化边界校验全部受影响行、固定槽和首包。常规行的 JCS 字节数不超过 1,048,576，call_roster 和 call_moderation 分别不超过 4,190,000。新 join 写后名册最多 1,000 腿且不超过 4,100,000 字节。新 join、新增 ban、stop_track 后治理行不得超过 350,000 字节。同一在册腿首次 kick 后到下次新 join 前不得重复增容。每腿净增上界 3,823 字节，另留 4,500 字节给行公共字段，合计 4,177,500 字节。超过行门返回 409 failed_precondition，reason_code 为 state_entry_limit_exceeded，零写入。

pin 和 message_reactions 每行最多 4,096 个活跃条目，先到行字节上限即停止新增，允许移除。每个私人 (realm_id, strand_id) 的 sidecar_exchange_controls 最多 4,096 个独立 dot，仍须满足单行上限，原件留在私有审计流。actor_profile_realm_override 仅保留六条允许路径各自最后一次赋值或移除所依赖的完整原件，按 dot 去重后至多六件，依接受顺序重放。已被逐路径覆盖的个人资料断言、同成员同段被显式替换的身份断言与已匹配解除的审核断言仅按已提交检查点折叠，保留审计原件和现行修订。已安装水位及以前的旧输入仅作幂等核验，禁止并集回灌。迟到的引用按原件核验，重放后的 CAS、继续写入结果与披露范围须一致。

令 L = 4,194,303。W 按完整存储范围计，私人 Sidecar 单流独立计，排除 message_revision。普通行权重为 JCS 字节数加一。普通协作 Realm 创世即计入三个制动槽 realm_freeze、realm_archive、realm_tombstone 各 1,048,577，不重复计实占。私人 Sidecar 不计禁止写入的三个制动槽。两类 Realm 各自的非终态通话最多 16 场，每场从创建起以 9,428,579 代替 roster、moderation、state 三槽实占。首次终态原子改计留存实重，重放不重复释放。按所有变更行汇总差额，禁止并发复用旧余额。恢复时按同一切面重算。

- W 不增加且未超过 2,048 × L 时通过容量门。制动动作和已计费三槽内的离会、首次踢人、解禁及终结按净变化判断，不豁免权限或生命周期检查。
- 正增长退群、移除成员、撤权、裁剪、归档和墓碑可使用至 2,048 × L 的空间，其余正增长只允许至 1,984 × L。超过相应上界返回 409 failed_precondition，reason_code 为 snapshot_capacity_exceeded，零写入。可在未冻结时先执行合法缩减再重试，冻结后只允许既有豁免动作，禁止自动解冻。冻结不等于逐项撤权完成。
- 相邻两页行权重和必大于 L，故 W 上界排除第 4,097 页。入群或签发非预览历史前，还要验证所有可签发清单、heads、floors、依赖引用、外层证据及最大游标和签名组成的各完整首包均不超过 8,388,608 字节。历史窗口无法满足时只允许 preview_only，禁止截断。每次响应按最终字节复验，分页规则见 [快照 §3.1](realm-state-snapshot-schema.md)。

Account baseline 分页不能替代同切面的 Realm 清单和全部页。恢复时可在原游标有效期内续读，授权收紧或校验失败即丢弃暂存页。只有清单和全部页验证完毕才能原子安装，并从各自原 head 接 tail。不得要求受限成员补取不可读前史来重建 current。

### 4.2 Progressive authority-commit Backfill Profile

渐进恢复固定为：验证 current authority bundle → 验证 typed snapshot → 对每条获准 stream 从 snapshot head 逐 position 补 tail。单条 stream 失败不允许从其它 stream 推测缺失 Commit，也不阻塞无关 stream。

## 5. Space / Relation / View 上限

| 项 | v1 默认上限 | 规则 |
| --- | ---: | --- |
| active Space / Realm | 5,000 | 超限分页或拒绝创建。 |
| active Relation / object | 10,000 | projection必须分页。 |
| View page | 1,000 | cursor绑定 selector与 current revision。 |
| Message attachments | 32 | 大内容走 Blob。 |
| inline text | 256 KiB UTF-8 | 超限使用 long-text Blob。 |
| Space nesting | 8 | typed reducer在 commit admission时拒绝成环/超深。 |

## 6. E2EE 与设备上限

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| KeyPackage claim batch | 100 | 每个 claim一次消费。 |
| MLS Welcome deliveries / submission | 1,000 | 与 `ak.mls.commit`原子全成或全败。 |
| Welcome ciphertext | 1 MiB | 每 recipient独立测量。 |
| MLS public tree material | 每项解码后 4 MiB | GroupInfo 与 ratchet_tree 随提交内联；编码后的完整 canonical 请求仍限 8 MiB，不得经 Blob 旁路。 |
| epoch gap 恢复 | 32 | 更大 gap 使用 snapshot/public-state 与已持有的本地 MLS state；服务器不交付 epoch secret。 |
| active push routes / device | 16 | Account-private delivery限制。 |

### 6.1 身份、邀请与推送隐私窗口

Invite/Directory只返回有界 authority locator。Push payload不携成员表、hidden stream head、消息正文或MLS secret。Locator/notification过期后重新从 own Station解析。

## 7. Retention、Snapshot Pruning 与 Tombstone 上限

治理 Station可以按 policy裁剪 raw payload，但必须保留可验证的 Commit连续性、typed tombstone/stub、snapshot history floor和必要审计 ID。裁剪范围之前不可读取不等于 position gap。

Snapshot SHOULD 至少保留当前和一个前代有效 manifest。Planned handoff snapshot必须覆盖全部 stream heads、current typed state、Event/Commit/stub幂等索引、replication outbox和MLS public/Welcome queue；不得包含 member private keys。

### 7.1 current state 的边界

实现内部数据库表与索引不是 wire contract。Event、snapshot、query 与 proof 只暴露各领域 schema 明确定义的 typed result，不暴露通用 state model、dot、root 或 projection operation。

## 8. 错误语义

结构性超限永久拒绝；authority暂时不可用返回 retryable状态；expected revision/head竞争返回 conflict并要求调用方基于新 current重签或重试。拒绝和 retryable都不产生共享 pending Commit。

### Welcome 收件人发现窗口

Welcome 通过 recipient-scoped `MlsWelcomeDelivery` queue 读取，默认 page 20、最大 100，按 `welcome_id` 幂等并显式 ACK。

### 8.1 self operation 预算与通用错误

own Station必须在 service describe公布更小的 rate/page预算。`rate_limited`、`payload_too_large`、`conflict`、`not_found`与 retryable unavailable状态不得被客户端解释为 committed；只有返回并验证有效 StreamCommit才可推进共享状态。
