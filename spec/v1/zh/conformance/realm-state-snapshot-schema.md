---
title: Realm State Snapshot Schema
status: candidate
normative: true
stability: v1
updated: 2026-10-22
sidebar:
  label: Realm Snapshot
---

# Realm 状态快照

规范关键字按[规范语言](./normative-language.md)解释。机器契约为
[`realm-state-snapshot.schema.json`](../../artifacts/schemas/realm-state-snapshot.schema.json)，bootstrap 与治理
Station 更换规则见[治理提交日志](../sync/authority-commit-log.md)。

治理站每次读取 head 必须重新核权。调用方、授权与披露范围、治理世代、所有可见流头及 readable_floor、完整 current 和签名资格均不变且已签原件仍有效时，MUST 直接返回该原件，不进入签发写事务。任一项变化必须重新物化，不能仅比较主流头。并发同切面签发须合并。

## 1. 目的与边界

Snapshot 是加速恢复的派生物，不是真相源。真相源是 producer-signed Event 与当前治理 Station 签发的
StreamCommit。Snapshot 必须绑定 Realm、authority generation、签发时各个可见 stream head、全部状态页的有序摘要、对应 history floor、创建时间和 Station proof。closed wire 成员是 `snapshot_id`、
Realm 快照才有的 `realm_id`、`governance_generation`、`snapshot_kind`、可选 `history_basis`、`visible_stream_heads[]`、`total_entry_count`、`page_digests[]`、
`retention_and_history_floor`、`created_at` 与 `signature`。v1 没有额外的 sections、chunk/chunk digest、
state root 或 Blob 引用层；不得把旧 replay 容器作为此 schema 的兼容分支。

`snapshot_kind="full_recovery"` 的同 cut 基线用于 join、新设备、缓存修复、跨站副本 bootstrap 及 planned
handoff；历史窗口只使用 `snapshot_kind="stream_history"` 的独立原签 basis。受限成员不必下载 floor 之前的治理历史；分别读取多项 current 与 heads 不能替代这个
一致截面。Account current baseline 冻结账号发现和各 channel 的交付进度，不承诺同一 Realm 的完整 typed
rows、逐流 heads 与 floors，也不承载原治理签名，MUST NOT 替代 Snapshot 或历史窗口的 exact basis。
Snapshot 不授予写权限、不交付 MLS 私钥，也不替代当前授权、最终交付门或 handoff 的完整私有迁移。

首包和每次续页各自遵守 [单次响应与状态容量预算](./scalability-constraints.md#41-realm-snapshot-硬容量预算)。清单核心去掉 snapshot_id 与 signature 后按既有内容寻址规则生成 snapshot_id，签名域仍为 `ak.realm_snapshot_signature.v1`。清单的 total_entry_count 是无符号十进制总行数。page_digests 按页序记录 1 至 4096 个 `sha256:<64hex>`，分别覆盖对应 entries 数组的 RFC 8785 字节。

这是一项有界 Realm 的容量选择，不能解释为无限消息存储保证；客户端职责简化不解除服务端的容量门。

## 2. 可见 stream heads

Realm 目录页和加入引导只列同一 Realm 的业务流与获准控制流。独立 Sidecar 的快照仅列自身，不能混入 Realm 的流头、历史下界或恢复资格。

`visible_stream_heads[]` 对该快照范围内接收者获准读取的每条流分别记录 `stream_ref`、
`stream_position` 与 `stream_commit_id`。验证方 MUST 对照同一签名切面下该类型的已登记且可见集合逐一比对，拒绝重复流、缺项、越权控制流、跨项目混入及私人多流。不同 stream 的 position 不能比较，也不能由数组顺序推导总序。

普通 joiner 的 snapshot 只列出其当前可见 stream；因此它只能验证这些 stream 的连续性，不能证明隐藏
Sidecar 不存在。planned authority handoff 使用单独的私有 full-stream-head manifest，不能从公开
authority bundle 或普通 join snapshot 获得隐藏 stream 列表。

## 3. Typed current rows

`entries[]` 的每个元素必须是 `current-state.schema.json` 的 closed typed result；
其 selector、revision 和 value 由各 family 的 schema 决定，不额外包一层通用 row/chunk。当前治理 Station
必须从同一 durable cut 读取本用途覆盖范围内全部可向该请求者披露的 rows、`visible_stream_heads[]` 和 stream floors，
不得把无权 Sidecar 的 row、head 或 floor 混入；同一完整 typed subject 不得出现两个 current row。
接收方须按 current-state 的认证外层坐标和该 family 固定的来源规则定位可见 head 与 floor。普通 Realm 业务行绑定该 Realm 的业务流，独立 Sidecar 历史行绑定 `history_basis.stream_ref`，其它具名来源由已接纳的对象创建原件确定。compact row 仅含 selector、revision、value；验证原 Realm/stream 属于本次可见范围，revision 的位置不晚于**该 stream** 的可见 head；不得以未验证 selector 或同值 position 猜来源。可读取到
revision 所指 Commit 时还须逐字核对其 stream、commit id 与 position。落在获授权 history floor 之前的
row 由当前治理 Station 的这份签名 snapshot 承诺，不能要求受限接收者下载不可见前史来补证；
范围或坐标不一致时整份丢弃。

Relation 使用已登记的 `relation` result：selector 是完整 `primary_conflict_domain`，
value 是该 domain 唯一的完整当前 Relation（含 active 或 tombstoned 状态），不另造按 RelationId
选取的 current 身份或冲突集合。其已验源流 MUST 等于当前 value 的源作用域；
除源 Realm 成员可见性外，完整 row 还 MUST
满足 [`../models/relation.md` §4](../models/relation.md#4-跨-realm-引用) 对两个 endpoint 的
reference-disclosure 要求。无权、未知或不可证明可披露的 endpoint 不得通过 Snapshot 泄露；
该完整 row MUST 省略，不能将 locked stub、部分 Relation 或未授权 target-side reverse edge
写入 canonical `entries[]`。重取旧 Snapshot 时也必须重新执行同一披露判定。

**状态与内容分离**。唯一内容族 `message_revision` 禁止进入任何页。G 和 H 继续维护该行，聊天历史以逐流扫描和单条精确读恢复。状态安装不得推进历史扫描或已下载水位。撤回可单独下发 object_redaction。其余状态按成员、scope 与各族附加门披露，状态来源修订可早于历史下界。
`message_reactions` 还 MUST 满足目标 Message 当前可读且未撤回；不得利用该状态行绕过目标的 history floor、scope 或 redaction，亦不得披露受限 opaque tag 计数。按[最新载体及目标双重可读规则](../sync/current-state.md)判断。可读时获准活跃聚合的来源修订可早于下界，不附旧负载、原件或密钥。客户端先验清单、页、来源与目标，正文获准显示前不得展示关联。按原键移除，撤回、失权或过期即停显并清理可见关联。安装不推进历史水位。
重取时逐页重验当前可披露范围，任一已承诺行不再可见则拒绝整次读取。
承担归约职责的 Station 从 snapshot 边界之后的逐 stream tail 继续运行同一 typed reducer；普通客户端安装可信完整 typed current rows 与原子 checkpoint，再连续承接可信 current 更新，不新增领域归约职责。不得用 generic patch、
current state merge 或 wall-clock last-write-wins 修补差异。`entries: []` 仅在该 cut
确实没有可披露 current row 时合法；它不是要求另取 chunk 的占位符，也不能证明隐藏 row 不存在。

### 3.1 排序、传输与安装

1. 逐行取已验证来源流、selector.kind、selector。依次按来源流 JCS 字节、kind UTF-8 字节、selector JCS 字节升序排列，逐项无符号比较，禁止重复或附加排序字段。页 entries 贪心装入 JCS 不超过 4,194,304 字节的最长连续非空前缀。空集仅第 0 页为空，摘要输入为两个 ASCII 字节 []。
2. 首读返回 manifest 和 page（索引 0）。完整 JSON 响应超过 8,388,608 字节时只返回 manifest 与取第 0 页的 next_cursor，禁止改变页边界。页携 snapshot_id、page_index 和 entries，仅非末页携 next_cursor。self 的 head 开启新切面，按 ID 的 resource.get 省略 cursor 时重取历史首包，携带时只返回对应页。仅符合既有 self 省签条件时可省略清单签名。
3. peer 首包保留成员分支全部原证据，内层 snapshot 使用签名首包。续读请求回传原始成员参数、governance_generation、snapshot_id 与 cursor，响应仅有 request_id 和 snapshot_page，禁止夹带 content_intent。游标不可转用，绑定认证主体、来源站、请求标识（如有）、成员加入提交、原任期、流范围、快照、披露切面和下一页序号。按历史 ID 续读不得签发新切面替代原件。失权或不可披露统一 not_found。
4. 先验证清单，再按序核对页 ID、索引、摘要和游标条件。自第二页起，前页 entries 字节数加 1 加本页首行字节数必须严格大于 4,194,304。跨页延续严格排序检查。每页写隔离暂存区，释放该页内存。收齐所有摘要对应的页，核对总行数、范围及跨页依赖后一次原子发布。断线只按同一清单继续，拒绝时废弃暂存，不得推进任何安装水位。个人 Sidecar 的唯一创建行、单流 head 和 floor 约束对所有页合并后的集合生效。full_recovery 和 stream_history 不可互换。

## 4. 创建与验证

Snapshot 的 `signature` 使用 `ak.realm_snapshot_signature.v1`。按 [`encoding.md` §3.3](./encoding.md) 的四域统一规则，核心 unsigned projection 是从完整 closed Snapshot 同时删除 `snapshot_id` 与 `signature` 后保留的全部实际存在成员；验证方从完整类型化 `snapshot_id` 确定算法，对核心投影作 RFC 8785 JCS 重算核心摘要并与 `snapshot_id` 逐字节核对后，再将重算摘要注入并验证
`UTF8("ak.realm_snapshot_signature.v1\n") || RFC8785_JCS({context,signature_algorithm,verification_method,signed_digest,created_at})`
上的 64-byte Ed25519 签名（线路信封省略重复 `signed_digest`）。以下原治理证明由消费 Account Station 与独立审计者执行；普通客户端按
[server-trusted-results §2.1](../sync/server-trusted-results.md#21-普通客户端消费既有治理结果normative)
消费已持久接纳、绑定完整认证账号及本地会话的自己 Station 原件，不执行治理链、方法历史、治理签名或 nonce 验证。
当前 `/head` MUST 是 `snapshot_kind="full_recovery"` 且不携带 `history_basis`。历史窄对象 MUST NOT 进入 join/bootstrap/handoff 或 current 覆盖安装；其未覆盖项不表示缺失、删除或不可见。
当前 `/head` snapshot 的 `governance_generation` 必须等于 fresh current authority bundle 的当前任期，
其 `verification_method` 必须是当前 Station 的 service signing key。按已发出 `snapshot_id` 读取的历史 exact snapshot 可属于更早任期；
消费 Account Station／独立审计者必须由同一 fresh current authority bundle 的完整 genesis-to-current 历史链定位该 generation 当时的治理 Station，
以该 Station 在 snapshot 签署时有效的 exact service signing key 验签。未知 generation、链外 Station、旧 key 代签新任期均必须拒绝；
不能拿当前 Station key 替旧任期签名，也不能把已被取代的 snapshot 冒充当前 `/head`。

当前治理 Station 在同一一致性快照中读取 visible stream heads、`entries[]` 与 history floors，构造 canonical body，
计算 snapshot ID 并签名。消费 Account Station／独立审计者必须验证：

1. fresh current authority bundle 证明签名 Station 是 snapshot 的 `governance_generation` 当时的治理 Station；当前 `/head` 还必须处于当前任期；
2. snapshot ID 与 canonical body 匹配；
3. Station proof 的 domain separation 与 payload digest 匹配；
4. 每个 visible head 可由随后下载的同 stream tail 连续承接；
5. tail 中每个 Commit 的 Event、producer proof、authority proof 与 typed reducer 均有效。

普通客户端仍 MUST 验证完整 closed shape 与 content ID、请求 ref、Realm／scope／完整 selector、revision／generation、
同 cut 的 rows／heads／floors、逐流 tail 衔接及既有 checkpoint，独立执行 producer proof 自身一致性、exact historical
signer selector、MLS 与附件验证。历史 exact by-ref 的任期 MUST 与窗口 basis 一致，可以早于当前任期；它仅供该历史
窗口使用，MUST NOT 安装为较新 current 的替代品、回退已保存 head 或冒充当前 `/head`。

### 4.1 Exact 历史原件与当前披露权限

v1 在窗口引用发布前签发独立 `snapshot_kind="stream_history"` 原件；签名与 content ID 覆盖用途和整个
`history_basis={account_id,stream_ref,accepted_dependency_refs}`。锚点的 position 与 CommitId 由 `visible_stream_heads` 中唯一匹配 `history_basis.stream_ref` 的 head 推导；不得在 `history_basis` 中重复携带。
完整 AccountId 同时绑定认证主体和 Station；Realm、generation、exact ref 与窗口逐字一致。by-ref 请求仍使用既有
认证账号、Realm 与 snapshot_id 路由，不新增操作；结果的 signed coverage 必须匹配该窗口，`/head` 仅提供完整恢复。
跨站 Account Station 可经既有 `ak.peer.realm_join.read.bootstrap.v1` 的可选 `history_stream_ref` 请求源站当前 cut 的窄原件；省略时仍为完整恢复。请求必须绑定真实当前 membership Commit 与 member Account，响应的 signed Account／目标／任期须逐字匹配。接收站只归档原件及所需已接受依赖，不将此结果送入完整 bootstrap 安装；旧 cut 使用已保留原件，不能用此 fresh 请求替换已发窗口。

个人 Sidecar 的握手、历史与备份仅由主人归属站 H 验证。项目历史由实际治理站 G 按当前入群世代签发。两种依据的适用范围按
[Sidecar §6.1](../models/sidecar.md#61-私有握手历史与排队投递normative) 执行。

**selector 完备性（normative）**。治理方从签发切面物化目标流所有当时可披露的 typed rows，每个 selector 恰一次。签名承诺完整物化，不提供额外遗漏证明。必要且可披露的跨流来源须解析为原 accepted Event 与 Commit 四坐标，排序去重后与窗口及 `history_basis.accepted_dependency_refs` 逐项一致。head 与 floor 恰覆盖目标和有连续读取权的必要来源。目标 head 等于 anchor，所有行及来源均取同一切面。必要依据未齐只能预览，不得补入较晚的原件。

**个人 Sidecar 创建依据。** head 的 POST 请求体携带完整 `stream_ref`。按引用读取仅以路径中的 `snapshot_id` 定位原件，服务端重验同一账号和当前披露权限，客户端须核对已保存的流、快照与原签名。URL 不承载序列化对象。H 只在本流签发 `snapshot_kind="stream_history"`，任期为 `"0"`，流身份由 `history_basis.stream_ref` 指定。主人设备与有效 Agent 各自的 heads、floors 都只含本流一项。全部行取本流。唯一的定义行指向本流位置 0 的创建 Commit。`accepted_dependency_refs` 为空。按创建 Event 的同一 token 恢复 私人 RealmId，核主人、签名、H、位置及定义。后加入者仅按 [验签规则](../sync/server-trusted-results.md) 取得最小创世锚点，不披露早于其下界的业务原件，不新增 PCR 读取权。

H 在窗口有效期内保留原始依据。签发与每次领取均重核完整账号、当前端点、原准入世代、目标下界、所含各行和原签取材的披露资格。失权、换代、错配或依据不可用时拒绝整份快照。主人历史和 Agent 本次下界分别裁剪。来源项目和账号的状态变化不得改写已签切面。

完整恢复原件可以作为签发输入，但必须验证其来源和原 cut，从该 cut 得到上述完整 selector 集，然后由该 cut 的
治理权威签发新的原件和 ID；不得剪掉已发原件的组件沿用旧签名，也不得由接收 Account Station 冒充 foreign governor
重签。无法按该任期合法签发的历史 cut 只能使用此前已签发的窄原件或报 preview，不用当前 head 代替。

每次 exact by-ref 读取，Station MUST 在同一当前授权 cut 重验所有实际包含的 rows、heads、floors 及 exact
accepted dependencies，包括 membership、scope、history floor、retention 与 redaction。目标自身或真实依赖失权时
整份拒绝；未包含的无关 Sidecar 失权不影响目标 basis。值或 head 前进、新增可见流不要求改写历史原件。
MUST NOT 部分采用、删除失权组件沿用原 ID，或用另一 cut／Snapshot／裸 cursor 替换 basis。

未被窗口 reservation 引用的原件按完整恢复／逐流历史 coverage 分别有界保留，淘汰同一 coverage 的旧原件不得挤掉另一流正在使用的 basis；已引用原件仍受原 cursor 生命周期保护。

own Station 必须按 [client-sync §5.2](../sync/client-sync.md#52-state-at-window-start-limited-timeline-边界状态) 的 cursor 有效期保留原件；保留不覆盖
当前授权门。签发时已不能保证保留与披露的窗口 MUST 逐流标为 preview；签发后撤权导致 exact basis 不可得时，
读取使用既有不可用结果，客户端不得持久安装该 Account 帧或推进其聚合 cursor。重新同步须取得新的合法窗口；
不得将失败帧原地降级成成功。原件验证失败同样整份拒绝，不部分采用其 rows。

任一项失败时必须丢弃整个 snapshot，不能部分采用 rows。Snapshot 签名使签署时该任期的治理 Station 对
该 materialization 负责，但本身不提供独立 omission proof；随后 tail 的逐 stream 连续性只能
证明从各自已验证 head 起的后续 Commit 没有缺口，不能反证该 head 前被治理方隐去的 row。

## 5. Join bootstrap

邀请人服务器和 Directory 只提供候选 locator。Joiner 的 Account Station 向候选发送 fresh nonce，取得并验证
genesis-to-current 的 nonce-bound authority bundle，再从该 current governance Station 拉取 snapshot 与 joiner
可见的所有 stream tails。普通客户端经已持久接纳的自己 Station 按 §4 消费原件。邀请中缓存的“初始 Station”
或 genesis Station 不能覆盖已验证的 current authority；Station／独立审计者不因客户端职责简化而免除原治理验证。

## 6. Planned handoff

旧 Station 私下向新 Station 交付 snapshot、完整 stream-head manifest 及每条 stream 的缺口材料。公开
handoff certificate 只披露 Realm stream head 与 full manifest digest。新 generation 在每条既有 stream 上的
第一笔 Commit 必须以前一 generation 导入的该 stream head 为 `previous_commit_id`，位置加一；它们彼此没有
统一的“handoff 后第一笔”顺序。

若旧 Station 丢失且未完成双签 handoff，v1 不自动选主，也不允许新 Station从成员投票或最长链自行接管。
恢复必须走 Realm 明确声明的外部恢复政策或创建新 Realm。
