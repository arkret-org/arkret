---
title: Client Sync
status: candidate
normative: true
stability: v1
updated: 2026-11-15
see_also:
  - authority-commit-log.md
  - current-state.md
  - service-http-binding.md
  - federation.md
  - ../governance/history-visibility.md
---

## 0. 规范语言

本文关键字按 [normative-language.md](../conformance/normative-language.md) 解释。Wire shape 以 schema、OpenAPI 和 canonical operation registry 为准。

在 `self` 的 committed-event 单取、扫描、事件与账号订阅、快照读取中，`include_authority_signatures` 缺省为 `false`，除高敏提交和[连续段尾签](./client-sync.md#segment-signatures)外，普通读取投影省略 Commit 和快照的权威 `signature`。内容 ID 原像、生产者原签、连续性和同位冲突检查保持不变。`peer`、独立审计与权威证据一律要求完整原签，不得使用读取投影。

Welcome 以 commit_event_id 调用 ak.self.committed_event.resource.get.v1，显式 include_payload=true 与 include_authority_signatures=true。H 在同一切面核对 EventId 与 (stream_ref, stream_position) 双索引的原件及 Commit 完全一致，同时满足 get、scan 披露门与 readable_floor（个人 Sidecar 首次 Welcome 消费前按 [Sidecar §6.1](../models/sidecar.md#61-私有握手历史与排队投递normative) 的本世代 `handshake_floor` 与同流位置 0 最小创建锚点窄门核验）才可返回带治理站原签的 Full，并允许对所返回握手原件按 [server-trusted-results §5.6](./server-trusted-results.md#56-按次-current-与精确历史签名公钥) 逐槽查询历史签名公钥。单取不返回 truncated、不推进历史游标。缺首次下界、连续性证据、Genesis 或必要名册仍须扫描补齐。精确扫描最大位置 9007199254740991 时使用 before_position=null、limit=1 并断言位置相等，禁止加一。

高敏提交按 `event-kind-registry.json` 的 `authority_signature_rules` 判定，优先于省签选项。`always` 覆盖该事件的全部合法分支，包括全部捕获类型与公开模式双向转换。`any_present` 在任一列明字段出现时命中。`revision_advanced` 将 Commit 的 `governance_binding.key_access_revision` 按无符号整数与前一已验覆盖值比较，缺前值时保留原签。单取、扫描、订阅与断线续传均 MUST 随命中提交交付 G 原签，接收方验明对应任期和原提交后才可据此放行；缺签或验签失败不得降级或推进依赖该提交的授权水位。快照不替代所需提交原签。

需要逐条完整原签离线举证的读取方 MUST 从首次观察开始选择 `include_authority_signatures=true`，同时保存对象原件和原签。交付方无法提供原签时必须拒绝该交付，禁止降级为无签名成功。未被有效段尾签覆盖的省签投影可发现本地冲突，不能证明权威站双签；事后重取不保证恢复另一分支。该选项不改变普通客户端的信任职责或当前披露权限。


### Segment signatures

**省签读取的连续段尾签（normative）。** 只在未请求全签时适用。将实际交付按完整 stream_ref 分组，流内按位置递增、前驱相接且 governance_generation 相同的最大连续段分别验收。换任必须切段，合法历史下界和快照重开不能跨缺口证明旧前缀。禁止以切段掩盖缺项、跳位或前驱冲突。Sidecar 遵守本流固定任期。按以下交付边界取每段最后一笔原始 StreamCommit.signature，不另签摘要，不改变单取、快照或高敏规则。

1. self 扫描的每页、Account 订阅的每个 delta 各自划段。Realm 与 sidecar_windows 的 committed_events 均须随段尾交付原签。客户端先核本帧各段再耐久推进 delta 游标，不等待另一个控制帧。无提交的 delta 及 Account 控制帧保持原合同。
2. 独立 Events 订阅按 §4.1 触发检查点。自上一个 checkpoint 或 catchup_complete 后（首次从起点起），每个含省签提交的段都须在下一个 checkpoint 或 catchup_complete 的 anchored_stream_commits 数组出现一次，按段末项在本周期的发送顺序排列。逐项绑定 stream_ref、governance_generation、stream_position、commit_id 和原签 signature，段末已随高敏事件带签仍按相同字节核对。没有待锚定段时必须省略数组，包括初始检查点、空追赶和全签模式。检查点不得枚举未发流。初始 stream_heads 不替代回填。
3. 必须逐笔重算核心摘要和 ID、检查前驱、生产者及既有授权依据，再按原任期核实尾签和所有必签项。段尾签经原签信封承诺本段连续前缀，不能还原中间签名字节。缺项、多项、重复、错序、任期或尾位不符、验签失败均禁止推进所涉页或帧的已验位置和续传游标。只在已验数据与相应进度共同耐久保存后恢复。正常关流先结清。dropped 仅给追补起点，不提升未签进度，无法补齐时用 resync_required。
4. 实时省签帧在锚定前只能作为明确标注待核实的 provisional 预览，不得提升已验水位或触发依赖确认的不可逆动作。断线从最近已验可续传游标以 after 与 catchup_requested=true 补取，尚无此游标则重建起点。若重取同位异文且原观察仅为未锚定预览，保留获准的本地冲突线索，仅采信完整核验通过的分支，不得报告已证双签。

**段证据审计（normative）。** 在获准本地保留窗口内保全连续可重算的提交核心、尾项原签及其验证上下文。独立审计者按[提交日志](./authority-commit-log.md)核对流、创世、交接、原任期实际治理站及签署时点的方法历史、适用见证和 assertionMethod 授权，重算争议位至各自尾项的完整连续链并验原签。数字代次或方法标识相符不能替代这些检查。普通客户端仍依[治理结果](./server-trusted-results.md)消费本站验证，不承担 DID 历史重放。即使开启全签，也须独立核实授权才可归责。

- 可比重叠区间一致即无冲突，尾高可以不同。损坏或验签无效的材料直接拒绝，不推定密钥未授权。
- 仅在同一实际治理站、同流同任期同一位置承诺不同 ID，双方均有连续链和有效获权尾签时判 provable_equivocation，执行分叉冻结。结论限于签署的承诺，不证明交付来源或主观意图。
- 确证未授权的分支判 unauthorized_signer_unproven_origin，拒绝且不归责给该站。缺少必要原像、任期依据、历史或见证时判 insufficient_evidence。上述审计结论不新增线上错误类型，也不使省签投影成为完整原签原件。

## 1. 目标

Client Sync 是 own Account Station 向客户端提供的受信账号聚合流。它传送：

- Realm/Sidecar 各自独立 authority stream 的 committed delta；
- typed current state 与签名 snapshot；
- Account-private 数据、to-device、device list 和 notification projection；
- MLS public transition 提示和 recipient-scoped Welcome delivery。

聚合流不是新的 Realm 总链。客户端不得把不同 scope 的 position 排成全局序，也不从 timeline 重放治理。

客户端 MUST NOT
把按 actor 聚合的 Event 计数或跨 Realm 聚合位置当作独立 stream 的 StreamCommit stream head、
readable floor、authoring authority 或同步完成证据。获准 stream 的发现使用
`ak.self.realm_stream.read.list.v1`，snapshot manifest head 使用
`ak.self.realm_state_snapshot.head.read.resolve.v1`；committed Event 读取按独立 stream 使用
`ak.self.committed_event.read.scan.v1`，并分别遵守该 stream 的 visibility 与 readable floor。

## 2. Endpoint

`ak.self.account.stream.subscribe.v1` 是账号聚合主入口。`ak.self.committed_event.read.scan.v1` 与 `ak.self.committed_event.stream.subscribe.v1` 用于读取一个或多个**明确获准的独立 stream**。字段、分页参数（subscribe 用 cursor，scan 用 `stream_position`）与 frame schema 见 [service-http-binding.md](./service-http-binding.md)。

### 2.1 多账号上下文 UX 指引（SHOULD）

客户端必须以完整 AccountId/ActorId 区分账号和成员身份。相同 principal 在不同 Station 的账号不能合并；UI 应明确显示当前提交账号和当前 own Station。

### 2.2 连接管理与重连

断线重连复用最后耐久保存的 account cursor。cursor 失效时重做 baseline；某条 Realm stream tail 缺失时只恢复该获准 stream，不重置其它 stream 或 to-device ACK。

### 2.3 按需列表、详情与分段 baseline（normative）

Initial sync 可以分段返回，但只有在某 section 的 baseline 完成标志到达后，客户端才能把该 section 作为完整集合替换。增量到达早于 baseline 完成时必须按 revision/stream position合并，不能被较旧 baseline 覆盖。

每个分页 current baseline MUST 使用同一冻结 cut 和逐 stream heads；live head 正常前进 MUST NOT
导致重启。同一页 exact replay 幂等，混合 cut/同页异字节则失败。服务端保持同 cut rows 与当前披露门，
普通客户端安装可信完整 typed rows 和 checkpoint，不从历史 Event 自建 current；已安装新 revision
不得被旧 baseline 覆盖。新权限范围独立加载，真实失权/任期/窗口失效仅恢复对应 surface，保留其它
Realm 进度、MLS 私态及 to-device ACK。Realm Snapshot 仍是完整内联对象，不由账号分页替代。


账号全局 baseline 的封闭 channel 集合是
`account_data_events / station_cas / device_lists / notifications` 四项。每个
`account_baseline_segment` MUST 携同一个冻结窗口的 `snapshot_cursor`。只有某 channel 的末页已经交付，
服务端才能把它列入
`completed_channels`；中间页缺少某 item 不是 removal，客户端不得据此清除本地行。

启动账号全局基线时，服务端 MUST 在同一 `snapshot_cursor` 下累计且各一次完结四个频道。无数据或无权披露的频道用 `channels` 和 `completed_channels` 标明空完成，不携带私有条目。完结前不得开启下一代。客户端自该代第一帧起按当前披露范围为四频道保存实时更新和删除的修订或流位置，频道完结时合并后再替换基线，旧页不得覆盖新值或复活已删除项。范围不同的订阅不得互相清空投影。

每个 NDJSON canonical frame 至多 8 MiB，每轮至多 16 MiB／16 帧；达到任一 count 或 bytes 上限必须按原 channel 完成分页，不截断业务值或借其它 channel 规避预算。

**Agent 自身成员列表。** 主人授权运行时发现其已加入的 Realm 时，当前主人原签的 key authorization 和会话 MUST 均覆盖 `ak.self.account.stream.subscribe.v1`。own Station MUST 接受满足上述条件的 Agent holder，并从凭据确定完整 Agent AccountId（含 Station）和当前运行时密钥；客户端不指定查询主体。仅申请自身成员列表时无需先知道 Realm ID 或持有 `ak.event.read`。该 operation 为可选能力，缺项按[自有 Agent 授权 §2](../authz/owned-agent-authority.md)的原层级恢复。

账号 delta 顶层 `realms_page` 是按 RealmId 索引的条目映射，和 `realm_list.realms` 数组分开处理。Station MUST 通过 `realm_list.realms` 和 `realm_list_changes` 仅披露该账号已被接纳、当前仍有效且在凭据允许范围内可见的 `join`。每个 upsert 使用已有的 `realm_id`、`membership`、`revision`、`activity_position`；仅凭成员发现权限 MUST 省略 `title` 和 `default_strand_id`。列表的变化、排序和位置只反映可披露的活动。不得从 controller、同一主人其他 Agent 或其他 Station 的同 principal 继承成员关系。删除只用于撤回本调用方原可见的条目；未获准披露的 Realm 不得经删除、失效提示或分页泄露。

每一页及后续交付 MUST 重验当前凭据和披露范围，HTTP 与 WebSocket 执行同一规则。省略、清空、扩大或替换详情 filter 均不得提高权限。其他账号 channel、Realm 详情及业务内容分别按其原授权输出。controller 私有审批、草稿、Sidecar 视图和 human device 队列 MUST 对该 Agent 保密。不得用该订阅交付 Agent Welcome 或推进设备 ACK；领取与确认沿用 §10 的 endpoint 队列。

Agent 凭据另获目标 Sidecar 历史读取权限、且端点在 H 已完成本次启用的 MLS consume 并仍为当前有效叶时，可在 self 窗口明确选择这条 Sidecar stream。H 仅交付该目标的获准私有历史和 [Snapshot §4](../conformance/realm-state-snapshot-schema.md#4-创建与验证) 的依据。成员列表、通配或空 filter 不授予此能力。逐页、续传及实际交付均须复核同一 Agent 端点和启用世代。

运行时以同一冻结快照完成分页，按 revision 合并增量；断线沿 §2.2 的 cursor 恢复。离线期间已加入又退出的 Realm 不得凭旧 join 进入后续取材。运行时可用发现的 Realm ID 申请限定内容会话；每次 Welcome 领取、consume 和首条业务写入仍分别执行 [Sidecar](../models/sidecar.md) 的当前校验。无需主人或创建 Realm 的客户端同时在线。

## 3. Stream Classes

账号聚合包含三类彼此不同的状态：

1. `authority_committed`：Realm、Sidecar 各自独立 Commit stream；
2. `account_private`：preference、notification state、local drafts 等 Station-local 状态；
3. `delivery`：to-device、Welcome 与 push hint，需要独立 ACK/去重。

第一类以 `{stream_ref, stream_position, commit_id}` 排序；后两类不得伪装成 StreamCommit。

### 3.1 Account notification delta（normative）

notification delta 的闭合形态是 `{id, action, data?}`；它只表示“可能有新 committed/current/delivery 状态”。客户端响应通知后从 own Station读取，不使用通知 payload 授权动作。

#### 3.1.2 普通源 Event 当前行分支（`ak:notification_projection:*`）

接收端按完整账户、data.scope_ref、data.source_event_id 与 data.notification_kind 重算投影身份。私人流不得夹带项目 Strand 或 track。投影行必须携带来源 committed ref；同一来源重复通知不得产生第二次业务 effect。

#### 3.1.3 通道位置、baseline 与增量

notification channel 使用自己的 Station-local revision。它不与任何 Realm stream position比较。

### 3.2 Agent signer 按需结果（normative）

Agent signer material 按需返回并绑定 exact Agent、controller、account 与 current authorization revision。客户端不从历史 Event自行挑选 signer。

## 4. Realm Buckets

每个 Realm bucket 仅容纳该 Realm 的普通流和控制流。私人流随账号 delta 的 `sidecar_windows[]` 单独投递。每项的 `window.stream_ref` 只含 kind 与 realm_id，和本项 `committed_events[]` 中每个 Commit 的流一致。`event_states` 只覆盖本窗口的原件。每流单独持久化 head、可读下界、已验证位置、窗口起点依据、快照和 MLS 状态，按 [Sidecar §8.2](../models/sidecar.md#82-实时私密阅读与恢复) 的要求原子安装。

看不到某 private stream 时，客户端不能从 position gap推断其存在或活动。**这条同时是 account 聚合 cursor 保持不透明的理由**：明文位置向量会把 caller 可见流集合的形状暴露出去，而单条 stream 的扫描因为位置本身不跨越可见性边界，才可以位置化（[`api-conventions.md` §7.2](./api-conventions.md)）。

`streams[]` 有条目上限。caller 获准可见的流超过上限时，服务端 MUST 置 `streams_limited=true`，且截断规则只依赖 caller 自己的可见流集合：Realm stream 只要可见就必须保留，其余按 `JCS(stream_ref)` 的 unsigned 字节序升序填满剩余名额。客户端 MUST 用 per-stream surface 补齐其余流，MUST NOT 把未出现在 `streams[]` 里的流判定为不存在。服务端不得静默丢流。

### 4.1 流的发现与选择（normative）

普通协作 Realm 只有一条内容流。已知目标 Realm 的客户端从受权且已验证的快照取得该流的可读起点与 head 后，直接扫描或订阅该流。用于发现个人 Sidecar 等独立流的枚举仍按下述规则执行。

Realm 内的流从 `ak.self.realm_stream.read.list.v1` 分页发现。主人从 `ak.self.sidecar.read.list.v1` 按本地资格分页列出私人流。Agent 只能发现自己已获准的流。H 在每次投递前按[Sidecar §5](../models/sidecar.md) 核验准入世代、有效 MLS 叶与当前项目资格。

账号 filter 的 `stream_refs` 与 committed-events 订阅的同名参数均按完整 StreamRef 去重，每窗至多 64 条。HTTP POST JSON 与 WebSocket 均用原生对象数组，禁止 URL 内嵌 JSON。账号 `realm_ids` 只限定至多 16 个 Realm 详情。选择私人流无需选中任何 Realm，尤其不要求主人 PCR 或来源项目。未显式选中的私人流不出窗口。仅有 Actor 过滤时不隐式选择私人流，两个条件并用时取交集。隐藏和不存在的流在分页、控制帧及错误上不可区分。

committed_event 帧只从 `payload.commit.stream_ref` 取坐标。epoch_rotation 和 dropped 指明确切 `stream_ref`，quarantined 只列受影响且已获准披露的流。过滤、分组或切换不得跨流推进已验证位置，客户端按组独立追补。

带 `stream_refs` 时窗口就是该选择集合：服务端只推进该集合的 tail，**未选中的流记作未投递而不是已投递且为空**；cursor handle 把 `filter_digest` 绑定到该选择集合，换组必须用新 filter 与新 cursor，而各组已到达的位置分别保留可续传（§12.1）。因此客户端 MAY 分批订阅全部流，服务端 MUST NOT 静默丢尾，也 MUST NOT 让固定的前 64 条永久占满名额。选择集合建立之后新增或移除的流，通过重新枚举或可见 discovery delta 发现。Event kind 与 Strand 展示过滤仅在客户端处理，不得截断服务端投递的 Commit 链。

只有已经建立 Commit 链的 stream 才作为 `streams[]` 条目出现：尚未产生 position 0 的容器没有 `head_commit_id` 可携带，服务端 MUST NOT 构造空 head 的窗口；它在首个 Commit 落地后由枚举面或后续帧发现。

**提交事件订阅的连续恢复（normative）**

HTTP POST 与 WebSocket 共用 `events_subscribe_parameters`。`stream_refs` 与 `actor_ids` 至少一个非空，后者至多 256 个完整且不重复的 ActorId。两者并用取交集。仅 `checkpoint`、`catchup_complete`、`dropped` 携带提交事件订阅游标。数据帧禁止包含 `cursor`。服务端 MUST 在累计 64 条数据帧、存在未锚定事件且空闲达 5 秒或正常关流前的最早时点发出检查点，可提前合并。控制帧不推进未选择流。

无 `after` 时，服务端在同一切面登记后续投递并先发 `checkpoint`。显式流选择必须返回 `stream_heads`，按 `stream_head` 携带每条获准读取且已建链流的 `stream_ref`、`stream_position` 与 `commit_id`，同流唯一。其余流同形省略，后续才建链的获准流从首个匹配事件开始。仅 Actor 选择必须省略该数组，游标绑定整个过滤结果，不得静默限于前 64 流或披露私人流清单。该起点只承诺此后事件。需历史时先保存实时起点，按 §4.1 分页发现普通流，分别以至多 64 个显式流另建订阅取得回填边界。必须保证各组边界覆盖原起点，不能从请求顺序推断跨副本进度。处理发现增量，独立保存各组进度，禁止混用游标。

客户端 MUST 将首帧及其绑定与回填目标作为待完成记录，按各流已验证位置分页扫描，核对目标位置的确切 Commit 和连续性。仅在覆盖目标后才能将该检查点提升为可续订状态。快照只证明所覆盖状态；不得用过滤结果证明完整历史。重叠按 `(stream_ref, commit_id)` 幂等应用，同位异文按冲突处理。仅 Actor 的实时起点可即时保存但不完成历史任务。后续游标不得越过尚未耐久应用的数据。

所有订阅共用有限的帧数和字节预算，历史分页另留处理空间。超过预算前对该通道背压，不能暂停时关闭该订阅并保留回填进度，其他通道继续运行。重启先完成原冻结目标。断线或缓存不全须用最近可续订游标传 `after` 与 `catchup_requested=true`，回放其后获准事件再接实时。首帧未保存则重建初始边界。权限撤回、会话失效或越过保留边界时，清理失权暂存并按既有授权与重同步规则处理，禁止把无法填补的缺口记作成功。

## 5. 当前结果与历史展示上下文

### 5.0 current 与 timeline 的载体边界（normative）

已认证归属站的连续账号增量在本地基线完整、链与尾签验证通过、配套 current 的选择器、来源、修订及权限切面均匹配时，客户端 MUST 原子保存事件、current 和游标，不得重拉 head 或重扫同段。缺项只补缺项，遇断链、重置或权限变化时停止推进并按恢复合同重建可信基线。历史窗口不参与当前态安装。

Timeline 是 committed Event 的展示序列；current 是 own Station返回的 typed result。Timeline 不能替代 current，current 也不能证明客户端已下载全部历史。

Sidecar 的真实 account-stream consumer、逐流补拉和重启恢复 MUST 执行
[`sidecar.md` §8.2](../models/sidecar.md) 的同 cut 原子安装合同。不能只追加私密历史而保留不匹配的
current，也不能先推进 cursor 再安装投影。有界恢复与等待不得阻塞页面输入；普通 Strand watch/current
的独立失败不取消 Sidecar 的获授权续传。具名生产验收见
[`conformance-vectors.md` §3.16](../conformance/conformance-vectors.md)。

### 5.1 服务器当前结果

typed current state 绑定 selector、value/status 与领域二元 revision；来源流由具名读取合同的认证外层坐标或 family 的固定来源规则确定，不在行内携带 `source_stream_ref`。来源流、`revision.commit_id` 与 `revision.stream_position` 必须指向最后改变该结果的同一 accepted
StreamCommit。客户端核对 request/account/Realm/selector 与来源范围后安装结果，不执行 authority-commit projection/current state reducer。

该 source coordinate 只绑定写出 current entry 的 source Event，不绑定 entry value 中任意嵌套 Event。历史
signer-key selector 的 `committed_event_ref` 可从已验证 `realm_sync_entry.committed_events[]` 的
`committed_event_view{commit,event}` 逐字构造；窗口外回填继续使用 §5.2 的 per-stream scan，其
`stream_scan_response_body.committed_events[]` 复用同一个 `committed_event_view`。两条面必须按本章核对 Commit 原签或完整段尾签覆盖、任期、
Realm／stream／position／predecessor 与 `commit.event_id == event.event_id` 后才可建本地耐久索引；不得新增
Event 字段、account sibling map 或 signer 专用 carrier，也不得从 current projection、cursor、producer time、
arrival order 或缓存拼坐标。redacted／reference-locked row 不提供可验 producer envelope，必须保持 unresolved。
另一封闭来源是 [server-trusted-results §2.1](./server-trusted-results.md#21-普通客户端消费既有治理结果normative)
的本次 self 提交冻结完整自签请求 Event 与 bound accepted outcome 原 Commit；按该合同验证分支、每个
aggregate slot、完整账号/Station/会话与内容引用后可构造同一 exact target，且不得推进 head/floor、声明
timeline 已读或强制扫描 PCR。受限 Human PCR historical key 查询遵守该文 §5.6 原 self-admission 与
完整 immutable 历史事实规则；普通 stream row 的 floor、连续性与 MLS 验证不变。
对该文 §5.6 的精确 Realm 创世成员原件，当前成员经自己 Station 的 bound Full GET，
核 RealmID 派生目标、position0／无前驱／generation0和完整原件，再用完整 selector 独立验 producer。
该创世成员来源不包括 PCR。个人 Sidecar 生效后另以同节的当前快照创建依据取得单条主人原件的验签坐标，首次 Welcome 消费前仅按同节窄握手规则对本人获胜 Add 与同流位置 0 最小创建锚点单取并验原签。上述读取均不改变普通 scan floor、head 或 timeline 已读。

### 5.2 State At Window Start (limited timeline 边界状态)

逐流隔离也适用于设备交付。缺少验证依据或观察到同位异文时，客户端 MUST 隔离受损流及依赖项，保留其未决身份和恢复依据，不得提前确认。对同页及后页无依赖的健康项，按 §10.1 独立处理并按各页原序确认。

帧损坏、账号或会话不匹配、无法确定流归属时，客户端 MUST 拒绝整帧且不推进总游标。通过帧级校验后按 `stream_ref` 分别验证 Realm 和 Sidecar。显示投影 `state_at_window_start` 不提供授权依据。

`limited=true` 允许窗口起点与已验头之间存在缺口。共享当前态独立核验同帧或 `/head` 的完整 CurrentState，禁止从截断历史推算窗口前态。展示时核对 readable_floor、窗口内位置与 previous_commit_id 连续性、分段尾签、高敏原签、producer_proof 的历史密钥和 MLS AEAD 绑定。当前态安装不证明缺口已读。

未声明的跳号、断链、缺签、签名无效、公钥不可用、快照或下界异常均 MUST 将该流写入持久 `degraded_streams[stream_ref] = {reason, last_valid_head, pending_target_head}`。在同一本地事务提交隔离记录、健康流、独立账号私有频道和无依赖通知并推进 Account 聚合 cursor。后续帧不得越过未修复缺口，须保留最后可信头并合并待追赶目标。禁止推进受损流的已验或授权水位、执行相关通知、自动回执或密钥树变更。

总游标不确认一次性交付。H 保留 MlsWelcomeDelivery 和 device_messages 直至验证完成后的独立 consume 或 command.ack。尚不能关联验证的材料随受损流隔离暂存，不得提前确认。保留已验历史、MLS 私态与交付确认记录。单次读取失败不能证明永久失权。

同位合法异文按 AK-INV-002 保全证据、永久冻结该流并告警。其他受损流独立重取 `/realm-state-snapshots/head`，以 `streams/scan` 的 `after_position` 自最后可信位置连续追至目标，逐次复核当前披露权。修复验真后按 StreamCommitId 与 EventId 持久去重，原子提交水位及副作用记录，每项至多执行一次。失权时停止该流交付，不得影响其他流。

**客户端不重放治理历史（normative）**：共享授权与对象重建由 own Station 负责，客户端只验证输出绑定、producer 输入与所需 MLS bytes / epoch。上一段所说的「重建」在服务端指获准前缀的重建，在客户端只指它本地已有的展示与密码学状态；它 MUST NOT 被理解为授权客户端重放私有治理闭包，也 MUST NOT 把历史窗口当作当前权限。

窗口起点之前的向旧历史回填走 [`ak.self.committed_event.read.scan.v1`](./service-http-binding.md) 的 `before_position`，逐流进行。客户端也 MAY 使用 `after_position:null` 从 caller 的 readable floor 开始按 position 升序取得连续获准历史，再以最后位置继续 `after_position` 扫描。两种方向共享可读区间、Commit 连续性与 readable_floor 验证，不扩张历史读取权。floor > 0 时不能补出不可读前缀；任何 scan 都不得自建 typed current。subscribe 面不保留第二套分页机制。

## 6. Event Ordering

同一 stream 中只按 `stream_position` 升序；position 0 无 predecessor，后续 Commit 的 `previous_commit_id` 必须等于该 stream上一 Commit。Event 本身不携 predecessor。

不同 Realm/Sidecar stream 之间没有 protocol total order。UI需要混排时 MAY 使用 `created_at`/arrival time 做展示排序，但该顺序不得进入授权、current、MLS epoch或审计完整性判断。

**本节是跨流展示序的唯一定义点（normative）**：同一 stream 按 `stream_position`，跨 stream 无 protocol 序，混排序只是展示选择。[`conformance/encoding.md` §3.4](../conformance/encoding.md) 的 canonical digest comparator 是 scope restriction（规定该序可以用在哪里），不是任何展示面的默认序；其它章节 MUST NOT 另行定义跨流展示序。

## 7. Large Account and Large Realm Sync

大账号按 Realm bucket分页；大 Realm**逐条 stream**分页，续传凭据按面区分：subscribe 聚合面用 cursor，单 stream 扫描用 `stream_position`（[`api-conventions.md` §7.2](./api-conventions.md)）。snapshot + tail 是推荐恢复方式；不得为了打开首屏默认下载全历史。每页必须有 byte/item上限，截断必须返回明确的续传依据——cursor 面返回 continuation cursor，scan 面置 `truncated=true` 并由调用方从本批位置推进。

## 8. Lazy Loading Members

成员列表按 current projection分页，详情按需加载。缺失成员详情不能被解释为 leave/ban。

### 8.1 Member Roster, Identity Projection, and Handle Claims

Roster 行在投影侧绑定完整 ActorId、membership current revision 和来源 committed ref。轻量行不交付成员 revision 或原加入 J。需清理时按[当前状态 §2.3](./current-state.md)单次读取，不能拿投影版本代替。Handle/Profile 是独立投影；相同 principal、不同 Station account不合并。私有 Realm不得因 lazy roster暴露不可见成员或 Station拓扑。

`realm_list.realms` 和 `member_roster.members` 都只枚举当前可见集合，`has_more` 为真当且仅当提供 `next_cursor`，非末页必须非空。后续页延续冻结范围并重新核权；快照失效时重新开始，不能把截断视作删除。内联完整 `identity_events` 时禁止重复传 `identity_event_ids`。内联完整 `handle_claims` 时禁止重复传 `handle_claim_digests`；仅部分披露时显式标明 `handle_claims_limited=true`。计算展示摘要前从已验证原件恢复相同的规范有序引用集，拒绝冲突与重复。

`member_roster_entry` 的 wire 字段严格如下：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `actor_id` | yes | 完整 ActorId。 |
| `membership` | yes | `join` 或 `knock`。 |
| `subject_account_id` | no | 获准披露时的 exact AccountId。 |
| `identity_event_ids` | no | 唯一当前身份事件 ID 的单元素数组。 |
| `member_display_state_digest` | no | 当前可见身份状态摘要。 |
| `identity_events` | no | 唯一当前身份事件原件的单元素数组。 |
| `handle_claim_digests` | no | 当前可见 handle claim digests。 |
| `handle_claims` | no | 可选 signed handle claim evidence。 |
| `handle_claims_limited` | no | claims被截断或仅摘要时为 true。 |

仅当获准披露 `subject_account_id` 时 MUST 同时返回 `member_display_state_digest`。无权披露时这两项、两种身份事件字段和全部句柄提示均须省略。获准时以本帧切面的 `current_member_identity_updates` 行修订定位唯一的 `ak.member.identity.update` 原签事件，不得按客户端时间排序或扫描历史补齐。快照和身份变更内联该事件，未变更压缩帧或引用模式仅给其 ID。没有当前行时两种数组均省略，不得传空数组。

展示摘要为 `sha256:` 加以下闭合对象的 JCS UTF-8 字节的 SHA-256 小写十六进制值。对象仅含 `identity_event_id`（当前事件 ID，未写入时为 JSON null）和 `handle_claim_digests`（对订阅者可见且生效的句柄声明规范摘要，按 UTF-8 字节严格升序去重，无则为空数组）。

客户端 MUST 按 `(realm_id, actor_id)` 缓存展示明文并绑定 `(subject_account_id, identity_event_id, member_display_state_digest)`。快照项、增量项或移除通知导致披露撤回、离开名册、绑定变化或身份清空时，立即逐出旧明文和名片，等待新原件期间仅展示未验证占位。必须先核验 `producer_proof`、该切面签名端点与主体及 Actor 的绑定和载荷 Schema。验证失败、缺 MLS epoch 密钥或 AEAD 解密失败时同样 MUST 立即清空，禁止沿用旧明文。

## 9. Account Data and Private State

Account-private 状态不进入 StreamCommit，包括 UI preference、DND、local blocklist、draft 与 notification read state。它们使用 Station-local CAS/revision；引用 Realm 事实时必须绑定 exact committed ref，但不能获得 Realm写权。

## 10. To-Device Delivery

DeviceMessage 与 `MlsWelcomeDelivery` 是 recipient-scoped delivery，不是共享 Event。两者进入同一个
recipient-private、有序耐久队列：account delta 的 `to_device.deliveries[]` 和
`ak.self.device_messages.read.list.v1` 的 `limit` 默认为 20，范围 1–100。Welcome 与普通消息共用该页条数上限，各自队列配额保持独立。推进读游标不确认投递，仅能按本页原序显式确认已处理项。

`ak.self.device_messages.read.list.v1` 的 `deliveries[]` 均使用闭合判别联合，
`delivery_kind="device_message"` 携原样 `device_message`，`delivery_kind="mls_welcome"` 携
原样且带 producer proof 的 `mls_welcome`。客户端先按判别分支验证完整对象，再持久化、处理并显式 ACK；
不得把 Welcome 转成 DeviceMessage、共享 Event，或从另一个 URL 补取 Welcome。human device 的主路径是
account delta，两个分支都可从同一队列的 list 补拉。Agent runtime 使用其自身已授权 session 调用同一 list/ACK，
按 `(recipient_actor_id, recipient_endpoint.verification_method, current agent_key_authorize_event_id)`
绑定队列与 token；不能借用 controller 的 account/device 队列、session 或 synthetic device_id。

Realm Bot 或桥接网关的受管 Device 仅通过其原生身份使用 list／ACK，队列只承载 `mls_welcome`，
不承载 DeviceMessage，也不走 account delta。本地入队、复制和交接导入前必须拒绝非 Welcome 分支，整批零写入。消费时发现混页或未知分支，整页停止处理与确认，告警并隔离路径，禁止过滤后继续或盲目重拉。完整身份、scope 与当前交付门见
[`realm-actors.md` §5](../extensions/realm-actors.md#5-devicehttp-与业务身份)。

**恰好一次的 durable handler 副作用（normative）**：重投递是正常路径——新建订阅、补拉、cursor 重置或
服务端重试都会把未确认的 delivery 再次交给客户端，并**原样保留** `device_message_id`。客户端 MUST 在执行
handler 副作用**之前**查询 durable 去重记录。DeviceMessage 的键是**封闭的发送端点加 `device_message_id`**：human device
用 `(sender_account_id, sender_device_id, device_message_id)`，Agent 用 `(sender_agent_account_id, sender_agent_verification_method, device_message_id)`，
Station service 用 `(sender_station_id, device_message_id)`。命中且已成功持久化的 delivery 只恢复完成位点，MUST NOT
再次执行 handler。kind 专属的 `transaction_id` / `request_id` 只关联该业务 transcript，MUST NOT 充当通用去重键。
`device_message_id` 相同而 envelope canonical 内容不同视为协议冲突，MUST fail closed，MUST NOT 覆盖既有去重记录。
Welcome 的键是 `(recipient_actor_id, recipient_endpoint, welcome_id)`，并绑定完整 producer-signed
`MlsWelcomeDelivery` canonical bytes；同键不同 bytes MUST fail closed。Welcome 没有
`device_message_id` 或 DeviceMessage sender endpoint，不能从其 Commit Event id 推造去重键。
两类去重记录都必须先于 handler 副作用 durable；队列 ACK 不代替此去重。

### 10.0 主接收路径与补拉路径 (normative)

human device 的主路径是 account stream 的 delivery delta；补拉路径与其共享同一 recipient queue 和 ACK
token，不创建第二份消息。`deliveries[]` 按同一队列位置顺序返回，可交错出现两种分支；pagination
cursor 按可见投递位点续读；ACK 按 §10.1 的本页原序下标确认，两个分支共用同一队列。Agent runtime 的 Welcome 由同一 list/ACK
operation 读取其 Agent endpoint 队列；service MUST 以当前 Agent session 与 accepted key authorization
精确选择该队列，不可把 human device 的 account delta 暴露给 Agent。

H 接受复制无需收件端在线。及时获胜的原绑定跨领取期限仍可恢复与首次消费；原件保留、治理终局和端点销钥按 mls-keypackage-claim §1.2.5。

**Welcome 实际交付的统一资格门（normative）**：`ak.self.account.stream.subscribe.v1` 的 `to_device`
增量与 `ak.self.device_messages.read.list.v1` 的队列补拉、分页续读及断连重拉，在每次实际输出
`delivery_kind="mls_welcome"` 密文字节之前，MUST 由收件人归属站 H 执行同一本地交付资格门，覆盖普通
Human device 与 Agent runtime，不因请求入口不同而豁免：

1. **原生端点与会话强一致校验（H 唯一权威）**：绑定真实当前会话、完整收件人 `ActorId`、目标
   scope／group、原 `keypackage_claim_id`、获胜 `ak.mls.commit` 与队列中该份原签
   `MlsWelcomeDelivery`。Human 分支 MUST 核验有效 Human account、exact
   `(device_id, device_generation, authorization_event_id)` 且非 revoked；
   同账号多台合法设备各自持有独立队列与 Welcome，新增设备不得挤掉原设备，旧会话、旧恢复世代或同账号另一设备均不得代领。Agent
   分支 MUST 核验 exact `(agent_id, verification_method, current agent_key_authorize_event_id)`、active
   provision／ownership／accountability 与 provision／key／session 上界；旧 runtime、同 key 重新授权前的旧授权记录或授权替换后的旧会话均
   MUST 拒绝，不得回退到 Human／controller 设备队列。
2. **群资格与当前成员世代校验（本地已验证 Realm 副本）**：同站治理（H=G）时在本地治理切面天然实时校验；跨站治理时由
   H 依据本地已验证的 Realm 副本切面校验，服从
   [`../crypto-media/encryption-and-audit.md` §2.4.1](../crypto-media/encryption-and-audit.md#241-membership-与-epoch-不一致窗口)
   的 G 到 H 对称异步传播边界，MUST NOT 为读取私有队列新增对远端治理站 G 的同步轮询。H MUST 核验目标
   Realm 副本非`待锚定`状态、收件人当前仍为 `effective joined`、且该 Welcome 所属已接纳
   `ak.mls.commit` 属于当前有效成员世代（其 `stream_position` 不早于当前有效 join Commit 位置，且原 claim 携带 `target_membership_commit_id` 时逐字等于当前有效 join `StreamCommitId`，退群重入不得复活旧成员世代的
   Welcome）；普通协作 Realm 内的自有 Agent 还 MUST 核验 controller 在本地副本中仍为 `effective joined`
   且已复制的当前 `policy_kind="agent"` 不禁止 `deliver`／`read`。个人 Sidecar 保持同 H 本地治理合同
   （[`../models/sidecar.md` §6.1](../models/sidecar.md#61-私有握手历史与排队投递normative)），不引入外站依赖；Realm
   Bot 或桥接网关保持 [`../extensions/realm-actors.md` §5](../extensions/realm-actors.md#5-devicehttp-与业务身份) 原生分支。
3. **按端点与 Realm 隔离暂缓。** H 给每个原签对象保留不可变的端点、去重身份、原入队序及原件绑定，另用端点内单调的可见投递位点排序。下表定义 Welcome 在服务端的耐久行为，状态和位点都不在 wire 中公开。

   | 状态 | 行为 | 占用端点队列容量 |
   | --- | --- | --- |
   | `queued` | 待显式确认。实际输出前每次重验；合法重发逐字相同。 | 是 |
   | `deferred` | 副本待锚定、缺必要本地材料或可恢复的 Agent 管理策略禁止交付。保留原件或其原签绑定，只暂缓受影响 Welcome。 | 是 |
   | `delivered` | 客户端显式 ACK 后的终态，保留既有去重及 Welcome 审计依据。 | 否 |
   | `invalidated` | 已证实原成员世代、controller 成员绑定或目标端点授权实例终止。永久禁止输出；保留终态身份、原件摘要与 claim 绑定，不代表客户端已收件或已消费 claim。 | 否 |

   H MUST 在安装或接纳成员的 leave／ban／新 join、结束适用的 controller 成员绑定、或本地端点撤销／换代的同一耐久事务内，将该已终止绑定的未确认 Welcome（含已输出但未 ACK 的对象）转为 `invalidated` 并释放容量。端点授权暂挂、一次会话失效或本地证据未知只拒绝本次输出，不能据此宣告授权实例永久终止。端点自身失权阻止整个端点的新输出。H 不为这些转移重新生成 Add、claim 或 Welcome，不回滚已接纳的 Commit。

   当 A 群暂缓时，H MUST 继续扫描并交付同一端点其他健康群及 DeviceMessage。分页预算只截断可交付的实际结果，不能因暂缓项反复返回无进展空页。外站 G 断连本身不使已锚定的副本变为暂缓。若某 Welcome 的同群前序 Welcome 仍暂缓，H 保持该群 Welcome 的原入队顺序，其他群与 DeviceMessage 继续前进。暂缓项恢复时先重验当前资格，并将已被任一签发的读取前沿越过或到达的旧位点重排至端点已分配最大位点之后；同群恢复项及其后续 Welcome 依原入队序分配，避免较早项重排到仍持旧位点的后项之后。H MUST 原子发布可见位点及对应账号唤醒，使此前签发的 account cursor 或 list 的 `after` 均能续读恢复项。并发签发、恢复及重启不得造成丢项、重排重复或身份改变，服务恢复后须继续处理暂缓项。实际发送前仍过交付门；已披露密钥不能收回。

### 10.1 显式投递确认 (normative)

**签发。** 两个读取入口共用 `DeviceMessagesGetResponseBody`。当且仅当 `deliveries` 非空（1–100 项）时，归属站 H 必须在选页、只读续点和可见前沿的同一切面签发不可预测的 `acknowledgement_token`，耐久冻结 `{issued_at, expires_at, endpoint_auth_instance, P}`。P 只含本页实际输出的不可变身份，严格保持原序，不含其他页、并发分支、暂缓未发或被截断项。同页身份不得重复。每项绑定判别分支、§10 的去重键与原签原件摘要，Welcome 另绑定原 claim 和获胜 Add。重发同一签发实例必须保持映射不变，任何顺序、集合、端点或授权实例变化均须另发 token。不得从当前水位重建 P。

**授权和期限。** Human 绑定完整 AccountId、device_id、device_generation 与 device_authorize_event_id。自有 Agent 绑定完整 agent_id、verification_method、当前 agent_key_authorize_event_id 及活跃准入。受管端绑定专用认证、精确 Realm Actor、Device、授权实例、作用域及当前管理关系。控制器不得代认，同名设备或同钥重授权也不得继承。末页独立确认窗口为 86 400 000 ms，有 `next_cursor` 时取签发后该窗口终点与续点原始到期时刻中的较晚者。续读、换会话、断流、总游标重置、`after`、`dropped` 与 resync 均不确认或改变既有期限。

**选择与校验。** `POST /_arkret/self/device-messages/ack` 只接收 `{"acknowledgement_token":"opaque-page-token","acknowledged_indices":[1]}` 形状。认证与撤权门通过后，必须在查表前检查闭合属性、两成员必填、token 为 1–1024 字符字符串、下标为 1–100 个 0–99 整数且严格递增不重复。运行时逐对校验升序，缺失、null、空集、乱序或其他结构错误统一零查表返回 `422 schema_violation`。下标从零起，指原始混合页，不按显示顺序或分支重新编号。整页确认也必须显式列全下标。

在同一事务锁内检查 token 存在、`now < expires_at`、精确授权实例及全部下标小于 P 的长度。任一失败整批零写入，统一返回 `400 invalid_request` 和单层 `reason_code="invalid_ack_token"`，不得泄露页长、出错位置或他端状态。两阶段拒绝均为 `fail_terminal_no_retry`。应有记录缺失又无终态证据时，按依赖不可用停止整批。

**提交。** 对所选身份集合 A 和当前终态集合 D，只将 A 中尚未终结的项原子转为 `delivered`，每项仅一次释放所属容量并写终态去重及审计。保留既有 `invalidated` 或 `delivered` 原结果。成功返回 200，`pruned_count` 等于本次首次转移数，范围 0 至所选项数。有效期内可反复提交不同子集，部分或全部终结均须保留完整映射至到期，无须保留已核销密文。丢响应重发同一选择返回零，不使用 Idempotency-Key 回放首次计数。不得把最大下标视为连续完成水位。未决空洞不构成 `lost=true`，也不掩盖真实丢失证据。

**客户端恢复。** 只有已验证并将业务副作用及去重记录耐久落盘的项可被选择。进程重启或 token 过期后停止重发旧请求，重新分页读取未确认队列，按不可变身份匹配已完成项，按新页原序重建选择，禁止移植旧下标或重复副作用。Welcome 的 consume 和 ACK 各自独立。

**重新输出密文与确认重试的区分（normative）**：任何重新输出未确认 Welcome 密文字节的读取（含补拉、续页、丢响应重试与重启后重拉）MUST 再次通过 §10.0 的统一交付资格门；获准时原样返回同一原签 `MlsWelcomeDelivery` 字节，拒绝时不输出密文。`ak.self.device_messages.command.ack.v1` 与 `ak.self.keys.keypackages.command.consume.v1` 仅确认此前合法交付或耐久接收的既有记录，MUST NOT 借确认重试返回任何新 Welcome 密文或绕过交付资格门；丢回执重试沿各自既有 token／claim ledger 的幂等终态语义恢复。

仍待处理的 `DeviceMessageEnvelope` 与 `queued`／`deferred` 的 `MlsWelcomeDelivery` MUST 持久保留，不得因入队后的
`expires_at`、默认 TTL 或队列容量而删除。`expires_at` 限制发送／业务处理有效性，不能充当
队列 ACK。配置的 endpoint 队列容量是**入队前置限制**：满额时服务端 MUST 在同一原子写入
边界拒绝新的投递，既不淘汰旧项，也不消费该请求的幂等 identity；DeviceMessage send 使用
通用 `quota_exceeded`，且同一批次零部分入队；MLS Commit 携 Welcome 时，容量拒绝必须使
Commit、公开 MLS state 与所有 Welcome 一起零写入。成员站经 committed replication 写入的跨站 Welcome
（[`../crypto-media/encryption-and-audit.md` §2.2](../crypto-media/encryption-and-audit.md)）计入容量但不因容量被拒绝，
因为它所属的 Commit 已被治理 Station 接纳，其数量由成员站自己的 claim 发放约束。同一 exact endpoint 的普通 DeviceMessage 与 Welcome 必须分设有界预算并分别计数，普通消息不能消耗 Welcome 预留。按端点设普通消息上限 M 和 Welcome 上限 W。首次可信识别目标时即按 `(endpoint, target_realm_id)` 统计未转换有效 claim 预留 R 与已入队未终结 Welcome 数 Q（含 queued、deferred）。同一义务只计一次，所有作用域合计不得超过 W，各群须满足 `R + Q ≤ W − h`，其中 h ≥ 1 是留给其他健康群的余量。不得按远端 Station 合并群。目标尚不明确时使用独立受限池，计入总上限并确保后续归属不突破单群上限。入队同事务将 R 减一、Q 加一。仅首次 delivered、invalidated 或由权威证据证明 claim 未获胜终结时释放。Welcome 预算至少覆盖已经接纳但尚未交付的全部条目，以及本端已经合法发放且仍可能并发消费的 claim 预留；发放新 claim 时须先在同一权威事务预留相应交付容量，不得以无依据的固定 256 限制合法交付。Welcome 自身满时拒绝新的本地接纳，不能先提交无法交付的 Add；跨站已经接纳的原 Commit 按已预留容量入队。进入 delivered 或 invalidated 的同一事务释放对应分支容量。只有可从权威源重新读取的唤醒提示可以合并；未确认的密钥交付不得挤掉或替换。`lost` 仅可表示有持久证据的历史缺口或故障，不得把
正常 TTL／容量淘汰当作它的生产来源；`lost` 为真时客户端 MUST 重建 MLS／密钥就绪状态。

### 10.2 队列分页

队列 cursor只用于 recipient delivery。它不能作为 Realm stream cursor或 authority proof。

## 11. Filters

过滤器只能缩小 caller 已获权的数据。过滤不能改变 Commit continuity；若中间 Commit因内容过滤不可见，服务必须提供不泄露内容的连续性元数据或从授权 snapshot head开启新窗口，不能伪造相邻 predecessor。

### 11.1 Events 面的 query-scope digest（normative）

cursor 的 filter digest绑定 account、operation、完整 stream selectors、visibility/history floor和过滤条件。任一项变化都要求新 cursor。

## 12. Cursor Semantics

cursor 是签发 Station可验证的 opaque resume token，不是 Event/Commit ID，也不是跨 Station可移植证明。

### 12.1 Cursor Integrity (normative)

cursor 必须绑定 issuer、account/device、cursor_kind、query-scope digest、expiry和内部 positions。篡改、跨账号、跨 operation复用必须拒绝。

### 12.2 校验流程 (normative)

服务 MUST 按以下顺序校验，所有接受注册 v1 Cursor 类型的 surface 共用本合同，不按错误文本分派；其它业务自行登记的 continuation 结构仍受其 closed schema 与专属合同约束，不能冒充本类型：

先认证调用方并核验操作资格，失败按认证合同返回 401 或 403。带目标的请求（含邀请上下文和等待头）必须先将目标不存在与无披露权合并为同形 `404 not_found`，HEAD 无正文。不得借非法、跨站或已过期的令牌探测目标。请求正文缺少必填字段、类型错误或未知成员按 `422 schema_violation` 拒绝。外层查询或头参数错误按 `400 invalid_request` 与 `param_invalid` 拒绝。已提供字符串的令牌词法约束归以下第一阶段，即使它也出现在请求 Schema 中。

1. canonical wire syntax/schema、固定 v1、时间顺序／TTL／时钟偏移与 context cursor_kind；失败为 `400 invalid_request` 与 `reason_code=cursor_invalid`（`fail_terminal_no_retry`），即使同时已过期。
2. 语法合法后核对 wire `expires_at`；`now >= expires_at` 为 `409 stream_resync_required` 与 `cursor_expired`，即使句柄未知或跨会话。
3. 在本签发服务查找 `h`，核对服务、完整主体／device、适用面的私有签发会话身份（见 §12.2.1）、具体 operation、规范 query scope、cursor_kind 及与 wire 逐毫秒一致的不可变 `issued_at`／`expires_at`；未知、存储逻辑到期或任一失配为 `400 stream_resync_required` 与 `cursor_integrity_invalid`。共享数据库不得接受其它 issuer 的记录。正式 `filter_replaced=true` 只豁免旧详情 filter 与新 filter 的相等比较，不豁免其余校验，不修改旧句柄。
4. 核对当前权限与历史覆盖后读取内部 progress。失败不得签发新 cut、延长或删除有效句柄、写业务进度、推进 ACK 或执行任何业务副作用。第二、三阶段失败均为 `resync_state_and_rebase`，只重建相应基线，保留已验提交、非空 MLS 私态和未消费交付 ACK。所有游标拒绝的自动重提上限均为 0。

v1 没有内联签名或 MAC，句柄查表本身就是完整性检查。每个 handle 是不可变签发实例：主体、operation、进度／冻结窗口、时间及适用面的私有签发 session 身份不可改写；相同实例重发只返回原 token 与原期限。新期限 MUST 使用不可重复的新 handle，GC 后不得重新生成旧 handle；延长物理保留不得延长逻辑期限。允许在有效实例内去重，但不得复活过期实例；窗口所需 exact snapshot 至少保留至实例原到期时刻。句柄必须具有至少 128 bit 不可猜测安全强度，词法长度本身不证明熵。

新鲜的外站合法 token 在接收站同样是未知句柄，MUST 返回 `cursor_integrity_invalid`，不能通过请求账号的 Station、caller 声明或私有辅助字段猜测 token issuer。v1 不提供另一种跨站不可识别错误，也不得查询外站位置来接受该 token；签发站坐标与内部 positions 仍不对客户端公开。

### 12.2.1 会话隔离与分页状态（normative）

v1 不提供公开游标撤销操作。同一有效会话内可继续使用原切面。需要阻断读取时 MUST 撤销实际会话、设备或业务授权（按 [`api-conventions.md` §3.3](./api-conventions.md) 区分当前核权、允许缓存与强制新读，不承诺所有撤权零延迟）；客户端仅想重新同步时可自行舍弃本地位置并重取基线。

**私有签发会话隔离**：仅对以标准 `SessionGrant` 认证、向当前 holder 签发的 self 续传与分页实例，签发服务 MUST 从已认证内省结果取 `(issuer_id, session_chain_handle)` 组成私有签发会话身份并与句柄绑定，同时继续核对完整账号、实际 holder、受众服务、操作、范围、cursor_kind、原时限与当前授权；wire 上 MUST NOT 新增会话字段。同一 `session_chain_handle` 链正常刷新（轮换 grant）MUST 继承该会话身份、不丢失分页位置，而被替换的旧 grant 自身不可用。登出后另开会话或切换到同设备另一条有效会话链时，旧位置 MUST NOT 转用：在合法 wire `expires_at` 检查之后按 `cursor_integrity_invalid` 拒绝且零副作用，客户端仅重建对应基线；账号与设备相同不豁免。不同 `issuer_id` 即使出现相同 `session_chain_handle` 字符串亦 MUST 视为不同会话。

**各消费面边界（禁止仅按 `self` 前缀套用会话规则）**：
- 标准 `SessionGrant` 的 self 续传与分页（如 Account subscribe、列表分页）：绑定私有 `(issuer_id, session_chain_handle)` 及上述完整主体与范围。
- MLS 名册 peer 页（[`api-conventions.md` §7.2](./api-conventions.md)）：绑定已认证来源站、查询 Actor 与切面，不造 `session_chain_handle`。
- 服务签名、公开目录查询、受管设备及其他原生非会话身份：按各自认证主体与范围校验，不造 `session_chain_handle`。
- 恢复清单分页（[`key-management.md`](../identity/key-management.md)）：仍绑定原 grant、holder、会话与快照。
- 持有人擦除状态分页（[`account-lifecycle.md` §8.1](../identity/account-lifecycle.md)）：绑定签发服务、操作、`request_id`、完整 `AccountId`、原持有人公钥指纹 `cnf_jkt` 与冻结读取切面摘要，不绑定短命 `erasure_status_token` 实例；经 `recover` 换发新读票后可继续同一未过期切面，逻辑到期时间不得晚于 `retention_expires_at`。
- 写后读 barrier（`cursor_kind="barrier"`）：按其独立目标与适用主体核验，不得当作普通分页。

分页不产生隐式 ACK。所有 GET 列表及下列 POST 只读操作遵守[API 约定](./api-conventions.md)的零业务变更边界。校验通过并成功返回非末页时才可持久化续读所需的有界辅助状态。输出和持久化前均复核当前授权，服务重启后须能按原切面续页。同链刷新不续期，失败不得另建切面、延长原期限、删除有效句柄或推进任何位置。客户端仅重建对应基线，保留已验 StreamCommit、非空 MLS 私态及未消费交付 ACK。末页 `has_more=false` 必须省略 `next_cursor`。物理快照可以共享，到期后执行有界 GC。

- `ak.find.directory.realm.read.search.v1`、`ak.peer.realm_join.read.bootstrap.v1`。
- `ak.peer.mls.roster_authority.read.resolve.v1`、`ak.self.mls.roster_authority.read.resolve.v1`。
- `ak.self.authz.effective_grant.read.resolve.v1`、`ak.self.identity.resolution_audit.read.list.v1`。
- `ak.self.realm.content.read.search.v1`、`ak.self.realm_state_snapshot.head.read.resolve.v1`。

各操作使用自身闭合续读载体，不把其它结构转换为通用游标。本人四列表的查询范围包括 `limit`。单流 `ak.self.committed_event.read.scan.v1` 与 `ak.peer.committed_event.read.scan.v1` 只按 `stream_position` 翻页，不签发或接受 `ak:cursor:`。

### 12.3 过期或缺口恢复流程

恢复优先级为：account baseline、目标 typed snapshot、每条获准 stream tail、按需旧历史。不得回退到邀请人/旧 authority的任意日志。

#### 12.3.1 `cursor_expired` / `cursor_integrity_invalid`（旧 cursor MUST 废弃）

丢弃旧 cursor并重做对应 surface baseline；不删除本地已验证 Commit或MLS private state，不消费或失效已有 delivery ACK。跨站误投与本地篡改必须分别验收：前者须由独立真实 Station 正常签发并绑定 token，再原样提交接收站，后者使用本地 token 的未知篡改句柄。两者均验证拒绝零服务副作用、仅对应 surface baseline 重建、非空私态与确切 ACK 保持，并在恢复后用新进程读回耐久状态；不得用相同错误码合并或删去跨站 case。

#### 12.3.2 `revision_stale`（旧 cursor 仍有效，可继续 backfill）

该错误表示服务仍可恢复，但本地已验证的服务前沿尚未覆盖请求要求的已接受 StreamCommit；它不是 cursor 无效，也不是 actor/StreamCommit checkpoint。Account continuation 的最低前沿来自已验证 `after` 的服务端逐流 head 绑定，不从 token wire、请求人声明或未验证 current 缓存推断。服务必须先验证 session、cursor 全部绑定及当前披露资格；仅在能证明目标已接受、当前服务前缀是其连续前缀且追赶仍可完成时，才可在发送首个 NDJSON frame 前返回 `revision_stale`／409。恢复中的已接受历史或投影尚未追上该绑定是正常 producer 条件；未知目标、不完整权限证据、同位置不同 Commit、authority fork、存储故障和无法恢复的缺失不得分类为可追赶落后。无法证明可恢复时使用 `temporarily_unavailable`／503；真正跨过 retained floor 仍使用原 resync 合同。

该 Account 错误的唯一恢复 carrier 为 [`account-subscribe-frame.schema.json#/$defs/account_revision_stale_problem`](../../artifacts/schemas/account-subscribe-frame.schema.json)：`continuation_cursor` REQUIRED，逐字等于本次已验证的 `after`。不得重新签发一个较新或较旧 cut、返回未登记 `frontier`、披露内部 position vector，或把 barrier token 当作 stream continuation。无 `after` 的 initial baseline 不使用此 carrier；其它 operation 的 `revision_stale` 不因此取得 Account 恢复语义。已开始 NDJSON 的 round 不得夹入 Problem 或伪造错误 frame；未完成 round 按原连接中断恢复规则保留最后耐久 cut。

客户端核对 HTTP 与 Problem status 均为409、exact type URI、typed carrier及原请求 cursor 逐字一致，保留完整耐久 checkpoint、已验证历史、current投影、非空MLS私态与确切未消费ACK。错误响应本身没有可安装的数据，不推进 cut、不隐式ACK、不重做baseline；不得从任意409或未知扩展取得恢复指令。客户端按原 filter/device/operation、原 wait-for 目标与 continuation 继续同一 Account catchup_requested，使用既有有界退避，持续落后时返回未解决错误而非重置状态。服务追上后通过正常 Account frames 补拉获准内容，客户端仍须完成签名、连续性、same-cut和耐久安装屏障，之后才接受成功响应的新 cursor。单流历史扫描仍按 `stream_position` 续传，不把该 cursor 用作 scan position。

独立生产验收必须由正常服务解析真实签发的 `after`，在确实可恢复的服务前沿落后时产生409及 exact continuation，验证拒绝零业务效果；解除落后后，普通 Account driver 自动补拉并耐久安装正常签名数据，随后新OS进程读回。脚本错误注入、仅等待成功、仅检查 cursor 字符串或空私态不能替代 `revision_stale_keeps_the_cursor_and_continues_backfill`；23项canonical义务不减。

#### 12.3.3 历史完整性边界

客户端逐流核对已保存的 Commit、收到的连续区间与目标 snapshot head。成员资格和历史可见性策略决定可读下界。扫描响应的 `readable_floor.oldest_position` 与同一 cut 的 Snapshot 中该流的 floor 一致，`readable_floor.floor_commit_id` 将下界绑定到已接纳的 Commit。下界可以大于 0，调用方无需取得更早的 Commit。Event 正文保留期届满时，该位置仍返回原 Commit 和 `event_disclosure.status="withheld"`，可读下界保持不变。可读区间内出现无法解释的跳号或前驱不符时，客户端必须停止该流的安装，按既有恢复流程重新取得可信锚点。见[历史可见性 §3.1–3.2](../governance/history-visibility.md)。

**普通 Realm 的续页示例。** 客户端已验证位置 100，同一可读区间的目标快照给出位置 103 和对应 Commit ID。101 和 103 是 Chat A 的消息，102 是 Chat B 的消息。即使界面只打开 Chat A，扫描仍覆盖这三个 Realm 提交位置。以下各次扫描均按位置向前：

| 扫描结果 | 客户端判断 |
| --- | --- |
| 第一页返回 101、102，其中 102 只披露原 Commit（`withheld`），`truncated=true`。以 `after_position=102` 续页得到 103。 | 从 100 起逐笔核对位置和 `previous_commit_id`，再核对 103 的 Commit ID 与目标 head 相同。该区间的提交链已补齐，102 的正文仍不可用。 |
| 101 后直接返回 103，缺少位置 102 的 Commit。 | 区间有缺口，即使 103 的 ID 命中目标 head，也必须拒绝这段不连续的结果。 |
| 第一页止于 102，前驱均吻合，但响应声称 `truncated=false`。 | 在本例固定的可读区间内，该终页声明与已知的 103 矛盾。保留此前已验证的进度，重新核对该流的快照与扫描结果，不能把历史标为已追到 103。 |

连续性只覆盖已经核对的起点与链头之间。治理站接纳前扣留的投稿没有 Commit；仅凭一段连续历史，也无法证明所见链头是最新的。见[权威提交日志 §6](./authority-commit-log.md)。

## 13. Initial Sync

1. own Station验证或刷新 current `RealmAuthorityBundle`；
2. 从 current authority取得 nonce-bound bundle；
3. 拉取 authority-signed typed snapshot；
4. 按 Realm、每个可见 Sidecar的独立 head补 tail；
5. 安装 current state、delivery和Account-private baseline。

Invite issuer、Directory、cache或 genesis Station都只能提供 locator。默认不拉全历史。

### 13.1 渐进加载与目标就绪

首屏只等待目标对象、必要 current policy/membership和目标 stream tail。其它 Realm、旧历史、完整 roster与不可见 scope不得成为全局 readiness barrier。

## 14. E2EE Requirements

治理 Station只跟踪 MLS public state，不持有 group secret。客户端完整验证 RFC 9420 Commit、GroupContext minimal binding、tree、confirmation和Welcome。

MLS Genesis 在某 scope首次 authority commit 后不可逆激活；此前内容只能使用允许的明文形态，此后新的应用内容必须使用该 MLS group。每个 Realm 独立激活。

### 14.1 MLS 私态与解密缓存的本地静态加密 (normative)

本地 MLS private state、解密缓存和同主体备份必须静态加密并绑定账号/设备。新active endpoint按Add／Welcome或恢复专用External Commit取得当前成员状态；获权历史另按content-history.md取得root／DEK。

客户端提供“清除派生明文缓存”操作时，MUST 只删除派生明文、解密缓存及可重新取得的辅助链接，不得因此删除已验证的当前或合法历史 MLS private-state checkpoint。清理派生缓存不得破坏content-history.md要求的内容根、耐久备份或完整PCR恢复集。public state不能重建丢失的MLS内部私态；历史内容通过已备份专用根恢复，不通过克隆旧checkpoint。

### 14.2 History-only multi-candidate store（normative）

实现 MAY 本地保留多个已验证历史 MLS states 以解密自己本来有权读取的旧消息，但不得通过网络候选合并或治理 Station 扩大访问范围。

## 15. E2EE and MLS Sync Performance

`ak.mls.commit` 与所有新增 recipient 的 `MlsWelcomeDelivery` 在 authority submission 中原子持久化；跨站 recipient 的 Welcome 随该 Commit 的 committed-replication item 在其 Account Station 同一 replica 事务入队。Commit accepted 后发送方立即安装 staged post-state，不等待 Welcome ACK。Welcome 重试按 `welcome_id` 幂等。接收端解密前以 `ak.self.keys.keypackage_claim.read.resolve.v1` 读取并验证 `keypackage_claim_id` 所指 claim。

服务 MUST NOT 暴露独立的 MLS accepted-artifact 或按 Welcome 引用直接读取的第二端点作为 Commit 接纳证明或 recipient delivery 的读取源。Commit 的公开接纳事实由已登记的 committed Event／StreamCommit 读取面取得；`MlsWelcomeDelivery` 仍必须留在同一事务写入的 recipient-private queue，作为 §10 的 `delivery_kind="mls_welcome"` 原样交付：human device 经 account delta 或同队列补拉，Agent runtime 经自身 endpoint 的同队列补拉，均在 durable processing 后显式 ACK。移除旧端点不得删除 Welcome ciphertext、重试队列、outbox 或扩大其它客户端的可读范围。

每个 MLS scope维护单调 `key_access_revision`。Encrypted application Event只有在 epoch、group state ref、covered revision都等于 current public state时才能 commit；只有使成员失去当前密钥资格且须排除旧密钥的 membership 变化才推进 revision 并阻塞 stale epoch 新消息。纯新增不暂停原成员；本群已确认的端点排除和个人恢复分别按加密发送门与内容历史规则处理，已撤销设备或 Agent runtime 自身的发送由 send gate 同 cut 拒绝。

### 15.1 `decryption_pending` timeout and recovery

缺 epoch材料时先补拉该 scope 的 committed Genesis/Commit和 recipient delivery。超时仅驱动本地诊断，不改变 Event committed状态。若合法 private state永久丢失，治理 Station不能从 public tree恢复 secret；客户端必须显示不可解密或由获权成员通过后续标准 MLS transition修复。
