---
title: Moderation
status: candidate
normative: true
stability: v1
updated: 2026-10-17
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

去中心化协作协议不能仅依赖"好人不会来捣乱"的假设。协议必须提供标准化的**内容审核与用户管理**机制，包括：

- 忽略/屏蔽其他用户
- Realm 级别的审核动作与可审计决策
- 组织级别的准入黑名单、允许列表和风险策略
- 服务器级别的访问控制

## 2. 设计原则

### 2.1 审核权由 Realm 管理员行使

去中心化环境中没有"全网管理员"。内容审核的权限由 Realm 的 Capability 体系决定：

- Realm-default 内容由持有对应 `ak.moderation.decision`、`ak.moderation.decision.lift`、`ak.moderation.review.resolve`、`ak.message.redact` 或成员治理 grant 的 Actor 处理。

### 2.2 屏蔽是本地行为

用户屏蔽另一个用户是纯本地的客户端行为，不需要广播到网络。协议不应强制"告诉全世界我屏蔽了谁"。

### 2.4 黑名单不是 capability grant

Arkret 的授权核心仍然是 allow-grant + explicit revoke。黑名单、过滤器和风险策略是额外的 deny/quarantine 层：

- 没有 capability 时，黑名单不能创建权限。
- 有 capability 时，Realm / Organization / Service policy MAY deny、quarantine 或 require review。
- 个人 block 只影响个人客户端体验，不能替 Realm 删除其他成员可见的事实。

### 2.5 Capability / Moderation / Personal Blocklist 三层判定

下图把动作从提交到呈现要穿过的三层 gate 画在一起。**Capability 是唯一的"能不能做"判定**，Moderation 只能在 capability 之上叠加 deny / quarantine / require_review，Personal Blocklist 完全是接收方本地行为。

```mermaid
flowchart TB
    Action["actor 提交动作<br>(写消息 / Event / grant / ...)"]

    Cap{"1. Capability<br>有 grant 且未 revoke<br>且 constraint 满足?"}
    Cap -- "否" --> DenyCap["拒绝 (missing_capability)<br>没有任何 deny 层能补救"]
    Cap -- "是" --> Mod{"2. Moderation Policy<br>(Realm / Organization / Service)"}

    Mod -- "deny / hard_deny" --> DenyMod["拒绝并写入<br>moderation_state<br>(committed Event，跨 peer 一致)"]
    Mod -- "quarantine" --> Quar["事件进 quarantine 队列<br>不进 effective state<br>(committed)"]
    Mod -- "require_review" --> Rev["进 review 队列<br>等待 moderator 决策"]
    Mod -- "allow" --> Stored["写入 Realm 历史<br>(canonical fact)"]

    Stored --> View{"3. 接收方个人 blocklist / mute"}
    View -- "命中" --> Hidden["本地 UI 隐藏 / 折叠<br>纯客户端，不影响其他成员视图"]
    View -- "未命中" --> Show["正常展示"]
```

读图要点：

- **Capability 是唯一 allow 来源**：黑名单 / moderation policy / personal blocklist 都不能凭空创造权限。
- **Moderation 决策 MUST committed**（见 §2.6）：`hard_deny` / `quarantine` / `require_review` 必须通过 committed Event 写入 `moderation_state` current state。
- **Personal Blocklist 不进 current state**：它只是接收方本地客户端 view 过滤，不广播、不共享、不替 Realm 删除其他人可见的事实。
- **Blocklist 的服务端不可枚举边界**：Station 与 federation peer MUST NOT 读取或解密个人 blocklist，也 MUST NOT 在提交、准入、Commit、投递或查询路径中按其命中分支、排队或人为延迟；提交 status、Problem type／reason、响应形状与 directory 结果不得因命中改变。持钥 holder 客户端在接收并验证后执行本地过滤，因此可不发送自动 read receipt、typing 或 presence；这些客户端信号的有无可能被对方观察，v1 不保证端到端不可推断。完整合同、自动回执限制与真实 transport 时序的验收边界见 [`client-preferences.md` §3.5／§3.5.1](../discovery/client-preferences.md)。

### 2.6 Moderation 决策 MUST committed

任何会改变其他 peer 对事件可见性、可写性或可分发性判断的 moderation decision——即 `hard_deny`、`quarantine`、`require_review`——MUST 通过 committed Event 写入 `moderation_state` current state。个人 blocklist 仍是 out-of-band，不进入该 current state。

**提交路径（normative）**：`ak.moderation.decision` 以 Event ID 作为稳定 decision identity；`ak.moderation.decision.lift` 的 payload 必须携带该 `decision_event_id` 与目标 moderation result 的 `expected_commit_id`。裁决一律经 `POST /_arkret/self/events` 作为 self-authored Event 提交，不经实现私有运维写路径。治理 Station在同一 commit 事务中检查 decision 当前仍 active、target 一致且 revision 精确匹配；stale lift 拒绝。lift 只解除被指名 decision 的后续治理效力，不删除审计事实，也不复原已经接受的 redaction、已经密码学销毁的 content key 或其它不可逆 effect。

**active decision set 与 effective decision（normative）**：每个 target 的 `moderation_state.value.active_decisions` 按 `decision_event_id` 的 UTF-8 字节严格递增。写入时先按本次 committed_at 移除已到期项，新增决定以本 Event ID 标识，保留 issuer_id、decision、request_canonical_digest 以及存在的 action、reason_code、expires_at。人工说明只留原件。同一签发者的不同决定并存，重复同 action 的永久 hard_deny 拒为 duplicate_conflict。按 §5.3 在同一事务内核对新增后的条数和预留字节，不得驱逐未解除的决定或截断 issuer_id。lift 必须在目标 CAS 下只移除指定的有效 quarantine 或 hard_deny，空数组仍推进修订。解除和结案不受新增水位限制。实时门禁取可信当前时间，历史复核取目标提交时间，忽略 expires_at 不晚于该时间的项，不得据此改写持久值或修订。对 read/write/distribute，reducer 先筛选适用 records，再按 `hard_deny > quarantine > require_review > none` 取最严格结果。多个 issuer 的 records 可以同时 active，顺序只来自该 stream 的 StreamCommit，不按本地到达时间选择。

**`require_review` 承载与解除（normative）**：active `decision="require_review"` add 本身就是 pending-review 的 canonical 承载；review queue 从这些 active adds 派生，不另造第三套中间态。候选 Event / operation 在 review 期间保持 proposal / observed-only，不得进入 effective state。reviewer 必须用以下封闭路径结束该 gate：

即使只有一条待审，唯一结案入口也是审核人原签的 `ak.moderation.review.resolve`，经上述 self Event 提交。闭合载荷 `moderation_review_resolve_payload` 必带完整 `target_ref`、原候选 `request_canonical_digest`、按 Event ID 的 UTF-8 字节严格递增的非空去重 `decision_event_ids`、该目标当前版本 `expected_commit_id`、与原签主体一致的 `issuer_id` 和 `resolution`。只有隔离或禁止才可附加匹配结论的 action、reason_code、reason、expires_at。接纳即生效，不支持延迟生效，期限必须晚于接纳时刻。

G 在同一提交事务锁定目标和候选摘要，核当前版本及结案能力，按该流已接纳顺序重算二者共同定位的全部有效待审项。逐一核对解除权限；替代处置另核当前决定权。集合不等、版本变化或任一授权失败均零写入。不得拆为多次提交或自组批次。

单 Event、单 StreamCommit 原子移除全部匹配待审项并按以下规则写入替代决定，精确重放返回原提交，禁止暴露中间状态。

- `allow` 仅清除此候选的审查。重新接纳前仍须核当前能力、成员资格、策略、配额和目标状态。
- `quarantine` 或 `hard_deny` 同时以结案 Event ID 建立一项替代决定。另一候选和独立禁令保持原效力，继续取最严格适用结果。

普通 lift 仅解除点名且生效的 quarantine 或 hard_deny，包括结案替代项。替代项失效或解除均不复活原审查。

上传前站内拒绝仅在本地记录执行服务、策略修订、受限请求摘要、时间、原因与结果，不伪造人工审核者或共享事件。共享决定留审核者与实际执行者原签、作用域、目标、授权、策略版本、理由及提交结果。副本站核治理来源、顺序和目标，记录本地披露及执行结果，不索取私有调查材料。个人屏蔽仅在持钥端处理。项目审核不取得私人 Sidecar 读权。主人另行发布按新请求和新事件核验，不携带私人上下文、审核材料或通话标识。

## 4. 用户屏蔽 (Ignore/Block)

### 4.1 屏蔽是 Actor-Private 状态

用户可以屏蔽任意精确发送者 ActorId，屏蔽列表存储在本地或用户的私有 account data 中。
account-data key `ak.account.blocklist` 的**唯一权威结构定义与受检示例**在
[`../discovery/client-preferences.md` §3.5](../discovery/client-preferences.md)；本节不复制 payload，避免
重复 holder 坐标、裸 DID 或 target union 再次形成第二套结构。

### 4.2 屏蔽行为

客户端在渲染时：

- SHOULD 隐藏被屏蔽用户的消息
- SHOULD NOT 显示被屏蔽用户的 Typing 和 Presence 状态
- SHOULD NOT 为被屏蔽用户的消息生成通知
- SHOULD 默认拒绝被屏蔽用户发起的 DM、call invite、contact request 和 applet-mediated request
- MAY 在共同 Realm 中显示折叠占位符，避免破坏上下文
- MUST NOT 从网络层面丢弃被屏蔽用户的 Operation（这些 Operation 对其他成员仍然有效）

加入、移除、CAS revision、共享 Realm 与 Direct Conversation 的收取边界、解除屏蔽后的历史重算及 block / mute / hide 的精确差异，以 [`../discovery/client-preferences.md` §3.5–§3.5.1](../discovery/client-preferences.md) 为唯一权威源。本节不得另定义第二套屏蔽状态机。

### 4.3 个人过滤对象

个人 blocklist MAY 包含：

- 完整发送者 ActorId（外层统一为 `target.kind="actor"`；内部允许 account 或 service ActorId）
- device verification-method DID URL / `device_id`（设备自身没有 DID）
- handle
- domain
- Applet id
- keyword / mention pattern

actor target 只按 Event / request 已验证的完整发送者 ActorId 精确匹配，不得按 Organization、Realm、
托管 Station、转发 service 或其它 affiliation 扩张。`handle` 只与发送者已验证 handle claim 的
canonical handle 匹配；`domain` 只与该 claim 的 domain 分量或已验证 DID 域名绑定匹配；display name、
未验证身份字符串或裸后缀不得命中。`keyword` 才是纯内容字符串过滤。三者都只在 holder-private
projection 生效，不证明任何 Actor、service、Organization 或 Realm 归属，也不得改写身份或共享治理事实。
v1 不定义 `organization` 或 `realm` personal-blocklist target。

### 4.4 隐私要求

个人 blocklist 是 holder-private account data。v1 实现 MUST NOT 把明文 blocklist 上传给 Station、通知服务、Realm、Directory、federation peer 或被屏蔽方。

跨设备同步 MUST 使用加密 account data。Station / federation peer 只能看到不透明密文；v1 没有
向 confidential service 交付个人 blocklist 明文及读取授权的正式操作。只有持钥 holder 客户端执行
个人过滤，且不得向发送方或 peer 暴露命中结果。

## 5. Realm 审核工具

### 5.1 内容删除

管理员可以通过 `ak.message.redact` 操作撤回任意成员的消息：
- 需要 `ak.message.redact` capability（撤回他人消息的非 `.own` 形态；moderator 身份本身**不**隐含该撤回权，审核员 bundle 必须在 grant 的 `actions[]` 中显式列出 `ak.message.redact`）
- 撤回会产生 tombstone，不可逆
- 审计视图中仍可看到撤回记录

### 5.2 用户封禁

管理员通过 `ak.member.state{membership="ban"}` Event 封禁用户（成员状态机详见 [`../models/realm-and-space.md` §2.7](../models/realm-and-space.md)，policy 对象详见 [`../models/governance-objects.md` §3](../models/governance-objects.md)）。封禁后：

- 被封禁用户无法重新加入该 Realm
- 其未来的 Operation 提交将被 Station sync surface 拒绝
- 是否对其隐藏**已可见**历史内容由 Realm Policy 决定；ban 后的 stream backfill 与新 MLS epoch delivery MUST fail closed。其真相源为 [`history-visibility.md` §6](./history-visibility.md) 与 [`../crypto-media/device-trust-and-recovery.md` §4](../crypto-media/device-trust-and-recovery.md#4-key-backup)：接收 principal / device 已处于 ban / leave / removed 时不得获得新的 committed Event 或 Welcome delivery。Realm policy 只能在此基础上**更严**。

### 5.3 Realm 内审核状态边界

**写入容量（规范性）**　权威和副本均先按本次提交时间清理到期项，再计算候选后态。令 N 为全部活跃决定数，B 为完整 `current_moderation_state`（含 selector、此次 revision 与 value）的 JCS UTF-8 字节数。有效字节数 `B_eff = B + Σ max(0, 960 − JCS字节数(e))`，仅对每个活跃 `require_review` 对象 e 计入差额，分隔符已计入 B。预留不入线、不持久化。

| 写入 | 后态条数 | 后态字节 |
| --- | ---: | ---: |
| 新增 require_review 或 quarantine | ≤ 256 | B_eff ≤ 262,144 |
| 新增 hard_deny | ≤ 1,024 | B_eff ≤ 1,032,192 |
| review.resolve 或 decision.lift | 不增加总数 | 仅校验 B ≤ 1,048,576 |

超限以 `state_entry_limit_exceeded` 整笔拒绝。普通水位以外保留 768 个紧急槽与 770,048 字节。待审对象按至少 960 字节计费，结案移除同候选的全部待审项并至多新增一项，解除只删除一项。替代项必须符合紧凑项的字段约束。1,032,192 与物理上限之间另留 16 KiB，覆盖修订位数变化。

v1 不定义可复制的 Realm 级 blocklist、server ACL 或 content-filter policy Event。Realm 内持久化治理动作由既有原语直接表达：成员封禁使用 `ak.member.state{membership=ban}`，内容撤回使用 `ak.message.redact`，隔离、复核及其解除使用 committed `ak.moderation.decision` / `ak.moderation.review.resolve` / `ak.moderation.decision.lift`。

服务端 MAY 配置部署本地的风险信号、过滤器与 ACL，但这些配置不是 Realm 共享状态，不得伪装成标准 Event，也不得赋予 capability。
## 6. 服务器级访问控制

### 6.1 本地部署 ACL 与 Realm ACL 的边界

Station 可以配置本地服务器级 ACL，控制哪些 peer 的联邦请求被接受、拒绝或停止 fanout：

```json fragment
{
  "server_acl": {
    "allow": ["*"],
    "deny": [
      "spam-node.example.com",
      "*.malicious.example.net"
    ]
  }
}
```
该 `server_acl` 是部署本地 policy 名称，不是标准 Event kind，不进入 `event-kind-registry.json`，也不是可复制的 Realm 状态。实现 MUST NOT 接受 `ak.realm.server_acl`、`ak.server.acl` 或等价未注册 kind 作为 Realm 权威状态。

规则评估顺序：先检查 `deny` 列表，再检查 `allow` 列表。支持 glob 通配符时，通配符只允许覆盖完整 DNS label；`*.example.com` 不得匹配 `example.com` 或 `badexample.com`。推荐实现同时支持 exact `service_id`、`trust_domain` 与 DNS domain 规则，并优先使用已验证 service DID。

### 6.2 Realm 级 peer 限制

v1 不提供可复制的 Realm 级 server ACL。接收方以 §6.1 的部署本地 ACL 拒绝 peer。ACL 是 capability 之后的 deny 层，仅用于拒绝当前请求。

需要跨独立 peer 协调 Realm 级 ACL 时，必须另行定义完整扩展（包括 Event kind、合并语义、授权、SDK 与 conformance），不得提交未注册的 `ak.realm.server_acl`、`ak.server.acl` 或其他临时 Realm policy Event。
### 6.3 与联邦协议的关系

Server ACL 在联邦层（参见 [`../sync/federation.md`](../sync/federation.md) §3.4）起作用。当 Station 收到来自被 deny 的 peer 的 `ak.peer.events.command.submit.v1`（`/_arkret/peer/events`，`Source-Service-ID`、source trust domain 或已验证 endpoint domain 命中 deny list）请求时，MUST fail closed，SHOULD 返回 `403 policy_denied` 或 `403 capability_denied`，并保持错误最小披露。

整机级 defederation 需要入站与出站同时配置：拒收该 peer 的 push / pull / checkpoint probe，并停止向其 fanout 新 Event、push、to-device、key-package、backfill 和媒体 / snapshot fetch。

## 7. 组织级审核策略

v1 的审核执行入口是 Realm 已接受的 Policy 与部署本地 ACL。组织级策略的跨 Realm 发布、复制与读取留待独立的权威载体登记。已接受的组织关系若明确要求治理范围内的审核权威，准入仍须凭可认证的权威证据，缺失时拒绝。

## 8. 运行时 moderation 求值

接收请求的服务根据 Realm 已接受的策略和部署本地审核配置求值，可覆盖以下场景：

- invite / join request
- knock request
- message create / edit
- media upload
- Applet transaction
- federation transaction
- directory listing
- call invite

运行时求值 MAY 得到 `hard_deny`、`quarantine`、`require_review` 或 `soft_deny`，但 policy MUST NOT 自行授予 capability。

### 8.1 Runtime decision

运行时判定结果为 `allow`、`soft_deny`、`hard_deny`、`quarantine` 或 `require_review`。部署本地过滤器 MAY 产生更严格的结果，但不得把本地结果写成不存在的 Realm policy 状态。
## 9. 服务端威胁借鉴

服务端抗滥用经验（入口源身份强制、多级限速、批量事件反滥用、最小可观察性差异、可疑媒体隔离、
可追溯审计）的单点承载是 [`../security/server-threat-model.md` §2.3](../security/server-threat-model.md)；
其在授权与联邦层的 normative enforcement 分别见 [`../authz/capabilities.md`](../authz/capabilities.md)
与 [`../sync/federation.md`](../sync/federation.md)。

## 10. v1 流程要求

- 自动化审核只能产生 risk signal、`quarantine` 或 `require_review` 建议；除非 Realm policy 明确授权，AI 分类器不得直接 hard delete、ban 或扩大可见性。
- 跨 Realm 共享封禁列表必须由 Organization DID、联盟治理 DID 或受信 issuer 签名，并声明 scope、reason code、evidence hash 和过期时间。默认不得把个人 blocklist 发布为共享封禁。
- 审核操作 MUST 使用不可抵赖日志：moderator DID、device/service proof、policy version、target event hash、action、reason code 和 audit timestamp 都必须进入签名记录。
