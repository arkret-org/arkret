---
title: Realm 用户、Agent 与 Applet 精细治理
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

## 0. 规范语言与载体

本文的 **MUST**、**MUST NOT**、**MAY** 按 [规范语言](../conformance/normative-language.md) 解释。
管理规则使用 `ak.policy.set`、[Policy schema](../../artifacts/schemas/policy.schema.json) 及其既有 typed current。
审批准入使用唯一 [ApprovalSignature](../../artifacts/schemas/approval-signature.schema.json)，不另造授权签名类型。
申请方离线收集 `before_commit` 签名。未提交的签名不产生授权、成员关系或运行密钥资格。

## 1. 身份、默认值与规则组合

Agent selector **MUST** 使用 accepted ownership 的完整 controller／Agent AccountId。
Applet selector 是 `all`、`applet`（精确 AppletId 的全部 Service）、完整请求人 Actor、exact `(applet_id,service_id,effective_scope)` installation，或经 accepted
Realm actor create 验证的完整受管主体（含网关）。Profile、同 DID host、URL、显示名和裸 principal **MUST NOT** 替代这些事实。
requester 的 actor_id 必须是当次真实认证请求人（安装／调用人为完整 Account，创建为 exact Service），不能倒用安装者；requester 只对安装、创建申请与调用人的决策匹配；持续交付 **MUST NOT** 因无法确定当次请求人而跳过 installation／managed actor 规则。

同一 Policy 内只取当前操作、动作、资源与主体全部匹配的规则；最高 priority 的匹配规则组决定结果，
同 priority 按 `deny > quarantine > require_review > allow` 取严。没有匹配规则时才使用该 Policy 的 `default_effect`。
管理 default 为 require_review 时必须携 default_operations（仅可审批操作）及 default_review_requirement；未选操作默认 deny，
可用显式 allow 规则放行；不能为连续读取／执行配置一个无法消费的审批。
因此同一 Policy 可以“默认禁止，Alice 例外允许，Bob 需要审批”。多个适用 Policy、Realm 与实际 Strand 父层
按同一取严顺序求交；精确主体 allow **MUST NOT** 覆盖另一适用 Policy 或父 scope 的 deny。
完整权威 current 证明没有适用管理 Policy 时管理门为 allow；unknown、stale、fork、超时、私有缓存缺行与不完整分页
**MUST NOT** 当作无配置。allow 只放行治理门，不生成业务能力、安装或加入事实。

Agent／Applet 管理 Policy 的 `ak.policy.set` payload **MUST** 携精确 nullable `expected_commit_id`。
首次 `null` 只来自完整权威无记录证明；更新须命中当前 revision，Policy id 禁止换成另一族逃避 CAS。
写入者通过 `ak.self.current_state.read.exact.v1` 的 `selector={kind:policy,policy_id}` 读取同 cut Policy typed current；
普通成员快照仅能证明已披露的行，不得据其推断槽位空缺或恢复治理写权。仅当前有本 scope `ak.policy.set` 权限者可读 Agent／Applet Policy。真正不存在返回 exact `never_written`，无权或隐藏返回 not_found；不提供 Policy 枚举。
写入者须有该 scope 当前 `ak.policy.set` 权限；用户例外不是成员自行修改管理员 Policy 的入口。

Policy 的协议语法合法性、目标 Station 已实现的 matcher／review carrier 支持范围、以及当次操作的实际授权，**MUST** 分别判定。客户端配置预检 **SHOULD** 使用目标后端已知的支持事实；预检成功 **MUST NOT** 代替 Station 在实际接纳事务内独立核验语法、实现支持与当前权限。后端缺少某种 matcher 或 review carrier 时 **MUST NOT** 静默忽略该规则；该实现的暂时限制也 **MUST NOT** 被表述为所有实现的协议语法禁令或完整支持声明。共享校验实现不改变本规范已规定的审批操作边界。

## 2. 操作分离

Agent 管理操作为 `join/authorize/execute/read/deliver/publish/serve`。join 包括初次加入与离群重入，
不控制群外 provision；禁止 join **MUST NOT** 自动停止已有 Agent。authorize 限制所有新 grant／扩权路径，
execute/read/deliver 持续约束既有行为。owned_agent 来源与全部普通替代 grant 均保留主人动态硬上界。

publish 只控制主人开启本 scope public 意图的接纳；serve 持续控制 public 请求交付及公开出站。
主人 public 模式、当前 serve 放行、实际 caller/action/resource 权限及主人／Agent行动上界 **MUST** 同时成立。
管理员 **MUST NOT** 代签主人模式；serve 被禁止时保留原签 public 意图但停止后续公开服务，合法私有协作不因此被封禁。
Realm public 不表示跨 Realm、匿名或全网可调用。publish 被禁止只阻止新开启；停止已公开服务须限制 serve。

同治理 Station 的固定公开消息回复 authoring 准备按 [agent-interaction §3.1](../models/agent-interaction.md#31-同治理-station-的固定公开消息回复准备normative)
执行。Execute/Serve 对该原 MessageCreate 业务目的的实际 ScopeRef/Strand、caller、Agent/controller
和物理模型输入交付求值；该进程内准备不是 `invoke` action 或远端 current 判定。仅完整 unreserved
路径可以交付模型输入；其它实际动作必须分别取得自己的已登记映射及全部当前门，不能借回复准备
执行工具、Signal、其它对象写入或隐含服务动作。最终 MessageCreate 原接纳裁决仍独立执行。

Applet 操作是 `install/create_bot/map_ghost/join/authorize/execute/read/deliver/publish/serve/invoke`。
install 保留 `ak.realm.admin` 门；普通成员没有隐式安装权。create_bot/map_ghost 分别要求真实创建 grant，
accepted installation、当前治理及所要求审批；禁止新创建不自动停用既有主体。具体主体的持续操作仍按本节相应门判定。
Applet 的 public 意图由受管主体在私有 `realm_control` 中的 Profile（`realm_actor_state.value.profile.applet_interaction` 或保留 `profile_fields.applet_interaction`）确定；请求接纳须 public、serve／invoke管理门、
实际调用人动作／资源权、Service 业务 parent、终端主体权限及 Device／membership 全部成立。public 展示不授予任何调用能力。
invoke 按完整 caller 和实际动作／资源匹配；调用人无权时不能借 Applet 强权限执行。代表人执行额外重验本人的 current 权限。

## 3. 可执行审批与申请生命周期

每个 `management_review_requirement` 的 `approver_actor_ids` 必须包含 1 至 8 个 `kind=account` 且 principal 互异的完整 Account ActorId，每项必须同时包含 `principal_id` 和 `station_id`。名单禁止列入 Service、Realm Bot 或 Ghost。混入单个非账号、仅出现在未命中规则或默认名单中也违反约束。Service 作为 Applet 请求方、生产者及 `requester` 匹配目标的既有语义不变，不得以相同 DID 的 Account 代替 Service。即使 Account 或 Station 不同，同一签名 principal 也不得重复列入。`min_approver_count` 必须为 1 至名单长度的整数。默认审核与逐规则审核一律适用，违反时 `ak.policy.set` 新建及 CAS 更新均返回 422 `schema_violation`，整笔零写入。已登记账号后来停用、退出或失去显式管理权不改变策略的结构合法性。调用方自身缺失基础执行权时返回 `403 capability_denied`。业务准入按[审批分派](./constraint-schema.md)核验命中名单。失权票不计入，已证实合格人数小于 `min_approver_count` 时返回 `409 failed_precondition` 与 `approval_quorum_unsatisfiable`。命中策略或必要资格暂不可核验时返回 `503 temporarily_unavailable` 与 `revision_unavailable`。仅可补票时返回 `403 claim_required` 与 `approval_required`。

对每份管理 Policy，按每条 `require_review` 规则的 `agent_operations` 或 `applet_operations` 中的每个操作和有效优先级（`priority` 缺省为 0）分组。无论目标和资源选择器是否相交，同组所有 `approver_actor_ids` 的并集 MUST 至多包含 8 个不同签名 principal，同一 principal 跨规则 MUST 使用相同的完整 ActorId。不同操作、不同优先级及 `default_review_requirement` 的名单分别计算。SDK、权威新建与 CAS 更新、副本重放均须校验，违反时 `ak.policy.set` 返回 422 `schema_violation`，整笔零写入。求值读到无效策略必须拒绝放行，不得截断、跳过或代签。

单个候选只取一个操作的最高匹配优先级组，无匹配时才取默认名单。同一张合格签票可计入本 Policy 本次操作中包含该 ActorId 且满足票龄等条件的各条命中规则，每条规则仍须独立达到门限。因此每份至多需要 8 票。单个业务 Event 只匹配一族，且不同时触发 List WIP，故管理审批与授权、治理两层叠加最坏需要 8 + 8 + 6 × 8 = 64 票，见 [审批签名 §9.2](./constraint-schema.md)。

治理站在交接回执签署、写权激活、冷恢复、每次管理策略新建或 CAS 更新及受管业务准入前，必须按 [权威历史 §10](../sync/authority-commit-log.md) 核验完整历史与未过滤管理行的双射。证据不全则返回 `revision_unavailable` 或保持交接未激活，整笔零写入，详情不得泄露隐藏 ID 或数量。

每个 Realm 的 `current_policy` 按 `agent`、`applet` 分族跨 scope 各有 6 个永久 `policy_id` 槽位。所有已接纳 ID 终生绑定 Realm 和族。接纳事务在 Realm 授权锁下串行计数，同族并发争用最后一席时只有一笔可成功。新增第 7 个 ID 返回 409 `failed_precondition`，`reason_code = state_entry_limit_exceeded`，整笔零写入。满额仍可原地 CAS 替换，旧版本签票立即失效。关闭审批、尚未生效、过期或改为全 allow 均不释放名额，详见 [Policy §3.2](../models/governance-objects.md)。

只有 join、publish、create_bot、map_ghost 支持本管理族的 require_review；其它管理操作 **MUST NOT** 配置
require_review，须用可直接执行的 allow／deny／quarantine 或动作自身已登记审批合同。
Agent join 与 publish 用完整已 producer 签署的 `ak.member.state`／`ak.agent.interaction.set` Event 作为候选，
通过原 Event admission 的 `approval_signatures` 消费批准。两个治理 action 标签 `ak.agent.join`、`ak.agent.publish`
只选择该审批门，不把 subject-only join 或 controller-only 模式改变成持 grant 即可代写。
Bot 或获准的受管网关本人加入 Realm 使用其 Device 原签的 `ak.member.state`。管理操作为 join，治理 action 为 `ak.applet.join`。机器动作映射的 `applet_managed_self_join` 上下文检查只适用于受管主体本人加入。Station 还须独立验证 Realm 加入规则、安装和 Device 授权。不得要求被代表的 Ghost 签署加入或为其分配设备、MLS 叶。
Applet 服务发布在 `realm_control` 流中以闭合 `applet_interaction={effective_scope,interaction_visibility:"public"|"private"}`（承载于 `ak.realm.actor.create`／`ak.realm.actor.update` 的 `profile.applet_interaction` 或保留 `profile_fields.applet_interaction`）表达本 scope 意图；
对应管理发布 action `ak.applet.publish`。该 reserved profile 成员必须通过闭合类型核验，不能由普通展示字段或缺值推断 public。
private 或未写入不开放公开服务；private 切换不要求 publish 审批，serve 仍是持续上界。Service 可为自己的 accepted 受管主体申请审批，不能代主体控制方法签 Profile，不能代 Device 签 join Event。
Bot／Ghost 创建动作自身的 grant／Realm-governance 批准资格按 [constraint-schema §9.1](./constraint-schema.md)
登记的 exact `approver_capability_action=ak.realm.admin`，要求实际 scope 的显式 grant，不给予批准人
Service 创建许可；该资格与本节管理审批及各自 roster/quorum 独立判定。
Bot 和轻量 Ghost 分别批准完整 Service 原签 `ak.realm.actor.create` 与 `ak.realm.ghost.create`。签名放在 EventAdmissionSubmission 的外层 approval_signatures；原件不得改写。

申请方在客户端收集签名，Station 不登记待决申请。请求人 **MUST** 为当前合法 controller 或获准的 Service，实际 producer 取原签 Event 的 `executed_by`（缺省取 `actor_id`）。创建时必须是获准的 Service。批准人必须拥有实际 scope 当前显式 `ak.realm.admin`，并满足每条命中规则的 roster 与 threshold。申请人、实际 producer 与受益人均不得自批。先核完整 Actor 资格，再按 principal 去重，各规则独立计票。

签名输入按 [constraint-schema §9.2](./constraint-schema.md) 绑定原签候选的 `request_canonical_digest`、动作、主体、批准人、签署时刻和 nonce。`management` 分支再绑定操作、实际 scope、命中 Policy 当前覆盖 Commit 的 `expected_commit_id`、候选签发与截止时刻。每个独立 Policy 单独收票，同一门的票必须绑定同一候选和同一上下文。不得用繁忙 Realm 的全局最新 Commit 代替 Policy 版本。

预览和 authoring 请求仅在自身有效期内生成候选。生成时固定 `issued_at` 与 `expires_at`，候选若携带相应时间须逐项相等。时长须为正，至多 86400000 ms，并取所有命中审批规则 `max_age_ms` 与适用审批约束 `timeout_ms` 的更小上限。可以超过五分钟。无命中规则时仍限 24 小时。create_bot 以 control_signature.created_at 起算，approval_context.expires_at 必须等于 payload.expires_at。authoring_request 仅限制生成，不截短首次接纳窗口。收票、重试、冷重启与交接均不得续期。已接纳精确重试先核当前认证及披露权再只读恢复原结果，外层异票须另验签和上下文，绝不得新增私有 request_status 摘要。每票须满足 `issued_at ≤ approved_at < expires_at`，且 `committed_at < expires_at`。收件按 `ak.time_tolerance.approval_approved_at.v1` 预验，落盘按 `ak.time_tolerance.approval_commit.v1` 对最终提交时刻重验签票的未来上界。两次均须核验批准人和方法资格；签名绑定原候选，禁止用票面时间推高流时钟或等待墙钟追平。原业务自身的有效期、grant 每票时限与当前资格仍须独立满足。不得在收票或重试时改写候选或顺延窗口。

每张管理票以 `expected_commit_id` 唯一定位当前 Policy，仅在本次操作、作用域、目标实际命中的最高优先级审核组（或实际生效的默认名单）中按 `approver_did` 投影的 principal 解析唯一完整 ActorId。未命中组不参与解析。不同 Policy 可将同一 principal 分别映射到相同或不同 Station 的 Account，均须按各自版本独立签票、使用独立 nonce。不得跨策略或跨版本复用。重复 `(policy_id, principal)` 返回 409 `duplicate_conflict`。逐票核验对应完整账号当前有效、有效成员资格和实际作用域显式管理权，核验签署与接纳时刻的方法控制历史。按 principal 全局排除请求人、实际生产者和受益人的所有账号。任一票无效、版本被调换、缺票或任一规则未达门限，整笔零写入且不消费任何 nonce。

首次接纳在同一写事务内重算候选、核验原签和批准人历史钥，逐一比较各 Policy 的覆盖 Commit，并重验当前批准权、控制关系、成员资格、安装、epoch、外部元组、生命周期、grant、quota 及 Join／MLS 条件。任一失败零写入，策略改回原值也不得复用旧版本签名。成功时原子持久化业务效果、Commit、审批证据、nonce 消费及精确结果。经身份与结果可见性检查的已消费精确重试只恢复原结果，不重复写入或续期。

## 4. Applet 授权来源与持续上界

Applet Service 的业务 parent subject 与 child issuer **MUST** 是逐字段相同的 `ActorId.service`；
Bot 和受管网关使用 `ActorId.realm`，被代表的 Ghost 使用 `ActorId.ghost`，不得再构造 Service 同 principal 的 Account 来绕过类型相等。
合法 Realm issuer 给 Service 的创建 grant 与业务 parent 是分别审批的许可；创建 action、问责、provision、URL、
namespace、requested_scopes 与 `applet_authority` 绑定均不是业务转授权。

业务 parent **MUST** 有明确普通 `authority_control`，批准本 Applet 可接收下放的 `allowed_managed_actor_roles`，
实际业务 actions/resources、期限、quota和审批要求；其 `applet_authority` 绑定 exact Applet／Service／registration epoch。
`allowed_managed_actor_roles` 为闭合集合，当前只允许 `bot`。受管网关必须是独立 accepted provision 的 Bot，具有自身完整 `ActorId.realm` 及真实 Device。不得把 `ActorId.ghost` 作为 terminal child subject 或 managed role，也不得将 Ghost 映射成 Bot 取得授权。单次安装、网关、Device、目标有效作用域和外部频道的代发关系按 [Realm actors §1.1](../extensions/realm-actors.md) 独立核验。
Service 通过 `ak.edge.applet.transaction.command.submit.v1` 的既有 Event admission 原签 terminal child；Event.actor_id 与 grant issuer 都为该 Service，不携 executed_by。
child subject **MUST** 是 accepted provision 属于本 Applet 的具体 Bot 或受管网关的完整 realm ActorId，并在批准 role与实际 scope内。
`issuer_authority_refs.kind=grant` 指向真实有效parent；depth、roots、逐动作／资源贡献、全部约束收窄沿普通 lineage合同计算。
child **MUST** 显式 `max_authority_depth=0`、`authority_regrant_allowed=false`；Service不能授予第三方或另一Applet的主体。

**有限安装来源（normative）**：本节 Service terminal child profile 的每个实际贡献 parent MUST 有单一规范 Realm resource scope；这是此 profile 的来源限制，不是普通 Grant 的全局单资源限制。该 scope、唯一 `applet_authority` 中的 Applet／Service executor／registration_epoch，与 parent 接纳时冻结的 registration 原件及 parent→真实 accepted installation 实例的不可变关联共同导出唯一 `(Realm, Applet, Service, scope, source registration epoch)`。所有贡献 parent MUST 给出同一完整来源 tuple 并关联同一真实安装实例，signed `authorization_ref` MUST 是其中实际贡献者；缺失、未来、未 accepted、不贡献、跨 tuple 或无唯一规范 scope 均拒绝。submitted child.resources 只能接受已证明上界约束，不能反过来创造安装来源。连续安全重申按 Applet §4b 保留原实例；current revision 改变不等于新实例，关闭后以同 epoch 重装也不复活旧来源。registration 原件＋epoch 或当前 registration revision 本身不能区分全部关闭／重装历史。实际安装 MUST 由公开 realm 流的 (registration_instance_event_ref, parent_grant_id) 唯一确定，撤销与重装边界按 Applet §4b。不得从本地安装句柄、未落流标志或当前同名登记推断历史授权。

Grant／Revoke 的原 Event.scope_ref、covering Commit.stream_ref 与 Grant current source MUST 为所属 Realm。普通业务 Event 仍 exact 匹配上述 tuple.scope，所有约束和 actual action/resource 贡献独立核验。


parent 与 child 各 **MUST** 恰有一条 allow、grant_local 的 `applet_authority`。parent 的 `executed_by` **MUST** 等于其 Service subject（亦为 child issuer）；child 的 `executed_by` **MUST** 等于其完整受管主体 realm ActorId subject。两条绑定的 `applet_id`、`registration_epoch` **MUST** 相同；accepted provision 另外证明该主体的不可变 Applet／角色／所属 Realm 与当前 manager Service，不能靠 namespace 或同 principal 推断。child 复制 Service executor、缺失／重复绑定、混入其它 Applet／epoch／Station 均拒绝。

这是普通约束收窄中有且仅有的受管 terminal executor 重绑定：仅将上述已验证 Service parent 的绑定 executor 换成其已批准具体 realm ActorId，不能删掉绑定、保留第二条 Service 绑定或扩大任何其它约束。普通 authority_control、动作／资源／期限、所有 deny／review／quarantine 与共享 ancestor quota 继续原收窄／持续上界；本规则不授权一般 delegation，也不使 terminal child 可再转授。持续 parent 求值使用其 Service 主体事实，child 执行使用其真实 Realm actor producer 事实；不能以一个求值上下文替代两者。Service→Realm actor child 不授权 Service 借用它签 Account 的业务 Event，subject_only 本人同意仍要求该 Account 原签。

这项 Service child准入不需要另授一个无限通用 cap.grant 能力；它是“真实parent允许的一层terminal下放”的封闭准入，
Service身份／historical signer证据沿 accepted registration与原签grant解析。Station不能代Service签Event。
没有普通控制、role许可、实际业务 action 或有效 parent均拒绝。创建 grant不能当message action的parent。

parent revoke、期限、本 Service 的 registration实例／epoch或相应scope安装失效即时使child ineffective，不逐个铸造child revoke。其它 Service 不受这次精确撤销影响；明确 applet target 的 deny 仍覆盖其全部 Service，精确 allow 不覆盖该 deny。聚合 quota 与 Ghost tuple 去重不得按 Service 分裂。
Service 沿 `ak.edge.applet.transaction.command.submit.v1` 的封闭原 issuer 准入原签撤销自己的 accepted terminal child，携 exact revision；业务 parent 已失效也不阻止合法收权，不赋一般 revoke 权。child revoke只影响自己；parent共享quota按原parent／constraint／Service／时间切片原子消耗，新增主体／设备／child不重置总额。
Revoke MUST 从指定原 accepted child、原 issuer 与其已接受 parent ancestry 恢复同一来源；不要求 parent 业务权限、原业务安装或已被替换的 manager 仍授权该收权。本次 HTTP 仍 MUST 验 `(Realm, Applet, 原 issuer Service)` pair 当前合法 registration／method-native signing key；正常 key／epoch 轮换使用该 pair 的当前来源，不改旧 child／parent source epoch。 首次新 Revoke 的内层 producer_proof 与 HTTP 都 MUST 使用当前 pair 的实际合法 key／epoch（例如 B），首次接纳的 Service signer fact 也冻结本次 B；被收权 child／parent 的历史 source（例如 A）仍只定位原目标与 ancestry，不要求复活 A。旧已 accepted Revoke A 的 exact Event 重放则保其当年原 proof／fact，当前 HTTP 独立认证 B，不能按 today B 改判历史或重签原 Event。另一 Service pair 的新增不关闭原 pair；原 pair 真正 retired 或无当前合法 key 时拒绝，禁止旧 retired key、其它 Service 或裸 DID fallback。治理 owner 原有收权与 Realm lifecycle 门保持。

同一 transaction 可混合普通业务与上述有限治理 Event，但每 item MUST 独立解析并核得同一完整历史来源 tuple；任何 item 不继承其它 item 的权限。旧 source epoch 的 Revoke 与新 source epoch 的业务须分投，不能以 HTTP key 相同合并。原生 series 维护的既有窄条件不因此扩大。HTTP 当前认证／投递幂等先独立通过；同 Event 的 accepted exact replay 保持原 Event／Commit／evidence／outcome，不重跑历史准入、不重扣 quota。换 key／epoch 导致稳定认证记录改变时，同 delivery identity 仍 duplicate_conflict；新 delivery identity 可恢复同 accepted Event。
所有 membership-derived reading、直接 grant、订阅、Blob、未来MLS材料及跨站新交付 **MUST** 继续受该managed主体的
当前 Applet业务上界与安装fence限制；不能用另一许可入口绕过来源。
普通成员读取不必另外创建child read grant，但上游须覆盖读取：Event／Commit／history、Welcome及MLS状态供给要求
`ak.event.read` 上界；内容／附件还要求对应 `ak.object.read_content` 与原对象／history资格；依赖metadata只披露该合法操作所需材料。

Service通过 `ak.edge.applet.authority_material.read.resolve.v1` 用自己的 Service认证取得自己exact scope／指定grant的
原文、accepted Event／Commit及同cut current结果。只接受parent.subject等于该Service且绑定本Applet的grant，
已失效／terminal仍可用于受限审计；不提供其他grant枚举、群history、私钥或SessionGrant。
结果每个grant与请求、原registration及授权实例、exact effect scope、Realm/current generation、revision及effective head **MUST**一致。原 Grant Event／Commit、Grant current.source_stream_ref 与 effective governance head MUST 核所属 Realm stream；request.effective_scope 和原 parent 的规范 resources 则独立核 Realm 安装来源，不要求两者等于原 Event.scope_ref。单一 registration 响应不能以最新同 epoch 登记替换不同原来源；不能完整表达的原件组应拆分既有请求。
Station接纳child仍重读权威current，不信任Service缓存allow。完整审计也不把私有parent原文写入共享Event。

该响应 MUST 携封闭 `current_binding`，与 current_states 使用同一只读 MVCC cut、Realm／governance_generation 和相应来源 stream heads。`status=active` 恰携 `registration_ref: CommittedEventRef`、`registration_epoch: Hash`、`service_id: DidCoreId`，指向本请求 Service 在 exact Applet／scope 的当前有效安装登记；`status=inactive` 禁带这三个成员，只表示本请求 Service 在该范围没有有效安装，不披露其他 Service 的替代安装。active 必须展开 registration 实例、epoch、实际 grants、scope、membership／controller 等有效安装依赖，不能只检查登记行存在或单个 grant 的状态；治理或依赖未知时整体失败，不能返回 inactive。

原 `registration` 与 `grant_events` 永远保持请求 grant 的原 accepted 来源，不改为当前登记。历史读取资格依据原 Service／Applet／scope／grant 的绑定验证，不因最新安装被卸载或换成其他 Service 而要求有效业务安装；读取仍仅限原有私有来源，不允许枚举替代者。`current_binding` 不授予业务权限，不阻止合法历史创建确认或独立恢复，也不得缓存为之后业务操作的持续 allow。

## 5. 多 scope、设备与撤销

创建来源是immutable provenance；每个业务scope独立验证当前installation、主体current状态、Device有效授权范围、
membership/history、grant及治理。撤销scope A不使scope B合法路径自动失效，也不能借B访问A。
单主体暂停／退役使用所属 Realm 内的 owner／governance 双 gate；由当前控制方法或持真实治理许可的管理员各自原签，
不新增Agent pause假身份、不赋Service控制人类恢复的权限；删除成员／撤child可单独停止该scope业务。
单Device撤销只影响该Device；所有scope无有效安装时全部新业务与新群材料拒绝，但身份历史与合法撤销控制保留。
本主体合法撤销／轮换控制沿 realm_actor_control 与原生证据验证，不要求仍 active 的业务 installation；
此例外只读取精确 signer／resolution／Device 授权和控制所需原文，不提供群资料，不允许创建、扩 scope 或恢复业务。
Devicescope扩展须主体自己通过普通replacement authorize及完整possession transcript原签；Service HTTP key不能代签。

只在真实 Bot 或受管网关 Device 具备合法MLS状态时取得群内容，Applet Service不成为群内容接收主体。
future delivery fence不等待MLS Remove；密码学移除仍由合法committer推进epoch，不承诺擦除已交付内容／secret。
新交付／附件／持续subscription／notification／epoch材料与远端供给 **MUST** 每次过current屏障，缓存不能保持旧allow。


受管 Device 的原签上界按 [`device-key-directory.md` §3.1–3.2](../crypto-media/device-key-directory.md#31-原签-scopeaction-配对normative) 的 exact scope／action 配对及逐 operation 合同消费；管理 allow 不替代此上界，metadata 与新增安装不能扩大原配对。

## 6. 披露与验收

批准权不提供Sidecar、private selection或群私有内容。对外解释只披露本人可见的scope、门类、pending／accepted／effective差别，
不得泄露其他成员、parentgrant或审批存在性。
规范fixture及可执行门 **MUST** 覆盖默认例外／上级deny、批准前无效果、ownership/epoch/current变化、并发和exactretry、
Serviceparent→terminalchild、siblings／多scope／quota、错误Account／Device、无session认证及future delivery撤权。
协议验证通过不证明SDK、Station、bridge、UI或真实跨站MLS流程已实现。


`ak.vector.applet.managed_governance.v1` 由managed-governance-fixture.json与正式pipeline的managed_governance_contract gate执行；包含真实RFC9421 Ed25519签名原像和反变异，仍不声明生产E2E通过。

轻量 Ghost 的映射及重试以 [Realm 主体 §3.1](../extensions/realm-actors.md#31-轻量-ghost-创建接纳normative) 为准。业务启用仍按实际 scope 核验当前安装、管理门及代发能力。

Realm 主体只有一个私有 Profile。reserved applet_interaction 的 effective_scope 必须属于该主体 Realm；公开意图的管理／publish／review 在这个业务 scope 核验，而 Event 始终进入 realm_control。单个 reserved 意图指向一个 scope，改写目标不会让旧 scope 继续公开；serve 每次必须匹配当前意图。Profile 创建不自动公开任何 scope。

管理申请 target 与 operation 必须唯一匹配：join→本人 join Event，publish→开启 public 的真实 interaction／Profile Event，create_bot→原签 ak.realm.actor.create，map_ghost→原签 ak.realm.ghost.create；必须核 Event kind、目标完整主体、actual scope及 public transition。创建审批的目标摘要按完整已签 create Event重算；private pending 请求外包装摘要不得代替 ApprovalSignature 的原业务摘要。

误合入的 client-pull、Service 同 core Applet Account 与专用 invocation/result/relay 合同已撤回；
不保留可选 transport、exchange/cancel、专用消息块／proof domain 或 invoke capability。业务使用实际动作授权，
内容使用具体 Bot 或受管网关 Device 的原生 MLS／Blob 通道。AK-NC-083／084／085 仅保留失效编号记录，不构成有效协议要求。

## 7. Realm 主体来源与审批恢复

治理方在同一 Realm 接纳事务读取 identity、manager、双 gate、Device 与业务 current；不向账号 Station 请求 Bot／Ghost 来源。Ghost 代发还须按 [Realm 主体 §1.1](../extensions/realm-actors.md#11-ghost-actor-与共享安装级单-mls-叶子) 核对完整 Ghost 身份、当前状态、安装与网关绑定及频道授权。网关的业务 child 不替代这些检查，Ghost 不作为持钥 child。
普通 Account 管理员沿自身原有身份认证与治理 grant 验证，权限不能由 Applet 标签替代。
exact 材料只按 [Realm 主体 §8](../extensions/realm-actors.md#8-exact-控制材料与历史验签) 披露。
治理交接必须迁入已消费的审批签名、nonce、原候选及终态结果。未消费签名按当前权威依据重新校验。
已消费结果保持原 Commit；服务返回 candidate 不等于主体已创建或业务可用。
