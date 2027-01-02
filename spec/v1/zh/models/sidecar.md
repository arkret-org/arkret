---
title: Sidecar
status: candidate
normative: true
stability: v1
updated: 2027-01-02
---

## 0. 规范语言

本文中的 **MUST** / **SHOULD** / **MAY** 按
[`conformance/normative-language.md`](../conformance/normative-language.md) 解释。

## 1. 对象边界

个人 Sidecar 是用途永久锁定为 `sidecar` 的独立 Realm S。主人账号站 H 独占治理、排序、签收、MLS 准入、同步、备份与恢复，任期恒为 0。S 和普通来源项目 R 平级。只有 S 保存指向 R 的引用。G 提供来源事实，不接收私人活动。创建、使用和通话不推进 R 或主人 PCR。R 交接不改变 H。即使 H 与 G 同站也不得泄露 S 的存在。

项目资料和项目动作按其实际来源授权。客户端或工具打开原文、附件、查询或调用项目工具时，须按实际执行者、动作和资源取得 G 当前授权。自动把原文、摘要或工具输出持久写入 Sidecar，还须有来源允许复制并持久保留给全部实际及潜在接收端的依据；缺少此依据时仅保留可重新鉴权的引用。私聊正文与定位符不得作为项目读取凭证发送给 G。H 与 G 即使为同一逻辑 Station，也分别执行这两套检查。

用户从 Contacts/Direct Messages 产品面点击自己的 Agent 时，客户端 MUST 使用
[`ak.self.direct_conversation.read.resolve.v1`](../identity/contact-and-direct-conversation.md#91-resolver-状态)
定位 `{controller, agent}` 的独立双成员 Direct Conversation Realm；尚不存在时由 controller 按
[contact-and-direct-conversation.md §5.4](../identity/contact-and-direct-conversation.md#54-create-判别与授权)
的 `direct_conversation_agent_genesis` 分支创建。resolve 只是查询入口，MUST NOT 承载 create phase。
该入口不得调用 Sidecar ensure，也不得要求当前 Realm/Strand context；Sidecar 只从普通来源项目显式建立，建立后可脱离来源讨论独立使用。

来源项目决定主人及其自有 Agent 的成员资格。H 以同一项目切面和本站有效授权裁定私人流准入。

每个 `(source_realm_id, controller_account_id)` 在 H 至多存在一个 Sidecar。

## 2. Sidecar 对象与身份

接纳、回放、恢复和展示均须沿 RealmId 核验创世用途。结构校验不能证明用途，缺少可信创世依据时不得放行。私人准入、交互引用及控制仅可用于 S，按本流 MLS 活跃叶及准入世代复核。Agent 运行端签署的主人备份存入仅可用于 S，通话邀请中的私人准入世代仅可绑定 S 的有效 Agent。查询逐次核对主人或获准端点的角色和可见下界。普通 Realm 即使带有同形字段也不得取得上述权限。

Schema id：`ak.schema.sidecar.v1`。

| 字段 | 必填 | 类型 | 约束 |
| --- | --- | --- | --- |
| `id` | yes | `id:realm` | S 的创世 EventId 重定类型为 RealmId |
| `schema` | yes | const | `ak.schema.sidecar.v1` |
| `source_realm_id` | yes | `id:realm` | 主人原签 create payload 的来源项目，create-locked |
| `controller_account_id` | yes | `AccountId` | create actor 的完整 AccountId，create-locked |
| `state` | yes | enum | `active \| suspended \| tombstoned`，reducer-derived |
| `state_changed_at` | conditional | timestamp | 非 active 时必填 |
| `created_at` | yes | timestamp | 等于 accepted create Event `created_at` |
| `updated_at` | no | timestamp | reducer-derived |

成员列表、管理员、title、summary、directory visibility、join rule 与 history visibility
均不是 Sidecar 字段。

本表是只读投影，创世物化后由本 Realm 的 lifecycle 和主人账号资格派生。Realm 终态或主人不可逆终止为 tombstoned，其次暂停为 suspended，其余 active。来源暂失只影响协作，不改此状态。独用切换及密钥就绪独立判断。禁止独立写 Sidecar state、普通 owner.transfer、authority.reset、handoff、邀请、join、grant、目录、预览、公开枚举、联邦复制及 Applet 控制流。所有单项和批量入口、快照、Signal、查询、通知和站际接收先验创世及当前披露资格，未知拒绝，不得以缺少投影推定普通项目。只有本章及交叉引用明确允许的动作可用。

创世始终签入唯一 `initial_encryption_backup_policy`。未知项目资格、[项目头新鲜度](../sync/federation.md#454-项目头新鲜度)失效或冲突拒绝首次创建。

## 3. 创建与原生 scope

### 3.1 私人 Realm 创世

仅主人设备明确打开 S、确认建私人讨论或实际发送私人请求时调用 ensure。预览、输入 mention、加入和恢复读取不得创建。仅允许当前加入普通 Collaboration R 的主人。H 验证原签、账号、本地资格、项目证据、保护下限，按完整账号与 R 原子保留唯一键，终态不释放。禁止递归创建。

同一主人设备原签三件，H 在同一存储事务内按位置 0、1、2 签发连续提交，任一失败全部回滚。

1. `ak.realm.create` 按 realm_genesis 签入标准 salt、H、用途 sidecar、source_realm_id 和备份策略，进入、历史、发现锁定为 closed、since_join、invite_only。由此派生 S。
2. `ak.strand.create` 在 S 创建主讨论 M，H 保存派生的 main_strand_id。
3. `ak.mls.genesis` 内联 mls_group_state_material，激活主人签名设备单叶 Epoch 0。此后永久要求 MLS。

仅此组合可用同批前槽替代既有 basis。禁止客户端指定结果 ID、经普通 bootstrap 或通用提交绕过，创世不隐含 Agent、grant、挂载或同账号其他已配对设备的入树许可。

### 3.2 后续 Event scope

本地发送意图在顶层接收互斥的 sidecar_exchange_binding 或 sidecar_exchange_ref。禁止在输入的 content.metadata 内重复或另行提供。构造原签时仅在经认证的 encrypted_metadata 所保护的明文内放入该项，核对本地冻结输入与实际内容一致，不得把顶层输入直接复制到公开信封。

后续签名及流均用 `{kind:"realm",realm_id:S}`。通话组按本 Realm 作为 parent_scope。M 只含 Strand 必需字段和唯一启用的主 discussion。该 track 必带 primary=true，enabled 省略或为 true，禁止其他字段，标题由客户端本地化。禁止覆盖默认指针、改写、移动、删除或归档 M。主人可对额外 discussion Strand 创建、改名、排序、归档、恢复，按已有修订校验并发。Agent 无结构管理权。所有讨论共用本 Realm 受众与组。禁止普通 Watch、Assignment、Topic、Board 和其他 track。无明确目标用 M，有目标核本 S 活动讨论，不得借默认值纠正非法目标。

## 4. Context attach：映射，不创建对象

主人用 `ak.sidecar.context.attach` 签署 `source_context_ref`、`revision` 和适用时的 `predecessor_event_id`。Strand 使用 `{kind:"strand",strand_id}`。身份取自原件的 `scope_ref`。
Relation context 使用 `{kind:"relation",relation_id}`。同一 `(realm_id, source_context_ref)` 的首次 attach
使用 `revision=1` 且不带 predecessor；后续版本必须逐次递增并引用 current head。

H 使用已合法取得的普通位置引用；首次需要项目投影时独立提交 attach，纯私人操作不需要关联。首次打开、切换或恢复私聊不得触发项目查询、订阅、预取、回执或补发。引用不能证明对来源正文的读取权。context attach 只控制 private view 放置位置。它不得：

- 把 Sidecar Event 写入普通 Strand timeline；
- 改变普通 Strand 的计数、未读、搜索、通知或 history；
- 让普通 Strand 成员获得 Sidecar 访问权；
- 创建 `sidecar_of` Relation；
- 复用 source Strand Event ID 作为 private Event ID。

## 5. 参与者与有效访问

H 只能从普通项目复制已验签、连续且已落盘的 R 水位判定项目准入。打开、切换、恢复、发言、调用 Agent 和处理输出均 MUST NOT 触发面向 G 的按动作查询。尚在传输且 H 无从知悉的更新不参与当前判定。发现缺口或证据失效时，立即暂停依赖该证据的放行，普通复制追平后重算。不得阻断与该项目无关的私人操作。

H 按 S、Agent、双方入群事件和 `admission_generation` 隔离已保存权限。权限版本取最后一次成功设权的 S 提交号（下称 `permission_commit_id`，仅为派生值）。接纳、重放、快照恢复均按同一规则处理。

| 已验事实 | 权限写入与实际使用 |
| --- | --- |
| 从未取得有效切面或暂时缺证 | 拒绝设权与依赖该证据的放行，保留已有版本。不得推断首次写入。 |
| 已确认退出或被撤销 | 立即停止放行并废止该世代的未交付输出。历史版本仅供审计。 |
| 补齐后仍为同一世代 | 已有权限须以原提交号作 `expected_commit_id`，仅确认本世代从未设权时接受 null。 |
| 重入为新世代 | 不继承权限、确认或排队输出。首次设权须用新入群坐标与 null，后续按本世代提交号更新。 |

`sidecar_view.current_permissions` 仅向有权读取的主人返回完整可核验切面，每项携带完整 Agent 账号、双方 join、准入世代、`permission_commit_id` 和原权限选择。按完整 AccountId 的 JCS 字节序和世代数值升序。缺证或无权披露时省略字段，禁止据此推断从未设权。完整空集返回 `[]`。全关但已设权也须返回原提交号。具备完整准入证据且从未设权的当前 Agent 也返回一项，`permission_commit_id` 必填且为 `null`，所有权限及媒体选择均为 `false`。该行仅提供首次设权的 join 与世代坐标，不授权发送、自动 Add 或分发密钥。

`ak.self.agent.participation.resource.get.v1` 按 RealmId 的 UTF-8 字节序排列，同一 Realm 整体在前，随后按 StrandId 字节序。`limit` 为 1 至 256，默认 256。仅 `has_more=true` 时必带 `next_cursor`，续页用 `cursor` 绑定原调用者、路径 Agent 和查询范围，逐页重验资格。

设权成功只保存选择。实际投递前 MUST 重核目标世代、授权、对应权限与当前活跃叶，主人发送须满足 §6.1 耐久入队条件，Agent 读取另核耐久 consume。重放 S 先按原事件坐标归约已接纳的写入，再与 R 的已验切面求有效权限；不得按两个流到达的先后覆盖不同世代。同一对连续水位上的在线、全量与快照续放结果 MUST 一致。

在同一已验证项目位置，H 核对主人与 Agent 当前都在群，Agent 的 `agent_controller_binding` 指向该主人本次入群，且属于 H 上该主人的自有 Agent。仅受邀者、其他人的 Agent、Bot、Ghost 和 Service 不进入名单。项目内各 Strand 共享该名单。退出使名单清空，证据不足则标为未知。再按本地账号、active 生命周期、运行端授权及项目 read／deliver 策略筛出目标读者。界面列明被暂停者及原因，并区分目标、实际读者和本次寻址对象。mention 不缩小已持钥的潜在读者范围。

`ak.sidecar.permission.set` 由主人对单个完整 Agent 账号、双方项目 join EventId 与 `admission_generation` 全量替换。`expected_commit_id` 首次为 null，后续等于同世代上一次权限提交的 StreamCommitId。H 在同一事务比较并更新，冲突零写入。回复、主动发起、录音及转写许可分别默认关闭。`allowed_call_media` 的 audio、video、screen 只限定主动发起的上界，禁止发起时三项全关。接听或入会另验主人对本次 call_id 的定向邀请。动作改变不推进准入世代，也不赋予项目读写权。

## 6. 原生 MLS 绑定

S 采用[公共握手与五字段绑定](../crypto-media/encryption-and-audit.md)。H 在接纳切面同时验证本地原签资格、项目资格、准入世代、组树与排除屏障。仅当前已在本组生效的主人设备（`mls_context.current_controller_device_ready=true`）可改变本组 MLS 叶集合。设备必须展示完整拟议读者并由主人明确选择新增端点，任何读者变化都中止旧请求，禁止把草稿或排队内容自动扩大披露。账号级设备配对与 PCR 设备目录可见性不授予任何个人 Sidecar 的新叶分配或自动 Add 资格。

### 6.1 私有握手、历史与排队投递（normative）

主人设备以单个主人叶完成 `ak.mls.genesis` 时 epoch 为 0，尚无有效 Agent。逐端选择后，主人在 H 以 `intended_scope={kind:"realm",realm_id}` 领取对应世代的 KeyPackage，提交本组 Add 与逐端 Welcome。H 不代持私钥。覆盖所选端点的获胜 Add 及逐端 MlsWelcomeDelivery 在 H 耐久入队，通过当前授权后，主人即可发送密文，无须等待 Agent 在线或 consume。Agent 上线先安装 Welcome 并上报 consume，再按本次 Add 确立的下界补读同 Epoch 首包。主人批准或设权自有 Agent（`ak.sidecar.permission.set` 或 §9 `ensure`）仅覆盖本次明确选定的 Agent 运行端点，MUST NOT 隐式枚举或附带领取、Add 同账号的其他已配对人类设备；H MUST NOT 因同账号其他设备尚未入树、离线或无可用 KeyPackage 而阻断当前已生效主人设备完成已确认 Agent 的 Add、首次密文发送、控制写入或 §7.1 切独用。名册维护保留树内当前有效授权代次的主人设备叶并移除已撤销或失权叶，不得将树外同主设备当作缺失叶补领。

首次 Welcome 由 H 依本地真实会话和当前准入世代（对同主人类设备为当前主人 PCR `device_generation` 与精确 `device_authorize_event_id`）投递。H 同时核对原 Add、其原签 Welcome、claim、接收端及当前授权密钥。领取和 consume 前允许端点尚未 effective：H 仅向通过上述实时会话、同主 active 私人组、当前精确端点及密钥授权、当前选定准入世代、新鲜来源项目成员绑定与 `read`／`deliver` 管理策略、已验本地 claim、获胜 Add 与未失效对应 Welcome 核验的待消费端，开放该 claim 读取、锚定本世代 `handshake_floor` 的名册与公开组态材料读取，以及按 [可信结果 §5.6](../sync/server-trusted-results.md#56-按次-current-与精确历史签名公钥) 对本人本次获胜 Add `ak.mls.commit` 与同流位置 0 `ak.realm.create` 最小创世锚点的单取 Full 和精确历史签名材料解析（逐槽隔离、不推进任何游标）。接收端完成原件与 `initial_encryption_backup_policy` 验真后，MUST 先原子耐久保存本组 MLS 私态、`root_context` 与消费绑定，再提交耐久 `consume` 收据转为 effective，随后自本次 Add 确立的 `readable_floor` 补读同 Epoch 业务首包，最后确认删除队列中的 Welcome；断线或精确重试复用本地耐久消费绑定，不得重复安装、提前 ACK 或推进错误游标。业务历史、流扫描、`sidecar_exchange_controls` 与完整快照要求 Agent 端点已 effective，主人实时加密发言、控制写入与普通成员 MLS 提交要求当前会话设备自身已 effective（`current_controller_device_ready=true`）。每次实际发送队列字节前重核当前会话、端点和资格；撤权或切换设备授权代次后已经排队的内容也不得交付。

H 为各获准主体签发私有历史依据，并将**历史恢复资格**与**获取未来 Epoch 实时密文的新叶入树资格**严格分离。同 H 上属于完整 `controller_account_id`、处于当前有效 `device_generation` 且未撤销的任一主人设备，即使尚未进入 S 的活跃 MLS 叶集合（`current_controller_device_ready=false`；在 S 处于 `active`、项目切面新鲜且组绑定有效时对该会话投影 `access_readiness=key_material_pending`），无需持有 S 的活跃 MLS 叶即可读取 `SidecarView`、当前快照（含全部 `sidecar_exchange_controls`）、已提交事件流与历史签署材料，并凭本人已确认恢复密钥按 [内容历史 §§3、3.3、8.1](../crypto-media/content-history.md) 逐包解锁 `content_epoch_root` 与单段捕获密钥恢复私密历史；但在该设备完成本组 Welcome 安装与耐久 consume（或全旧端丢失时按 [内容历史 §10](../crypto-media/content-history.md) 完成已接纳账号恢复替换叶）之前，MUST NOT 在 S 提交 `ak.message.create`、`ak.sidecar.exchange.control`、普通成员 `ak.mls.commit` 或参会生产端侧捕获。

**同主设备显式入树（normative）**。若主人要授权同 H 另一台当前有效的人类设备直接接收 S 的未来 Epoch 密文并取得实时写权，MUST 在一台已在本组生效的主人设备上显式展示 S、当前完整读者集合（树内有效主人设备叶与已选定／已生效 Agent）以及唯一目标同主设备端点（精确 `device_id`、`device_authorize_event_id` 与当前 `device_generation`），经主人单独确认后按 [`mls-keypackage-claim.md` §1.2.2](../crypto-media/mls-keypackage-claim.md#122-目标-authority-的独立准入) 在本地 self 领包请求中携带闭合 `sidecar_device_allocation` 单次领取该设备的单次包，再提交本组 `Add` 与单端 `MlsWelcomeDelivery`。目标设备上线核验原签领取记录、获胜 `Add`、`Welcome` 与 S 创世并完成耐久 `consume` 后，`current_controller_device_ready` 才转为 `true`。确认后至消费前一旦发生请求或目标设备撤销、PCR `device_generation` 切换、S 组状态（`genesis_event_id`、`base_group_state_event_id`、`epoch`）推进或 `ak.sidecar.permission.set` 读者切面变化，客户端与 H 均 MUST 中止旧操作并拒绝用旧分配推进新状态。禁止借用普通协作群的 `mls_join_keypackage_grant`、`mls_leaf_allocation` 或 `first-leaves/reconcile`，亦禁止将同主设备塞入 §9 `confirmed_agent_claim_requests[]`。

Agent 的读取下界绑定其本 Sidecar 当前准入世代与受理的 MLS 状态。重新启用后拒绝旧世代的快照、Welcome 与日志游标，拒绝时不得推进检查点。H 验证历史原件、连续 commit 链、签名、MLS 与授权范围，允许获授权新设备独立验证并耐久安装。准备或写入首次备份根也由 H 核本次写动作、完整 Sidecar 与精确 MLS epoch。私有握手、历史、备份、同步及恢复均不得使用来源项目的站际 bootstrap、scan、事件转发、推送或离线补发。

个人 Sidecar 当前快照中，主人设备和 Agent 对创建原件的来源覆盖分别按 [Snapshot §4](../conformance/realm-state-snapshot-schema.md#4-创建与验证) 验证。Agent 只取得目标流的 head 与 floor。H 签发快照、每次翻页及单读 `sidecar_exchange_controls` 时 MUST 同时核实 Agent 当前活跃叶、本准入世代的耐久消费证明与 `row.revision.stream_position >= readable_floor`。即使曾获准，重入也只按本次 Add 下界。下界前的控制密文和修订均不得披露，位置 0 验签例外不适用。失权或换代立即作废整份旧快照游标。主人设备按本人完整历史权限取全部控制行。H 对快照历史窗口的创建原件和普通业务历史签名材料的精确读取沿用同一当前有效披露门；首次 Welcome 消费前仅对本人获胜 Add 与同流位置 0 最小创建锚点按 [可信结果 §5.6](../sync/server-trusted-results.md#56-按次-current-与精确历史签名公钥) 执行窄握手披露。

## 7. 生命周期

H 与 G 同站时直接读本地权威项目切面。异站按项目头新鲜度窗口核验。超窗、断链、主人退出、项目冻结或终止时，H 必须立即暂停跨项目取材与交换、新增 Agent Add、依赖项目资格的交付和租约续期。不得因此阻断主人读取合法保留历史、本地编辑草稿或按 §7.1 切独用。尚有失权或资格不明的持钥叶时禁止向旧组写入新业务密文。追平后重新核验，禁止自动恢复已移除的叶。

### 7.1 主人独用

主人提交一次标准 MLS Commit，以 Remove 覆盖被移除 Agent 的每个叶，切独用时覆盖全部非本人叶；已无非本人叶时以 UpdatePath 推进 Epoch。H 验证原签、最新前态和完整排除集，在同一事务内接纳、关闭被移除 Agent 的会话、队列、未决交付、媒体与附件租约、失效旧游标和权限、推进准入世代及排除水位。失败零写入，精确重试回放原终局。独用写入不依赖外站可达。再次加入须重新证明项目资格、另领包、Add 并交付新 Welcome，readable_floor 为该次获胜 Add 位置，严格晚于独用历史。不得交付此前密钥、快照或积压输出。

## 8. Private view 与显式发布

`ak.sidecar.exchange.control` 仅主人可写。H 验签并核外层 strand_id 属于 S。从已验证事件按 `(envelope.scope_ref.realm_id, payload.strand_id, envelope.event_id)` 唯一派生 `(realm_id, strand_id, control_event_id)`，调用方不得选键。每事件只创建一条 `sidecar_exchange_controls` 行，以该次接纳修订为 revision，直接将 `payload.encrypted_payload` 写入 value。精确重放返回原结果，同 ID 异文按事件冲突规则零写入拒绝。H 不获知 exchange_handle、动作或明文。按[快照披露门](../conformance/realm-state-snapshot-schema.md)逐行裁剪，精确读取只核已知全键，未知、失权、低于下界同形返回 not_found。

每个请求在自身所属讨论内绑定 Exchange。项目请求发往 M，发送端先完成 attach，再冻结 source_track_ref、可选的来源创建 Event 锚点、source_hlc 和 client_order_key，空讨论锚在起点。原生请求用 M 或指定私人讨论，省略来源和锚点。两类请求均保留寻址和协调者规则。端点验签解密后核请求、回复、控制同 S、同 Strand、同 Exchange，逐项核原件、来源与有效挂载。缺证时不执行、不回显、不调用工具，不自动降级为原生请求。合法私人历史仍可在 S 阅读。锚点撤回可合法定位时保留位置，缺页等待，失权停止投影。相同锚点按 source_hlc、client_order_key、请求 EventId 逐字升序，组内按 S 提交位置。来源分组只读当前获权标题，不建镜像。

获准端按原保护方式验签和必要的解密，再按 `exchange_handle`、`basis_event_ids`、`action` 折叠协调者改派与终态。仅已验证的请求和回复可成为依据。读取侧折叠不改写已提交原件，并严格分离**切面完整性门（切面级失败关闭）**与**交换状态机归约（单条越界或未胜出事件的零迁移忽略）**两层：

1. **切面完整性与密码学验证门（失败关闭）**：若同切面快照缺页、连续 `StreamCommit` 链断裂、受权可读下界内缺少 `Full` 原件、`StreamCommit` 或 `producer_proof` 验签失败、缺少历史签名材料或对应 MLS Epoch 密钥、或认证密文解密与内层闭合 Schema 校验失败，消费端 MUST 对整份候选切面失败关闭，不得以“去重”或“已有终态”为由跳过任何原件的认证与解密，亦不得安装不完整投影或推进检查点。
2. **交换域状态机纯归约（单条非法或冗余迁移零副作用忽略）**：整份受权切面内的原件全部通过第 1 层认证与解密后，单条私密消息或 `ak.sidecar.exchange.control` 若不满足交换域状态机前置条件（错作者身份、携带 `executed_by` 或 `applet_id`、未知或未胜出的 `request_event_id`、`basis_event_ids` 非规范排序极大因果头或外层 critical `after` 未逐项覆盖、终态 `response_event_ids` 与 `basis_event_ids` 因果闭包内已验证 `user_facing_response` 集合不逐项相等、`cancel`／`fail` 在非空响应集下发起、`reassign_coordinator` 的 `expected_coordinator_agent_id` 与当前有效协调者失配或新协调者不在请求寻址集合／签发切面无有效准入、同序列未胜出兄弟项、或晚于已生效吸收终态序列的后续控制与回复），MUST 仅作为不可变日志原件保留，对该 Exchange 产生**零状态迁移**且不进入 `folded_checkpoint`，MUST NOT 因单条失效、迟到或同主并发冗余控制令该 Exchange 或整条私人流的折叠失败。
3. **规范信封摘要与同序列兄弟裁决（`ak.vector.sidecar.canonical_sibling_digest.v1`）**：定义已接纳事件的规范信封摘要为完整 `EventEnvelope`（含 `event_id` 与 `producer_proof`）经 RFC 8785 JCS 规范化字节的 32 字节 SHA-256 摘要 `SHA-256(RFC8785_JCS(accepted_event_envelope))`，比较序固定为 32 字节无符号字节序最大值（等价于 64 位小写十六进制逐字最大值）；**严禁**按 `EventId` 字符串或无证明正文摘要、设备 `created_at`／HLC、网络到达顺序、快照分页顺序或 `StreamCommit.stream_position` 裁决同序列兄弟项：
   - **首步请求兄弟项**：同一 `(realm_id, strand_id, exchange_handle)` 下，单独满足主人请求前置条件且外层 critical `after` 不依赖同交换其他事件的 `role="request"` 原件互为同序列请求兄弟项，仅规范信封摘要最大者胜出为唯一 `private_request_event_id`（初始 `coordinator_assignment_event_id` 等于该 `private_request_event_id`）；未胜出请求及引用其 `event_id` 的回复与控制均不进入该 Exchange 投影。
   - **同序列控制兄弟项与动作吸收**：在胜出请求 $R^*$ 与当前有效指派锚点 $A_s$ 下，两条控制事件属于同一控制序列当且仅当两者同属 `(realm_id, strand_id, exchange_handle)`、`request_event_id == R*`、规范化 `basis_event_ids` 逐项相等（记为 $B$）、在外层 critical `after` 上互不因果依赖，且各自相对同一共同因果前态 `closure(B)` 独立满足全部控制前置条件（`closure(B)` 同时覆盖 $R^*$ 与 $A_s$ 且不含已生效终态控制，`B` 恰好为 `closure(B)` 内已验证贡献事实的极大因果头，终态 `response_event_ids` 精确等于 `closure(B)` 内已验证 `user_facing_response` 集合 $V(B)$）。同一控制序列的合法候选集中只要存在合法终态控制（`close`、`cancel` 或 `fail`），终态控制即吸收同前沿的 `reassign_coordinator`，并在合法终态控制子集内取规范信封摘要最大者作为唯一 `terminal_event_id`（$V(B)$ 非空时仅 `close` 合法，`status` 恒为 `"complete"` 且回复集恒为 $V(B)$；$V(B)$ 为空时合法 `close`、`cancel`、`fail` 均映射至 `status="failed"`，由该摘要胜者唯一决定 `terminal_event_id` 与 `failure_reason_code`）。仅当同序列无任何合法终态控制时，才在合法 `reassign_coordinator` 候选中取规范信封摘要最大者胜出，并将 `coordinator_agent_id` 与 `coordinator_assignment_event_id` 推进至该胜出控制事件。
4. **异因果前沿排序、终态单调吸收与迟到兄弟重算**：同一 Exchange 下不同控制序列 $(A_s, B)$ 按该序列合法候选在 `S` 权威流中的最小提交位置 $p_{\min}(A_s, B) = \min \text{stream\_position}$ 依序演进。一旦较早序列将 Exchange 置入终态（`complete` 或 `failed`），终态对所有 $p_{\min}$ 更晚的异前沿序列以及引用终态事件后追加的控制或回复严格单调吸收，后续项一律零状态迁移忽略且不得冒充首达终态序列的兄弟项；一旦某序列胜出 `reassign_coordinator` 将指派锚点更新为 $A_{s+1}$，任何 $p_{\min}$ 更晚但 `closure(B)` 未覆盖 $A_{s+1}$ 的异前沿控制均因前态指派过期而忽略。首达终态序列的更高摘要兄弟项在较晚提交位置到达时，消费端在完整验证新切面后**原子重算本地投影**（将 `terminal_event_id` 与 `folded_checkpoint` 更新为更高摘要胜者，被取代的同序列旧兄弟退出贡献集），MUST NOT 因终态指针在同序列兄弟间切换而重开 Exchange、二次执行 Agent、重复调用工具或触发隐式发布。合并已验同切面快照各页与连续流尾部、增量消费、删除本地缓存重启与受权全流重放，在同一受权切面上得到的 `private_request_event_id`、`status`、`terminal_event_id`、`failure_reason_code`、`user_facing_response_event_ids`、`folded_checkpoint` 及 `sidecar_exchange_ref` 解析结果 MUST 逐字段一致。
5. **自动收尾发起端与离线／失权接管**：在线默认仅由签发胜出请求 $R^*$ 的当前有效主人设备 `D_req` 在折叠到当前有效协调者 `completes_exchange=true` 的已验回复后自动排入 `close`，并在实际提交前重核最新已验切面仍无 `terminal_event_id` 且本地无在途同请求控制。当 `D_req` 仍在当前主人 PCR `device_generation` 内处于 `active`（仅离线或未打开会话）时，其他已生效主人设备（`current_controller_device_ready=true`）MUST NOT 在自动渲染路径抢发 `close`，但允许主人在任一已生效设备上同步并验证 `S` 最新完整切面后**显式发起** `close`、`cancel`、`fail` 或 `reassign_coordinator`；当从已验主人 PCR 与 `SidecarView` 可确定性判定 `D_req` 已撤销（`ak.device.revoke`）或已被新的 PCR `device_generation` 取代时，`D_req` 永久不再具备控制写权，树内当前有效且已生效的主人设备在验证最新完整切面仍未终态后 MAY 自动接管签发 `close`（多台已生效设备同时在线时优先由规范 `device_id` 字节序最大者发起；若仍发生跨端并发提交，统一由第 3 条规范信封摘要规则确定性收敛）。全程不在 `H` 增加任何控制明文、`exchange_handle` 或接管状态索引。

提供 Sidecar 上下文交互的客户端 MUST 在原 source Strand 的讨论中，向当前获授权的 controller
合并展示普通 Strand 消息及其 Sidecar 的已验证 request 与显式 user-facing response，并明确标记
private provenance。该寄宿展示方式固定为合并展示，不提供 Sidecar-only 显示模式或显示模式切换；
pin／折叠只调整局部呈现，不改变该默认阅读入口。读取自己的私密消息 MUST NOT 以 publish、共享
审批、切换私密视图或手动刷新为前提。没有私密消息时保留普通讨论及输入入口，不隐藏原 Strand。

这只是 controller 的本地私密投影，不改变普通 Strand canonical history、成员、授权或 MLS roster。
除该 Sidecar 当前获授权的 controller／Agent 外，其它用户 MUST NOT 接收或读取这些 Sidecar 消息，
包括同一 source Strand 的其它成员；共享历史、通知、未读与搜索 MUST NOT 因该投影产生私密内容或
Sidecar 存在差异。controller 本人看到请求／回复不创建普通 Event，也不构成显式发布。

独立私人工作空间与公共讨论内固定合并呈现并存。S 内无 mention 仍写本人讨论。整理到另一讨论时在目标中另签引用消息，metadata 的 `sidecar_exchange_ref` 只含同 S 的 `request_event_id`（不携带 `terminal_event_id` 或 `exchange_handle`）。与 `reply_to_id` 和交互绑定互斥，加密时仅在认证密文内。引用可多处存在，撤回仅影响本引用。引用不触发 Agent，展开和模型输入须逐次在当前已验切面核实 `request_event_id` 命中可读下界内某 Exchange 的唯一胜出 `private_request_event_id`（指向未胜出请求兄弟、未知 ID 或低于可读下界时只显示不可执行占位且不得进入模型输入）；同序列终态控制兄弟重算不改变该引用的有效性。

真正发布到普通 Strand 必须由 controller 对最终 allowlist payload 显式确认，并创建一条新的普通
Strand Event：

- 新 Event 有自己的 Event ID、签名、scope 与 authorization；
- 不复制 private Event envelope；
- 不泄漏 `realm_id`、private Event ID（含 `terminal_event_id`）、MLS material、Agent scratchpad/tool output、exchange/control plaintext；显式发布的共享 Event 在共享 Realm 中独立有效，后续私人流控制兄弟到达或投影重算既不影响已发布共享 Event，亦不得触发二次发布；
- 失败或重试不得产生部分 shared durable output。


### 8.1 Composer 发送路由

以下是 v1 客户端发送合同；本地发送意图与 [Agent 交互模式](./agent-interaction.md) 的 Realm current 分离。
只有已绑定完整 AccountId 的 mention 才计入直接目标；普通 ``me/slug` 字符串不触发 Sidecar。
以下普通路由只适用于来源项目输入框。原 Strand 的固定合并历史只决定阅读呈现，不决定下一条消息的发送 scope。客户端 MUST 对每份草稿、
每次发送与重试重新读取当前有效 token 绑定及模式／权限：当前消息没有 Agent mention 时使用原
Strand；只有当前消息明确绑定主人的私人 Agent 时才选择 Sidecar；公开 Agent 使用原 Strand。
旧 Sidecar session、以前的 addressed targets、last verified request、已显示的私密回复和恢复出来的
历史 MUST NOT 补入当前草稿的目标或使无 Agent mention 的消息保持私密发送。提及已编辑／删除／解绑
时即从当前寻址集合移除，不以旧 picker、旧请求或同名文本恢复；固定合并显示也不新增隐式私密入口。
没有 Agent 目标的普通草稿不要求以前 Agent 的模式或 Sidecar readiness；旧私密上下文的模式 unknown、
MLS 未就绪或恢复失败不得成为该普通草稿的发送门，仍须通过原 Strand 的正常授权。

| 当前入口/目标 | 默认与可选路由 | 发送前边界 |
| --- | --- | --- |
| 联系人 controller/Agent Direct Conversation | 保持该独立双成员 Direct Conversation | 不调用 Sidecar ensure，不要求 Realm/Strand context。 |
| 普通 Realm Strand，无 Agent mention | 原普通 Strand | 即使此前发送过私密消息或已恢复 Sidecar 历史，仍使用原 Strand；普通人类与 audience mention 沿用普通授权，不凭字符串或历史转私有。 |
| 普通 Realm Strand，只提及他人 Agent | 原普通 Strand | 沿用现有模式／触发／第三方授权门；不能路由到他人的 Sidecar。 |
| 普通 Realm Strand，只含公开 Agent（可含其它共享目标） | 普通共享 Strand，包括主人提及自己的公开 Agent | 模式不授予回复／读取／第三方投递权限；仍求交现有各门。 |
| 普通 Realm Strand，只含主人的私人 Agent（可含主人自身） | 私有 Sidecar | 不提供将私人请求直接“发送到群”的绕过；显式成果 publish 另走 §8。 |
| 普通 Realm Strand，私人／公开 Agent 混合，或私人 Agent 与外部／audience 混合 | 阻止发送，保留草稿并要求修改当前目标 | 不自动拆分、丢弃目标、转群或改变模式；unknown 模式也阻止发送。第三方手工构造 private mention 只抑制 Agent 触发，不改变原共享消息 scope。 |

客户端 MUST 在发送前展示实际 scope 与可读取者边界；Direct 显示其固定 scope。公开／私人模式
由主人独立设置，不是当前草稿的“发送到群”按钮。原 Strand 的发送 scope 与可读取者提示 MUST 随当前
草稿的实际路由更新，不能因为仍显示 Sidecar 历史而沿用私密提示。mention 是请求寻址子集，不是
加密收件人全体，也不得修改 derived roster。Sidecar
pending／not-ready／失败 MUST 保留草稿并拒绝私有发送，MUST NOT 降级普通 Strand。草稿、目标、模式、
scope／账号变化 MUST 撤销先前 shared 确认，恢复与重试重查当前模式及权限。Private publish
仍须 §8 的最终 allowlist 确认和新 Event；reply／revise／附件／引用等不得迁移已有 Message scope。

已验证 controller 关系与完整 Agent AccountId 满足 [`strand-and-message.md` §9.4.1](./strand-and-message.md)
时，本地 ``me/slug` 标签不依赖成员列表是否呈现主人行；标签不替代结构化绑定。发送异步进行时 MUST
保留草稿与已绑定目标，只有同一账号／scope／草稿意图的请求得到 bound accepted outcome 后才能清除
该请求的输入；失败或迟到的结果不得清除后续编辑。重复点击 MUST NOT 创建重复 request 或重复 Agent
执行。发送成功仅表示请求已接纳，不表示 Agent 已生成回复或用户已经看到回复。

### 8.2 实时私密阅读与恢复

真实生产 account-stream consumer、逐流补拉与重启恢复 MUST 对 Sidecar 使用同一验证和安装边界，
不能只在离线测试或未接线 follower 中执行：冻结经认证的 exact account／Realm／governance generation
及 Sidecar stream head，验证该 cut 所需的连续 committed history、typed current、historical signer 与
exact MLS group state，然后在同一耐久事务安装相互一致的私密历史、current 及重建派生投影的验证 basis；checkpoint
只能在该事务耐久完成后推进。派生投影 MAY 为非耐久缓存，但只能从完整安装且仍获授权的 cut
重建并发布到 UI，不得展示事务中的候选中间态。任一验证失败或依赖缺失时 MUST NOT 安装部分 current／投影或宣称最新
历史完整，MUST NOT 用另一个 Realm／Sidecar／generation 的 head、较新的 current 或部分事件凑齐该 cut。
遵循 [`client-sync.md` §5](../sync/client-sync.md) 与 [`current-state.md` §3–§5](../sync/current-state.md)。

已接纳回复及其验证依赖可取得时，consumer MUST 自动补齐并重新验证，然后更新原讨论中的私密投影，
不等待下一条用户消息或手动刷新。断线、cursor 失效或客户端重启后 MUST 自动恢复同一已接纳历史与
回复，按 Event id 去重，不重发请求、不再次执行 Agent、不清除身份密钥、MLS 私有状态或待发送草稿。
来源 Strand current／watch 的独立读取失败不得取消获授权 Sidecar 的续传；任何重试仍服从现有授权、
分页、generation 和撤权门。服务不可用时不承诺回复产生或固定完成时限，但恢复不能依赖用户刷新。

Agent runtime 对已通过既有 Account 帧／逐流验证的 durable pending 条目 MUST 按 exact `stream_ref`
及相应 cursor 的 scope／filter 绑定保留各流顺序、处理状态和恢复位置。一条共享流因群内交互模式
unknown 或暂不可确认而等待，MUST NOT 阻塞另一条已获授权 Sidecar／主人 Direct 流的独立请求与回复；
这些私有请求仍执行自己的完整授权、历史与 MLS 验证，不以取得群内 public 模式为前提。等待条目
MUST NOT 被静默丢弃、标为已处理或 ACK，也不得借另一条流的成功越过自身未完成位置或推进其 cursor。
独立调度不建立跨流总序，不豁免 [`client-sync.md` §5.2](../sync/client-sync.md) 的整份 Account 帧验证
与聚合 cursor 安装边界，也不改变该文 §10 的 recipient delivery 单页分项 ACK 合同。

历史验证、解密、补拉和缓存持久化 MUST 有界调度，不得在每次渲染、滚动或输入时同步重放全部私密
历史。实现 MAY 使用经验证的增量检查点与缓存，但 MUST 绑定完整 account、exact scope、generation、
已验证 head、历史 signer 与 MLS state；缓存命中不得省略这些安全边界。新增事件或依赖变化必须触发
相应重新验证，撤权立即禁止展示不可再读内容。验证／恢复等待 MUST 保持页面滚动、输入及取消可操作；
Agent 当前作者化或未来 epoch 参与资格的撤销不等于 controller 当前历史读取资格被撤销；合法已读历史
与历史 MLS state 保留仍遵守既有 history/access 合同，不得用当前作者化状态追溯删除主人历史。
自动重试 MUST 遵循退避与资源预算，不得因重试形成阻塞循环。正常 Signal 流 drain／续订或
健康连接上的 reconnect hint MUST NOT 累积故障次数并扩张错误退避；实际失败与正常续订分别处理。
Signal 只辅助唤醒，不替代 committed reply 的验证与续传，缺失或延迟的 Signal 不得使已接纳回复只能
等待下一条用户消息或手动刷新。

在当前授权仍允许读取时，已验证的上一完整 cut MAY 保留为明确标注非最新的历史；等待验证的新回复
MUST NOT 被伪装为已验证或当前结果。恢复提示只影响未就绪的私密部分，不阻塞普通讨论。没有可验证
历史时显示可恢复空态与具体状态，不使用共享消息、默认明文或未经认证的缓存冒充私密回复。

诊断和验收 MUST 区分请求接纳、模型完成、回复接纳、客户端接收、客户端验证与用户可见这六个边界；
发送成功、模型完成或订阅连接存活均不能单独证明回复显示成功。诊断记录 MUST 遵循既有私密日志／遥测
隔离，不向共享面输出私密正文、Event／Sidecar 定位符、密钥或 exchange material。

## 9. Ensure 与读取


`POST /_arkret/self/sidecars/ensure` 使用 Idempotency-Key。新建必须依次提交 create_event、main_strand_event、mls_genesis_submission。既有流仅以 realm_id 定位，禁止重复创世。可追加 context_attach_event、permission_set_events，按同一主人设备原签及前槽结果原子提交。既有流至少补一项或显式领包。完整请求先耐久保存，重启不重签。同键异体冲突，精确重试复核披露资格后返回 duplicate、原有序引用和原分配，不重领。竞争建流失败返回 existing、胜方视图和空包，零写入。

成功始终返回权威 `sidecar_view` 与 `claimed_agent_keypackages`（每项为一个端点的完整 `keypackages_claim_response_body`，按 mls-keypackage-claim §1 验批签和逐包签名，并从签章回执取得与冻结请求一致的领包令牌，保留端点证明），committed 和 duplicate 另带逐槽 `committed_event_refs`。仅显式 `claim_confirmed_agent_keypackages=true` 时，随请求携带逐端点主人设备原签的 `confirmed_agent_claim_requests[]`；该数组每一项 MUST 严格使用自有 Agent 运行端目标分支（`target_agent_account_id`、`target_agent_verification_method`、`target_agent_key_authorize_event_id`），任何携带人类设备目标（`target_account_id`、`target_device_ids`）、`sidecar_device_allocation` 或普通群叶许可的请求均以 HTTP `422 schema_violation` 整单零写入拒绝。H 在预签槽位事务完成后按当前选定名单、运行钥和准入世代为尚待 Add 的各 Agent 端点依次按 §6.1 领包。无事件的仅领包请求用 existing 返回。逐项保留原请求令牌与账本分配，重试不能重复分配。未知修订先取视图，展示完整名单后一次批准。主人端收到包自动提交本地构造的 Add 和逐端 Welcome，再续发原草稿。修订或读者变化中断续发，保留草稿并重新确认。

## 10. 验收不变量

测试必须覆盖缺第三槽或多叶创世回滚、端点权限不随叶继承、同主第二设备未入树时经备份根无叶恢复历史且不阻断首台设备的 Agent Add 与首发、同主设备单独确认后绑定准确设备与授权代次及当前组状态入树、领包后设备撤销或切换授权代次或读者变化中止旧操作、跨站领包拒绝、丢回执精确重放复用原分配、同主多设备在相同因果前沿并发提交终态或改派控制时按完整已接纳 `EventEnvelope` 规范 SHA-256 摘要字节序最大值收敛（含迟到更高摘要兄弟原子重算投影且零重执行／零隐式发布、终态吸收同前沿改派与滞后前沿控制、单条非法或冗余控制零迁移忽略不阻断整流恢复、请求设备在线独立收尾及离线显式接管与撤销／换代后自动接管）、失鲜期间拒绝交付但允许切独用、租约与排队输出原子失效、旧世代 consume 被拒、重入不泄漏独用历史。

## 11. 规范性引用

- Event/ID 派生：[`common-fields.md`](./common-fields.md)、[`event-and-patch.md`](./event-and-patch.md)
- Agent ownership/lifecycle：[`actor.md`](./actor.md)、[`../identity/agent-key-lifecycle.md`](../identity/agent-key-lifecycle.md)
- MLS：[`../crypto-media/encryption-and-audit.md`](../crypto-media/encryption-and-audit.md)

## 一致性向量

下列向量的状态与验证范围以[向量注册表](../../artifacts/registry/vector-registry.json)为准。

- `ak.vector.sidecar.accepted_request_identity.v1`
- `ak.vector.sidecar.canonical_sibling_digest.v1`
- `ak.vector.sidecar.context_locator_recovery.v1`
- `ak.vector.sidecar.eligibility_states.v1`
- `ak.vector.sidecar.ensure_idempotent.v1`
- `ak.vector.sidecar.exchange_binding_closed_loop.v1`
- `ak.vector.sidecar.exchange_binding_containment.v1`
- `ak.vector.sidecar.exchange_projection_recovery.v1`
- `ak.vector.sidecar.explicit_publish.v1`
- `ak.vector.sidecar.hosted_projection.v1`
- `ak.vector.sidecar.mls_bootstrap_binding.v1`
- `ak.vector.sidecar.mls_effective_access.v1`
- `ak.vector.sidecar.multi_agent_publish.v1`
- `ak.vector.sidecar.non_disclosure_surface_matrix.v1`
- `ak.vector.sidecar.union_history_checkpoint.v1`
- `ak.vector.sidecar.view_state_closed.v1`

加密信封摘要按 `ak.vector.encoding.encrypted_envelope_digest.v1` 核对，覆盖完整签名所绑定的密文材料。

跨站项目流头的新鲜度按 `ak.time_tolerance.project_head_freshness.v1` 判定。

控制者提交 `ak.sidecar.exchange.control` 时必须加密 `encrypted_payload`。接收者解密后必须先按 [`ak.schema.sidecar_exchange_control.v1`](../../artifacts/schemas/sidecar-exchange-control.schema.json) 验证控制对象，再应用协调者变更或终止操作。
