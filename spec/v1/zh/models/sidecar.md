---
title: Sidecar
status: candidate
normative: true
stability: v1
updated: 2026-11-27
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

接纳、回放、恢复和展示均须沿 RealmId 核验创世用途。结构校验不能证明用途，缺少可信创世依据时不得放行。私人准入、双受众绑定、交互引用及控制仅可用于 S，按本流加密模式核对明文或 MLS 分支。Agent 运行端签署的主人备份存入仅可用于 S，通话邀请中的私人准入世代仅可绑定 S 的有效 Agent。查询逐次核对主人或获准端点的角色和可见下界。普通 Realm 即使带有同形字段也不得取得上述权限。

Schema id：`ak.schema.sidecar.v1`。

| 字段 | 必填 | 类型 | 约束 |
| --- | --- | --- | --- |
| `id` | yes | `id:realm` | S 的创世 EventId 重定类型为 RealmId |
| `schema` | yes | const | `ak.schema.sidecar.v1` |
| `source_realm_id` | yes | `id:realm` | 主人原签 create payload 的来源项目，create-locked |
| `controller_account_id` | yes | `AccountId` | create actor 的完整 AccountId，create-locked |
| `encryption_mode` | yes | enum | 当前最低保护要求。激活后固定为 `mls_required` |
| `state` | yes | enum | `active \| suspended \| tombstoned`，reducer-derived |
| `state_changed_at` | conditional | timestamp | 非 active 时必填 |
| `created_at` | yes | timestamp | 等于 accepted create Event `created_at` |
| `updated_at` | no | timestamp | reducer-derived |

成员列表、管理员、title、summary、directory visibility、join rule 与 history visibility
均不是 Sidecar 字段。

本表是只读投影，创世物化后由本 Realm 的 lifecycle 和主人账号资格派生。Realm 终态或主人不可逆终止为 tombstoned，其次暂停为 suspended，其余 active。来源暂失只影响协作，不改此状态。独用切换、等待确认及密钥就绪独立判断。禁止独立写 Sidecar state、普通 owner.transfer、authority.reset、handoff、邀请、join、grant、目录、预览、公开枚举、联邦复制及 Applet 控制流。所有单项和批量入口、快照、Signal、查询、通知和站际接收先验创世及当前披露资格，未知拒绝，不得以缺少投影推定普通项目。只有本章及交叉引用明确允许的动作可用。

创世始终签入唯一 `initial_encryption_backup_policy`，声明本身不激活 MLS。另签 `encryption_mode`，默认 mls_required。来源保护未知、[项目头新鲜度](../sync/federation.md#454-项目头新鲜度)失效或冲突拒绝首次创建。仅已证来源未启用、部署允许且主人确认 H 可读时允许 plaintext_allowed。要求加密时激活前禁止业务。来源升级立即封锁明文、待传附件及旧预签 URL。主人单叶 `ak.mls.genesis` 激活后不可降级，不重签策略，明文旧历史保持原下界。

## 3. 创建与原生 scope

### 3.1 私人 Realm 创世

仅主人设备明确打开 S、确认建私人讨论或实际发送私人请求时调用 ensure。预览、输入 mention、加入和恢复读取不得创建。仅允许当前加入普通 Collaboration R 的主人。H 验证原签、账号、本地资格、项目证据、保护下限，按完整账号与 R 原子保留唯一键，终态不释放。禁止递归创建。

两件均由同一主人设备原签。位置 0 为 `ak.realm.create`，使用 `realm_genesis`，标准 salt、H、用途 sidecar、source_realm_id、保护与备份策略，基础进入、历史、发现分别锁定为 closed、since_join、invite_only。禁止邀请。位置 1 为 `ak.strand.create`，作用域和对象指向首件派生的 S。仅该组合可使用同批创世权威免既有 basis。主人由创世确立，创世两件自身不隐含 join、Agent、grant 或挂载。H 同事务签发连续提交并绑定第二件派生的 `main_strand_id` M，任一失败全无效果。禁止客户端指定结果 ID、普通 bootstrap 或通用提交绕过。

### 3.2 后续 Event scope

本地发送意图在顶层接收互斥的 sidecar_exchange_binding 或 sidecar_exchange_ref。禁止在输入的 content.metadata 内重复或另行提供。构造原签时仅在私人明文 metadata 或经认证的 encrypted_metadata 所保护的明文内放入该项，核对本地冻结输入与实际内容一致，不得把顶层输入直接复制到公开信封。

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

`sidecar_view.current_permissions` 仅向有权读取的主人返回完整可核验切面，每项携带完整 Agent 账号、双方 join、准入世代、`permission_commit_id` 和原权限选择。按完整 AccountId 的 JCS 字节序和世代数值升序。缺证或无权披露时省略字段，禁止据此推断从未设权。完整空集返回 `[]`。全关但已设权也须返回原提交号。

`ak.self.agent.participation.resource.get.v1` 按 RealmId 的 UTF-8 字节序排列，同一 Realm 整体在前，随后按 StrandId 字节序。`limit` 为 1 至 256，默认 256。仅 `has_more=true` 时必带 `next_cursor`，续页用 `cursor` 绑定原调用者、路径 Agent 和查询范围，逐页重验资格。

设权成功只保存选择。实际投递前 MUST 重核目标世代、授权、对应权限与当前受众确认，明文还须端点确认，密文的主人发送须满足 §6.1 耐久入队条件，Agent 读取另核耐久 consume。重放 S 先按原事件坐标归约已接纳的写入，再与 R 的已验切面求有效权限；不得按两个流到达的先后覆盖不同世代。同一对连续水位上的在线、全量与快照续放结果 MUST 一致。

在同一已验证项目位置，H 核对主人与 Agent 当前都在群，Agent 的 `agent_controller_binding` 指向该主人本次入群，且属于 H 上该主人的自有 Agent。仅受邀者、其他人的 Agent、Bot、Ghost 和 Service 不进入名单。项目内各 Strand 共享该名单。退出使名单清空，证据不足则标为未知。再按本地账号、active 生命周期、运行端授权及项目 read／deliver 策略筛出目标读者。界面列明被暂停者及原因，并区分目标、实际读者和本次寻址对象。mention 不缩小已持钥的潜在读者范围。

主人设备须先展示完整目标名单和保护方式，再以 `ak.sidecar.audience.confirm` 签署 §6 原像、摘要与保护方式。已激活时同时绑定唯一 Genesis，明文时省略。H 逐项与当前切面比较。无人时允许独用。首次纳入 Agent、扩员、任一入会或准入世代更替、升级保护均须重新确认。待确认期间保留个人草稿，暂停新消息和新呼叫，不向新增者发提示、Welcome、历史或正文。纯减员立即生效，原确认只覆盖连续有效者。任何读者或保护变化都中止旧请求，旧草稿、排队任务和迟到输出不得自动扩大范围或重签。

每份整组确认原签 expected_audience_revision，取自同一视图的 audience_state.audience_revision。H 先验原签及回执披露资格，精确重试已接纳 Event 仅返回原 StreamCommit，不再触发切换。新确认与准入变化同锁，先比较当前修订，不等返回 failed_precondition。独用确认使用 begin 推进后的修订，普通确认不因签名本身重复推进。

`ak.sidecar.permission.set` 由主人对单个完整 Agent 账号、双方项目 join EventId 与 `admission_generation` 全量替换。`expected_commit_id` 首次为 null，后续等于同世代上一次权限提交的 StreamCommitId。H 在同一事务比较并更新，冲突零写入。回复、主动发起、录音及转写许可分别默认关闭。`allowed_call_media` 的 audio、video、screen 只限定主动发起的上界，禁止发起时三项全关。接听或入会另验主人对本次 call_id 的定向邀请。动作改变不推进准入世代，也不赋予项目读写权。

明文流仅向目标 Agent 的服务会话提示 `realm_id`、`source_realm_id`、`admission_generation` 与 `audience_event_id`。目标运行端取得本流限定会话后，用当前授权密钥签署 `ak.sidecar.endpoint.confirm`，绑定本端 EndpointId、授权原件、整组确认原件和本次准入世代。H 重核后以此次提交位置原子固定生效点和历史下界。换端或重新准入重新确认。加密流按 §6.1 完成 Add、Welcome 和耐久 consume 后才可读。两种方式均须核实际端点、会话范围、授权实例和下界，按该下界裁剪原件、附件、搜索、快照、引用、控制状态及模型上下文。

H 对每次准入变化保存本地原签依据，绑定创世、上游位置、前后摘要、单调序号、本流 `key_access_revision`、保护下限和生效位置。失权先原子阻断会话、队列、快照、附件、供钥、媒体与 ICE／SFU 续租。成员失去聊天持钥资格时推进本流访问修订。同一 Agent 只换运行密钥时立即阻断旧端。已 Add 未消费及离线持钥端都计入潜在读者，真实 Remove 和换钥前封锁新业务密文。失权后即使仅因暂停再恢复也递增准入世代，重设下界和权限，加密流须新 Add 与新 epoch。重启先恢复失权、下界、保护及确认记录，补拉按中间每次失权处理。

**明文业务原签（normative）。** 明文 Sidecar 的 `ak.message.create`、`ak.message.revise` 、额外 `ak.strand.create`、`ak.strand.update` 和 `ak.sidecar.exchange.control` 的 plaintext_control 表示必须在原签 payload 内同时携带 `participant_authority_digest` 与 `audience_revision`。禁止只放入 metadata 或交互绑定。密文、创世主讨论、其他作用域、准入、权限及减损事件禁带这对业务字段。整组确认按 §6 原签完整 participant_authority，接收方据此重算摘要，禁止同载体再带摘要。

摘要按 §6 计算，取本次确认覆盖且连续有效的当前名单和准入世代，纯减员立即剔除。audience_revision 是 H 本 Realm 准入变化单调序号的 uint64 十进制表示。创世为 0，扩员、减员、失权再入、加入原件或准入世代更替、保护或协作模式变化均同事务逐次推进，补拉不得合并，重启不得回退，溢出拒绝。单纯重签、重放、刷新或调整动作许可不推进，动作仍核最新许可。

H 通过 SidecarView 及获权端点的 `sidecar_windows[]` 提供 `audience_state`。初始、重连和每次切面变化均须交付当前值，包括无新业务事件的变化。仅供主人设备及已生效运行端，禁止额外附带读者名单。`encryption_mode` 表示当前保护要求，`confirmation_pending` 覆盖尚未确认的扩员或保护升级。该状态仅携带 realm_id、participant_authority_digest、audience_revision、encryption_mode 和 confirmation_pending。接收方必须通过已认证的原归属站 TLS/DPoP 通道取得状态并绑定目标流，不使用单条自签。归属站、流或连续性不明时重新取材，禁止降级或回退序号。

初次订阅、HTTP 断线续接（保留 after 并使用 catchup_requested=true）和 WebSocket 重新 open 时，H 逐个所选且获权的私人流重新投递当前受众。普通长轮询续接比较受众修订、摘要、保护模式和待确认状态，任一变化均须重新取材，即使流头不变也可用空事件窗口交付。仅签发时间或签名变化不构成新切面。普通整组确认可在同修订、同摘要和同保护模式下解除待确认状态。无法证明当前披露资格时不得投递旧受众，缺失依据不得沿用旧发送资格。

多条私人流遵守[账号轮次预算](../sync/client-sync.md)，按原通道和游标分页。重连保留各流已交付的业务位置，优先刷新尚未交付本次受众的流。catchup_complete 仅结束本轮，后续页使用返回的 after 普通续接。首次连接、重连或更换选择时先停用旧发送资格，各流独立核验后才能恢复。主人仍可读取历史但已失去当前参与资格时，历史窗口不带受众，端侧保留防回退水位并停用该流发送资格。

生产者从请求、草稿或任务建立时固定该切面。明文 Sidecar 消息的本地 `message_authoring_intent` 必须同时固定 `participant_authority_digest` 与 `audience_revision`，原样投影到原签 payload。密文和其他作用域的意图禁带这对字段。H 在首次接纳事务核对授权、当前明文许可、无待确认变化、摘要和序号逐字相等。任一失配零效果拒绝。即使名单从 B 扩到 B、C 后又只剩 B，也不得复用旧请求。回复、修订、排队及迟到输出不得自动重签。已接纳事件在原鉴权及幂等门内按完全相同 EventId 与字节仅返回原结果。密文沿用 MLS 基线与准入屏障。通话分别核邀请、准入世代、名册和通话组修订，不推定 call 组携带聊天摘要。

## 6. 原生 MLS 绑定

启用加密的 Sidecar 拥有独立 MLS group，但该 group 直接绑定 `realm_id`。
不存在 controller-global Sidecar MLS group：不同 `realm_id` 的 Add/Remove/Update、Welcome、epoch、future
epoch key 与 reconciliation 状态彼此隔离，任何一项都不得跨 Sidecar 复用或传播。

**独立受限握手合同（normative）**：Sidecar Proposal／Commit 的 wire 输入 MUST 是完整 RFC 9420
`PublicMessage` 形态 `MLSMessage`，复用既有 `ak.mls.commit` 与 `MlsCommitSubmission`；v1 Proposal 仅内联于
Commit，不新增独立 Proposal Event。治理 Station MUST 从本 Sidecar 的 accepted base public tree 对原始 bytes
验证实际 Commit 签名、Member sender 的完整 ActorId、全部 inline Proposal、post-Commit tree 与 GroupContext；
sender MUST 等于 signed Event 的 `actor_id`。`PrivateMessage`、裸 Proposal／Commit、替代摘要或 producer
提供的 post-state 断言均 MUST 以 `schema_violation` 零写入拒绝；Proposal reference 仍按
[`../crypto-media/encryption-and-audit.md` §2.2.2](../crypto-media/encryption-and-audit.md) 以 `unsupported_feature` 零写入。
Station MUST 在原接纳事务冻结 consumed Proposal 的原 wire ordinal、精确 TLS body、已验 sender 与 leaf target
provenance；Remove+Add 即使 leaf 元组相同仍是新 provenance，不能由最终 tree、desired roster 或 Welcome 补造。

`PublicMessage` 只描述 RFC wire 形态，**不授予公开或父 Realm 成员读取权**。握手 bytes、public tree 与历史
provenance MUST 继续经过本 Sidecar 既有当前及目标 accepted cut 的披露门；普通 Realm 成员、其它 Sidecar
参与者与无本 Sidecar 授权的 Agent 不得读取。准入仍以本节 Sidecar controller／desired authority 和已签 binding
为准，不继承 Realm committer 权限。治理 Station MUST NOT 取得 `membership_key` 或其它成员 secret，
也不得把 membership MAC 当作它的准入证据；成员 MUST 在本地验证 MAC。应用 payload 与 Welcome 保持原有
加密保护，不新增 Principal／Account／Device／Realm 外 locator 披露。不适用 Realm 的 creator-bootstrap
transaction；独立 group、stream、epoch 和下面的参与者签名绑定不变。

`participant_authority_digest` 是 agent-operations.schema.json 的 sidecar_participant_authority_preimage 经 JCS 和 SHA-256 计算的摘要。域为 `ak.sidecar.participant_authority.v1`。共同签入 sidecar_kind、私人 realm_id、source_realm_id、完整 controller_account_id。project 必带主人本次 controller_join_event_id 和 desired_agents，禁带独用引用。每项为完整 Agent 账号、当前加入 EventId 与十进制准入世代，按完整 AccountId 的 JCS 字节升序去重，可为空。solo 只追加 solo_intent_event_id 指向本次已接受 begin，禁止项目加入与名单。签名、确认、MLS 及验证使用相同原像和已接纳切面，不得从当前名单重建历史。

未激活且允许明文时，H 可读消息、附件与交互控制，须提示用户，包括 H 与 G 同运营方的情形。项目权限不能用于读取私人内容。明文也需传输认证、生产者原签、私有存储隔离、历史裁剪与留存删除。激活后只接受认证密文。两种表示互斥。密文行动提案、Signal、流式预览、语音视频和密钥寄存依赖本流 MLS，未激活时返回 `mls_activation_required`。
### 6.1 私有握手、历史与排队投递（normative）

主人设备以单个主人叶完成 `ak.mls.genesis` 时 epoch 为 0，尚无有效 Agent。确认本次保护下的整组名单后，主人在 H 以 `intended_scope={kind:"realm",realm_id}` 领取对应世代的 KeyPackage，提交本组 Add 与逐端 Welcome。H 不代持私钥。覆盖当前确认受众的获胜 Add 及逐端 MlsWelcomeDelivery 在 H 耐久入队，授权与内容根备份门禁满足后，主人即可发送密文，无须等待 Agent 在线或 consume。Agent 上线先安装 Welcome 并上报 consume，再按本次 Add 确立的下界补读同 Epoch 首包。

首次 Welcome 由 H 依本地真实会话和当前准入世代投递。H 同时核对原 Add、其原签 Welcome、claim、接收端及当前授权密钥。领取和 consume 前允许端点尚未 effective。业务历史要求该端点已 effective。每次实际发送队列字节前重核当前会话、端点和资格；撤权后已经排队的内容也不得交付。

H 为各获准主体签发私有历史依据。主人的历史可在同 H 的已授权设备恢复；Agent 的读取下界绑定其本 Sidecar 当前准入世代与受理的 MLS 状态。重新启用后拒绝旧世代的快照、Welcome 与日志游标，拒绝时不得推进检查点。H 验证历史原件、连续 commit 链、签名、MLS 与授权范围，允许获授权新设备独立验证并耐久安装。准备或写入首次备份根也由 H 核本次写动作、完整 Sidecar 与精确 MLS epoch。私有握手、历史、备份、同步及恢复均不得使用来源项目的站际 bootstrap、scan、事件转发、推送或离线补发。

个人 Sidecar 历史快照中，主人设备和 Agent 对创建原件的来源覆盖分别按 [Snapshot §4.1](../conformance/realm-state-snapshot-schema.md#41-exact-历史原件与当前披露权限) 验证。Agent 只取得目标流的 head 与 floor。H 对创建原件和历史签名材料的精确读取沿用同一当前披露门。

## 7. 生命周期

[项目头新鲜度](../sync/federation.md#454-项目头新鲜度) 与成员变化、新建、写入、Agent 消费和历史读取、附件、模型输出、信令及媒体续租在 H 同锁裁决。缺证、失联超窗、交接冻结或项目冻结／归档时暂停新协作与 Agent 交付。主人按本地资格只读已合法保留的历史并可编辑本地草稿。新任期、连续链和新鲜头全部验证后才恢复。项目终止永久关闭该来源的新协作，后继项目不继承私人流、历史或授权。来源终止不能证明私人流已退役。

主人账号有效且本地私有资格满足时可继续使用；账号暂停或实际 key 不可用时暂停相应供给。主人账号不可逆终止时结束私有工作区。项目治理交接自旧站封写起暂停依赖来源的协作，依[权威日志 §8](../sync/authority-commit-log.md#8-治理-station-更换)重验后恢复。项目退群、暂停或终止时停止依赖来源的新协作。保留曾合法持有的私人历史和草稿，重新打开项目引用须按当时权限。不可逆终态的 singleton 继续保留。

### 7.1 主人独用

已有 S 的主人可在正常、退群、冻结、归档、来源失鲜或终止时转独用。本人账号、设备与密钥资格仍须有效。来源中断不是空名单。仅暂停依赖来源的协作，独用不开放项目内容或工具。按以下顺序执行。

1. 本人设备通过 self Event 原签 `ak.sidecar.solo.begin`，提交 expected_audience_revision。H 以当前修订 CAS，禁止并发未结切换。原子冻结业务、推进修订、停用全部 Agent 世代和权限、关闭会话、队列、附件、供钥、旧上传与媒体续租。精确重放返回原结果。未完成不得回退，重启从该原件继续。
2. 仅允许本人执行必要撤权和组维护，不要求仍在 R。原明文或未激活组按创世策略单叶激活。已激活组移除全部非本人叶及失效端点，包含待消费和离线叶，刷新 0xF1C0，完成 UpdatePath 换钥。无待移除叶仍须用单一 GroupContextExtensions 及 UpdatePath 提交新一轮，不得空造 Remove 或夹带 Add。目标摘要绑定本次 begin。
3. 主人以 `ak.sidecar.audience.confirm` 的 solo 分支签入该原像、摘要、mls_required、genesis_event_id 与已接纳 epoch。H 核当前 begin、S、组、最新 epoch 和只剩合法本人设备后才解除冻结。仅本人设备可用私人讨论、写消息及管理结构，禁止 Agent、项目读写和自动带入资料。失败仅可编辑草稿或读合法历史。
4. 仅主人显式申请 project 整组确认才可恢复协作。先核同 R 当前加入与新鲜度，冻结并推进修订，按 project 原像重建治理绑定和当前准入。完成确认、换钥、按需 Add、Welcome 和耐久 consume 后才开放。项目终止永不恢复。新端只有必要的创世和目标结构证明，不能从 current、引用、标题、搜索、快照、密钥或模型取回下界前的独用内容。

**恢复候选。** 仅已生效独用、无未结切换、本人设备及本地私有资格有效且 R 仍允许协作时，H 在主人 SidecarView 返回 project_resume_candidate。须证明主人在同一 R 当前加入、项目头符合 `ak.time_tolerance.project_head_freshness.v1` 且仍有剩余预算、任期与连续链有效，冻结、归档、封写、终止、失鲜或缺证时省略。候选的 expected_audience_revision、solo_intent_event_id、genesis_event_id 分别等于该视图当前修订、独用原件和 MLS Genesis。encryption_mode 固定 mls_required。participant_authority 仅按 §6 project 分支计算，摘要由接收方重算且不随候选传输，含当前主人加入和各合格 Agent 的当前加入与下一准入世代，允许空名单。读取不消耗世代、不改当前原像、修订、组或队列，不向 Agent 披露候选。

主人核对上述绑定、展示完整名单和保护方式后原签 project 确认，不携带独用引用或 epoch。H 在修订比较后同锁重核上述全部条件、原像、摘要、保护和 Genesis。失配返回 failed_precondition，不冻结、不写入，重新读取并请主人确认。成功同事务持久化确认原件与世代、冻结业务并推进一次修订。重启沿原件续办，禁止自动回退、重签或降级。主人提交刷新 0xF1C0 的 GroupContextExtensions 和 UpdatePath，有目标才 Add 并逐端投递 Welcome，空名单仍推进 epoch。开放前重核资格并完成全部耐久消费。新世代动作权限全关，历史下界不得早于本次恢复完成点。

续办失鲜暂停，失权立即阻断并清除潜在持钥叶、换钥，按 §5 重判整组确认。目标已无法完成时允许主人按当前修订原签新的独用 begin，同事务封闭失败的恢复并执行步骤 1 至 3。这是步骤 1 并发禁令的唯一例外。旧消费或续办不得再解冻。

## 8. Private view 与显式发布

`ak.sidecar.exchange.control` 仅主人可写。H 验签并核外层 strand_id 属于 S。按 `(envelope.scope_ref.realm_id, payload.strand_id)` 分区，以 Event dot 保存全部原件，禁止分区内相互覆盖。允许明文时只用 plaintext_control，加密后只用 encrypted_payload。H 不读取密文内的请求、交互或来源建立索引。

每个请求在自身所属讨论内绑定 Exchange。项目请求发往 M，发送端先完成 attach，再冻结 source_track_ref、可选的来源创建 Event 锚点、source_hlc 和 client_order_key，空讨论锚在起点。原生请求用 M 或指定私人讨论，省略来源和锚点。两类请求均保留寻址和协调者规则。端点验签解密后核请求、回复、控制同 S、同 Strand、同 Exchange，逐项核原件、来源与有效挂载。缺证时不执行、不回显、不调用工具，不自动降级为原生请求。合法私人历史仍可在 S 阅读。锚点撤回可合法定位时保留位置，缺页等待，失权停止投影。相同锚点按 source_hlc、client_order_key、请求 EventId 逐字升序，组内按 S 提交位置。来源分组只读当前获权标题，不建镜像。

获准端按原保护方式验签和必要的解密，再按 `exchange_id`、`basis_event_ids`、`action` 折叠协调者改派与终态。仅已验证的请求和回复可成为依据。错主体、上下文、认证、因果覆盖或状态迁移均不得部分应用。读取侧折叠不改写已提交原件。

提供 Sidecar 上下文交互的客户端 MUST 在原 source Strand 的讨论中，向当前获授权的 controller
合并展示普通 Strand 消息及其 Sidecar 的已验证 request 与显式 user-facing response，并明确标记
private provenance。该寄宿展示方式固定为合并展示，不提供 Sidecar-only 显示模式或显示模式切换；
pin／折叠只调整局部呈现，不改变该默认阅读入口。读取自己的私密消息 MUST NOT 以 publish、共享
审批、切换私密视图或手动刷新为前提。没有私密消息时保留普通讨论及输入入口，不隐藏原 Strand。

这只是 controller 的本地私密投影，不改变普通 Strand canonical history、成员、授权或 MLS roster。
除该 Sidecar 当前获授权的 controller／Agent 外，其它用户 MUST NOT 接收或读取这些 Sidecar 消息，
包括同一 source Strand 的其它成员；共享历史、通知、未读与搜索 MUST NOT 因该投影产生私密内容或
Sidecar 存在差异。controller 本人看到请求／回复不创建普通 Event，也不构成显式发布。

独立私人工作空间与公共讨论内固定合并呈现并存。S 内无 mention 仍写本人讨论。整理到另一讨论时在目标中另签引用消息，metadata 的 `sidecar_exchange_ref` 只含同 S 的 request_event_id。与 reply_to_id 和交互绑定互斥，加密时仅在认证密文内。引用可多处存在，撤回仅影响本引用。引用不触发 Agent，展开和模型输入须逐次验证原请求及历史下界，不可读时只显示占位。

真正发布到普通 Strand 必须由 controller 对最终 allowlist payload 显式确认，并创建一条新的普通
Strand Event：

- 新 Event 有自己的 Event ID、签名、scope 与 authorization；
- 不复制 private Event envelope；
- 不泄漏 `realm_id`、private Event ID、MLS material、Agent scratchpad/tool output、exchange/control plaintext；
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
与聚合 cursor 安装边界，也不改变该文 §10 的 recipient delivery 累计 ACK 合同。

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

`POST /_arkret/self/sidecars/ensure` 使用 `Idempotency-Key`。新建提交 `create_event` 与 `main_strand_event`，补齐既有流仅以 `realm_id` 定位。随后按序处理可选 `context_attach_event`、`mls_genesis_submission`（主人单叶 Epoch 0 Event 和内联组材料）、`audience_confirm_event`、`permission_set_events`。同一主人设备原签，按同一流前槽结果逐项核原准入、保护、权限和受众修订，同事务提交，失败全回滚。既有流至少补一项或请求领包。持久化完整请求后发送，重启不重签。同键异体冲突，精确重试经披露资格复核返回 duplicate 与原有序提交引用、原分配，不重领。竞争建流失败返回 existing、胜方视图及空包，零写入。保护不匹配时保留草稿，先明确确认升级。

成功始终返回权威 `sidecar_view` 与 `claimed_agent_keypackages`（每项为一个端点的完整 `keypackages_claim_response_body`，保留领包令牌、签章回执与端点证明），committed 和 duplicate 另带逐槽 `committed_event_refs`。仅显式 `claim_confirmed_agent_keypackages=true` 时，随请求携带逐端点主人设备原签的 `confirmed_agent_claim_requests[]`；H 在预签槽位事务完成后按当前已确认名单、运行钥和准入世代为尚待 Add 的各端点依次按 §6.1 领包。无事件的仅领包请求用 existing 返回。逐项保留原请求令牌与账本分配，重试不能重复分配。未知修订先取视图，展示完整名单后一次批准。主人端收到包自动提交本地构造的 Add 和逐端 Welcome，再续发原草稿。修订或读者变化中断续发，保留草稿并重新确认。

主人用 `GET /_arkret/self/sidecars` 按 `source_realm_id` 可选过滤，按 ID 读取单个视图。视图披露本次目标依据、实际端点和准备状态，激活后才有 MLS 上下文。未授权与不存在不可区分。Agent 不枚举主人私有流。
## 10. 验收不变量

1. 两台设备以不同保护预期并发创建，核唯一身份、连续提交、精确重试、existing 零写入及禁止静默降级。
2. 主人确认完整目标后，分别核明文接入下界及密文耐久消费，再验证失权重入推进世代并重新签认和授权。
3. 两个独立站点对外站项目的真实业务记录验证合法读取、排队后项目撤权零交付、重新入群拒绝旧项目快照且历史和检查点不推进。项目变化不得封锁用户自己的草稿。
4. 来源材料的读取、自动复制给实际接收组以及用户确认的显式发布分别验权；私有原件、标识、签名、密文和计数均不进入项目复制、推送、搜索或治理交接。

Sidecar 加密 envelope 的摘要使用注册的密文原像并由 `ak.vector.encoding.encrypted_envelope_digest.v1` 检验。

### 10.1 必跑 conformance vectors

`ak.vector.sidecar.view_state_closed.v1` 为 active schema-only 向量，通过
`sidecar-view-state-schema-fixture.json` 验证无模式 view-state shape 与旧模式字段拒绝；它不证明真实
MLS、主人合并显示、实时恢复或 UI 响应性。这些生产验收见
[`conformance-vectors.md` §3.16](../conformance/conformance-vectors.md)。

下列向量在 [`vector-registry.json`](../../artifacts/registry/vector-registry.json) 中当前均为 `reserved`：
尚无机器 fixture 承载，激活前不构成认证证据。每个向量在补齐 fixture 并回到 `active` 的同一变更中成为必跑项。

- `ak.vector.sidecar.mls_bootstrap_binding.v1`
- `ak.vector.sidecar.mls_effective_access.v1`
- `ak.vector.sidecar.ensure_idempotent.v1`
- `ak.vector.sidecar.eligibility_states.v1`
- `ak.vector.sidecar.existence_privacy.v1`
- `ak.vector.sidecar.hosted_projection.v1`
- `ak.vector.sidecar.multi_agent_publish.v1`
- `ak.vector.sidecar.exchange_binding_closed_loop.v1`
- `ak.vector.sidecar.exchange_projection_recovery.v1`
- `ak.vector.sidecar.exchange_binding_containment.v1`
- `ak.vector.sidecar.context_locator_recovery.v1`
- `ak.vector.sidecar.canonical_sibling_digest.v1`
- `ak.vector.sidecar.union_history_checkpoint.v1`
- `ak.vector.sidecar.non_disclosure_surface_matrix.v1`
- `ak.vector.sidecar.revoke_fail_closed.v1`
- `ak.vector.sidecar.explicit_publish.v1`
- `ak.vector.sidecar.accepted_request_identity.v1`

## 11. 规范性引用

- Event/ID 派生：[`common-fields.md`](./common-fields.md)、[`event-and-patch.md`](./event-and-patch.md)
- Agent ownership/lifecycle：[`actor.md`](./actor.md)、[`../identity/key-management.md`](../identity/key-management.md)
- MLS：[`../crypto-media/encryption-and-audit.md`](../crypto-media/encryption-and-audit.md)
