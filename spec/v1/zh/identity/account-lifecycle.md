---
title: Account Lifecycle
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

成员暂停、永久失效和擦除即时约束 [入群来源详情](../sync/current-state.md#23-本次加入来源normative)。成员清理写入尚未完成，不延长身份披露权。

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

Arkret 身份由稳定 principal `did_core_id` 表示，并由当前 `did` 提供 DID resolution；用户访问通常经过一个或多个服务账户、OAuth/OIDC session、device token 和 Station / Events API。本文件定义这些层的锁定、暂停、注销、软登出、数据擦除和服务账号生命周期。

## 2. 分层

`AccountId={principal_id,station_id}` 是 Station 账号的统一身份，包括人类、Organization 和个人 Agent。
AccountId 不代表人类登录资格，也不授予权限；各类账号按其独立生命周期与授权合同验证。
Applet 的 Bot 与受管网关使用 `ActorId.realm`，轻量 Ghost 使用 `ActorId.ghost`。这些主体均无 AccountId，也不进入本文件的账号恢复／注销／迁移流程。
完整 ActorId 有 account、service、realm、ghost 四个闭合分支，见 [Realm Bot／Ghost](../extensions/realm-actors.md)。
普通账号的显示分类即使为 bot／integration，也不得据此获得 Realm 受管主体身份。


| 层 | 示例 | 生命周期控制者 |
| --- | --- | --- |
| Principal identity anchor | `did_core_id`（稳定）+ registration-time `did` evidence | 注册时 DID control proof；注册后不产生业务 authority |
| Account authority | `(principal_id, station_id)`；同一服务内 create-once | Station + accepted PCR device / recovery policy |
| Service account | `alice@example.com` 登录入口 | account service |
| Device session | session grant / grant-binding key | auth service |
| Event / private state | signed Event history / private account data | Events API + principal policy |
| Realm membership | `ak.member.state`（状态机定义见 [`../models/realm-and-space.md`](../models/realm-and-space.md)） | Realm policy/capability |

服务 account 被注销不等于 DID 消失。DID 被恢复、轮换、deactivate 或转手不改变已接受 PCR、
session 或业务关系；只有显式 current external claim、resolution successor 或启用的 DID-root recovery
消费 current DID state。

**Human PCR 治理边界（normative）**：Human 注册创世的 governor 与完整 AccountId 的 Station 必须一致并保持同一逻辑 Station 身份；没有独立 Human PCR handoff。账号与控制域的认证、设备、pairing、session、recovery 与 KeyPackage current 均由该 Station TCB 负责，部署拆分不产生另一治理主体。合法同 Station endpoint／key／基础设施更新不改变账号或推进治理任期。判别依据与所有交接入口的拒绝合同见 [`authority-commit-log.md` §8.1](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative)。

**用户管理的 Agent PCR 治理边界（normative）**：Agent 与 controller 的完整 Account 及 accepted inception PCR 固定同一 Station，禁止独立跨 Station 交接。独立 DID、runtime 重配、备份恢复或 controller 委派不改变账号归属或 PCR governor；generation 固定0。合法同身份部署搬迁不属于交接。各类可迁／不可迁对象的完整分类见 [`authority-commit-log.md` §8.2](../sync/authority-commit-log.md#82-迁移与交接边界总表normative)。

**Station 生命周期边界（normative）**：本文件所有账号找回与 reactivation 只作用于原 exact
AccountId 和原 PCR lineage，MUST 遵守 [`common-fields.md` §4.2 的账号隔离铁律](../models/common-fields.md#42-主体引用字段)。
Station 永久停止服务，其上的 Account 与固定同站的 Human／用户管理 Agent PCR 无法跨站延续；协议不定义将原账号迁移或复活到另一 Station
的路径。已经合法完成的独立 Organization PCR／普通 Collaboration 治理交接仍保留其原 accepted 事实，后续动作仍须满足各自 current controller／账号资格，不因此复活失效 Account。相同 principal 在另一 Station 的注册是独立账号创建，MUST NOT 继承原账号的 membership、
grant、owner/admin/StreamCommit-signing/recovery authority、设备授权或 PCR。Realm 的其他参与者只能凭自身有效
授权继续治理或执行已定义的恢复流程，MUST NOT 以同 principal 账号替代死亡账号。
网络超时或暂时离线不构成可验证的永久死亡证明，MUST NOT 单凭不可达自动签发账号终止事实、转移权限
或创建替代账号；同一 Station 恢复服务后仍按原 AccountId 的已接受状态处理。

## 2.1 服务账号登录与找回

普通客户端 MUST 先按 [server-trusted-results §1.2](../sync/server-trusted-results.md#12-普通客户端的-station-接入normative) 从明确选择/预配的 Station 建立并持久核对身份与认证绑定；首次接入不要求客户端重放 DID 方法历史。服务账号 MAY 使用用户名/密码、passkey、WebAuthn、OAuth/OIDC、企业 SSO 或类似集中认证服务的登录方式。它们只证明调用方通过了某个 account service 的认证，不能直接证明 DID principal 所有权。

登录成功后，account service / auth service MUST 将会话绑定到完整 `AccountId={principal_id,station_id}` 与该账号的真实 holder。Account Authority 在唯一 issuer ledger 原子分配独立 UUIDv7 `SessionGrantId`、32-octet CSPRNG 不透明 `session_grant` 和 immutable metadata；资源服务经已绑定 issuer 的 exact-token 内省及本次 DPoP、当前 Device/Agent、capability、Realm policy 和撤销门验证。凭据不是 Event，记录 ID 不承诺 metadata，也不授予权限。跨 issuer 的持久签名引用 MUST 使用 `SessionGrantRef={issuer_id,id}`，不能把公开 ID、EventId 或 CapabilityGrantId 当作秘密凭据。精确形状、canonical JWK、发行/重放与缓存职责见 [`key-management.md` §6](./key-management.md)。三类 ID 的 parser、存储索引与 API strong type MUST 分开。

### 2.1.1 Account-first onboarding

用户可以先完成邮箱、passkey、OIDC/SSO 或企业账号登录，而无需理解 DID。但未完成 principal binding 的 session 只能执行 registration/risk/device initialization，不能作为最终 actor 写 Realm、MLS、capability 或 federation state。

客户端必须在首个网络副作用前本地生成并 durable 保存 recovery/identity-root、device identity、HPKE、DPoP keys 与完整 onboarding draft。服务端不得生成或持有 identity root/device private key。PCR 创世与初始恢复策略必须一起生效。首次备份单独续办，首包与活动指针均落库前不得宣称备份就绪。

### 2.1.2 Account handoff、PCR genesis 与首次 Standard grant（normative）

本节以注册时新建 DID 的 `identity_creation` 为主路径。已有 DID 按 §2.1.2a 的完整分支执行；lease/fence、账号隔离、PCR／首设备／session 原子边界与结果恢复共用，但发布、历史证据时间与放弃后果按分支区分。

Account Authority 必须使用 holder-bound handoff；普通 OAuth token、OIDC `id_token`、refresh token 或 browser cookie 不能直接成为 Arkret registration authority。创建时每次请求先核 DPoP 并原子拒绝已用 jti。Account Authority 按 request_id 串行，绑定 holder 的 jkt 与完整请求 JCS 摘要。首次通过全部前置检查后只消费一次 challenge、至多向 OP 换码一次，并耐久保存结果。同号换钥或改变规范内容返回 duplicate_conflict。并发首发与丢响应重试必须使用新 jti，可在新鲜窗内同秒使用相同 iat。仅键序或空白变化不改变意图，核实绑定一致后仅返回原仍有效结果，不延寿、不重新换码。未决、过期、已消费或撤销时不能据重试再发凭据。

固定流程如下：

1. 客户端只向 `POST /_arkret/gate/account/authentication-handoffs` 提交 `proof_kind="oidc_code_exchange"` 的扁平请求及[API 约定 §3.4](../sync/api-conventions.md) 规定的绑定完整正文的 RFC 9449 DPoP；这是 current-v1 唯一 authorization-code consumer。Account Authority 验 issuer/client/redirect/nonce/PKCE 与账号绑定并返回最多 1 hour 的 opaque `account_handoff_grant` 与 deployment-local `account_subject`（由 Account Authority 按 `SHA-256(UTF8("ak.account.subject.v1\n") || RFC8785_JCS({authentication_row_key, issuer_id}))` 派生）；外部 OP callback 的 `state` 由实际持有 redirect transaction 的客户端验证，只有 Account Authority 自己持有该 transaction 时才由它权威验证。handoff 本身不是 SessionGrant、没有 refresh 语义，不能直接访问 `/_arkret/self/*`；其闭合权限集固定为：`ak.gate.account.read.onboarding.v1`（仅限本账号、本 bearer、同 holder 的只读对账，注册已消费时仅保留至原始到期、撤销后不得读取，与可消费命令权分开判定）、`ak.gate.account.identity_creation.command.abandon.v1`（直接单步提交放弃）、`ak.gate.account.command.register.v1`、`ak.gate.account.device_pairing.command.create.v1`、`ak.gate.account.session_grant.command.issue.v1`、`ak.gate.account.recovery_completion_grant.command.issue.v1` 与 `ak.gate.account.erasure_request.command.create.v1`（仅限已绑定且处于 deactivated 或 soft_logged_out 的账号，须通过新鲜认证与持钥核验，不恢复账号）。`stage_device_pairing` 与 `finalize_device_pairing` 在列，是因为已绑定账号的新设备尚无 accepted-device signer，只有当前可配对的 Bound 账号、合法 audience 与匹配 holder DPoP 可暂存与绑定目标证明（[`../crypto-media/device-lifecycle.md` §2.1.1](../crypto-media/device-lifecycle.md)）；不得把仅供恢复的 deactivated handoff、注册租约或只读 onboarding 例外扩权为配对或会话凭据。`abandon_identity_creation` 在列，是因为 PCR 从未 accepted 时用户没有 principal，不可能有绑定 principal 的 session grant 来承载它。对已绑定账号，`account_handoff` 只有在调用方同时证明 accepted device 私钥持有且 origin current-device gate 返回 `allow` 时才能换取 Standard SessionGrant；仅窃取账号因子、handoff 与旧 `device_id` 必须得到零 grant。deployment policy 允许 reactivation 时，fresh account auth MAY 为 `deactivated` 原账号返回 `binding.state=bound` 的 recovery candidate handoff，但该 handoff 本身不改变 account status，普通 issue/register/device_pairing.create/refresh 仍必须 `account_deactivated`；只有 §3 的 recovery-completion operation 可消费完整 PCR recovery closure 并原子恢复账号。policy deny 时 handoff 创建即返回 `account_deactivated` 且零恢复写入。
`binding.state="bound"` 后不得进入 identity onboarding，也不得从一个巨型 UI 状态机直接猜 continuation。客户端必须先执行不产生远程副作用的本地证据规范化：等待 account-scoped secure-store hydration 完成，验证 account/principal/device/key 一致性，仅从当前 transaction 输入删除已证明过期或 terminal 的临时 checkpoint；跨账号材料、长期 key、多个有效 candidate 与 storage error 只能隔离到 diagnostics，不得静默修剪成“无设备”。输出闭合为：

- `ReturningDevice`：恰有一个与 bound exact AccountId 匹配且 private/public key 自证一致的 accepted-device candidate；
- `NoReturningDevice`：hydration 已明确完成但没有可用旧 device key；
- `LocalEvidenceUnavailable`：存储未就绪、读取失败或候选矛盾。

只有 `ReturningDevice` 进入 `HumanSessionGrantRequestBody`。请求用 `Authorization: DPoP <account_handoff_grant>` 与匹配 DPoP，body 固定为闭合单成员 `{accepted_device_possession_proof}`，其 `purpose` 固定为 `session_grant_issue`，是 `request_id`、`account_id.principal_id`、`device_id` 与 `audience_id` 的唯一来源，顶层不得重复这四个字段，也不得再携 handoff-holder body signature、客户端 challenge 或 `requested_scope`。accepted-device proof 使用 `ak.session_grant_accepted_device_possession_proof.v1`，绑定 `account_subject`、handoff grant digest、request id、完整 `account_id`、device、audience、holder JKT、canonical immutable session intent 与最多 300 秒时窗。method adapter 只把 proof 的 bare controller DID 投影到 `account_id.principal_id`；`account_id.station_id` 必须由已接受 AccountHandoff（issue）或 predecessor SessionGrant（refresh）独立绑定，禁止从 DID URL、HTTP audience 或当前服务猜测。origin Station 必须在同一 current-device linearization 中用 durable accepted device key 验签并判定 authorization：`allow` 才签完整、含 `device_binding` 的 Standard grant；`authority_mismatch` 返回 `403 device_unauthorized` 且零 grant；`revoked | generation_mismatch` 分别 typed block 且零 grant。

`NoReturningDevice` 在用户显式选择 Recovery 后，以同一 Bound AccountHandoff 与匹配 DPoP 提交 `RecoverySessionGrantRequestBody`。Account Authority 必须从自身 account binding 验证 `principal_id` 与 `audience_id`，把 handoff 的 holder JWK/JKT 和 candidate `device_id` 冻结进一个最长 15 minutes、不可 refresh、不可 upgrade 的 `credential_class=recovery_session` grant；其 holder 固定为 `recovery_candidate_device`，不得携 accepted `device_binding`。成功只消费本次 DPoP `jti`，不得消费 AccountHandoff；同一 `request_id` 与 canonical intent 精确重放必须返回同一完整 opaque grant，冲突 intent 必须 fail closed。该 grant 只承载 [`../sync/service-http-binding.md`](../sync/service-http-binding.md) §2.1.2 的闭合恢复操作集；恢复完成后由专用 completion operation 独立签发 Standard opaque grant，旧 recovery grant 不得原地变级；若PCR终态响应丢失或原grant到期，fresh Bound AccountHandoff加accepted replacement-device PoP仍可由服务端取原completion并完成允许的reactivation，不要求先Standard读取终态，见security-transactions §2。

`NoReturningDevice` 进入独立、pairing-first 的 Device Setup；Recovery 只在用户显式选择后打开，并且只能使用上述 restricted grant。`LocalEvidenceUnavailable` 停在 retry/diagnostics，不能伪装成新设备或 Recovery。以下第 2 步起的 identity-creation lease 仅适用于 `identity_creation_active | identity_creation_busy`，不得由 `bound` 分支进入。

2. Account Authority 原子取得最多 15 minutes 的 `identity_creation_lease`，自 Account Authority 产生该 `identity_creation_lease_handle` 时起算，持久化 `(service_account,audience,lease_id,holder_jkt,fence,expires_at,reserved_principal_id?,reserved_registration_anchor_digest?,state)`；同一账号同一 audience 同时只有一个 live holder。`identity_creation_lease_handle` MUST 由服务端密码学随机生成（CSPRNG）、不可预测且不得重用；`fence` 负责隔离持有期，`dpop_jkt` 绑定持有人，两者均不充当随机数。实际延长首次办理期限 MUST 签发新的随机 `identity_creation_lease_handle`，使尚未首次接纳的旧授权失效并要求客户端以原已确认材料重签；接管仍 MUST 递增 `fence`；已持久冻结的 reservation 不得被延期、换 ID 或换设备改写。handoff 取得、同 holder 续租与昂贵注册验证前均 MUST 按 [`../conformance/scalability-constraints.md`](../conformance/scalability-constraints.md) §8.1 实施部署级限速与风险检查（具体阈值属部署策略，不硬编码为协议常量）；busy 响应除 `retry_after_ms` 外必须回显冲突 live lease 的 `expires_at`，供客户端显示确定等待上界，不得披露 holder key 或原始账号 id。
3. 客户端按已登记 `did:webvh:1.0` adapter 构造 closed `principal_registration_anchor`，连同 `FoundingDeviceDescriptor` 构造 ordered genesis unit；客户端 MUST 投影出 `principal_id=did_core_id`，并从 create Event 按 `retype(event_id)` 导出 PCR id。v1 锚只有 `webvh_registration` 一支：它携注册时 exact accepted DID operation、从 inception 起无缺口的 log entries、该区间全部适用 witness records 与 exact normalized DID Document。任何其他 method（包括 `did:key` 与 `did:web`）命中 human 注册时 MUST 在 schema 与角色准入阶段以 `unsupported_did_method` fail closed，不得落到 method parser 或 history replay。`method_history_head`、`version_id` 与 control-key digest 一律由验证方从锚自身导出，不是调用方自报的镜像。客户端还必须生成独立的 `registration_did_evidence_draft`；其专用 control proof 以 `ak.registration_did_evidence_control_proof.v1` 签署 core/DID、adapter version、history/version/key pins 与 `method_evidence_digest`，不得复用或转换 `identity_creation_control_proof`。`accepted_at` 在 draft 中禁止出现：Account Authority 只有在 registry 接受 exact DID operation 后才把 registry 返回的原始 acceptance time 加入完整 `registration_did_evidence`。客户端把 `{did,method_history_head,version_id}` 写入 genesis `initial_resolution`，并构造绑定同一 device 与 handoff DPoP key 的 `InitialSessionGrantIntent`。
4. 人类注册在取得 AccountHandoff 与 live `identity_creation_lease` 后采用单次 `register` 提交，不设独立 challenge 往返。`identity_creation_control_proof` MUST 绑定 `proof_kind`、`purpose`、`account_subject`、`principal_id`、`did`、`registration_anchor_digest`、`did_version_id`、`control_key_digest`、`pcr_realm_id`、`realm_create_payload_digest`、`founding_authorize_payload_digest`、`initial_session_request_digest`、`genesis_unit_kinds`、`identity_creation_lease_handle`、`lease_fence`、`dpop_jkt`、`audience_id`、`origin`、`trust_domain`、`verification_key_multibase` 与 `signature_algorithm`，不再包含 `challenge_id`、`challenge`、`issued_at` 或 `expires_at`。`registration_anchor_digest` 是完整 typed `principal_registration_anchor` 的 canonical digest；它不是仅对 method-native log entry 计算的 event digest，验证方必须从已接受的锚对象重构并复算前者，并独立确认 `project(did) == principal_id`。`proof_kind` 固定为 `did_webvh_inception_update_key`，并且 `anchor_kind` 固定为 `webvh_registration`；任何其他值零写入拒绝。proof key MUST 是 `did_version_id` 所钉的那个 entry 的 **current active update key**（`parameters.updateKeys[0]`），且其 canonical multikey 的 SHA-256 MUST 等于承诺的 `control_key_digest`；不能从 DID Document 的 authentication / service fragment 选择，也不得采信请求自带的 key。account-first inception 时该 entry 就是 entry 0，因此本规则与既有行为一致；对已发布且已轮换的 DID，它锚在建号时刻的当前控制权而不是创世代次——后者可能早已 spent 且不可再签。

   该本地签名的域固定为 `ak.identity_creation_control_proof.v1`，`signature_algorithm` 固定为
   `Ed25519` 且属于被签对象。签名输入严格为
   `UTF8("ak.identity_creation_control_proof.v1" || 0x0A) || RFC8785_JCS(proof_without_signature)`；
   `proof_without_signature` 必须包含 closed schema 的全部 required 成员并只省略 `signature`，签名字节以
   unpadded base64url 写入 `signature`。它是 Arkret raw detached signature，不是 JWS，验证方不得接受缺少
   `signature_algorithm`、使用 JOSE `alg` 成员、携带未声明字段或遗漏任一登记绑定字段的替代形态。

   `registration_did_evidence_draft.control_proof` MUST 使用
   [`principal-operations.schema.json#/$defs/signature`](../../artifacts/schemas/principal-operations.schema.json)
   的闭合三字段结构。控制签名的绑定对象 MUST 按
   [`encoding.md` §6.0.2](../conformance/encoding.md#602-proof-binding-object-的统一构造normative)
   和 `ak.registration_did_evidence_control_proof.v1` 登记行构造。与 published DID 注册向量一致，
   此族的签名输入固定为 `UTF8(context || LF) || RFC8785_JCS(binding)`，其中 `context` 也保留在绑定对象内。线上 `signature` 仅承载裸 64 字节 Ed25519 签名的无填充 base64url。

**单次提交的时效上界与信任边界（normative）**：客户端 MUST 完成本地材料准备与必要用户确认后再签署并直接提交 `register`。执行期上界沿用单个 CSPRNG `identity_creation_lease_handle` 至多 15 minutes；取消独立 300 秒 challenge 窗口后，协议明确放弃两项时序保证：(a) 租约有效期内允许在根钥已不再可用时首次提交较早签妥的材料；(b) 已发布 DID 的根签名不再被证明晚于 Account Authority 的首次外部观察。作为补偿与核心不变量，Account Authority MUST 在首次外部副作用前于共享事务锁内重新核验当前 handoff 与 DPoP、账号、live lease（含 `identity_creation_lease_handle`、`holder_jkt`、`fence` 与未过期）、全部冻结材料绑定与锚内控制证明，并原子冻结唯一 reservation 与完整规范化请求；锁等待期间租约到期仍必须拒绝且零副作用。

同账号、holder、`identity_creation_lease_handle`、`fence` 与全部输入未变时，单换合法 handoff bearer MUST NOT 要求重签，不得把 bearer 摘要写入根授权。实际延长首次办理期限 MUST 签发新的随机 `identity_creation_lease_handle`，使尚未首次接纳的旧授权失效；过期后重新取得或 takeover 递增 `fence` 时旧 proof 不可复用，不得原地恢复旧 fence。丢响应且持有原请求时客户端 MUST 优先 exact replay；已提交 register 的 canonical outcome replay 与已冻结 saga 内部恢复沿用原合同，不能因租约后来到期重做外部副作用。

**单次注册的执行与重放（normative）**

|阶段|认证、状态与结果|
|---|---|
|首次冻结|锁内检查新鲜 DPoP、未消费、未到期、未撤销的 `account_handoff_grant`，同 `account_subject`、`audience_id`、`holder_jkt`、当前存活的租约与两份控制证明。相同绑定、相同规范请求换合法 bearer 免重签。先原子冻结唯一请求字节、摘要和 reservation，才能调度 Registry I/O、外部高风险解析或 PCR。锁等待跨越 handoff 或租约到期均零效果拒绝。已消费 bearer 不得首次发起新请求（409 `failed_precondition`）；控制证明或锚验签失配返回 401 `signature_invalid` 与 `extensions.reason_code="proof_invalid"`。|
|冻结后未完成|仅允许同一冻结请求续作。HTTP 重试要求同账号、同 audience、同 holder 的当前有效且未消费 handoff、新鲜 DPoP、相同规范字节及未被接管的 fence。后台恢复不得授权新请求。原租约自然到期不撤销已冻结的内部工作。`did_published` 后不得重新发布或移动 `accepted_at`，`did_validated` 后不得重跑外部解析或移动 `validated_at`，`pcr_accepted` 后不得重建 PCR。`account_bound` 后首张 Standard grant 以 `request_identity="internal-register:<request_digest>"` 在 issuer ledger 幂等分配，提交签发前仍须取得实时 current-device `allow`；403 `device_revoked` 不得签发。|
|完成后重读|相同账号、audience、holder、逐字相同规范请求及本次新鲜 DPoP，允许未过原始到期时间且未撤销的原已消费 handoff 或同持有者有效 handoff。只返回首次持久化的 `AccountRegisterResponseBody`，不作外部调用、不新增注册写入、不重签或刷新会话和时间。过期、撤销或 DPoP 持有者不符返回 401。|
|后续外部操作|不得复用已消费的注册 handoff 或把注册结果当作授权。按目标操作使用 Standard SessionGrant 与匹配 DPoP，或重新认证获取 bound AccountHandoff 并证明当前已接纳设备持钥；仍受实时账号、设备代次、撤销与会话期限约束。向其它命令提交已消费 handoff 返回 401 或 403。|

首次冻结前租约缺失、已过期、标识不符、栅栏失配或持有者被接管，以及续作时旧持有者遭接管，均返回 409 `failed_precondition` 与 `extensions.reason_code="identity_creation_lease_fenced"`。认证通过后，同一已冻结预留或幂等身份下不同规范字节一律返回 409 `duplicate_conflict`，不得据此续作或改写结果。

**身份锚、resolution 与签名者是三件事，MUST NOT 混用**：`principal_id` 回答“这个 PCR 属于哪一个稳定主体”；`initial_resolution.did` 与 `principal_registration_anchor` 提供该主体建号时的可解析 DID 和注册锚；`did_version_id` / `control_key_digest` 两元组回答“建号时刻谁控制它”。验证方 MUST 分别校验，并通过 adapter 证明前两者投影一致；MUST NOT 因为 ref 指向 inception 就要求 inception key 签名。Event id 与 envelope digest 禁止进入 transcript。客户端从已接纳的 handoff/lease 上下文与自己冻结的本地材料构造签名输入，不能从新的可变 UI 状态补值。Account Authority MUST 在首次外部副作用前锁内重新核对 DID operation/pins、PCR/genesis/initial-session digests、account subject、lease/fence、JKT、audience/origin/trust-domain 与租约有效期；篡改任一项零写入拒绝。

human-anchor 的 wire pins 不重复 `log_head_digest`；account registration 与 identity creation control proof 的签名 transcript 严格使用对应 closed schema 除 `signature` 外的字段，任何未登记摘要字段都使 schema 校验失败。`did_version_id` 钉住 adapter 导出的注册版本；完整 `method_history_head` 如由 registration evidence、resolution 或其他独立合同要求，MUST 从已验证的确切 WebVH entry 按 adapter 计算，且只能从 `principal_registration_anchor` 导出。`versionId` 的 entry hash 在去掉 proof 并替换 versionId 后计算，**不等于**完整已签 log entry 的 JCS SHA-256，MUST NOT 解码前者冒充后者；缺少确切 entry 时该完整摘要未知。`control_key_digest` 供有界 evidence 消费；组织/service 使用各自的注册载体和 registration evidence 签名合同。
5. `register` 携带 `did`、exact `principal_registration_anchor`、`registration_did_evidence_draft`、root control proof、含 `initial_resolution` 的 `pcr_genesis_unit` 与 `initial_session`。`registration_did_evidence_draft` 与 `identity_creation_control_proof` 只按各自的注册防重与控制意图用途保留，MUST NOT 替代锚这份 method-native primary material。Account Authority CAS 验证 holder/lease/fence/reservation，独立验证两个不同 proof、冻结 canonical request，再执行单调 saga：

```text
reserved -> did_published -> pcr_accepted -> account_bound -> completed
```

**注册锚校验复用（normative）**：实现 MAY 对同一 immutable `principal_registration_anchor` 只做**一次** SDK 校验，并把该不可由任意调用者伪造的已验证结果传给两个 proof verifier；但 `identity_creation_control_proof` 与 `registration_did_evidence` 的 control proof 是两份不同签名与不同绑定，MUST 继续**分别**验签与绑定核对。该复用只消除同一输入的解析/方法验证重复，MUST NOT 引入新的 wire proof、可信客户端布尔值或跨请求不失效的缓存。

`identity_creation_lease.state` MUST 返回上述 Account Authority 持久 saga 的当前状态；初次取得 lease、尚未冻结 DID operation 时返回 `active`。客户端每次取得新 handoff 后 MUST 以该服务端状态重新计算 onboarding phase，MUST NOT 通过本地 checkpoint、Recovery Key、旧 challenge 或旧 callback 是否存在来推断服务端阶段。`reserved_identity` 在 `active` MUST 省略，在 `reserved` 及后续状态 MUST 存在；两者矛盾时客户端 MUST fail closed。

客户端随后只可检查当前服务端状态和所选合法目标所需的本地材料。材料必须验证其 account subject、lease/fence、reserved identity、purpose 及适用的 expiry；仅在其它步骤明确要求时核验其 challenge，register 本身无 challenge；不属于当前 flow、验证失败或当前状态不需要的材料 MUST 从活动 checkpoint 中删除。验证通过且已满足的步骤 MAY 跳过。任何非终态 reload、认证 callback、网络不确定结果或进程重启都 MUST 重新取得服务端状态并重复该 reconciliation，不得从旧页面步骤继续推进。

reconciliation 重算的是服务端 phase、合法目标与所需材料，不得改变同一次活动用户交互中已经验证的临时材料来源。特别地，首次创建页面仍在内存中持有其刚生成的 Recovery Key 时，服务端从 `active` 单调推进到 `reserved` / `did_published` 不得把该 Key 重新解释为“外部已有 Recovery Key”，也不得把首次确认界面切换成恢复界面；客户端 MUST 继续使用该内存材料完成当前目标。用户正确回输生成的 Recovery Key 后，客户端 MUST 在首个网络副作用前把继续该 reservation 所需的 recovery authority 写入平台安全存储，并 durable 等待成功；public checkpoint 只能保存 fingerprint/public key，不能保存明文词组或被解释成 secret possession。reload、callback 或进程重启时，客户端只有在安全存储材料经当前 `account_subject + audience + device` scope 及 server reservation 验证通过后，才可重新展示同一 Key 并回到“生成 Key 确认”步骤；没有该材料时才进入 `Existing Recovery Key` 输入步骤。服务器 reservation 与 public checkpoint 都不能证明用户已记住、导出或仍持有 Key，UI MUST NOT 作此声明。该材料来源只决定如何取得 recovery authority，MUST NOT 提升或回退服务端 phase。

只要 live handoff 的权威目标仍是 `complete_identity`，`active | reserved | did_published | did_validated | pcr_accepted | account_bound` MUST 由同一条 handoff continuation flow 承载；本地 registration checkpoint 的存在不得改选另一套恢复状态机。经验证的 checkpoint 和 Recovery Key 只能使该 continuation flow 跳过已经满足的内部步骤：有匹配的安全存储 Key 时直接重新展示并要求确认同一 Key；没有时要求输入原 Key；不得因 checkpoint 缺失把 `did_validated` / `pcr_accepted` / `account_bound` 误判为死路，也不得因 checkpoint 存在再次要求输入本设备已经验证持有的 Key。

**重算输入与结束方式（normative）**：每次重算恰好从五类事实开始：(1) 最新 `AccountOnboardingState` 的 account subject、binding/lease state 与 goal；(2) lease 中的 reservation 与 fence；(3) 经 account/lease/reservation 校验的 durable public checkpoint；(4) 当前进程或平台安全存储中经验证的 Recovery Key availability，使用封闭状态 `unavailable | generated_pending_confirmation | recovered_pending_confirmation | generated_locally_validated_durable | existing_validated_durable` 表达；(5) handoff 的 holder binding、expiry 与服务端 freshness 决定。`generated_locally_validated_durable` 只表示本设备完成词组匹配并安全持久化，不表示用户已经记住、导出或完成外部备份。public checkpoint 不得冒充第 (4) 类事实，客户端也不得用 `serde_json::Value` 或自由字符串扩展这些闭合状态。

本流程只有两个 protocol terminal outcome：(a) `binding=bound` / lease `completed` 且首个 session、device 与 recovery-material gate 均完成，此时进入 Ready；(b) 用户显式完成 `abandon_provisional_identity`，旧 reservation 进入不可继续的 tombstone，随后必须以新 handoff 开始一个新流程。handoff/lease 过期、busy、网络结果不确定、命令失败、缺少 Recovery Key 和本地/服务器矛盾都不是成功终态；它们分别进入重新认证、等待后重算、刷新 snapshot、补充原 Key/显式放弃或 fail-closed 修复分支。任何分支恢复后都从上述五类事实重新计算，不得从旧 UI step 继续。

持有尚未到原始 `expires_at` 且未撤销的 handoff 的客户端 MUST 通过 `ak.gate.account.read.onboarding.v1` 取得封闭的 `AccountOnboardingState`。当 `binding.state == "bound"` 时，响应 MUST 携带空委托世代前缀 `current_endpoint_auth_bundle`（`capability_certificates` 固定为空数组，不含任何既有设备列表，非 `bound` 分支禁止携带），供新配对候选设备从 `principal_id`（SCID）离线验证本账号当前真实 `device_generation` 后一次性构造 `create.v1` 的 `candidate_pop`。这里的只读 reconciliation authority 在成功的 register 已消费 handoff 后仍持续到该 handoff 的原始 expiry：服务端 MUST 只允许同一 bearer、同一 DPoP holder 读取同一 handoff/account 的 durable projection，使 response loss 能观察 `account_bound` / `completed`；除本节规定的已完成 register 精确结果重读外，该 consumed handoff 不再授权任何 command、session issuance 或另一 principal。过期、撤销或未知 handoff 必须拒绝。其 `goal` 恰为 `"complete_identity"`。删除 abandonment challenge 后不存在服务端待确认的放弃子状态；客户端仅在用户显式选择后冻结本次放弃 intent，完成新鲜认证，再发送唯一放弃命令。自动 reconciliation 不得发起该动作。

恢复候选端已经取得的 `current_endpoint_auth_bundle` 是用于比对的历史前缀。交接后发生换代或策略轮换时，必须从受限策略读取得同切面完整世代链及原签最小授权路径，按 [`recovery-policy.md` §1.1](./recovery-policy.md#11-policy-生命周期) 验证前缀延续。不得为此重开已消费交接或向候选端披露完整设备目录。

**DID 首次发布的 frozen-reservation barrier（normative）**：Account Authority MUST 在首次向 DID registry 或 method-native log 提交任何 publication 请求之前，于同一原子步骤中验证当前 live `identity_creation_lease`、匹配 `identity_creation_lease_handle`、`fence`、holder、reservation 与根控制证明，并冻结 `principal_id`、`did`、完整 canonical `principal_registration_anchor` bytes 及其 digest。缺少 live lease、lease 已过期、`identity_creation_lease_handle`/`fence` 不匹配或 holder 不一致的 holder-originated command MUST 在任何 registry I/O 之前 fail closed 且零写入；在 registry I/O 完成之后再检查 lease 不构成该前置条件的替代，因为已发生的外部副作用不可撤销。

reservation 一旦冻结，任何首次提交、超时重试、崩溃恢复、response-loss reconciliation 与 fence takeover MUST 只查询或 exact replay 已冻结的同一份 canonical DID operation；MUST NOT 替换 `principal_id`、`did`、`registration_anchor_digest` 或 canonical bytes，也 MUST NOT 为该 reservation 创建第二份 DID operation。registry 对 exact replay 返回的 acceptance MUST 稳定收敛到同一个 `did_published` checkpoint 与同一个 `accepted_at`。

**跨 Authority 时间不构成因果排序（normative）**：`registration_did_evidence.accepted_at` 记录受信 registry 按自身权威时钟首次接纳 exact DID operation 的时刻，`control_proof.created_at` 记录证明签署方在自己签名原像内承诺的时刻；两者来自不同 Authority 的独立时钟，彼此之间不存在可依赖的因果排序。任何实现 MUST NOT 以两者的先后或差值作为接受或拒绝该 evidence 的条件，MUST NOT 要求 `accepted_at` 不早于 `control_proof.created_at`，也 MUST NOT 为此引入容差窗口、clock-skew 参数或补偿偏移。完整历史 `registration_did_evidence` 同样 MUST NOT 被施加相对于接收方当前时间的新鲜度检查。`accepted_at` MUST 原样取自 registry 对 exact operation 的原始接纳结果并由 Account Authority 冻结进 evidence digest；MUST NOT 由客户端指定、取 `max()`、在重放时重新取当前时间，也 MUST NOT 为修正时间重签完整 evidence。`control_proof.created_at` 留在签名原像内且签名后不可改写，但它不是受信授时、registry receipt 或独立的新鲜度授权；首次执行权仍只由本节的 live lease（含 CSPRNG `identity_creation_lease_handle`、holder、fence 与最长 15 分钟窗口）及 `identity_creation_control_proof` 合同保证，删除本比较不放宽其中任何一项。

**中断恢复只续作、不重发（normative）**：已授权并持久冻结的 reservation 在 registry 响应丢失、进程崩溃，或 registry 已接纳而本地 `did_published` 尚未提交时，Account Authority MUST 重放同一 exact DID operation、取回同一原始 `accepted_at`，并以同一 frozen `registration_did_evidence_draft` 继续该 saga。MUST NOT 要求 registry 重新接纳，MUST NOT 更换 `did`、request identity 或任何已冻结材料，MUST NOT 重签 control proof 或完整 evidence，也 MUST NOT 仅因原租约在此期间过期就把该内部续作重新视为首次发布。调用方认证、当前 lease/fence、takeover/abandonment 与终态约束仍按本节既有合同执行；registry 暂不可达属于依赖失败与结果不确定，MUST NOT 归类为签名或证明无效。

lease/fence 授权当前 holder 冻结 reservation 并发起 holder-originated command；它不是外部 registry 的跨系统锁，registry 也不需要理解它。Account Authority 的内部 saga recovery MAY 在原 holder lease 过期后查询或 exact replay 已冻结的 operation——例如 registry 已接受而本地 `did_published` checkpoint 尚未提交的崩溃场景——但 MUST NOT 据此接受任何 stale holder command 或新的 operation；通过 fence takeover 取得 lease 的新 holder MUST 继承该 frozen reservation，MUST NOT 替换其中冻结的 DID operation。

三种机制的责任边界（normative）：identity-creation lease/fence 提供 holder 互斥；frozen reservation 加 exact replay 保证同一账号/audience reservation 最多有一份 canonical DID operation 到达 registry；账号维度 PCR create-once 只保证 PCR acceptance 唯一，不保证 DID 发布唯一，也不能补救已经发生的 registry 副作用。DID 发布唯一性由 live lease/fence 授权下的原子冻结与 frozen operation exact replay 共同保证。上述 barrier 由 conformance vector `ak.vector.identity.frozen_reservation_barrier.v1` 覆盖；该向量由 fixture 承载，登记见 [`vector-registry.json`](../../artifacts/registry/vector-registry.json)，判定数据见 `artifacts/fixtures/pcr-genesis-fixture.json`。

6. Human 账号唯一公开注册入口为 `ak.gate.account.command.register.v1`。Account Authority 经同一逻辑 Station TCB 内的已认证部署通道向归属 Station 交接完整冻结创世材料。不得公开独立 PCR 提交操作；分离部署须显式互信，不共享数据库、配置或私钥。两分支必须严格互斥，混搭、时间字段同时存在或均缺失均以 `schema_violation` 零写入拒绝。首次接纳必须在任何写入前完成下列核验，并原子落盘：

   1. 认证调用方必须是唯一配置的 Account Authority。完整 `AccountId` 的 `station_id` 精确等于本 Station 的 `service_id`。
   2. 逐项核验 `principal_registration_anchor` 的连续 WebVH 日志、适用 witness、`project(did) == principal_id`，从所钉 `did_version_id` 的 `parameters.updateKeys[0]` 取得活跃根控制公钥，复算 `control_key_digest` 与完整锚 JCS 摘要 `registration_anchor_digest`。独立核验交接原件不要求重跑已由事实 owner 完成的外部观察。
   3. `identity_creation` 仅接受 `identity_creation_control_proof` 与含 Registry 原始 `accepted_at` 且不含 `validated_at` 的 `registration_did_evidence`；`published_did` 仅接受 `account_registration_control_proof` 与含 `validated_at` 且不含 `accepted_at` 的 `published_registration_did_evidence`。按各自域验证 Ed25519 根签，核对 `audience_id == station_id`、配置的 Account Authority origin、本 Station 的 `trust_domain`、账号、租约、栅栏与 `dpop_jkt`。
   4. 由锚重建 `registration_did_evidence_draft` 并独立验证 `ak.registration_did_evidence_control_proof.v1` 控制签名，不限于 inception 或空 witness；不跨时钟比较证明时间与分支完成时间。
   5. `account_subject`、`identity_creation_lease_handle` 与 `lease_fence` 必须匹配签入值。Account Authority 按完整规范请求原件计算 `registration_request_digest`，在已发布分支另按 §2.1.2a 核验 `request_canonical_digest`。最终摘要含请求签名，不作为该签名自身的输入。Station 通过认证交接取得最终摘要并核验其幂等键绑定；不转交或归档 bearer、验证码等认证秘密。
   6. `InitialSessionGrantIntent` 的 JCS SHA-256 等于 `initial_session_request_digest`；其 audience 为本站，设备为首设备，`session_public_key` 的 JWK SHA-256 指纹等于签入的 `dpop_jkt`。
   7. 创世单元严格为 `[ak.realm.create, ak.device.authorize, ak.policy.set]`，与 `genesis_unit_kinds` 一致。create 使用 `realm_genesis` scope，按 create Event ID 重标类型派生 `pcr_realm_id`。按[密钥管理 §5.0.1](./key-management.md#501-root-commitment-与无环约束normative)复核后两槽 `scope_ref.realm_id` 和无额外前驱引用约束，分别复算并核对 `realm_create_payload_digest` 和 `founding_authorize_payload_digest`。
   8. `founding_device_descriptor` 与 authorize 的设备、`device_public_key_did`、`hpke_key`、`algorithms` 必须一致，核对 `authorization_binding_kind="registration_anchor"`、`authorized_by=principal_id`、`authorized_device_generation=1`，验证 `device_signature` 与根签第 1 代 `AccountGenerationCert`。描述符携原键和 authorize payload 摘要，不携派生的设备键摘要。设备键摘要取剥去 `did:key:` 前缀的裸 multikey，HPKE 键摘要取原样 multikey，均固定为 UTF-8 字节的 SHA-256，不接受 Realm 算法覆盖。
   9. 直接以根键验证 create 的 `producer_proof`（`did:key:<multikey>#<multikey>`），以首设备键验证 authorize、策略及其 ak.policy.set Event 的原签（`<did>#<device_id>`），不得依赖尚未建立的目录。策略须符合 [创世校验](./key-management.md#504-recovery-material-gatenormative)，投影不符整组零写入。
   10. 在完整 `(principal_id, station_id)` 维度执行 create-once。同一事务写入三条 CommittedEvent、同一 PCR 流从 0 开始连续位置 0、1、2 的三笔签名 StreamCommit、固定同一 DID/version/method_history_head 的 `initial_resolution`、首设备 `device_authorization`、`current_device_generation := 1`、生效的初版恢复策略及含原始交接字节、完整历史证据与其 JCS SHA-256 的耐久创世记录。设备代次不得从 DID version 派生。

7. 部署交接以完整 AccountId 与从冻结 `registration_request_digest` 唯一派生的幂等键绑定。HTTP 交接的 `Idempotency-Key` 必须等于正文 `idempotency_key`，不等以 `cross_domain_replay_rejected` 拒绝。认证通过的同键同原始字节重试只返回首次持久结果，不重签、不改时间。同键异字节返回 409 `duplicate_conflict`，不同请求冲突于已有完整账号或 PCR 时返回 409 `pcr_genesis_conflict`。Account Authority 必须核对返回的 principal、PCR、首设备、resolution 与冻结材料，核对三笔 StreamCommit 的 Station、流、`event_id`、连续位置 0、1、2 与前驱链，并用钉住的归属站有效 `assertionMethod` 公钥逐笔验证 `signature`，方可确认 `pcr_accepted` 并推进到 `account_bound`。不得仅凭 HTTP 成功或 Event ID 确认，不得将私有交接结果作为通用跨站证明。
8. Account Authority 随后从 issuer ledger 签发 `credential_class="standard"` grant。`InitialSessionGrantIntent.device_id` 必须等于 founding descriptor；public JWK thumbprint必须等于 handoff/control proof DPoP JKT；audience 必须等于该部署的 Principal audience。Standard human scope 是规范固定的非空、排序、唯一 operation set，由 issuer 独立物化；`InitialSessionGrantIntent` 与其它 human request 均不得携 `requested_scope`。`pcr_accepted` 前不得签发 principal grant；account binding commit 后签发超时只能 exact replay issuer ledger，不能重建 PCR。

整个 register 以 `(service_account,principal_id,registration_anchor_digest)` 与 idempotency key 做 exact replay：相同 bytes 返回同一 saga/receipt/grant outcome；同 key 不同 bytes、账号/principal 冲突或 genesis digest 变化必须零写入失败。一个 Account Authority 下一个 service account 只绑定一个 active principal，一个 principal 也只绑定一个 active account。

`AccountRegisterResponseBody.binding_receipt` 由经过认证的 Account Authority 返回，不携 proof，不可作为跨站证明。注册及本人账号视图的 `primary_handle_claim` 仅投影原状态视图除 `status_proof` 外的全部字段并保留相同状态约束，不得作为独立核验的凭据转发。离站验证须另取完整已签状态视图。注册结果必须闭合绑定 `account_subject`、`principal_id`、`did`、method head/version、lease/fence 与 `registration_anchor_digest`。Account Authority 验证方法原生 registration evidence 及发行者历史，客户端消费已认证且与预期 service/issuer 绑定的注册结果，MUST 核对其账号、自己生成的 DID/设备公钥、frozen operation bytes 与派生 digest、lease/fence 和 receipt 坐标；任何冲突都 fail closed。该本地意图比对不要求回取或重放 Account Authority/主体的完整方法历史，也不把任意 registry endpoint 视为受信服务。后续 handoff 返回的 `principal_id` 若不等于本地 frozen/derived `did_core_id`，必须 `account_binding_principal_mismatch`，不得覆盖本地锚。私钥 possession 和带外设备信任按 [服务器信任与结果消费](../sync/server-trusted-results.md) 保留。

若设备在 PCR accepted 前物理损毁，新 holder 在旧 lease 过期后可递增 fence、继承 reservation，并用同一 registration control 对新租约 ID/fence 与 founding unit 重签。PCR create-once 使并发 unit 只有一个 winner；若旧 unit 已先 accepted，新设备必须走已接受 recovery policy，不能再次 genesis。若 PCR 未 accepted 且 registration control 也丢失，可显式放弃 provisional identity 并新建 DID/PCR。放弃必须是显式用户动作，保留 orphan-anchor tombstone/audit reservation，且不得把已放弃 checkpoint 继续暴露为账号可读状态。

**执行放弃的唯一 wire 形态（normative）**：`ak.gate.account.identity_creation.command.abandon.v1`（`POST /_arkret/gate/account/identity-creations/abandon`）直接提交 `{request_id, identity_creation_lease_handle, lease_fence, principal_id, did_version_id}`，使用为本次用户确认新取得、holder-bound 的 account handoff grant 与 DPoP proof。客户端发送前 MUST 展示固定后果：旧锚永久不可用、不能注销、没有可延续业务状态、必须新建 identity root/DID/PCR。自动登录、恢复或 fence 递增不得触发该命令；协议认证 holder 与本次请求，不声称挑战或自报确认字段证明 UI 已展示。

Account Authority 从 durable onboarding checkpoint 取得 account subject、冻结 identity/version、lease/fence 与后果，重验 live lease、fresh handoff 与 PCR-never-accepted。fresh 必须来自晚于该 frozen reservation 创建时刻的一次成功重新认证；只刷新 token 或复用原认证事件不满足。服务端从自己的 durable authentication record 判定，不接受客户端时间或布尔确认。终态检查、单一 orphan tombstone、checkpoint 抑制、lease 释放与幂等 outcome MUST 同事务；并发 PCR 已 accepted 时 `identity_creation_already_accepted`、零写入。相同 request_id 和 exact bytes 返回原 outcome，不制造第二 tombstone；不同 bytes 拒绝。重认证强度与冷却仍属部署治理。完整规则见 [key-management §5.0.2](./key-management.md)。

**未完成 reservation 的保留期限、自动垃圾回收时机与部署风控冷却属实现策略，本规范只作建议、不强制**：实现 SHOULD 为未完成的 reservation 设定有界生命周期并到期丢弃；`identity_creation_lease` 的 15 分钟 TTL 已经限定了 holder 独占窗口，回收窗口取同量级（例如半小时）是合理默认。具体时长、是否需要用户显式确认、以及与风控冷却期如何叠加，由部署自行决定；本规范不规定，也不要求实现具备自动回收能力。该豁免只覆盖保留期限、自动回收时机与风控冷却；本节的 holder 互斥、frozen-reservation barrier、exact replay 与已放弃 checkpoint 抑制是 normative 安全规则，不在实现策略豁免范围内。PCR 已 accepted 且无可满足 recovery proof 时必须 fail closed。

账号认证凭据与 principal Recovery Key 是两套正交权力：重置账号密码不能轮换 DID、授权设备或解密 E2EE；Recovery Key 也不能重置账号密码。

### 2.1.2a 绑定已发布 DID（normative）

**裁决：DID 发布与本站账号初始化是两种职责。** 已发布 Human `did:webvh` 可以建立本站账号，但 MUST 完成与新建 DID 相同的完整 AccountId、唯一 PCR、首设备与首次 Standard session 初始化。v1 不提供“只证明 DID 控制权就绑定账号”的成功分支。已有同一 Station 账号 MUST 使用 accepted-device pairing 或 accepted-policy recovery；当前 DID 控制权不授予覆盖绑定、重新创世或接管已接纳 PCR 的权力。同 principal 在另一 Station 创建的是独立账号，不能继承原账号的设备、权限或 PCR；Human governor 始终等于该完整 AccountId 的 Station，遵循 [`authority-commit-log.md` §8.1／§8.2](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative)。

**闭合请求。** `account_register_request_body` 恰选一支：(a) `identity_creation`，保留 §2.1.2 的新 DID 发布流程；(b) `proof` **与** `published_identity` 同时存在。后者缺任一成员、混入 `identity_creation` 或顶层 `device_id` MUST 在 schema 阶段拒绝。`published_identity` 必须携 `identity_creation_lease_handle`、`lease_fence`、完整 `principal_registration_anchor`、独立 `registration_did_evidence_draft`、closed ordered `pcr_genesis_unit` 与 `initial_session`。两支均从各自的控制证明读取 `did` 和 `principal_id`，核对 DID 投影、独立注册证据和注册锚。请求顶层禁止重复这两个字段，分支对象禁止再传 `did`。分支的租约句柄与 fence 用于验签前查找冻结结果，首次受理时必须与控制证明逐字相同。成功响应从 `binding_receipt.principal_id` 读取主体，禁止顶层重复。两支均使用已认证 AccountHandoff 和匹配 DPoP；lease 名称沿用既有 wire，它在此保护本站账号初始化，不表示重新创建或发布 DID。

**允许状态与冻结分支。** 仅未绑定且持有 live account/audience lease 的 holder 可发起本流程；bound、deactivated、已有 accepted PCR、其它 holder/fence 或冲突 reservation 均按既有账号门零效果拒绝。`reserved_identity_creation.binding_kind` MUST 耐久冻结为 `published_did`；新建 DID 则为 `identity_creation`。同 holder renewal、takeover 与重放不能改变分支或冻结锚。新建分支继续 `reserved -> did_published -> pcr_accepted -> account_bound -> completed`；已有 DID 分支为 `reserved -> did_validated -> pcr_accepted -> account_bound -> completed`。`did_validated` 只表示本次外部身份材料已独立验证并持久接受，MUST NOT 伪造 registry receipt 或冒称本服务发布了 DID。

1. 客户端取得 AccountHandoff 与 live `identity_creation_lease` 后，准备完整原生日志锚、自己持有的首设备／HPKE／DPoP 材料、root-signed create 与 device-signed authorize，冻结首次 session intent，以 terminal entry 的 **current active update key**（不能要求早已 spent 的 inception key）直接签署 `account_registration_control_proof`，随后单次调用 `ak.gate.account.command.register.v1` 提交完整锚与材料。`verification_method` 来自该锚的实际方法原生 control proof（包括适用的 `did:key` controller method），不能从 DID Document authentication/assertion 或设备目录选择。DID 已发布不豁免这些绑定；不得另提交一个脱离注册事务的独立 genesis。
2. 首次 register 接纳前，指定的方法证据事实 owner MUST 在任何 PCR dispatch 或绑定效果前，按 [`did-usage-and-verification.md` §5.4](./did-usage-and-verification.md) 的 `high` tier 独立解析 `did`，验证从 inception 至 terminal 的完整方法链、rotation、全部适用 witness 和 freshness，并要求 `project(did) == principal_id`。调用方提交的完整锚是待验证原件，不是受信解析结论；完整历史本身也不证明 terminal 仍为当前 head。独立观察的 current DID/head/version/active-update-key MUST 与本次锚逐字相符，不能仅凭调用方的 history、summary 或 key 接受绑定。不自托管 DID 的部署 MUST 满足第三方 method-native witness/freshness 要求，不把本家 Station/Account Authority 互信外推给外部 host。
3. 冻结唯一待验证请求后、进入 `did_validated` 前，事实 owner MUST 在锁内重新检查本次认证、账号、live lease（含 CSPRNG `identity_creation_lease_handle`、holder、fence 与最长 15 分钟窗口）、完整材料和当前外部控制权；观察失效时 MUST 刷新。旧 head、已替换控制 key、deactivated、缺 witness/freshness 或不完整材料均在任何 PCR dispatch 或绑定效果前拒绝。尚未接受的过期材料不能借 exact retry 变成已授权内部续作。同一认证 TCB 内，由具名事实 owner 完整验证并经已登记部署内认证通道传递 exact 结果；消费者仍核本次完整账号、意图、状态与权限，Station 按 §2.1.2 第 6 项独立核验交接原件，不重复外部解析。跨独立信任边界仍独立验证，普通客户端不因此承担方法历史重放。
4. `proof.request_canonical_digest` 固定为完整 register body 的 RFC 8785 JCS SHA-256，只省略 `proof.request_canonical_digest` 与 `proof.signature`；它绑定分支及整份 `published_identity`。proof 还必须显式签署从冻结材料重建的完整锚摘要、PCR id、两条 payload digest、initial-session digest、closed unit kinds 与 lease/fence，供 PCR 接纳逐项核对，不再包含 `challenge_id`、`challenge`、`issued_at` 或 `expires_at`。这不把 Event id 或 envelope digest 增加为独立 control-proof 成员。域为 `ak.account_registration_control_proof.v1`，签名原像为 `UTF8(domain || 0x0A) || RFC8785_JCS(proof_without_signature)`；`signature_algorithm=Ed25519` 属签名原像，signature 为 64 字节 unpadded base64url。只省略 signature，不注入 `log_head_digest` 等非 wire 字段。此证明与 `registration_did_evidence_draft.control_proof` 是两份独立签名，不能转换或互代。
5. 完整 `registration_did_evidence_draft` MUST 从已验证 terminal 锚重建并分别验签，不得把 verifier 限为 `seq=1`、inception key 或空 witness。已有 DID 的最终历史载体是 `published_registration_did_evidence`：它只增加 `validated_at`，取事实 owner 首次耐久接受本次 exact 验证结果的权威时间，并经认证结果由 Account Authority 冻结；它不含 `accepted_at`，不声称原 DID 发布时间、registry acceptance 或 `versionTime`。新建 DID 继续原 `registration_did_evidence.accepted_at` 语义，不改变原始 registry 时间。两种时间均不用于与客户端 proof 时间建立数值因果排序，不因重放重取时间或重签历史 evidence。外部验证结论与其 exact intent/digest 必须先耐久保存（进入 `did_validated`），之后才可调度 PCR；同进程、分进程或进程崩溃均不能丢失该因果边界。
6. Account Authority MUST NOT 向本站或外部 registry 再提交、重放 terminal 或 inception operation；锚内的 operation wrapper 只定位既有原件，不是写入命令；外部host无须曾提供Arkret registry wrapper，客户端与验证方可从exact native terminal按closed schema构造并冻结该wrapper，不得由此伪造原registry接纳。初次接纳、内部恢复与重放均不创建第二 DID、不改变外部 hosting、不要求迁移外部 DID。Account Authority 依 §2.1.2 第 6–7 项通过同一逻辑 Station TCB 内的认证交接提交冻结原件，并验证归属 Station 的三笔签名提交。完整历史证据与摘要必须进入创世记录，不能只留私有账号表。
7. 两支统一执行账号维度 create-once、单一 PCR lineage、完整首设备绑定与首次 Standard grant 门。成功 `AccountRegisterResponseBody` 必须包含三笔 `pcr_genesis_commits`、`binding_receipt` 和 `issued_session`，不能先返回 binding-only 成功。receipt 的 `binding_kind=published_did`、完整账号／DID/version/key/anchor digest、lease/fence 必须与冻结请求相符；`operation_status=accepted` 表示首次验证接纳，exact replay 保留该值，不能伪造 registry duplicate。新建分支仍保留其原 registry accepted/duplicate 结果。客户端核自己提交的 DID/设备/holder/Station/session 意图和经认证 outcome，不接受外部 provider 代替本站账号权威。

**幂等与不确定结果。** 执行尝试的耐久身份绑定 `(service_account, audience, identity_creation_lease_handle, lease_fence)` 与完整 canonical request digest；不同 bytes 不能复用该身份或另开并行尝试。`(service_account, principal_id, registration_anchor_digest)` 保留成功绑定的唯一性，不能把已取消且 PCR 从未 accepted 的旧 attempt 当作永久禁止同一 DID 的新注册。fresh 尝试必须有新随机 `identity_creation_lease_handle` 或递增 fence，重新独立验证；成功绑定不可借此重置。完整 canonical request digest 同时防止换设备、换 unit、换 session 或跨分支。相同请求返回同一耐久 outcome，冲突零效果拒绝。PCR dispatch 前拒绝不得创建绑定、设备、PCR 或 grant；已有外部 DID 及只读获取的公开证据不属于本次注册写入。跨服务中断后允许存在未完成的内部 saga，但不得向客户端暴露为成功：一旦已授权的 exact PCR dispatch 结果不明，必须查询／重放原冻结请求并收敛，不能以租约后来到期或 DID 后来轮换为由另建 PCR、抹除已接受结果或改成新请求。已接纳 PCR 的后续操作按其设备／恢复 policy，日常登录、session、MLS 与 PCR 操作不刷新 DID；current external claim 可以独立 stale/invalid，但不得解绑、冻结或转移账号。

**取消只作用于本次尝试。** PCR 从未 accepted 且不存在未解决 dispatch 时，用户 MAY 用已有 `ak.gate.account.identity_creation.command.abandon.v1` 显式取消 `published_did` reservation；fresh handoff、当前 holder/lease/fence、重新认证、原子性和 exact replay 要求沿用。服务端从冻结 `binding_kind` 判断后果，outcome 必须回显该分支：只 tombstone 旧请求、抑制 holder-readable checkpoint 并释放本地 lease，不向外部 host 写入、不为 DID 建全局 orphan tombstone、不宣称 DID 永久不可用。以后可重新独立验证同一 DID 并开始 fresh reservation；旧请求不能复活。新建分支仍保留原 provisional orphan-anchor 后果。若 PCR 已 accepted 或结果不明，必须分别走既有账号流程或先收敛原 dispatch，不能借取消重置 create-once。

**控制与恢复材料正交。** 外部 DID 当前控制 key 用于本次身份意图签署；本站设备、HPKE、DPoP 与 PCR recovery material 属各自密钥角色。客户端不得要求任意外部 DID 的当前或下一代控制 key 必须由 Inkson 的第 0 代恢复词派生。控制私钥、seed、助记词不得提交服务器；注册后的 recovery-material gate 与新建账号相同。此裁决不新增 DID 方法、Human PCR handoff、恢复因子或外部钱包协议。

正式正反例入口为 conformance vector `ak.vector.identity.published_did_registration.v1`；schema／签名／状态边界的静态验证不等于外部 host/witness、跨服务事务或客户端产品验收。

### 2.1.2b 独立接收与完整 AccountId（normative）

账号的唯一外部身份是 closed `AccountId {principal_id, station_id}`；两个字段均为规范化 `did_core_id`，必须作为一个原子值传递和比较。`authority` 表达“为什么有权”，由签名、grant、producer proof 与已确认授权状态 承载；`AccountId` 只表达“是谁”。协议和实现 MUST NOT 重新引入 authority-named identity、只按一个分量比较、把两个分量作为松散 identity 传递，或用 PCR / service-local key 替代 `AccountId`。

`AccountId` 与创建它的 Station 数据谱系永久绑定。同一 `principal_id` 在另一 Station 上注册会形成新的 `AccountId`、新的账号和新的 PCR lineage，绝不是原账号的搬迁、恢复、接管、合并或别名。原账号的设备上下文、session、cursor、to-device queue、push registration、账号投影、admission 与审计谱系 MUST NOT 迁移为另一 Station 的账号状态、合并、由另一 Account 接管、继承或改写为另一 `station_id`；DID 表示、DID Document、handle 或 resolution 变化不改变该绑定。Station 的进程、数据库、存储副本或同一运营方基础设施 MAY 做运维迁移/复制，但该操作不得改变 wire `AccountId`、权威历史或数据所有权。仅对 [`authority-commit-log.md` §8.2](../sync/authority-commit-log.md#82-迁移与交接边界总表normative) 明确可治理交接的 Realm／独立 Organization PCR，完整搬运仍保留原作者 AccountId 的 Event／Commit 与治理私态不构成账号迁移；Human／用户管理的 Agent PCR 不可使用此例外。

**跨 Station 权限隔离（normative）**：即使 `principal_id` 完全相同，只要 `station_id` 不同，就是两个不同的 Account；二者之间 MUST NOT 因 principal 相等而产生任何隐式授权、权限继承、代行或恢复关系。任何 membership、capability、Realm root controller 或 recovery trustee 对 Account 的匹配 MUST 使用完整 `AccountId`。两个 Account 之间的显式授权也必须分别满足所用授权合同，不能由共同 principal 代替。

**Station 永久失效边界（normative）**：如果承载该 Account 的 Station 及其原有权威谱系已永久不可恢复，该 Account 与固定同站的 Human／用户管理 Agent PCR 就不可恢复；协议 MUST NOT 通过另一个 Station 延续或复活它们。暂时离线或同一 Station 谱系内的运维恢复不属于此情形。只有迁移边界总表允许的普通 Collaboration／独立 Organization PCR 可按旧方在线的双签计划交接改变治理站；旧站永久丢失不能自动故障接管。root controller 变更与治理 Station 交接分别满足各自独立的已登记授权与状态连续性合同；它们 MUST NOT 复活失效 Account，也不得把该 Account 的权限赋给另一 Station 上的同 principal Account。

同一 Station 对同一 `AccountId` MUST 终身只创建一个 service-local account binding 与一条 PCR genesis lineage，并在 hard erasure 后保留 uniqueness tombstone，禁止 replacement `AccountId`、第二条 PCR lineage或重新 registration。该 create-once 约束不把既有 account 的 `active` status 变成一次性资源：§3 允许 deployment policy 门控的原 account reactivation。device、recovery、session、resolution、KeyPackage、secret storage 与 account status 可按本地 PCR lineage 分区，但 PCR id、genesis receipt 与 checkpoint 不得进入 membership、grant、Contact、Event 或 cache/query 的外部 identity。

注册后的 resolution 变更 MUST 由该 PCR 中的 `ak.identity.resolution.update` 提交，不能直接覆写 profile 或账号表。Event 以 previous Event ref / previous history head 做 CAS，reducer 更新 `identity_resolution`；Profile 只公开其 current projection。current holder MAY 请求 Event、receipt 与 accepted StreamCommit 组成的选择性历史 evidence，并用注册 reducer 重放 current projection，不另造 resolution 专用 proof。其他 Station 不要求持久保存该用户的 resolution；敏感操作发生时必须重新取得最新 evidence 并独立验证，短 TTL cache 只能优化读取，不能成为授权依据。

### 2.1.3 SessionGrant 不确定结果与身份边界

发网前持久化完整已签刷新正文与前驱引用，超时、503 或断连后仅换新鲜 DPoP。已到期且未完成轮换的凭据不可首次轮换，应重新认证并调用 issue。已取得有效后继时仅可按当前后继权限重签外层。

**认证事务与既有会话隔离（normative）**：显式登录、服务账号注册、OIDC callback 和
AccountHandoff continuation 由当前认证事务独占其页面与 continuation。客户端 MUST 先等待安全存储
hydration 完成，再验证 callback state 并使用该事务冻结的 issuer/client/redirect、nonce、PKCE 与
holder 材料；Account Authority 仍按 §2.1.2 执行 code exchange proof 与账号绑定验证，不转移或重复
发明 callback state 的权威所有者。
本地存在旧 SessionGrant、非空 bearer、既有 AccountId 或已显示过应用页面，均 MUST NOT 被解释为
本次认证成功，MUST NOT 跳过 callback 或把它重定向到业务页面。旧会话仍有效也适用本规则。
用户显式取消事务后 MAY 返回既有账号，但仍须按该会话的当前授权状态验证，不能消费未验证 callback。

进入认证事务时，客户端 MUST 停止旧会话的自动 bootstrap、refresh、同步与账号派生读取，并隔离
已在途的旧任务：其晚到成功、拒绝、持久化写入或导航不得覆盖当前事务及之后接纳的会话。
这只是客户端执行所有权切换，不撤销服务端 grant，不删除长期设备或恢复材料。客户端 SHOULD
复用一个会话代次/所有权边界，不为此新增协议接口、凭据种类或持久化 ready/head 镜像。

只有本次事务按 §2.1.2 取得并验证完整 Standard grant、核对 current-principal 的 exact AccountId、
Station、holder/device 与唯一 PCR，并 durable 保存该 grant 及对应本地材料后，才可发布新的活动会话
并由该成功分支离开认证页面、启动业务 bootstrap。注册 continuation 中提前建立账号存储上下文
不代表完成注册；recovery readiness 仍遵守 §2.1.2，不能由旧会话或新 grant 推定。
错误或可重试结果必须留在当前事务中显示，不得默默回到起点。临时错误保留合法 exact request，
重试不能再次消费 authorization code，也不能改变 frozen request identity。

**终态失效的本地完成边界（normative）**：一次资源请求的 401 本身不证明账号/设备被撤销。
客户端按已登记错误分类执行允许的会话恢复；恢复明确终态拒绝，或恢复后对同一活动会话的验证仍明确
拒绝时，MUST 停止使用该凭据。处理必须绑定原请求的会话所有权与完整 AccountId/device/grant，
MUST NOT 清除后来接纳的会话或另一认证事务。失效必须覆盖该 grant 的内存状态、恢复来源及重复 bearer
缓存，等待安全存储删除完成后才可宣称清理成功；不得只清空 UI token 而在重载时复活同一无效 grant。
删除失败必须显示存储错误并保持禁止自动恢复的当前运行态，不能报告清理完成或降低存储安全等级。
网络超时、5xx、429、材料暂不可读与协议验证失败不得被臆断为服务端撤销，也不得触发身份或密钥重建。
资源服务器调用 issuer introspection 的 S2S 请求失败（包括 S2S 凭据被拒）、非成功 HTTP 响应或
不完整成功响应 MUST 返回已登记的 `503 temporarily_unavailable`（见
[`api-conventions.md` §3.3](../sync/api-conventions.md) 与标准错误码 registry），
不得转换成终端用户 `401 unauthenticated`。
只有成功验证的 issuer outcome 明确声明该 grant 非 active，才可据此拒绝该用户会话。
只清理本次失效会话所拥有的凭据/绑定缓存；另一活动 handoff 的 holder、exact request 和长期
device、Recovery Key、DID/PCR/MLS、secret-storage 材料 MUST 保留。

SessionGrant issue / refresh 的 exact replay 规则以 [`key-management.md` §6.2](./key-management.md) 为准。
replay 命中 expired outcome 时返回 `session_grant_replay_expired`；命中 revoked / superseded outcome 时返回
`session_grant_replay_terminal`；记录已超过保留期、issuer 无法证明旧 attempt 是否提交时返回
`session_grant_replay_indeterminate`。三者都不得返回成功或在旧 request identity 下补发 grant。客户端
必须取得新的 one-shot proof 与 request identity 后重新认证。

account-first onboarding 在上述终态恢复时 MUST 复用 §2.1.2 的 identity-creation lease fence 与
`reserved_principal_id` / `reserved_registration_anchor_digest` / holder-authenticated registration-anchor checkpoint：新 holder 在租约
到期并 fence 后继续同一身份创建，不得重做已经 accepted 的 DID operation，也不得重新生成 Recovery
Key。普通登录则回到认证入口。

SessionGrant ID、refresh chain、local auth session 与 cache 的唯一真相源是 issuer ledger。任何不符合
[`key-management.md` §6.1](./key-management.md) ID 构造和 ledger 绑定的 session credential MUST 失效并
要求客户端重新登录；部署不得原地修改已发行的record ID或immutable holder metadata、把Event/current state重解释为issuer record，或把无匹配
issuer record 的 row 注入 ledger。失效处理只能删除 session credential 与绑定缓存，MUST 保留
principal 私钥、Recovery Key、DID/PCR/MLS 与 secret-storage 数据；这是 auth session fence，不是
principal identity migration。

当登录账号已绑定到某个 exact `AccountId` 时，账号访问可由 account auth、passkey、
已授权 device 或 accepted PCR recovery policy 分别恢复。只有账号 recovery policy 显式登记 DID-root
factor 时，current DID control proof 才可作为附加分支；该分支必须指向同一 `AccountId`，不能因 `principal_id` 相同选择另一 Station 上的账号。

密码找回或邮箱验证码重置只允许恢复 service account 访问。除非同时满足 DID recovery policy，服务端 MUST NOT 因密码重置而：

- 轮换 DID 控制密钥。
- 授权新长期设备。
- 读取或重包 E2EE secret storage。
- 签发超过短期登录范围的 capability。
- 撤销用户现有设备，除非 recovery policy 或风险处置策略明确要求。

同理，账号恢复不会反向恢复、重置或改变 DID。失去 DID control key 不影响未启用 DID-root factor
的账号/PCR；组织账号恢复流程只服从 organization 角色合同，不能反推 human 账号需要 current DID。

## 3. Account Status Values

受权交接 `AccountHandoff` 在 `binding.state="bound"` 时必须闭合返回 `state`、`principal_id`、`did` 与 `principal_control_realm_id`。认证交接与 onboarding 查询均限本账号当前交互持有者及匹配 DPoP。Account Authority 必须从本地已锁定的 `(local_account, audience_id)` 绑定读取 PCR，禁止取自请求或临时回查 Station。同一 PCR 必须写入 `credential_class="recovery_session"` 的 `SessionGrantMetadata`，受签发和内省绑定保护，其他授权不得携带。客户端必须与已有本地固定值及后续恢复切面核对，详见[`recovery-policy.md` §1.1](./recovery-policy.md#11-policy-生命周期)。

服务账户 `status` 值（封闭枚举，v1 wire MUST 仅使用以下值）：

- `active`
- `soft_logged_out`
- `locked`
- `suspended`
- `deactivated`
- `erasure_pending`

**正交性矩阵**：六个状态各自承载独立 lifecycle 行为，不能合并。下表给出关键正交维度，新状态提案 MUST 论证它在该矩阵中占据未覆盖的格子，否则用 `reason_code` 表达即可：

| 状态 | 触发方 | Session grant | DPoP grant 轮换 | Device trust | E2EE secret storage | Event history | 详细规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `active` | — | 有效 | 有效 | 保留 | 保留 | 保留 | — |
| `soft_logged_out` | auth service / 用户 logout | 已撤销 | 拒绝 ordinary refresh；须完整重新认证取得 fresh AccountHandoff，或执行明确的账户控制动作 | 保留 | 保留 | 保留 | §4 |
| `locked` | 安全风险检测 | 已撤销 | SHOULD 拒绝 | 保留 | 保留 | 保留 | §5 |
| `suspended` | 治理 / 合规 | 拒新发 | 拒新发 | 保留 | 保留 | 保留 | §6 |
| `deactivated` | 用户 / 管理员关账 | 已撤销 | 已撤销 | 标记 revoked | 客户端可清除 | 保留 | §7 |
| `erasure_pending` | 用户擦除请求 / GDPR | 已撤销 | 已撤销 | 已撤销 | 必删 | 按 redaction policy 最小化 | §8 |

`reason_code` 表达**为什么**进入该状态（例如账户处置记录登记的原因）；状态本身表达**当前所处阶段的协议行为契约**。两者不可替代。

**认证错误码（normative）**：Account status 导致 session grant 或 grant-binding proof 失效时，服务端 MUST 返回与 current status 匹配的专用错误码，而不是退化成通用 `unauthenticated` / `capability_denied`。已签发 session 访问受保护 `/_arkret/self/*` 资源时：`soft_logged_out` 返回 `401 soft_logged_out`；`locked` 返回 `401 account_locked`；`deactivated` 返回 `401 account_deactivated`；`erasure_pending` 返回 `401 account_erased`。新 session grant 签发、session refresh 或普通登录完成阶段遇到 current status 时：`locked` SHOULD 返回 `403 account_locked`；`suspended` MUST 返回 `403 account_suspended`；`deactivated` SHOULD 返回 `403 account_deactivated`；`erasure_pending` MUST 返回 `401 account_erased`。封禁理由、解封条件、申诉、密码找回及恢复入口开放由部署的 Account Authority 决定。仅当本地策略允许且满足该状态的安全条件时，可向绑定的候选设备签发 `credential_class="recovery_session"` 的短期受限凭证；它只准许 key-management 登记的恢复操作，不能访问普通 self 资源或轮换成普通会话。密码重置或人工解封本身不授权新设备、更换主体或授予历史解密能力。限制解除须有 issuer 签发的有效状态后继；设备恢复须满足已登记恢复策略的证明。两者均完成且当前策略允许时才可恢复普通访问；erasure_pending 不可逆。策略拒绝时保持原状态且不产生恢复会话、设备或 PCR 权威写入。下文完成完整 PCR recovery closure 的专用 completion operation：deployment policy allow 时它可在同一 issuer transaction 作者化 `deactivated → active` 并签发首个新 generation grant。尚未完成 recovery、policy deny 或普通 login/refresh 均不得使用该例外。这些 code 的机器真源是 [`error-code-registry.json`](../../artifacts/registry/error-code-registry.json)；`account_locked` / `account_deactivated` 的入口差异由同行 `http_status_by_context` 机读化，`http_status` 是通用默认值。HTTP status 的差异只表达“已持有 grant 失效”与“新 grant 被 policy 拒发”的入口差异，不改变 account status 语义。

**合法状态转换（normative）**：Account Authority issuer ledger MUST 按下表判定从 current record 到 successor record 的状态转换是否合法；非法转换 MUST `failed_precondition`，`reason_code="account_status_transition_invalid"`，且 ledger/account row/audit/outbox 均零写入：

| from \ to | `active` | `soft_logged_out` | `locked` | `suspended` | `deactivated` | `erasure_pending` |
| --- | --- | --- | --- | --- | --- | --- |
| `active` | —（同态重放） | ✓ | ✓ | ✓ | ✓ | ✓ |
| `soft_logged_out` | ✓（§4，须 fresh AccountHandoff 或明确账户控制授权） | — | ✓ | ✓ | ✓ | ✓ |
| `locked` | ✓ | ✓ | — | ✓ | ✓ | ✓ |
| `suspended` | ✓（appeal 解除，须 Account Authority 当前策略授权） | ✓ | ✓ | — | ✓ | ✓ |
| `deactivated` | ✓（见下“重激活”；须 deployment policy allow + completed PCR recovery） | ✗ | ✗ | ✗ | — | ✓ |
| `erasure_pending` | ✗ | ✗ | ✗ | ✗ | ✗ | —（terminal） |

- **降低严格度**（任一 `to` 严格度低于 `from`，如 `suspended → active`、`locked → soft_logged_out`）必须由 Account Authority 在 current-head CAS transaction 内验证该转换对应的 fresh identity-control、appeal 或管理员授权。授权证明进入本地审计记录，不进入 portable `AccountStatusRecord`，不得由 receiver 二次裁决。
- **`erasure_pending` 为 terminal**（规则 3）：其唯一出边为空，任何转出 MUST 拒绝 `erasure_pending_is_terminal`。
- **`deactivated` 重激活**（normative）：deployment MAY 以本地 account-governance policy 永久拒绝恢复，也 MAY 允许恢复原 `account_id`；协议不得要求 holder 迁移到另一 Station。v1 不创建 replacement account：成功分支继续使用原 `(account_id, principal_id, station_id)` binding 与原 PCR lineage，MUST NOT 再次 registration、再次 PCR genesis 或释放 pair uniqueness。policy deny 必须返回 `account_deactivated` 且零 account/PCR/session/device 权威写入。

  policy allow 只解决 Account Authority 是否准许离开 `deactivated`；它不产生 PCR authority。调用方还 MUST 完成同一 PCR 的标准 RecoveryTransaction / re-anchor，满足已 accepted recovery policy，并提交replacement device原签的完整receipt；原Station实际接受后生成completion attestation，由Account Authority经已有部署内认证通道承运原件，不要求客户端先取得它。单独的密码/OIDC、fresh account authentication、管理员/appeal 批准或 current DID control proof 均不能授权 replacement device；只有 accepted recovery policy 明确登记的 factor 可以参与。Account Authority 必须逐字验证 receipt/attestation 的 account binding、principal/PCR、transaction、replacement device authorization Event 与单调增加的 `new_device_generation`，验证 Station completion attestation 对 exact receipt digest 的签名绑定，并确认 origin Station 的 current device projection 已接受该 exact Event/generation。receipt 的 `completed_at` 是 replacement device 作者化终态材料的时间，completion attestation 的 `completed_at` 是 coordinator 原子接受该 receipt 并完成 transaction 的时间；前者 MUST 不晚于后者，不要求二者逐字相等。

  只有上述验证完成后，Account Authority 才可在同一 durable issuer transaction 对 current head 签发 `deactivated → active` successor、原子恢复本地 account row、记录 audit/outbox，并签发绑定 exact replacement device authorization Event 与新 generation 的首个 Standard SessionGrant。`deactivated → soft_logged_out | locked | suspended` 仍非法；`erasure_pending` 仍 terminal。status commit 或 grant response 丢失只允许 exact replay 同一 recovery transaction、status successor 与 issuer-ledger grant，不得重新 re-anchor、产生第二 generation 或第二 successor。

  §7.1 deactivation fanout 的旧 session、device、KeyPackage、applet/agent delegation、push route 与 pending to-device delivery 保持 terminal，reactivation 不执行 bulk un-revoke。既有 `status_sequence` / `previous_account_status_record_id` 排序 lifecycle successor；PCR 的 `current_device_generation` fence 旧设备资源，因此 v1 不增加平行 `activation_epoch`。普通 login、returning-device grant issue、refresh 与通用 admin status patch 在 current status 为 `deactivated` 时仍必须 `account_deactivated`；只有完成上述 recovery evidence closure 的专用 completion operation 可以作者化 active successor。

状态真相是 Account Authority issuer ledger 中的 immutable signed record：

```json fragment
{
  "schema": "ak.schema.account_status_record.v1",
  "account_status_record_id": "ak:account_status_record:Aaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
  "account_authority_id": "ak:did_core:webvh:zGtABZixoZZ3m4cFx3E65LCmg",
  "account_id": {
    "principal_id": "ak:did_core:webvh:z6mkfixture",
    "station_id": "ak:did_core:webvh:zStation"
  },
  "principal_control_realm_id": "ak:realm:AZCGyNJicm4u8jUY2OGd52Dj8JvlbxtGx3rDYQWAMPGe",
  "binding_revision": 1,
  "status_sequence": 7,
  "previous_account_status_record_id": "ak:account_status_record:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "status": "suspended",
  "reason_code": "abuse_review",
  "issued_at": "2026-04-26T00:00:00.000Z",
  "proof": {
    "verification_method": "did:webvh:zGtABZixoZZ3m4cFx3E65LCmg:auth.example#account-status-key",
    "payload_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "created_at": "2026-04-26T00:00:00.000Z",
    "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  }
}
```
`AccountStatusRecord` 的 signer MUST 是对该 `account_id` 具有权威性的 Account Authority。holder 自助请求、appeal、管理员、风控服务或 Station 只能提交 authenticated transition command；它们不得直接签发 portable record。`proof.verification_method` 的 controller 与 `account_authority_id` 必须解析到同一 Account Authority，且 key 在 `issued_at` 对应的历史窗口内 active。record 的 account/principal/binding tuple 必须逐字匹配 Account Authority 本地已接受 binding。

### 3.1 Account Authority issuer ledger 与复制载体（normative）

Account lifecycle 不属于 Principal Control Realm finality domain。`AccountStatusRecord` 不是 Event，不进入任何 authority stream、StreamCommit、Control Proposal、pending Control index 或 reducer。`principal_control_realm_id` 仅是已验证 account binding coordinate；holder device 或 PCR governance Station 对 Account Authority 的 deny transition 没有签名或最终否决权。

Account Authority 的本地 issuer ledger 是该 `account_id` 的唯一 lifecycle 真相源：

1. 首次 account binding commit MUST 在同一数据库事务创建 `status_sequence=1,status=active` 的 genesis record；它没有 `previous_account_status_record_id`，不查询 Station checkpoint，也不等待 holder/StreamCommit。
2. successor MUST 对 `(account_authority_id,account_id)` current head 做 CAS，且 `status_sequence=current+1`、`previous_account_status_record_id=current.account_status_record_id`。同 request identity + 同 canonical intent exact replay 返回首次 bytes；异 intent 返回 `duplicate_conflict` 且零写入。
3. account row、immutable record、transition audit 与传播 outbox MUST 原子提交。record identity 是 `0x01 || SHA-256(JCS(closed unsigned core))` 的 canonical Base64URL typed token；unsigned core 是除 `account_status_record_id` 与 `proof` 外的全部 record 字段。
4. `proof` context 固定为 `ak.account_status_record_proof.v1`；proof payload digest 覆盖同一 unsigned core，`proof.verification_method` 必须受 `account_authority_id` 控制。
5. `binding_revision` 只能随已接受 account binding 单调推进；同 revision 不同 principal authority/PCR tuple 是 fork，较低 revision 是 rollback。Account Authority 不得在 binding 尚未权威提交时签 record。

Account Authority 向 Station 复制状态的唯一写 operation 是 `ak.peer.account_status.command.submit.v1`（`POST /_arkret/peer/account-status`）。request 只携 exact signed record；下游 fanout 同样只携原签 `record`，MUST NOT 附带此前接收方的回执、重建、重签或改变 record bytes。发送方须为每个目标独立验证并持久化返回的回执。

- receiver MUST 验证 RFC 9421 transport、record id/digest/proof、Account Authority 历史 key、exact account/principal/binding tuple，并以 `(account_authority_id,account_id)` 持久化单调 replica。**分类的唯一比较基线是该 key 的 durable replica head（normative）**：receiver MUST NOT 用「该 `status_sequence` 上已存的历史行」作基线，否则本地保留了多少历史这一纯 retention 决策会改变同一份 request bytes 的 typed 结果。按下表分类，低于 head 的序号恒为 stale，其余先判 `binding_revision`、再判 sequence，首个命中的分支即结论：
  - `submitted.status_sequence >= head.status_sequence` 且 `submitted.binding_revision < head.binding_revision`：`failed_precondition` + `account_status_binding_rollback`。该判定先于同序及更高序号的其他分支，避免 rollback binding 从 advance 分支被写入。
  - 无 durable head 时：`status_sequence=1` 是 genesis，accepted；`status_sequence>1` 返回 `dependency_missing` 与 `required_status_sequence=1`。
  - `submitted.status_sequence == head.status_sequence + 1`：predecessor 精确等于 `head.account_status_record_id` 才 advance；不等则 `failed_precondition` + `account_status_record_fork`。
  - `submitted.status_sequence == head.status_sequence`：record id 相同是 `duplicate`（幂等 terminal ack，零写入）；record id 不同是 `failed_precondition` + `account_status_record_fork`。
  - `submitted.status_sequence < head.status_sequence`：一律 `failed_precondition` + `account_status_record_stale`，**即使该 record 与 receiver 本地仍保留的同 `status_sequence` 历史行逐字节相同**。`duplicate` 只留给「durable head 就是这条 record」；对更低 sequence 返回 `duplicate` 会让 Account Authority 的 bounded outbox 在后继 record 尚未复制时就把该 destination 标记完成。
  - `submitted.status_sequence > head.status_sequence + 1`：`dependency_missing` 与 exact `required_status_sequence = head.status_sequence + 1`，触发 bounded resolve。

  `account_status_record_fork` 分支 MUST 停止该 record 的自动重试/补链并进入 quarantine/operator alert。`account_status_binding_rollback`、`account_status_record_fork`、`account_status_record_stale` 三类均零写入且对 exact record 不可重试；只有 `dependency_missing` 保留 exact record 的可重试性。本表的 canonical 机读投影是 [`account-status-replica-decision-table.json`](../../artifacts/registry/account-status-replica-decision-table.json)，receiver 与 conformance MUST 从该 registry 取值；registry 与本节 MUST 同批更新。
- 每份 `AccountStatusReceipt` 闭合绑定 `receipt_id`、account-status record id/digest、Account Authority、account、status_sequence、receiver 与 accepted_at；proof context 固定为 `ak.account_status_replication_receipt_proof.v1`。它只证明该 receiver 已 durable replicated exact record，不授予签发 authority。
- HTTP 200 的三种结果均须回显请求记录的 account_id、account_status_record_id、status_sequence。accepted 与 duplicate 必须携带完整 receipt 和与请求相同的 current_account_status_record_id、current_status_sequence，禁止 required_status_sequence。可携带 barrier 类型的 barrier_cursor 和 pending_destination_count，传播为 not_required 或 complete 时待处理数只能省略或为零。erasure_pending 在两条成功路径返回前均须确保已持久化逐边界擦除执行意图，或在无适用边界时已按 §8 同事务持久化围栏和唯一零义务证明。每次请求必须重新按耐久 head 裁决，不得借 HTTP 缓存回放已过期的成功或遗留未完成的幂等预留。旧序号返回 409 failed_precondition，reason_code 为 account_status_record_stale。
- dependency_missing 禁止 receipt、barrier_cursor 和 pending_destination_count，propagation_state 必须为 not_required。必填的 required_status_sequence 从 1 起且严格小于请求序号。值为 1 时禁止两个 current 字段，否则必须同时返回本地 head 的标识和序号，且 current_status_sequence 加一等于所需序号。
- record_digest 为完整原签 AccountStatusRecord（含 account_status_record_id 和 AA proof）的 JCS 字节 SHA-256，以 sha256: 加小写十六进制表示。回执 proof 必含 verification_method、created_at、payload_digest 和裸 64 字节 Ed25519 signature，禁止 domain、audience、proof_purpose 与 jws。payload_digest 覆盖移除 proof 后的八字段 JCS。proof.created_at 等于 accepted_at，verification_method 控制者为 receiver_id。发送方与中继按 accepted_at 的接收者历史 assertionMethod 验证上述 context 绑定对象的 JCS 签名，不以记录 issued_at 选钥。
- `Idempotency-Key` 必填并进入 HTTP Message Signature transcript。Scope 是 `(Source-Service-ID,Destination-Service-ID,Idempotency-Key)`；同 key 不同 canonical body MUST `duplicate_conflict`。`accepted | duplicate` 是该 receiver 的 terminal ack；本协议不存在 `pending_commit`。
- HTTP 必须使用 RFC 9421 Message Signature，覆盖 method、target URI、authority、`Content-Digest`、Source/Destination service DID、Source/Destination trust domain 与 `Idempotency-Key`。Outer signature 只认证 transport caller，不替代 Account Authority record proof。
- receiver 遇 gap 或需要 freshness observation 时使用 `ak.peer.account_status.read.resolve.v1`（`POST /_arkret/peer/account-status/resolve`）向原归属站／Account Authority 取得最多 128 条从 `from_status_sequence` 开始的原始连续 records。响应按 `status_sequence` 升序，属性顺序将分页游标 `next_status_sequence` 置于 `has_more` 之前；当且仅当 `has_more=true` 时携带 `next_status_sequence`。**授权与擦除补链边界（normative）**：非擦除态仅向与该精确完整 `AccountId` 存在有效业务关系的外部 Station 披露；当该账号已封口进入 `erasure_pending`（序号 `E`）且处于擦除证据保留期内（`now < retention_expires_at`）时，凡被原归属站封口纳入本次 `peers[]`（`AffectedPeers`）的外部 Station——**显式包含发包前已登记但因网络丢包从未接纳业务数据的在途目标站，以及既往关系已撤销或退群的历史站**——均自动获准读取该精确 `AccountId` 截至序号 `E` 的连续原签 `AccountStatusRecord` 链，供其按 `genesis_gap`／`sequence_gap` 补齐前驱、落盘擦除围栏并签发零义务或执行回执。未知账号、不在关系集且不在本次冻结 `peers[]` 内的无关站、仅与同一裸 `principal_id` 在另一 `station_id` 下独立账号有关联的异站、以及 `now >= retention_expires_at` 保留期届满后的任何请求，均 MUST 在读取 ledger 前统一返回不可区分的 `404 not_found`。

首个接收 Station 从自身已持久化的 account session/device/KeyPackage/to-device/push-route、principal locator，以及引用该 exact AccountId 的 Realm membership 确定**实际受影响 Station 集合**，建立有界 durable outbox，并对每个目标复用上述 operation 的 receipted fanout 分支。集合只包含已经持有或即将持有该账号状态的服务；不得按相同 `principal_id` 扩大广播给无关 federation peer。每个目标按 `(account_authority_id,account_id,destination_id,account_status_record_id)` 去重；ack 后完成该目标义务，失败按 bounded exponential backoff 重试并让出调度槽公平轮转。全部应投目标义务必须耐久保存或从固定索引完整重建，不得按后续缩小的关系集合丢弃；第 257 个及以后健康目标不得因慢站饥饿。只有全部应投目标取得终局回执才能结束 partial。Outbox 必须有按 account/record/target 的唯一键、每 account 同时活跃调度的目标槽上限 256（不是受影响目标集合上限）、每目标同时只推进最早未确认的一条状态更新。队列满不得阻断本地撤权，重启后从耐久义务恢复调度。传播回执只证明记录接收，不证明成员处置或密码学排除完成。不得跳过 predecessor、`deactivated` 或 `erasure_pending` 屏障，目标缺 gap 时先 resolve/补齐再提交后继。

**账号擦除的历史索引与部署内原子封口。** 原归属站 `H = account_id.station_id` 从 PCR 创世起按完整 AccountId 独占维护只增的 `(account_id, peer_service_id)` 索引，擦除证据保留期届满前不得裁剪。对账号权威 `O = account_authority_id` 与 H 以外的外部 Station，在发送任何相关跨站请求前先持久登记目标，接受复制时在同一事务登记来源。覆盖协作群、Direct 治理与成员路由、authority_forward、registered_atomic_unit、已提交事件、Blob、KeyPackage claim、to-device、Signal、Contact 与 locator。退群、封禁、吊销、核销和 GC 均不得丢弃历史项。仅同一裸 principal 在异站的独立账号，正证从未持有且从未获准接收目标时方可排除。原归属站 H 由 `account_id.station_id` 确定，其 PCR 创世和本地账号状态副本使下界恒非空。

原归属站内部拆分的 Account Authority（如 Coauth）与 Station（如 Coland）属于同一部署互信 TCB（[`service-http-binding.md` §2.2.3](../sync/service-http-binding.md)），经部署内私有 REST API 协同完成 `erasure_pending` 屏障激活、历史索引封口与站内各存储边界擦除汇总，不走公开 `/_arkret/peer/*` 接口。在向任何外部 Station 发出首条 `erasure_pending` 状态或主回执之前，原归属站 TCB 必须持久完成下列封口效果；重复触发、重启及重读只回放冻结原件，禁止重算或改签：

1. 推进单调状态头至 `erasure_pending`，激活 §7.1 的 `account_erased` 屏障、撤销传播与 §8 的持久物化围栏。以同一账号锁串行化外发登记和封口，包含发包后结果未知的在途外部目标站。永久停止扩充集合。
2. 按 `service_id` 的 UTF-8 字节严格升序去重，排除 `{O, H}`，产生完整外部受影响对端列表 `peers`。每项只含 `service_id` 与 `mandatory_storage_boundaries`。后者按相同顺序列出九类边界中有认证持久确认、在封口切面仍须持有且触发执行前不可单方清空的项。未确认的在途站、可清空的历史站或仅路由站仍须列入，缺乏必留证据时填 `[]`。
3. `peers_digest` 取 `sha256:` 加 `SHA256(RFC8785_JCS(peers))` 小写十六进制，空表也对 `[]` 求摘要。令 `total_peer_count = N`。`record_digest` 同本节，覆盖完整原签状态记录。按[账号操作 Schema](../../artifacts/schemas/account-operations.schema.json)构造闭合十字段 `ak.schema.account_erasure_affected_peer_manifest.v1`，依次绑定 `schema`、`account_status_record_id`、`record_digest`、`account_authority_id`、`account_id`、`status_sequence`、`total_peer_count`、`peers_digest`、`issued_at` 与 `proof`。
4. H 用 `issued_at` 时有效且由 H 控制的 `assertionMethod` 原签。`proof` 仅含 `payload_digest`、`verification_method`、`created_at`、`signature`。`created_at` 必须等于 `issued_at`，`payload_digest` 为移除 `proof` 后清单 JCS 字节的 SHA-256 前缀摘要。Ed25519 直接签 `UTF8("ak.account_erasure_peer_manifest_proof.v1\n") || RFC8785_JCS(manifest_without_proof)`。持久封存清单、完整 `peers`、本站任务及面向每个外部 `R ∈ peers` 投递原签状态与主回执的出站意图。即使 O 与 H 共享同一服务身份或同机部署，也必须生成并持久化同一原签清单供持有人离线核验。

上述 genesis/CAS、record identity/proof、gap/stale/duplicate/fork、幂等冲突与 fanout incomplete/complete 转换由 conformance vector `ak.vector.account_status.issuer_ledger.v1` 闭合。

Controller account gate 的严格依据复用本节原签 issuer-ledger record，见 key-management.md：只公开现有 typed record id 和完整 signed record 摘要，由 AA 私有 current cut 断言。它不把 record 转为 Event，不增加 status publication、receipt 或 ledger 的 authority；初始 active 的 binding default 与后继 active 必须区分。

**时间合同（normative）**：`issued_at` 是 Account Authority 签发 record 的时间，同时是签名 key 历史窗口和 `proof.created_at` 的基准，不是预定生效时间。Account Authority 的状态在 §3.1 原子事务提交时生效；receiver 的本地 gate 在该 exact record 被单调 replica 原子接纳后使用它。`issued_at` 不必等于数据库 commit 或 receiver `accepted_at`，不得据其相对本地墙钟的早晚延迟、提前或撤销 current status；key 历史授权、proof 与既有 freshness 校验仍必须成立。需要产品调度时，先保存本地未签发 intent，到实际执行时走普通签发/CAS transaction，不预签未来 successor。

`AccountStatusRecord` 的 closed wire core MUST NOT 携带 `effective_at`；该字段无论等于、早于或晚于 `issued_at` 均须在 issuer/receiver 形状校验阶段拒绝且零写入，不得删除未知字段后接纳或重建原签材料。unsigned core 的 JCS、record id、proof payload digest 与 JWS binding bytes 必须按本节的 closed core 派生；fixture、predecessor 链和引用完整 signed record 的摘要必须与该 canonical signed record 一致。

Current account status 是 ledger current head 的 `status`。该 ledger 是 Account Authority 单写者的 strict hash chain，不存在并发 Event head、severity winner 或 PCR reducer。`account_id` 是 lifecycle key；同一 principal 绑定的其它 `account_id` 独立求值。

`AccountStatusRecord.expires_at` 仅是管理端与 UI 的复核/续期提示，不会在到时自动解除 `locked`、`suspended` 或其它状态。解除或改变状态仍 MUST 由 Account Authority 提交 successor record；receiver MUST NOT 根据本地墙钟合成状态。

1. 所有授权 gate MUST 读取本地 authoritative head（Account Authority）或已验证 monotonic replica（其它服务）；freshness 不足时向 Account Authority resolve，不能回调 holder device。
2. 降低严格度只由 Account Authority current-head transaction 执行，receiver 不接受绕过 predecessor 的恢复 record。
3. **`erasure_pending` 是 terminal 状态（normative，不可逆）**：任何 successor 均以 `erasure_pending_is_terminal` 拒绝。
4. 普通读面返回 `current_status`、`current_status_record_id` 与 `current_status_sequence`；`reason_code`、`reason`、`issued_at` 来自同一 current record，不存在 producer-biased winner。

**Deactivation 进度 flag（normative）**：`status` 是封闭 6 值枚举（不含下列 token）。`deactivation_partial`（§7.1）与 `deactivation_federation_incomplete`（§7 末）**不是** `status` 值，而是 `deactivated` 状态下叠加的**独立服务侧 flag**，表达 deactivation fanout 的完成进度：

- `deactivation_partial`：boolean，默认 `false`。当某条本地 fanout（session/device/applet/KeyPackage/push/to-device）因网络或服务不可达失败、服务端仍在重试时为 `true`。`status` 仍为 `deactivated`。
- `deactivation_federation_incomplete`：boolean，默认 `false`。当该 principal 曾在其它 Station 持有状态、源 Station 未在 `deactivation_propagation_window_ms` 内得到 peer ack 时为 `true`，并触发 §7 末列出的写入暂停。`status` 仍为 `deactivated`。

二者均为服务侧投影 flag，与封闭 6 值 `status` 正交，MUST NOT 作为 `status` 取值出现在 wire 上；客户端 UI 据此区分"停用进行中 / 已完成"。

## 4. Soft Logout

`soft_logged_out` 表示当前 session grant 不再可用，但本地加密数据和 device trust 可保留。客户端 SHOULD：

- 停止 sync。
- 清除当前 session credential。
- 保留 device keys 和 secret storage 本地密钥，除非用户选择清除。
- `soft_logged_out` 已撤销 predecessor grant，因此不得把旧 grant、grant-binding key 或 accepted-device proof 组合成 ordinary refresh。账号/passkey 分支必须完整重新认证并产生 fresh AccountHandoff，再执行 returning-human SessionGrant issue；其它恢复只允许走协议明确登记的账户控制动作，例如专用 RecoveryTransaction completion。两条路径不得共享 refresh challenge 或通用 `proof_kind` 枚举。

服务端返回 `401 soft_logged_out` 时 MUST NOT 要求客户端删除本地 E2EE 密钥。

`soft_logged_out -> active` 由 Account Authority 的 current-head CAS transaction 执行，不是 ordinary refresh 内的一种可选 proof。human refresh 只适用于 current status 仍为 `active` 且 predecessor 尚有效的轮换链；一旦 status 为 `soft_logged_out`，refresh 必须返回 `soft_logged_out` 且零 successor。账号/passkey 分支只能通过完整重新认证取得 fresh AccountHandoff；Account Authority 先原子提交被该 fresh authorization 支持的 status successor，再允许 closed returning-human issue。PCR recovery 只走专用 recovery operation。实现不得为 soft logout 新增 challenge endpoint、`did_proof_required` fallback、client-generated nonce 或恢复用 `proof_kind` 分支。

### 4.1 显式登出（hard logout）与跨服务吊销编排

当前凭据链撤销只终结该链，`revoke_all: true` 终结全账号会话，两者均保留 PCR 设备资格。远程设备撤权须经安全轮换事务，级联终结目标设备会话、续期和队列资格。已观察到的失权立即生效，缓存遵守 API 约定 §3.3 的失效上界。v1 不提供跨设备会话枚举。

**预算与终态边界**：issuer 会话策略配置的绝对／idle 截止按 [constraint-schema §3.2](../authz/constraint-schema.md#32-持续时间限制) 在 issuer ledger 终结原会话 lineage，不能经 refresh、迟到活动或重启复活；必要认证只按现有正式流程建立新会话。局部 grant 的预算不满足仅使该授权路径不可用，不能据此执行全账号 hard logout、撤销其它 Device／Session 或伪报账号终态。客户端 SHOULD 提前提示已知截止并在重新认证时保留合法草稿／进度，不延长服务端权限；会话恢复仍遵守本章的原请求所有权与 exact 终态清理边界。

`soft_logged_out` 是当前 session grant 失效但凭证可恢复的软状态；用户主动「登出」是 **hard logout**——它 MUST 在所有持有该会话凭证的权威处终结会话，而非仅清本地。客户端可见的登出入口是 Principal describe 发布的 Account Authority；Account Authority 内部协调两个权威的状态:

- **Auth Server(认证服务)**:`browser_session`(登录认证上下文)+ 它签发的 `ak.session.grant` 轮换链(及其 `cnf.jkt` 设备持有绑定，见 [`crypto-media/device-lifecycle.md` §3.2](../crypto-media/device-lifecycle.md))。
- **Station(资源服务)**:对 issuer grant ledger 的有界内省缓存(TTL ≤120s)、待投递 to-device 队列及 push registration。Station **不**保存独立的本地 session 记录：issuer grant ledger 是唯一会话授权状态，内省缓存只是它的有界投影，敏感 operation MUST 旁路缓存并取 fresh 结果。客户端可见登录凭据仍是 `ak.session.grant`，客户端以 `Authorization: DPoP <ak.session.grant>` + `DPoP` proof 直接访问 `/_arkret/self/*`(见 [`../sync/api-conventions.md` §3.3](../sync/api-conventions.md));Station **不**为客户端铸独立本地 bearer，**不**暴露第二个客户端可见的 Principal 本地凭据签发 endpoint。

**编排(normative)**:hard logout 由 Account Authority 编排。客户端 MUST 从 `ServiceDescribe.authentication_metadata.account_authority.gate_account_base_url` 派生并调用:

```text
POST /_arkret/gate/account/logout
```

该请求 MUST 使用 `Authorization: DPoP <ak.session.grant>` 出示当前 grant，并带 `DPoP` proof；DPoP `ath` MUST 绑定该 grant，`htu` MUST 绑定由 `gate_account_base_url` 派生出的 `/logout` URL，使 Account Authority 能定位要终结的 grant chain 与 principal device session。客户端 MUST NOT 分别向 Auth Server 与 Station 两个 origin 发起登出；部署内部的分权威调用是 Account Authority 的实现细节。普通客户端可见的 logout endpoint **只有** `POST /_arkret/gate/account/logout`。

1. **客户端**立即停止同步、业务访问和续期，清除普通登录凭据。远端未确认时只可在受保护存储内保留原 grant 和持钥句柄用于原链 logout 新证明重试。终局后释放。要求立即清除或不能安全保留时销毁并标明远端未确认。
2. **Account Authority** 核原 issuer、受众、链和持有者，耐久终止认证会话与整个 grant 轮换链。重复请求只恢复原结果，已裁剪记录不得触发新清理。
3. **Account Authority → Principal-side**：issuer grant ledger 是唯一会话授权/吊销真源。Station 的内省缓存只是受既定 TTL 限制的投影，主动失效 SHOULD 执行；敏感 operation 继续强制旁路缓存。hard logout MUST 停止旧会话的投递，仅清理关联的临时派发状态并移除该链的旧 push registration。不得据此删除未 ACK 的 DeviceMessage 或推进累计 ACK。原端点重新取件仍须通过当前鉴权，按 `device-trust-and-recovery.md` 的队列规则和业务新鲜度分别处理。不得新建或吊销另一份“本地设备会话记录”来代替 grant 状态，也不创建 AccountStatusRecord 或 ak.device.revoke，不擦除设备授权历史。 以退出时的实例或截止位置限定清理，不得删除后续新登录的投递状态。



**执行顺序与失败语义(normative)**：Auth-side session logout / grant-chain 终结是耐久性关键步，Account Authority SHOULD 先完成步骤 2，再完成 Principal-side 本地清理。若步骤 2 失败且没有可证明的 durable completion，Account Authority MUST 返回可重试 Problem Details（例如 `temporarily_unavailable`），不得返回 2xx typed outcome。若步骤 2 已成功而步骤 3 暂时失败，Account Authority MUST 在返回成功前把 Principal-side 清理持久化到 durable retry 队列；重复执行高层 `/logout` MUST 幂等。客户端在仍持有可用凭据且收到失败或网络中断时 MUST 只重试 `POST /_arkret/gate/account/logout`，MUST NOT 直接调用 `auth-sessions/logout`。

**吊销传播与生效语义(normative)**：Account Authority 内部可同步调用或异步重试 Principal-side 终结，但对客户端返回成功前 MUST 至少保证 Auth-side grant 轮换链已不可续。Station 对会话有效性的唯一判据是 issuer grant ledger 的 session-grant 内省结果，不存在第二份本地 session 授权记录；Auth-side grant/会话被吊销后，Station MUST 在下一次权威查询得到 `active=false` 并 fail closed。实现 MAY 缓存内省结果，但该有界缓存的绝对 TTL（≤120s）就是吊销生效的唯一上界，MUST NOT 由任何本地记录另行延长；敏感 operation MUST 旁路缓存取 fresh 结果，高安全 profile SHOULD 采用更短 TTL。Auth Server / Station MUST NOT 依赖对方主动 push 吊销；Account Authority 是客户端可见的编排边界。

**轮换链单次后继**。按[双摘要和重放顺序](./key-management.md#refresh-digests)核验。新鲜 DPoP 加相同已签正文可恢复已提交的原后继，即使原内层证明或前驱已到期。未落账且首次证明窗口过期时返回 401 proof_invalid。须确认未落账且前驱仍有效才可新签。合法换用后继时须绑定新凭据摘要，混用旧证明不得撤链。已消费前驱上通过绑定校验的异摘要轮换为 400 duplicate_conflict 与 grant_already_consumed，原子撤销整链。

**与 soft logout 的区别**：soft logout 可凭 §4 登记的 account/device/PCR recovery authority 恢复；hard logout 终结 grant 链 + `browser_session`，恢复 MUST 重新走完整认证。

## 5. Locked

`locked` 表示安全风险临时锁定。服务端 MUST：

- 拒绝普通新 session grant；仅当 §3 的本地策略与当前阶段安全条件允许时，按登记操作签发候选设备绑定的短期 recovery_session。
- 可允许 recovery / appeal / export。
- SHOULD 拒绝 DPoP grant 轮换（与 §3 正交性矩阵 `locked` 行一致）。
- 不自动删除 Event history 或私有 account data。

已登录设备 SHOULD 收到 account status sync，并停止提交写事件。

## 6. Suspended

`suspended` 表示治理或合规暂停。服务端 SHOULD：

- 拒绝写入和 Applet delegation。
- 可继续允许读取自有数据和导出。
- 可对公共目录隐藏 profile。
- 在联邦中广播最小必要状态，避免其他节点继续接受来自该 service account 的写入。

Realm 内 membership 不自动变成 ban；是否移除由 Realm policy 决定。

## 7. Deactivated

`deactivated` 表示用户主动或管理员执行账户停用。服务端 MUST：

- 撤销 session grant。
- 停止 push。
- 停用 applet delegated device。
- 标记 device 为 revoked。
- 保留 signed event 历史，除非另有 erasure policy。

客户端 SHOULD 提供本地密钥清除选项。Deactivation MUST NOT 伪造 redaction；历史事件如需隐藏，必须提交真实 `ak.redaction` 或遵循 retention policy。

### 7.1 Deactivation Fanout（normative）

为关闭"deactivation 后仍有未撤销路径继续投递或被授权"的窗口，**deactivation accepted 进入 checkpoint 的同一事务边界内** MUST 对 exact `deactivated.account_id` 所属资源触发下列 fanout。本地存储先把该 `AccountId` 解析为 `account_pk` 并只按此外键关联；跨服务存储必须保留完整 canonical `AccountId`。无法证明 owner 的记录 MUST fail closed 并进入人工恢复队列，不能按相同 `principal_id` 扩大到另一账号：

| 域 | Fanout 动作 | 触发什么 event |
| --- | --- | --- |
| **Session grant** | 撤销全部 `ak.session.grant`；后续 session-grant introspection MUST 返回 `inactive`。 | 服务端撤销表 + 可选 `ak.audit.accessed` |
| **Device grant** | 全部 `ak.device.*` 标 `revoked`；后续 `ak.self.events.command.submit.v1` 用 revoked device 签名 MUST 返回 `device_revoked`。 | reducer 状态转换 |
| **Applet delegation** | 撤销所有 `ak.applet.registration` 持有的 delegated device；applet 服务后续调用 MUST 返回 `applet_revoked`。 | reducer 状态转换 |
| **KeyPackage** | 由认证 `AccountId` 解析本地 `account_pk`，按该本地外键逐行 read/CAS 到终态：`published+unused → revoked`，reason=`principal_deactivated`；`claimed+unconsumed → revoked`并保留原 claim ID；`consumed`保持 immutable。KeyPackage wire object 不携 owner ID。CAS stale 必须重读并继续，直到写入目标终态或确认已处同一终态；stale conflict 不得计作完成。任何 terminal 不得复活或二次 claim。 | reducer + KeyPackage store 失效 |
| **Push route** | 撤销 exact `AccountId` 下的全部 `ak.device.push_route`；push gateway MUST 停止向这些注册 endpoint 投递。 | reducer + push gateway 缓存失效 |
| **To-device queue** | 服务端 to-device 队列 drop 所有目标 `AccountId == deactivated_account_id` 的 pending message；后续发送 MUST 把这些目标计入 `unknown_devices`，与其它不可投递设备不可区分。 | server-side queue 状态 |
| **Current identity disclosure** | 已登记操作的当前身份披露 MUST 在下一次授权检查中拒绝 deactivated account；已接纳 v1 历史消息仍按其原签 Event、`StreamCommit`、MLS epoch／leaf 与接纳时有效授权证据验签，不得追溯清除，也不得将历史验签证据当作当前披露许可。未登记的 `IdentityLink` 载体一律拒绝。 | current authorization gate；历史原签证据保留 |
| **Capability cache** | 所有 cached `ak.capability.grant` decision 以该完整 `AccountId` / account ActorId 作为 subject 或 issuer 的 MUST eager invalidate；下次 capability check 走完整判定。 | cache invalidation |

**受限恢复例外（normative）**：下述普通写屏障不阻断 §3 已获本地策略允许且绑定候选设备的 recovery_session 对登记恢复操作的调用，或由同一合法 RecoveryTransaction 的原策略证明和接纳事务明确作者化的候选设备 re-anchor／generation 推进。该窄例外不得用于普通 device authorize、会话、消息、grant 或历史交付；普通权限仍须有效状态后继、已完成恢复设备证明及当前策略允许三者齐备。拒绝恢复的部署路径零写入并保持当前限制；擦除终态无例外。

**写屏障（write barrier）**：`deactivated` accepted 进入当前 account status checkpoint 后，任何通过该 `account_id` 的 session、device 或 account binding 发起，或以该 account 作为 owner 的新 `ak.session.grant`、`ak.device.authorize`、KeyPackage publish / claim、agent / applet delegation、capability grant / delegation、push route、to-device enqueue，以及以 `{kind:"account",account_id:<该账号>}` 为 target 的 Realm membership 写入（仅下述原加入永久失效清理例外）MUST 返回已登记的专用 `account_deactivated` Problem（受保护资源为 `401`，其机器口径与本节认证错误码条款一致），不得另造同义 reason。终态 `erasure_pending` 对应既有 `account_erased`。该屏障按完整 AccountId 的 status checkpoint 生效，不得被较新的 HLC、不同 device、未完成 federation ack、相同 `principal_id` 的其它账号或尚未失效的本地 cache 绕过。§3 的合法 reactivation 只在 completed PCR recovery 已接受新 device generation、Account Authority 已提交 exact `deactivated → active` successor 后解除该 account 的新写 gate；旧 fanout 资源仍保持 terminal，所有新 session/device/KeyPackage 必须绑定 replacement authorization Event 与新 current generation。同一 Station 不得借此为同一 pair 创建第二本地 account row 或第二 PCR genesis。已经在屏障前 accepted 的历史 Event 不被改写；尚未 accepted 的写入——本地 durable 队列中待提交的候选、转发中尚未取得 Commit 的候选、以及被域内策略挂起的候选——MUST 在恢复前重新检查 current status、exact device authorization 与 generation fence。已 accepted 的 Commit MUST NOT 因该重检查被改判。

约束：

- **普通 Collaboration 的资格处置。** G 按 §3.1 单调核验完整 AccountId 的原签 AccountStatusRecord，按该节处理重复、过期、缺前驱与分叉。尚未收到状态的站点保持未知。G 在同一耐久事务固定状态序号与原摘要、当时适用策略版本及原 join 的提交标识，立即封住依赖此次加入的读写、领取、投递、关联 Agent 权限与旧密钥准入。重启和合法交接须保留并核验该处置，不能以今天的策略重算旧加入。
- **停用策略。** `ak.realm.settings.update` 的 `account_deactivation` 组件缺席时按 `leave_all` 处理，永久作废此次加入。组件存在时必须指定 `member_action`，只允许 `leave_all` 或 `retain_membership`。后者仅暂停资格，须合法重激活、新代次与当前授权全部通过且原加入仍有效才能恢复。接纳与复制遇未知枚举均以 `schema_violation` 零写入拒绝。不得以默认值覆盖非法输入。
- **成员记录。** 账号状态不构成原签退出，不能清除 ban。没有合法签署的成员变更时保持原值和 revision，另示资格失效。永久失效的加入不得因重新激活复活，重入须先有真实 leave。迟到处置不能命中新加入或同一 principal 在另一站的账号。
- **原加入永久失效清理。** 对同一普通协作 Realm、完整账号 Actor 和获胜加入提交 J，至多一次首次永久作废。暂停可反复恢复，永久作废后任何状态后继、擦除、重放与交接都不得替换首次依据或再生清理对象。G 私下保留对应状态原件、序号及原摘要、策略版本或组件缺席事实、目标与 J 的绑定和清理结果。仅[当前状态 §2.3](../sync/current-state.md) 的 cleanup 分支可对该目标穿过停用或擦除写屏障，绝不豁免实际写者的账号屏障。停用者、待擦除者不能发起。已有资格失效事实不得退化成普通退出或借缺证复活。
- **个人流。** H 知悉失权立即阻断相应会话、队列、读写与通话续租，恢复须重建准入世代、签认、端点和历史下界。旧回复、呼叫、录制与转写许可失效。项目成员移除不能替代私人组排除，不得在私人流补造成员事件。
- **本地投递必停**：无论 policy 是否 ban，上表前 6 行（session/device/applet/KeyPackage/push/to-device queue）必停 — 否则会出现"账户已停用但其 device 还能签名 / push gateway 还在投递"的不可解释窗口。
- **Push route 行的完成判据（normative）**：push gateway 是独立主体，push route 行的完成判据是 push gateway 侧停止投递。当 gateway 独立持有注册 endpoint / 投递状态时，Station MUST 通过已登记的内部通道通知 gateway 并取得处理结果；Station 的本地存储 purge 不构成该行的完成。未取得 gateway 处理结果时该行按未完成计，适用下文 `deactivation_partial` 的标记与重试语义。
- **MLS Remove**：G 按实际资格立即重算目标名册，不向失权端继续发钥。存在旧叶风险时暂停受影响范围的新密文，依[加密 §2.2.1](../crypto-media/encryption-and-audit.md#221-mls-group-admin-推导)由仍合格的持钥端精确移除，无须等待成员记录改变。无可用端时保留待修复，超时不能解除屏障。换钥后仍须核新周期和全部发送条件。账号状态通知本身不推进 `key_access_revision`。实际成员离开事件按[加密 §2.4.1](../crypto-media/encryption-and-audit.md)在当时切面只判定一次，不重复计算已安全排除的叶。
- Fanout 失败的 partial state：如果某条 fanout 因网络 / 服务不可达失败，server `account_status` MUST 标 `deactivation_partial` 并继续重试；客户端 UI MUST 显式标记 "停用未完成" 而不是显示已停用。
- **跨 Station 传播**：若该 principal 曾在其它 Station 上持有 device / KeyPackage / to-device / push-route 状态，或通过 Realm membership ActorId routing projection 使用过 peer 服务，首个接收 Station MUST 按 §3.1 的 durable affected-service index 与 `ak.peer.account_status.command.submit.v1` receipted fanout 分支主动推送原始 `AccountStatusRecord`，独立核验并留存各目标返回的专用回执；不得塞入通用 Realm federation batch，不得广播给无关 peer。每个 destination 返回的 `accepted | duplicate` 才构成 ack。未在 `deactivation_propagation_window_ms` 内得到全部 ack 时，本地 `propagation_state` 转为 `incomplete`，服务侧投影 flag `deactivation_federation_incomplete=true`，并暂停新 Realm onboard、新 session/device grant 与新 KeyPackage 发布；该 flag 是可变的 outbox/projection 状态，MUST NOT 回写或重签 immutable record。后续全部 ack 到达后将 flag 清零并保留审计记录。

H 封口后，新增会话、转发、入群准备、KeyPackage、路由写入和迟到非终态物化必须零写入拒绝。封口前在途的站即使最终未接纳业务数据也须在独立接纳状态后按 §8 核权并反馈。

撤销 fanout 的 AccountStatusReceipt 与 HTTP 200 accepted 只关闭相应传输重试。进入擦除时，既往成员退出、封禁、推测保留期届满或当前无已知必留边界均不得缩减应收集合。每站独立反馈前仍为 `manifest_pending`。

## 8. Erasure

`erasure_pending` 表示物理删除流程开始。实现 MUST 区分：

进入 deactivation/erasure 的 authority 来自 account auth 与该账号所绑定 PCR 的 accepted device/recovery
policy，按操作要求组合验证。current DID controller 既不是必需条件，也不能单独执行该动作。DID host
unreachable、external claim stale 或 DID deactivated 时，合法 holder 仍 MUST 能删除/擦除账号；仅持有
current DID proof 而没有所需 account/PCR authority MUST fail closed。

**进入前置 fanout（normative）**：任何从 `active` / `soft_logged_out` / `locked` /
`suspended` 直接进入 `erasure_pending` 的 accepted transition，MUST 在同一状态事务中先
执行 §7.1 的本地撤销 fanout（session、device、Applet、KeyPackage、push route 与
to-device queue），其失败与重试沿用 `deactivation_partial` 语义。普通 Collaboration 一旦进入 `erasure_pending`，永久作废该次加入，包括停用时仅暂停的加入；保留原禁令与成员版本，不合成退出。从
`deactivated` 进入 `erasure_pending` 时不得重复产生已完成的撤销副作用，但 MUST 继续任何
尚未完成的 fanout。只有该前置步骤被接管后，projection 才可对外宣告 §3 矩阵中的“已撤销”。

- canonical event log：通常只能 redaction/minimization，不能破坏审计 hash 链。
- blob bytes：可按 retention/legal hold 删除。
- 本地/受托 projection：可删除，受擦除围栏约束，不得重新物化已覆盖的目标。
- account private state：可删除。
- policy/audit record：按合规周期保留最小字段。

**擦除完成态语义（normative）**：v1 **不**新增 `erased` / `tombstoned` 终态。`erasure_pending` 的 "pending" 表示"擦除已发起且不可逆"，**不**表示"擦除尚未完成"——擦除流程进入该状态后 account status projection 永久停在 `erasure_pending`（§3 规则 3，terminal）。擦除是否**已物理完成**由 erasure receipt（下文）独立表征，而非由 status 推进表达：审计 / UI MUST 通过 §8.1 的清单收齐条件和全部实际边界的胜出结果区分"擦除排队 / 进行中"与"擦除已结束",MUST NOT 从 `erasure_pending` 本身推断完成与否。

**执行状态机（normative）**：接收方接受一条 `status=erasure_pending` 的 `AccountStatusRecord` 时，必须为每个适用 storage boundary 建立一个可恢复的 durable execution，唯一键为 `(receiver_id,account_id,triggering_status_record_id,storage_boundary)`。接收 operation 只有在适用的 execution intent 或下述零义务原件及围栏已持久后才可返回 `accepted | duplicate`；若 replica store 与 job store 不能共享物理事务，实现必须在启动与周期 reconciliation 中从已接受 record 重新派生缺失 intent，并在修复前保持 fail closed。worker 复用同一 typed erasure service 执行删除；不得在 account-status HTTP 事务内同步做物理擦除，也不得把 receipt submit 当作执行命令。精确重试、进程崩溃与 lease 过期都继续同一个 job；同 key 异 account/record/boundary 内容为永久冲突。`completed`、`partially_completed` 与 `blocked_by_legal_hold` 都是该 job 的 terminal receipt outcome，只有 transport/infrastructure failure 可重试。

Account Authority 不新增第二条私有 peer erase command。它发布 `erasure_pending` record 后只追踪上述确定性 execution，并通过既有 erasure receipt submit/get 轨道取得结果。Account Authority 只有在验证 receipt package、issuer proof、subject、适用时的 scope、closed trigger 的 `account_status_record_id` 逐字等于本次 record，以及现行 `AccountId {principal_id,station_id}` 全部一致后，才可把物理擦除标为完成；收到 account-status `accepted`、HTTP 2xx、空返回或 connector 本地 no-op 都不构成完成证据。

**回执分支（normative）**。独立验证 AccountAuthority 的连续原签序号链及目标 erasure_pending，或撤回／裁剪 Event 的治理授权、StreamCommit 和 producer_proof 后，在同一事务中先写入 `(service_id, trigger, subject)` 持久围栏，阻止触发前历史、Blob、to-device 或派生索引迟到物化，再核查九类边界。`ak.schema.erasure_receipt.v1` 仅允许下列互斥结果。

- 任一边界有数据或 legal hold，必须冻结 1 至 9 项的清单，按 UTF-8 字节严格升序去重。每张执行回执必填 `scope` 和 `erased_classes`，清单须包含 `scope.storage_boundary`，结果限 `completed`、`partially_completed` 或 `blocked_by_legal_hold`。仅此分支可发布 `ak.audit.erasure_receipt`。
- `applicable_storage_boundaries = []` 当且仅当 `outcome="no_applicable_boundaries"`。仅受影响的非源站且非目标账号原归属站，在九类均空且无保留时可于上述事务签发并封存唯一原件，`completed_at` 为核查事务时间。严禁携带 `scope`、`erased_classes`、`supersedes_receipt_id`、`legal_hold_ref`、`verification_linkage`，包括 null、空数组或空对象，违反即 `422 schema_violation`。不得泄露历史 Realm、存储拓扑、清理时间或对象摘要。零义务不建立删除任务，原件只存于签发方和源站。重复触发、崩溃恢复均复用原件，核实唯一源站 O 后按 `(local_receipt_id, destination=O)` 至多入队一次。仅收到回执或查无数据不得签发。

两分支原签均覆盖除 `proofs` 以外的完整不可变对象。账号物理擦除的 trigger MUST 绑定确切的 `erasure_pending` AccountStatusRecord id，其他擦除绑定授权 Event。`proofs` MUST 至少含一条闭合 detached signature，每条仅含 `verification_method` 与 `signature`，其中至少一条必须由签发时对该 issuer 有效的授权方法签署。

执行分支适用的留存摘要、提交包含证明及删改授权引用 MUST 使用签名覆盖的 `verification_linkage` 内联表达。MUST NOT 保留已擦除明文、裸明文摘要或可用于低熵明文猜测的摘要。原 canonical bytes 已擦除时，回执不能独立证明其 hash preimage。回执只证明 issuer 所申报的执行结果或零义务核查结论，不证明独立第三方副本已经消失。

**Legal hold 阻塞终态（normative）**：erasure 与 legal hold 并存时，擦除流程有一个稳定终态：`ak.schema.erasure_receipt.v1` 的 `outcome` 枚举含 `blocked_by_legal_hold`（与 `completed` / `partially_completed` 并列；schema 真源见 [`erasure-receipt.schema.json`](../../artifacts/schemas/erasure-receipt.schema.json)，该 outcome 下 `legal_hold_ref` 为必填）。语义约束：

- `outcome="blocked_by_legal_hold"` 是 **合法终态**，表示 issuer 在声明的存储边界内因 legal hold 不能删除受保护数据，擦除合法地、**无限期**挂起在该边界。它 **不** 构成"擦除未完成、需重试"——verifier / 调度方 MUST NOT 因该 outcome 反复重试擦除流程或把它当作失败；它与 §3 规则 3 的 `erasure_pending` terminal 状态一致：account status 永久停在 `erasure_pending`，由 receipt 的 `outcome` 表征其物理终态为"被 legal hold 阻塞"。
- legal hold 解除后，issuer SHOULD 继续执行此前被阻塞的删除并发布一份新的 `completed` / `partially_completed` receipt（以 `supersedes_receipt_id` 指向同签发者、触发、主体与边界的阻断原件。后继始终胜出，不按时间或到达顺序判定）；在解除前，`blocked_by_legal_hold` 始终是该边界的当前权威终态。
- **UI 披露（normative）**：客户端 / admin UI MUST 在该边界当前胜出回执为 `blocked_by_legal_hold` 时向用户明确披露"该账号 / 数据擦除因 legal hold 暂被合法阻塞"（含 `legal_hold_ref`），MUST NOT 把它呈现为无限期 `pending` / "擦除进行中"或让用户以为流程卡死等待重试。注意它仍区别于 §8 fail-closed 校验失败（内联证据不匹配 / `proofs[]` 校验失败）导致的"擦除视为未完成"——后者 MUST 继续 fail-closed 并重试，前者是已结论的合法阻塞终态。

**账号源站的应收集合。** 原归属站 TCB 在签发并封口 `erasure_pending` 时（`t_start`）通过部署内私有通道完成本站任务建立、原签 `manifest` 与完整外部 `peers` 封存（验通 H 历史签署资格、原签、记录绑定、严格升序与 `peers_digest`），令外部跨站 `AffectedPeers = {p.service_id | p ∈ peers}`，逐站冻结 `B_origin(R) = set(p.mandatory_storage_boundaries)`（原归属站自身 `{O, H}` 本地必留边界恒非空），随后才向外部 `AffectedPeers` 扇出原签 `erasure_pending` 状态与主回执。任一外部受影响站或本站边界尚未收齐时，窗口内保持 `waiting`、达到截止转为 `incomplete`，对外申请维持 `erasure_pending`，严禁提前完成。

回执提交 `ak.peer.erasure_receipt.command.submit.v1` 依次执行下列步骤。HTTP 200 使用受认证传输和幂等键保护的闭合 JSON 接收确认，无独立响应签名。拒绝体仅含 `status=rejected`、原 `receipt_id`、`reason_code`。任何失败不得标记物理擦除完成、释放 legal hold 或停止追踪。

1. 先按[服务签名](../sync/service-http-binding.md)核验 RFC 9421 和受签 `Idempotency-Key`。缺签名、验签或摘要及规范字节错误、超窗依次对应 401 的 `unauthenticated + http_signature_required`、`signature_invalid + http_signature_invalid`、`auth_expired + signature_window_invalid`。信任域拒绝为 `403 capability_denied`，结构错误为 `422 schema_violation`。均不得查回执或占槽。

   对事件分支（`trigger.kind == "event"`）的非现任治理站单跳反馈，在本步之后、占用新幂等槽之前核验本地治理任期状态：若目标 Realm 正处于计划交接封写后至新治理站双签激活前的未决窗口（或新站仅导入暂存尚未激活），立即返回 `503 temporarily_unavailable`（`reason_code="revision_unavailable"`，`retry_exact_backoff`），零幂等槽与账本写入；若接收站已将目标 Realm 治理权移交后继治理站（或接收站并非该 Realm 当前治理站且 `receipt.issuer_id` 亦非当前治理站），除命中封写切面前已持久接纳的同键／同 `(issuer_id, receipt_id)` 原件精确重放外，一律零槽位冻结、零存证写入，直接返回 `409 failed_precondition`（`reason_code="erasure_feedback_origin_superseded"`，`resync_state_and_rebase`），驱动发送方重验权威交接链并改投现任治理站。
2. 按 (Source-Service-ID, operation, Idempotency-Key) 查本来源槽。同规范正文逐字节返回冻结的 200（包括拒绝），异文返回 `409 duplicate_conflict`，不得覆写。
3. 新键先核传输来源与受签 `receipt.issuer_id` 逐字一致，签发者确为该主体与触发的合法参与方且有权覆盖所声明的边界，零义务对端须属于 O 冻结的应收集合，至少一个签署方法由该签发者控制且在 issued_at（缺省取 completed_at）有效。失败冻结 `erasure_receipt_authority_invalid` 拒绝，禁止查接纳分区。
4. 唯一 mint_authority 取受签 `receipt.issuer_id`，只查 `(receipt.issuer_id, receipt.receipt_id)`。同签发者同号同完整规范字节冻结 `status=duplicate`，异文返回 `409 duplicate_conflict` 且不占新槽。不同获权签发者同号独立接纳，禁止跨分区比较。
5. 逐项核对原签证明、触发、主体、终态及适用的范围、hold 与验证链接。若本地已有对应权威原件，账号分支须精确匹配该主体的 erasure_pending，事件分支须覆盖被授权的目标。证据错误或与已知事实冲突时冻结 `erasure_receipt_proof_invalid` 拒绝，修正须换新键。
6. 查重后、首次接纳前按[跨站擦除](../models/realm-and-space.md)核对 `applicable_storage_boundaries` 的顺序、执行边界自包含、同签发者清单一致性和 `B_origin(R)` 下界，验证 `supersedes_receipt_id` 仅形成同边界唯一合法解除保留边。结构错误为 422 schema_violation。已验结构的证据冲突须在本槽冻结 200 rejected 与 erasure_receipt_proof_invalid。乱序先到的合法后继立即胜出，不等待阻断原件。O 或 H 声称零义务、非空下界被遗漏、同一 `(issuer_id, trigger, subject)` 下空证明与任何异号回执共存（含另一空证明，任意到达顺序），均按证明冲突拒绝。资格与证明拒绝均只冻结当前槽，不写接纳账本、不改下界、清单、胜出项、manifest_pending 或 timed_out，不删除、不回声。
7. 首次有效提交原子写入接纳账本与 `status=accepted` 响应槽。O 接纳零义务反馈时同步锁定 `B_expected(R) = ∅` 和唯一胜出证明，转为 `manifest_verified`，无边界槽。迟到也清除该站超时并重算传播态。仅缺独立本地删除决定不得判为证明错误。回执只存证，不发起删除或反馈，也不改变读取权限。物理执行须独立验证账号权威原签与序号链或事件提交链及本地硬擦除规则。按[跨站擦除 §2.6.2](../models/realm-and-space.md)以服务、触发、主体和存储边界建键，每个保留切面至多执行一次。仅本地终态向已核实的唯一源站单跳反馈。账号源站自签发事务计时，事件源站自原子提交主回执与出站意图计时。禁止反馈回声。

提交、本地签发与审计落库均须逐条以 Ed25519 验证 `UTF8("ak.erasure_receipt.payload.v1\n") || JCS(receipt_without_proofs)`，含上述有效授权签署方法。原签字节及适用的摘要、验证链接和删除审计桩按同一复合键封存，禁止重建。

GET 回执需先验签、检查信任域并校验受签查询串。缺 issuer_id 返回 400 param_missing，非法或重复分别返回 param_invalid、query_invalid。只可读取指定签发者已接纳的原件。逐记录核验签发者本人、本接收站、该触发经权威链核实的唯一源站，或当前同时具有该主体及该张回执存储边界审计授权的调用方。无 scope 的零义务证明沿用前三类身份，审计方则必须具有覆盖整个 subject 的擦除审计权。仅有 search_index 等局部审计权与未知请求同返 404 not_found。清单不授予其他边界的读取权，已被取代的原件也独立鉴权。未知、隐藏与越权均返回同形 404 not_found。

**Fail-closed 校验（normative）**。接受回执前 MUST 校验闭合 schema、原始签名和签署时授权链，逐项核对 trigger、subject、实际适用的存储边界及声明的终态。若有内联链接，还须结合可验证原件检查摘要、提交包含关系与删改授权。签发资格成立后，缺少必需证据、证明验签失败或任何链接冲突时，MUST 以 `erasure_receipt_proof_invalid` 拒绝，将擦除视为未完成，不得据此标记已擦除、释放 legal hold 或停止重试。跨站传输确认仅证明接收，不能替代接收方独立签署的终态回执。

### 8.1 用户自助擦除入口（normative）

`POST /_arkret/gate/account/erasure-requests` 是唯一创建入口（`ak.gate.account.erasure_request.command.create.v1`）。调用前在会话之外安全保存账号、请求号与原持有者密钥引用。请求体仅含 `request_id`。活跃、软登出或暂停账号使用仍有效的 SessionGrant 与 DPoP，已停用或软登出账号也可使用用途允许的账号交接凭据与 DPoP。Account Authority 在自己的账本核验当前状态、持有者、用途和近期高风险认证，普通会话尚未过期不足以放行。缺证或超窗返回 `reauthentication_required`，零写入。

按账号串行处理。在具备披露资格的前提下，先以签发方、账号、请求号查原件。同持有者同规范意图恢复原申请，同号异体返回 `409 duplicate_conflict`，禁止换钥取回。异号遇到待决申请返回 `409 failed_precondition` 与原因 `erasure_request_already_pending`。已签发 `erasure_pending` 后禁止再次受理。首次受理原子冻结原持有者公钥指纹、申请、撤回窗和保留终点，返回 `202` 与 `application`、`read_grant`。申请只证明受理。每张票只用于原申请，绑定原持有者和本服务，过期时间不得晚于保留终点。无撤回窗时受理与签发在同一事务完成。

`POST /_arkret/gate/account/erasure-requests/recover`（`ak.gate.account.erasure_request.command.recover.v1`）不需要旧会话。按以下顺序执行，前四步失败均返回 `401 unauthenticated` 且不查询申请。

1. 闭合解析 `account_erasure_recover_request_body` 并核对 `purpose = erasure_request_recover`。
2. 比对本地配置的 `target_service_id`。
3. 取随附的规范无填充 Base64URL Ed25519 公钥，验签 `UTF8("ak.account_erasure_recover_proof.v1" + LF) || JCS({purpose, target_service_id, account_id, request_id, issued_at})`。签名为无填充 Base64URL 裸 64 字节。不得以读票或 DPoP 替代。
4. 要求 `issued_at - 30000ms <= now < issued_at + 60000ms`。
5. 按 RFC 7638 从该公钥的 OKP JWK 计算 `cnf_jkt`，按本签发方、已验账号、该指纹和已验请求号查找。未命中或 `now >= retention_expires_at` 一律 `404 not_found`。成功返回 `200`、原申请和新只读票，禁止重建申请或延长任何窗口。客户端遇未命中停止自动轮询，保留原请求号并标为结果未确认。

`GET /_arkret/gate/account/erasure-requests/{request_id}`（`ak.gate.account.erasure_request.resource.get.v1`）接受可选查询参数 `cursor`（首页省略，续页传入上一页 `next_cursor`），使用 `Authorization: DPoP <erasure_status_token>` 与同钥 DPoP。先核票绑定与请求证明，未命中或 `now >= retention_expires_at` 一律返回 `404 not_found`（含携带游标的续读，保留期届满不再披露）。仅票过期时返回 `401 auth_expired` 和 `erasure_status_token_expired`，每次查询最多自动找回一次。在认证与保留期门禁通过后，若提供了 `cursor`，按[游标校验流程](../sync/client-sync.md)依次校验词法／结构（`400 invalid_request + cursor_invalid`）、逻辑到期或旧切面已回收（`409 stream_resync_required + cursor_expired`）以及 `(服务身份, operation, request_id, account_id, 持有人公钥指纹 cnf_jkt, 冻结切面摘要)` 绑定（`400 stream_resync_required + cursor_integrity_invalid`）。游标绑定原持有人 `cnf_jkt` 而非短命读票实例，读票中途过期并经 `recover` 换发新票后可继续使用原游标续读同一未过期切面；收到 `409 cursor_expired` 或 `400 cursor_integrity_invalid` 时客户端必须丢弃已缓存局部页，不带 `cursor` 从首页重取新切面。

**冻结读取切面与二维预算分页。** 初读（无 `cursor`）原子采样当前一致性切面，锁定 `application`、`erasure_state`、封口后的 `affected_peer_manifest`（`accepted`、`withdrawn` 或封口前必须省略，封口后及 `completed` 必填）、该切面全部当前胜出回执总数 `total_receipt_count` 与全量规范摘要 `receipts_digest = "sha256:" + lower_hex(SHA256(RFC8785_JCS(full_receipts)))`（无回执时对 `[]` 求摘要）。同一游标链的每一页均原样携带上述完全相同的切面头，并按“先排 `peers[0..total_peer_count-1]`（按 `service_id` UTF-8 升序；未带 `affected_peer_manifest` 时固定为 `[]`），排完后再排 `receipts[0..total_receipt_count-1]`（已响应边界各自的胜出原签回执及每个零义务站唯一的 `no_applicable_boundaries` 原签证明，按 `(issuer_id, scope.storage_boundary ?? "")` UTF-8 升序；保留解除后的后继即使先到或同毫秒也取代阻断原件）”的唯一顺序切片。每页受条目数与[通用大小边界](../conformance/scalability-constraints.md) `<= 8,388,608` 规范 JCS 字节二维预算双重约束：加入下一条 `peer` 或 `receipt` 会超出 `8,388,608` 字节或单页上限时立即封页置 `has_more = true` 并签发 `next_cursor`（置于 `has_more` 之前，`has_more = false` 时禁止携带），严禁截断单条记录或产出空续页（`has_more = true` 的页及任何续页必须至少包含一条 `peer` 或 `receipt`）。整体在预算内的申请首页即返回完整 `peers` 与 `receipts` 且 `has_more = false`。续读期间新回执到达、保留解除后继替换或 `erasure_state` 推进不得混入旧游标切面（服务要么继续按原冻结切面返回剩余切片，要么使旧切面失效返回 `409 cursor_expired`）。进入 `erasure_pending` 后，只有本站适用账本与存储边界（`{O, H}`）、及 `peers` 中所有外部受影响站均已确认清单、`{O, H}` 清单非空、所有实际应收边界反馈收齐为 `converged` 且胜出结果均为 `completed`，才能在切面中将 `erasure_state` 置为 `completed`（此时必带 `affected_peer_manifest` 且 `total_receipt_count >= 1`）。等待、超时、部分完成及保留阻断均维持 `erasure_pending`。

**持有人跨页拼装与离线核验。** 持有人严禁将 `has_more = true` 的中间页当作完成证明，亦严禁拼接不同切面的分页。必须从无 `cursor` 首页连续拉取至 `has_more = false`，逐页核对 `application`、`erasure_state`、`affected_peer_manifest`、`total_receipt_count` 与 `receipts_digest` 规范字节完全相等，按页序拼接 `all_peers` 与 `all_receipts` 后，凭已验证的服务身份与历史验签材料离线判定覆盖范围，不回查服务：

1. 核对 `erasure_state == "completed"` 且存在 `affected_peer_manifest`（记为 `manifest`）；将 `manifest.account_id` 与 `application.account_id`、`manifest.account_authority_id` 与 O 逐字核对，以原归属站 `H = application.account_id.station_id` 在 `manifest.issued_at` 的有效 `assertionMethod` 核对 §3.1 原签和 `proof` 摘要。
2. 核对 `len(all_peers) == manifest.total_peer_count`、`all_peers` 按 `service_id` 严格升序无重复且不含 `{O, H}`，重算 `SHA256(RFC8785_JCS(all_peers))` 精确等于 `manifest.peers_digest`；同时核对 `len(all_receipts) == total_receipt_count` 且 `SHA256(RFC8785_JCS(all_receipts))` 精确等于 `receipts_digest`，拒绝缺页、重页、乱序、删项或替换。
3. 预期签发者为 `{O, H}` 与 `all_peers` 中全部服务的并集。逐张验 `ak.erasure_receipt.payload.v1` 原签，核验唯一记录触发 `account_status_record_id = manifest.account_status_record_id` 和 `subject = {kind: "principal", subject_ref: application.account_id.principal_id}`，核验 `(issuer_id, scope.storage_boundary ?? "")` 严格升序无重复，拒绝无关签发者、异文清单及非胜出项。
4. `{O, H}` 中每个签发者均须有非空清单且其每个声明边界均有唯一胜出原件。
5. `all_peers` 中每站均须反馈并覆盖其 `mandatory_storage_boundaries` 下界。仅空下界允许唯一零义务证明，否则须逐边界收齐。五步全通且全部实际边界胜出结果均为 `completed` 才能认定物理完成。

原归属站 TCB 对签发触发、本地执行及封口时的外部历史站全集与必留下界作密码学签名背书，各外部站点独立证明自己的处置。任何一方不能伪造他方回执，服务也不能在分页中单方删换已签认的 `manifest.peers_digest` 站点。验证依赖原归属站签署前如实登记，外站原签或历史提交证据可揭示漏记。签名不能证明失陷站诚实或远端字节确已销毁，见[安全保证](../security/guarantees.md)。

- **撤回窗口（normative）**：不可逆点是 Account Authority 签发 `erasure_pending`
  AccountStatusRecord，而不是本操作的受理。Account Authority MAY 在受理与签发之间设置撤回
  窗口；窗口时长与是否存在属部署治理，可以是零。配置窗口时受理 outcome MUST 携带
  `withdrawal_window_ends_at`，且 Account Authority MUST NOT 在该时刻之前签发 record；未配置
  时该字段 MUST 省略。撤回只对 record 尚未签发的 live 意图有意义；record 一经签发，§3
  规则 3 的 terminal 语义生效，任何撤回 MUST fail closed。v1 不为撤回定义独立的 wire
  operation；部署如提供撤回窗口，其撤回面（部署治理）的效力 MUST 终结于 record 签发，
  MUST NOT 以任何形式复活已签发的 record。
- 受理后 Account Authority 签发的 record、
  传播、异步执行与回执完全复用 §8 既有流程；record 的 `reason_code` SHOULD 表达触发来源
  （如 `gdpr_request`）。

## 9. Session Revocation

刷新证明绑定失配不得撤链。仅在通过当前授权与原签重验后，已替代前驱上不同的已签正文摘要才触发 §4.1 的重复消费撤链。

用户或服务可撤销：

- 单个 session grant
- 单个 grant-binding session chain
- 单个 device
- 全部 session

撤销 device MUST 产生 device list update。E2EE 客户端 MUST 停止向 revoked device 分享新密钥。

## 9.1 Agent principal lifecycle

由 Agent provisioning 与 accountability grant 证明、且 Actor Profile 分类为 `actor_kind="agent"` 的 Agent，其 lifecycle 是 controller 账户 lifecycle 的从属体；Profile 分类本身不建立该关系：

- **Provisioning** 由主人设备通过 `ak.self.agent.command.provision.v1` 发起。按 [`agent-key-lifecycle.md` §1.3](./agent-key-lifecycle.md#13-agent-pcr-genesis-的构造顺序normative) 构造 did:key 出生锚、一并提交主人 PCR 的 `ak.agent.provision`，以及声明的 Agent PCR genesis。原账号站私下验证并保管出生 scope。
  必填 requested_scope 的摘要与创世四元组作为 immutable 出生身份承诺保留，不物化 Realm grant，也不构成终身授权上界。主人可在同一 Agent DID／PCR 原签新的 key authorization 明示新增范围。旧 key 与旧 session 的签署上界保持原值；新 scope 走 fresh issue，refresh 只继承或收窄。当前主人权限、Realm policy、participation 与动作门继续独立执行。
  两条流必须同站原子提交。失败不留下声明或 Agent，提交前列表、读取、key 授权和会话签发均不可用。
  原子提交后通用视图分离 lifecycle、readiness、presence。readiness 仅以 `runtime_key_missing` 表示缺少有效 runtime key。
- 三种生命周期 Event 由签名 kind 唯一确定意图，各自具名闭合载荷。暂停与恢复载荷闭合为 `{expected_commit_id, status_changed_at, reason?}`，前态分别固定 `active`、`paused`；停用载荷闭合为 `{expected_commit_id, expected_status, status_changed_at, reason?}`，其中 `expected_status` 取 `active` 或 `paused` 并精确匹配当前状态。三者的 `expected_commit_id` 均必填且非空，精确匹配该 Agent PCR 内当前 `agent_status` 行的 `revision.commit_id`（失配返回 `failed_precondition` 并零写入）。以完整签名 Event 和命中策略所需批准验权、去重，禁止按裸载荷摘要重放或跨 kind 复用签名、批准。
- **Pause**(`ak.agent.pause`，经原账号站 `ak.self.events.command.submit.v1` 单 Event 分支提交):保留 agent identity、`accountability_grant`、`agent_key_authorize`、capability grants 的 durable state。Pause Event 是写入 Agent PCR `agent_status` 的 controller-only state-changing Event，接纳事务 MUST 核验目标流为该 Agent PCR、已验证 current controller delegation 写权限及登记的 `agent_status` current 合同（仅允许 `active -> paused`，仅凭通用 submit 调用资格不得放行）；该 lifecycle payload 必带非空 `expected_commit_id` 绑定当前 `agent_status` 行修订，不得在 Event 顶层增加 checkpoint。Auth Server MUST 拒绝新 agent session grant；已签发 session token MUST 在独立于 session TTL、且 MUST ≤ 60 秒的 pause revocation freshness window（见 [`agent-key-lifecycle.md` §1.1](./agent-key-lifecycle.md#11-agent-runtime-授权与-sessionnormative)）内通过 introspection、status check、revocation list 或等价机制 fail closed。实现 MAY 选择同步 revocation 或每次资源访问强制 status 重查，但 MUST NOT 把该窗口放宽到 session 最大 TTL，也 MUST NOT 仅依赖自然过期继续接受 paused agent token。Pending action requests SHOULD 标 `awaiting_resume`。
- **Resume**(`ak.agent.resume`，经原账号站 `ak.self.events.command.submit.v1` 单 Event 分支提交):只检查目标流为该 Agent PCR、current controller 写权限、Agent 非 terminal、controller/accountability parent gate 以及该 lifecycle Event 登记的 `agent_status` current 接纳合同及当前 paused 前置；通过即可 `paused -> active`。key、session、capability、target Realm policy/membership、KeyPackage 和 MLS 就绪是实际动作时独立 AND gate，不得因缺少 child authority 拒绝 resume。恢复不重发 grant、不复活 revoked key、leave membership 或旧 session；Sidecar desired/effective 状态从 current facts 重算。
- **Deactivate**(`ak.agent.deactivate`，经原账号站 `ak.self.events.command.submit.v1` 单 Event 分支提交):terminal state。controller 在单 Event 分支只提交恰好一个 `ak.agent.deactivate` lifecycle Event（仅允许 `active | paused -> deactivated`，controller-only）；其 accepted StreamCommit 形成 parent lifecycle write barrier，并机械使全部 child runtime key、session、capability grant、KeyPackage、presence 与未来 submission ineffective。客户端不得提交逐 key/grant revocation bundle，服务端也不得把 cleanup 成功当作接受 lifecycle Event 的前置。runtime endpoint、pending action、Sidecar desired access、membership/MLS removal 与 recovery-backup pruning MAY 异步幂等清理，但 terminal authority 不可因此恢复；远端、introspection 与 cache MUST 在 ≤60 秒 freshness 上界内 fail closed。历史 child Event 保留审计，显式 revoke 只用于 parent 非 terminal 时的定点撤销。
- **Controller lifecycle 传播**:Controller 进入 `deactivated` / `suspended` 时，其 accountable Agents 的 active sessions MUST 通过本节 revocation 链失效，后续 agent session grant MUST fail closed。Accountability grant 失效同样使 agent 进入 ineligible 状态。
- **Controller Realm membership 传播**：Agent 不能作为无主 effective member 留在 Collaboration Realm。controller 不再处于 Agent binding 所钉定的 exact join Event generation 时，所有对应 Agent 的 Event authoring、capability、delivery、KeyPackage 与 MLS active membership立即 fail closed；不等待 cleanup。canonical Agent member current state 只由实际 initiator签名的 Event 改写；服务端不得合成 Agent leave，controller 重新加入也不自动恢复旧 Agent binding。`agent_membership_cascade` 的 typed exact-set 模型目前没有正式 self-submit closed-union 入口，v1 不能承诺 self leave 原子 batch、第三方 durable cleanup intent 或其 outcome；任何这样的未登记提交都 MUST fail closed，直到正式协议另行裁决。

- **Controller 当前权限与管理限制**：即使 exact join 仍有效，普通协作 Realm 内自有 Agent 的能力、读取、delivery 与未来访问材料仍按 [owned-agent-authority.md](../authz/owned-agent-authority.md) 求交主人当前权限及有效 Agent policy；独立 Agent grant 不豁免。只失去局部行动权只关闭对应 gate，不伪造 revoke/leave 或追溯改写历史。主人可直接撤回自己签出的受限授权，明确撤回的旧 GrantId 终态不复活，重新授权须新确认。
- **Runtime attach/replace**：active 或 paused Agent 都由主人直签授权 Event。Station 接纳原签控制前态和精确 supersedes 后，在同一事务作废旧授权。paused 保持暂停，显式 resume 后才允许签发。旧端无需在线。MLS 旧叶排除与新叶进入继续按原 scope 的密码学合同完成。

**合法迁移表（normative）**：lifecycle 意图闭合枚举的合法 (from → to) 转换如下；表中未列出的转换 MUST 拒绝（`failed_precondition`，非法 Agent lifecycle 转换）。`deactivated` 是 terminal 状态（无出边）。安装或替换 runtime key 改变授权状态与派生 readiness，保留原生命周期。

| from \ to | `active` | `paused` | `deactivated` |
| --- | --- | --- | --- |
| `active` | — | ✓（pause） | ✓（deactivate） |
| `paused` | ✓（resume，须重校验，见上） | — | ✓（deactivate） |
| `deactivated` | ✗ | ✗ | —（terminal） |

具体 wire 与 conformance 规则见 [`agent-key-lifecycle.md` §1.1](./agent-key-lifecycle.md#11-agent-runtime-授权与-sessionnormative)、[`../sync/service-http-binding.md` §2.4](../sync/service-http-binding.md) 与 [`../conformance/conformance-profiles.md` §18.1](../conformance/conformance-profiles.md)。

## 10. Admin and Support APIs

实现 SHOULD 提供：

- 查询当前账户状态。
- 列出设备和 session。
- 撤销 session。
- 发起 deactivation。
- 发起 export。
- 查询 support contact。
- 提交 appeal。

这些 API 必须使用高风险动作认证，例如 recent login、WebAuthn、recovery key 或管理员多方审批。

**认证新鲜度的归属（normative）**：与 §8.1 同一原则——需要 fresh 高风险动作认证的操作
MUST 由 Account Authority 直接受理，认证新鲜度由 Account Authority 本地判定。Station MUST NOT
依据 session grant introspection 或本地会话状态自行判定或近似认证新鲜度；
introspection 响应不投影 `auth_time` 或认证 proof kind 是有意的闭合设计，不得为绕过该闭合
而在 Station 侧重建新鲜度判定。

恢复策略发布的高风险认证由 Account Authority 的一次性批准签发操作直接受理。
Station 只验签、核对批准与原签 Event 的绑定，并在 PCR 接纳事务消费批准。
见 [恢复策略发布](./recovery-policy.md#11-policy-生命周期)。

**跨时钟判定（normative）** 依[时钟注册表](../../artifacts/registry/contract-registry.json)按场景执行。寿命、重放缓存、传播期限和实际生效窗口独立，偏差不得延长有效期。

- `issued_at`（erasure_recover）使用 `ak.time_tolerance.erasure_recover.v1`。
