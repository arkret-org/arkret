---
title: Agent Key Lifecycle & Runtime Session Control
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. Agent Key

agent key 用于 AI agent、bot、CI 或 automation。

要求：

- MUST 有明确 agent_key_scope
- MUST 有 `expires_at` 或 revocation check
- MUST 绑定 accountable actor
- SHOULD 使用 proposal / approval 约束执行高风险动作

`key_id` 是精确 Agent 账号内的本地签名钥片段。授权、撤销、当前状态及证据共用 `event-payload.schema.json#/$defs/agent_key_id`，原样保留 1 至 128 个 ASCII 字母、数字或 `._:-`，禁止 `ak:` 与 `did:` 前缀。建议生成 `runtime-<uuidv7>`。与 Ed25519 Agent DID 和单个 # 拼接后最多 185 字节。片段不能证明身份或替代已接纳的授权事件。

agent key 的授权、轮换和撤销 MUST 进入可审计状态，而不能只存在于服务端配置。标准事件为：

| 事件 | 用途 | 必要授权 |
| --- | --- | --- |
| `ak.agent.key.authorize` | Payload MUST validate as `event-payload.schema.json#/$defs/agent_key_authorize_payload`，绑定 `agent_id` / `key_id` / `verification_method` / `accountable_principal_id` / `agent_key_scope` / `audience` / `issued_at` / `expected_control_commit_id`，以及可选 `expires_at`（省略时仍受端点能力证书及控制者上限约束）。 | `ak.agent.key.authorize` |
| `ak.agent.key.revoke` | Payload MUST validate as `agent_key_revoke_payload`，绑定 `agent_id` / `key_id` / `revoked_at` / `revoked_by`；撤销的控制面基准取当前已接受的 authority-committed state，payload 不携带 checkpoint；自被 accepted StreamCommit 覆盖起使后续 session / protocol action proof fail closed。 | `ak.agent.key.revoke` |

主人设备通过 Agent GET 读取同一已接纳截点的 `control_commit_id` 与全部 active authorize dots。该修订初值为 Agent PCR genesis 的 covering StreamCommit，此后取最新的 accepted key authorize、revoke 或 lifecycle transition 的 covering Commit。Profile、业务与其他 Realm 写入不推进该修订。每个 authorize payload MUST 签入非空 `expected_control_commit_id`。PCR 在同一锁内核验该控制修订，按 key_id 与 authorized_event_id 字节序枚举冻结的全部活跃授权，移除后原子添加新授权并推进控制修订。控制修订失配返回 `409 failed_precondition` 与 `commit_revision_mismatch`，零写入，禁止按客户端提供的集合删除。

作为 [EndpointId](../models/common-fields.md) 的 Agent 运行端必须使用本地 key_id 片段，verification_method 逐字等于已验证的 Agent DID、一个 # 和该片段。H 在同一授权事务按完整 Agent 核历史首次绑定，已撤销的 key_id 不能重新指向不同原始公钥。历史绑定与当前实例分开保存，不能以当前集合为空证明从未使用。自有 Agent 的方法基址是经出生绑定核准的 did:key。运行端片段只选择该 Agent PCR 的授权密钥，禁止使用重复出生 multibase 的默认自证片段。运行端 Ed25519 公钥只取确切已接纳授权的 payload.public_key，verification_method 与方法逐字相等，不能从出生锚解出或用其公钥替换。历史用途固定当时原件，当前用途另验有效授权。

未撤销的同一运行钥（含授权到期后）的续权沿用其 `key_id`、method 和 raw key，仍由主人设备签署并替换完整 active 集合。已有 key 的 Signal durable 序号状态丢失时必须换新 raw key。历史 raw key 即使已经撤销也不得作为新 key 重用。显式撤销永久封存该 key_id 与原始公钥，必须以新 key_id 和新公钥按 §1.2 重新绑定。首次绑定和换钥也按 §1.2 处理。旧运行端不需要在线。

agent key 行使的 capability grant 无论 action 风险级别都与其它主体适用同一套规则（[`../authz/capabilities.md` §8](../authz/capabilities.md)），不附加 Agent 专属的审批、期限、resource selector 或证据约束，行使时按 revocation freshness 重验。`expires_at` 仅在 action registry `required_constraints` 列出时必需，其余情况下是可选的附加约束，授权失效控制以撤销链与 lifecycle 级联为权威。只声明 API token 或本地环境变量而没有上述事件链的 agent key 不得用于 v1 standard operation。

### 1.1 Agent runtime 授权与 session（normative）

`ak.profile.agent_provisioning.v1` 的 provision 以主人设备生成的 `did:key` 为自证出生锚。完成以两次独立接受为准，先接纳主人 PCR 的 `ak.agent.provision`，再接纳声明的 Agent PCR genesis。主人提供的 canonical `requested_scope` 由原账号站在 provision 验证 floor 和承诺，保存私有原文与已接纳来源；genesis 必须验证同一摘要及完整 Agent Account、主人 Account 和 PCR。该出生承诺不提供业务权限。后续主人可在同一 Agent 上通过新原签 `agent_key_scope` 明示扩大权限；旧授权或旧会话不会自动扩大。

所有 runtime key 授权都由主人受控设备为该 Agent PCR 原签并直交 `ak.self.events.command.submit.v1`。Station MUST 在一次接受中校验主人当前权限、执行委派、完整出生绑定、前态、lifecycle、scope、历史 raw-key 指纹及适用 PoP，并接受控制 Event 和 covering StreamCommit。只有已接受的 Commit 和可构造的 signer evidence 才构成启动结果。Agent paused 时允许安装新 key 并保持 paused，resume 之前禁止签发；terminal 不接受新授权。

Agent runtime 使用 `ak.gate.account.session_grant.command.issue.v1` 的 `agent_key_proof` 分支。请求必须提供完整 `agent_account_id`，核实 station_id 与原账号站及受众的关系，方法 bare DID 投影必须等于 agent_account_id.principal_id。还必须提供精确 `agent_key_authorization_event_id` 和 DPoP holder proof。签发与刷新由 owning Account Authority（AA）按[服务绑定 §1](../sync/service-http-binding.md)独立签名，请求原账号站 H 的 `ak.self.agent.resource.get.v1`，指定本次证明绑定的 `authorization_event_id`。每次准入和精确重放均重新取证。禁止借用用户会话、共享私有凭据或跨库读取。

**发行方与读取切面。** 路径 agent_id 与 H 的服务 ID 组成完整 Agent Account。H 在同一耐久切面核主人 PCR 的 provision 与同站 Agent PCR 的 agent_control 创世均已接纳、任期为零、主人账号归属 H，且来源已登记为 AA，逐字匹配两个账号绑定的唯一 `account_authority_id`。身份绑定与 AccountStatusRecord 一致，允许 AA 独立部署。验签后来源未登记、归属不符、目标不存在或出生未完整物化，同形返回 404 not_found。权威暂不可读返回 503 temporarily_unavailable 与 revision_unavailable。不得用空授权代替。

**最小发行方证据。** 授权读取者总能取得同一控制提交、控制人当前设备世代与读取时刻的 `issuer` 视图，包括两个完整账号、PCR、控制提交、lifecycle 和含 accepted provision、genesis 引用及出生承诺摘要的 `verified_birth`。暂停、停用或无有效钥也返回 200。不交付出生 requested_scope 明文、配对证明或主人私有材料。

- 仅在存在未撤销、未围栏、未替换且 `accepted_at <= cut_now < current_effective_expires_at` 的授权时，同时返回 Full 原件及其提交 `current_key_authorization`、`current_signer_evidence` 和 `current_effective_expires_at`。截止取授权可选期限、端点证书期限和控制者签发上限的最早值。其余情况三项全部省略，不填 null 或旧原件。
- 当且仅当指定事件时附 `evaluated_authorization`。未在本 Agent PCR 接纳的授权只返回查询 ID 与 unknown。已接纳则返回同一 ID、状态、原签 verification_method 与 public_key、覆盖提交时刻 accepted_at 及该实例的 effective_expires_at。方法须与公钥内方法一致，历史钥只供验持钥证明。按以下顺序取首个命中状态。
  1. key_id 已显式撤销为 revoked。
  2. 签发设备世代落后或委托父链已撤权为 generation_fenced。
  3. 后继授权已经替换该实例为 superseded，含同钥续权。顶层三项仍按当前实例求值。
  4. 最新实例已达有效截止为 expired，省略顶层三项。
  5. 有效实例为 current，顶层三项齐全，事件、方法、公钥和截止逐项一致。

**AA 对外分派。** 先核传输和前驱绑定。H 不可达、超时、权威暂不可读或证据不完整，返回 503 temporarily_unavailable 与 retry_exact_backoff，零签发、零 challenge 核销且不破坏轮换链。限流沿用 429 rate_limited。H 返回 404 或查询为 unknown 时，签发返回 401 signature_invalid 与 proof_invalid；仅当前驱已有绑定公钥且刷新原签验通时，刷新返回 403 endpoint_revoked_or_fenced 与 device_unauthorized。方法或持钥证明不符一律先返 401 signature_invalid 与 proof_invalid，禁止泄漏生命周期。

通过持钥与控制人账号门后先判暂停、停用，再按下文运行钥实例规则判撤销、围栏、替换及到期，均先于重放槽和前驱到期。AA 仅在 current 且 `accepted_at <= aa_now < effective_expires_at` 时放行。AA 当地已达截止即按授权到期。独立验证出生、当前原签与覆盖提交、签署证据摘要、方法、公钥、账号状态、受众及授权范围。签发及轮换的 `expires_at` 不得晚于有效截止。会话范围取本次请求、当前原签 key scope、已登记的实际资源授权路径和各独立当前门的交集。资源每次使用重验精确授权，禁止因签发与撤销交错而放行。

`ak.self.agent.resource.get.v1` 根据认证角色返回必填 `projection_kind` 的三个封闭响应。主人 `controller` 取得管理视图与同截点控制前态；已登记发行方取得 `issuer` 视图；有效的 holder-bound Agent 会话取得 `runtime_self` 的最小证据视图。三个视图（`key_state`、`agent_issuer_view`、`agent_runtime_self_view`）在交付 `current_signer_evidence` 时只携带六成员 authenticated_signer_evidence，证据引用由验证方按规范摘要独立导出。该自读权绑定 session 的完整 Agent Account、原账号站、method 与 exact 当前授权 Event，属于自身 Account Station 最小自读合同，不要求 Runtime 拉取或回放便携历史闭包 `agent_authority_state_evidence`。它不依赖业务 grant、MLS 或已有 signer evidence。响应必须含 Agent Account、PCR、method、当前授权引用、`current_signer_evidence`、`current_key_authorization` 原件、`endpoint_bundle_ref` 与精确一项的 `endpoint_auth_bundles`。其他角色的私有字段不得混入。错误主体按不可枚举边界拒绝；旧凭据不得取得新授权证据。Runtime MUST 校验 `agent_account_id`（含原账号站）、`principal_control_realm_id`、`verification_method`、`authorized_event_id`，以及 `current_signer_evidence.authenticated_signer_evidence` 的 `signer_kind`、`subject_id`、`verification_method`、解码后的 32 字节本地 raw key 与 `authority_commit_id`（即 `ak.agent.key.authorize` 的 covering StreamCommit，而非后续 `control_commit_id`），并重算 `signer_resolution_evidence_ref`，有独立固定引用时逐字比对，然后原子持久化再签普通 Event 或发布 MLS KeyPackage。通用 Agent 视图分离 lifecycle、readiness 与 presence。主体级 readiness 仅使用 `runtime_key_missing` 表达缺少有效 key。

**Runtime 自检与换代（normative）。** 启动、续权、换代及受限操作前以本次 holder-bound 会话取得的 `runtime_self` 自检。禁止用自身 PCR 上的 `current_agent` 查询代替，后者仅供普通协作 Realm 内验证方。八项连接配置仅是初次接入坐标，不是授权来源。验证失败不得发言、发布 KeyPackage、读取受限资源或更新本地授权。

- 从独立冻结的完整控制者 Account 出发，按 [`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative) 重算唯一证明包摘要并核对 ID，验证 SCID、控制历史、连续世代及策略、签发链、候选和签发者双签、当下有效窗口与本地按完整控制者 Account 持久化的高水位。不得接受旧代或同版本异文。
- `current_key_authorization` 必须为 Full，原件必须是同一 Agent PCR 的 `ak.agent.key.authorize` 及覆盖它的 StreamCommit。以已验证链中签发人类设备的签名钥独立验证控制者原签，以已认证的 Station 服务钥验证 Commit。Event ID 与视图、会话授权引用一致，Commit ID 与 signer evidence 的 authority_commit_id 一致，初次还必须与连接配置两项引用一致。
- 逐项核对控制者 principal、Agent 主体、key_id、方法、解码后本地 32 字节运行公钥与授权原件、证书及签名证据的对应值。授权中的 endpoint_capability_certificate 必须与末张 owned_agent_runtime 证书规范字节一致。以原签 agent_key_scope 的 JCS SHA-256 核对证书摘要，不得用会话或出生范围代替。授权必须尚未到期并覆盖目标站受众。会话可比密钥范围窄，所有动作必须在两者交集内，同时检查资源与约束。
- 主人换代即围栏旧授权。幸存 Agent 与合格人类设备完成新代双签，由主人提交替代原授权的新授权。以新的授权 Event ID 换取新会话并重新自读，完整验签且世代严格前进后原子切换高水位和活动授权，不要求重新扫码或导入连接配置。旧证书或旧会话不得再次生效。


- **Agent runtime capability 选择与最小服务面（normative）**：唯一机读规则见 `../../artifacts/registry/agent-runtime-scope-registry.json`。初始 provision 按自身 intent 校验完整 floor；新 key authorization 按该次主人原签 `agent_key_scope.actions[]` 的 exact activation_operations 选择 capability，session 继承该 exact accepted key 的选择集。interactive_chat 的 submit、scan、subscribe 任一出现均须完整覆盖该组 mandatory_operations；e2ee 按 registry 要求 KeyPackage upload、revoke、read.claim、consume 与 read.disposal，查销钥不得阻塞正常交付。realtime_call 仅由 ICE 配置、定向邀请或媒体令牌兑换激活。激活后，授权和会话必须完整覆盖 ICE 配置、定向邀请、信令发送与订阅。只用通用信令的在线状态、打字提示或流式文本不激活通话能力。使用 SFU 还必须显式具有令牌兑换操作。参与通话必须在当前密钥及会话均具有 `ak.call.join`、`ak.call.signal.send`。发布屏幕共享、端侧录制和端侧转写分别另核 `ak.call.screen_share`、`ak.call.record` 和 `ak.call.transcribe`。不能由少报 session scope、内容 action、runtime attestation、Realm grant 或 participation 取消已选 floor。Agent 以当前运行端点及已接纳授权定点撤销单包、批次或兜底包。可选 read_cursor_sync 预设显式加入 `ak.self.actor_private_events.command.submit.v1` 和 `ak.self.read_cursor.read.list.v1`，两者不改变 interactive_chat 的最低要求。内容读写还必须满足资源的独立合法来源与当前 gate。
初始 provision 的不完整范围必须在预留／提交前拒绝；key 缺项返回 `failed_precondition` / `agent_key_scope_reauthorization_required`，session 缺项返回 `failed_precondition` / `agent_session_scope_refresh_required`。同一 Agent 的新增范围由主人签新 key authorization 明示，不以出生范围否决。fresh issue 可在该 accepted key 上界内请求新增会话范围；refresh 只继承或收窄 predecessor 的既有范围，不接收新 scope intent。重试返回原结果，不静默扩大旧 key／session。
- **Agent MLS runtime endpoint 与持久化**：新授权接纳后，runtime MUST 以 `(agent_account_id, exact endpoint.verification_method, current agent_key_authorize_event_id)` 创建或恢复 Agent MLS endpoint，并在发布任何 KeyPackage 前持久化 identity/private KeyPackage state。Agent branch 不创建、不携带也不从 session/token 派生 synthetic `device_id`；它与 human-device branch 在 KeyPackage、claim、Welcome、durable receipt 与 consume 中严格 XOR。runtime MUST 使用 current authorization 对应的同一 Ed25519 private signing capability 构造 MLS identity；该 private key MAY 位于不可导出的硬件或进程外 signer 中，协议不得要求导出 seed。MLS LeafNode signature key、[`mls-keypackage-claim.md` §1](../crypto-media/mls-keypackage-claim.md#1-mls-keypackage-claim-api) 逐包 MLS 签名与 `ak.agent.key.authorize` 的 public_key.verification_method 必须是同一 key。authorization replacement 完成时，旧 session 必须失效，旧 authorization 下 published/claimed 未消费 pool 必须立即不可领取或消费，旧 Welcome/claim 必须拒绝；pool 的物理清理可异步执行，不依赖旧运行端主动撤销；runtime 以新 verification method/key/current authorize Event 重建 identity/pool。Welcome routing与 consume只保留上述 Agent authority 三元组，不得 fallback 到 controller device、普通 device authorization 或假 Device endpoint。canonical signing bytes以 [`mls-keypackage-claim.md` §1.0](../crypto-media/mls-keypackage-claim.md#10-keypackage-写路径签名-transcriptnormative) 为唯一合同。
- **Session TTL**:Agent session grant 默认最大 TTL SHOULD 为 15 分钟；若 deployment profile 显式声明更长，不应超过 60 分钟。Controller 进入 `deactivated` / `suspended` 后，其 accountable agent 的 active sessions MUST 通过 account lifecycle / revocation 链失效。单次 `agent_key_proof` / refresh proof 的接收窗口 MUST 与已签发 session TTL 分离：proof 的 `expires_at-issued_at` MUST `<=300s`，用于限制一次性证明的重放窗口；Account Authority 不得因此把成功签发的 Agent session TTL 静默收窄到该 proof 剩余窗口。runtime SHOULD 在 grant 到期前自动轮换；正常轮换不得要求 controller 在线或人工批准。
- Agent 运行钥授权与单次会话寿命分别求值。有效截止取可选 `expires_at`、必填 `endpoint_capability_certificate.expires_at`（证书最长 90 天）及控制者签发上限中最早的时刻。每次签发、续期和使用均须检查当前授权、撤销、暂停、控制者状态及 scope 和 audience。会话实际可用期不得突破上述上限，重签不延长父授权。即使凭据自身仍在有效期内，也必须独立核对以下授权门。

**运行钥实例与拒绝顺序。** 实例唯一键是 `(agent_account_id, verification_method, authorization_event_id)`。截点以已验证的当前事实为准。先核当次传输、身份、持钥证明、控制人及 Agent 状态。暂停与停用分别为 403 account_state_blocked 与 agent_paused、agent_deactivated。按下列顺序核对运行钥。

1. 已显式撤销或世代围栏时，签发和轮换返回 409 endpoint_revoked_or_fenced，原因分别为 device_revoked 或 device_generation_fenced。受保护的标准会话操作返回 403 endpoint_revoked_or_fenced 与 device_unauthorized。已被新授权替代的实例在上述入口均返回后一结果。未知实例按上文持钥证明门区分签发和刷新，受保护的资源入口按失权拒绝。
2. 当前未撤销且未替代的实例只在 `[accepted_at, effective_expires_at)` 可用，`effective_expires_at` 取上述三项最小值。达到截止时，签发、刷新及所有标准会话 self 操作统一返回 403 endpoint_revoked_or_fenced 与 `agent_key_authorization_expired`，恢复类别为 `reauthenticate_or_recover`。不得自动重提、刷新或重签旧实例。保留本地密钥及持久 Signal 序号，等待控制人续权。所有失权均零签发、零抽取、不核销、不分发，不触发分叉撤链。
3. 刷新必须在前驱静态绑定与原签通过后、查重放槽和判定前驱到期前执行此门。仅前驱凭据到期而授权仍有效时，未提交的轮换返回裸 401 auth_expired 与 reauthenticate_or_recover，Runtime 可用原授权重新签发。普通受保护请求先核凭据自身，凭据到期为裸 401 auth_expired 与 refresh_auth_and_retry，不得首次轮换已过期前驱。首次接纳的短期证明越窗为 401 signature_invalid 与 proof_invalid，和 HTTP 签名窗口错误分开处理。
4. 同钥续权也必须换用新授权 Event 和新签会话，通过 runtime_self 后才能使用新实例。不得恢复旧会话、旧领取或旧回执。仅未丢失的同钥 Signal 序号状态可以延续。
- **High-risk approval**:Auth Server MUST NOT 给 agent runtime 展示 CAPTCHA / OTP 页面；需要人类批准时返回RFC 9457 Problem（`type=https://arkret.org/problems/claim_required`），并令顶层扩展成员严格匹配 `agent-operations.schema.json#/$defs/agent_human_approval_problem_extensions`：`reason_code=human_approval_required`、`approval_request_handle=<opaque>`。Controller 在带外 UI 完成批准，产生 capability / delegation / approval event,agent retry 时引用该 event。该分支由 `ak.vector.agent_auth.human_approval_required.v1` 固化。 本分支的可批准条件与 accepted 授权引用严格按 [owned-agent-authority §2](../authz/owned-agent-authority.md) 的内容会话带外批准合同执行；不能从 runtime 自报的 risk 标签、participation 请求或 opaque handle 推导授权。
- **E2EE access**（conformance vector `ak.vector.agent.mls_keypackage_authorization.v1`）:Agent MUST 作为独立 MLS member 参与，不得伪装成 controller 的 delegated device。Agent MLS KeyPackage MUST 由其当前 active accepted `ak.agent.key.authorize.verification_method` 对应的同一 Ed25519 key 生成 MLS LeafNode signature key并签署发布 transcript；claim / Welcome 的 claimed-endpoint trust binding MUST 使用 `agent_key_authorize_event_id` 引用该 authorize Event，并携 exact Agent method，且与普通设备使用的 `device_id + device_authorize_event_id` 精确互斥。Agent 分支禁止 `device_id`。authorize 被 revoke、supersede、过期或 key 不匹配时必须使未消费 claim fail closed，从而使 key authorization、session proof 与 MLS membership 落在同一审计链。

#### Agent 初次 session proof、holder 出示与重试（normative）

`AgentSessionGrantRequestBody.proof` 是闭合对象，字段按顺序为
`proof_kind`、`challenge`、`request_canonical_digest`、`audience_id`、`issued_at`、
`expires_at`、`verification_method`、`signature`，全部 required。`proof_kind` 固定为
`agent_key_proof`；不携额外 `nonce`。runtime 为每次新申请生成至少 128 bit 密码学随机
challenge，编码为无 padding 的 canonical Base64URL；同一申请的重传保留原值。
challenge 不是服务端预发凭证，不需要新增 challenge endpoint，与 runtime key Claim 的一次准入证明彼此独立。
`audience_id` 是已验证的目标 resource service 身份，不得由 HTTP Host 或 caller 自选 verifier 替代。

初次会话及刷新 proof 首次验证按 `ak.time_tolerance.agent_session_proof.v1` 检查 issued_at、正寿命和严格截止。
时间使用 canonical timestamp；缺失值不得补写。该时窗不改变上述独立 session TTL。

令 `R` 为完整 typed 请求 JSON：`request_canonical_digest` 固定为
`sha256:hex(SHA-256(JCS(R 删除 proof.signature 与 proof.request_canonical_digest)))`。
所有其它实际存在成员，包括完整 `agent_account_id`、`holder_jkt`、发证方、操作、方法、规范外部目标 URI、资源 `audience_id`、scope、`agent_key_authorization_event_id`、`challenge`、两个时间与全部实际可选披露成员，均进入长期 `agent_key_proof` 签名摘要；缺席 optional 不补 `null`。runtime 使用当前 accepted Agent key 对 `UTF8("ak.agent_session_grant_request_signature.v1") || 0x0A || JCS(proof 删除 signature)` 直接作 Ed25519 签名，signature 使用无 padding 的 canonical Base64URL 编码的 64-byte raw signature。proof_kind 与 request digest 都在签名内；不得套用 Event 签名输入 或添加私有前缀。接收方从收到的完整 typed 请求独立重算两段 bytes。

在长期 `agent_key_proof` 已完整绑定上述 `holder_jkt`、发证方、操作、方法、规范外部目标、受众、scope、授权引用与 `challenge` 的前提下，请求体不再重复携带内嵌 `dpop_binding_proof.proof_jwt`；逐次 HTTP `DPoP` header 仍 MUST 独立验证同一 `holder_jkt`、当前规范外部目标、适用 nonce、`jti` 与独立 HTTP 新鲜度窗口（**MUST NOT** 把最长 300 秒的长期 `agent_key_proof` 窗口当作 HTTP 传输新鲜度）。换用新鲜 HTTP `DPoP` header 重试时保持冻结请求体与请求身份不变；命中 [`key-management.md` §6.2](./key-management.md#62-签发与-durable-exact-replaynormative) 已完成 issuance record 后，仍须重验当前 HTTP `DPoP` header 与原 `holder_jkt`、method/target、issuer/audience、canonical request digest 及 exact intent，未决与已完成精确重取严格分开，失效不重发。

Agent 初次签发的 request identity 由完整
`(agent_account_id, agent_key_authorization_event_id, verification_method, challenge)` 确定，并由 [`key-management.md` §6.2](./key-management.md#62-签发与-durable-exact-replaynormative)
的 issuer/operation namespace 隔离。immutable intent 绑定完整冻结请求和已验证 holder JKT，
不包含可轮换的 HTTP header JWT。同 identity + 同 intent 只能恢复原结果；不同 intent 必须
`duplicate_conflict`。初次 proof 消费与 issuance 的事务/恢复必须保证失败或崩溃不会留下无法
恢复的 burnt challenge；有 pending record 但尚无已验证结果时，不得视作已完成或跳过首次验证。
已完成结果的 expired/revoked/superseded/indeterminate 处理遵循 [`key-management.md` §6.2](./key-management.md#62-签发与-durable-exact-replaynormative)，不重新签发。

#### Agent signing-key binding 与 portable signer evidence（normative）

本节 portable evidence 的消费、attestation 直接查询窗口和治理验证规则适用于 Station/peer 验证者。普通客户端使用
[server-trusted-results §5.6](../sync/server-trusted-results.md#56-按次-current-与精确历史签名公钥)
的 self key 结果，current 每次查询且不跨未来 Signal/操作复用，historical 精确绑定原 Event/receiver；
不缓存或 hydrate 本节完整 authority 闭包。controller签署完整authorize Event与客户端真实内容验签不变。

每次直签授权或 same-key re-authorization 都只用一个 controller-signed `ak.agent.key.authorize` 认证完整公开 key：payload的 `public_key` 使用唯一 closed Ed25519 PublicKey profile（`kty`、`verification_method`、`algorithm`、`key`），内层 `public_key.verification_method` MUST 等于外层 `verification_method`，method经注册DID adapter投影为 `agent_id`，raw key恰为32 bytes。Event同时认证accountable controller、scope、audience、issued_at、expiry和控制修订；不另发公开key-binding对象、第二份controller签名或binding-core摘要。portable verifier从完整accepted Event、原producer proof、producer signer evidence 与已确认 StreamCommit/state witness验证同一事实；不得改删已签Event字段再复用签名。私有出生 scope、PoP 和 session material不进入公开Event。

raw-key索引与显示只允许 SDK唯一 `agent_signing_public_key_digest` 对decoded 32-byte Ed25519 bytes计算SHA-256，不hash PublicKey DTO/JWK/multibase/hex文本。runtime claim 也使用该 raw-key helper；固定profile与完整method/kid约束在schema/admission独立校验，不保留第二套DTO digest。普通自己Station的self key结果继续遵循server-trusted-results；它们不要求客户端携完整portable evidence。

`agent_key` 是便携状态见证的唯一来源。必须以 `derive_agent_key_current_key(agent_id, key_id)` 定位。登记的 remove、add 是同一事务内有序逻辑步骤，最终每键只存单个 `{tag_id, value}`，tag_id 为新增步骤的 canonical Event dot，value 为完整授权或撤销载荷。轮换移除的其他旧键只保留 `{}` 和轮换提交修订，禁止继续使用。显式撤销为终局见证，禁止重用被撤销的 key_id。历史授权只留在提交日志。

signer-key 查询面（[`signer-key-operations.schema.json`](../../artifacts/schemas/signer-key-operations.schema.json)）
的 selector 是 structural XOR：每个 selector 只能是 `verification_mode=current_admission` 或
`verification_mode=historical_event` 两种 closed object 之一，二者字段集合不同——historical 分支额外要求
exact `event_id`——因此不能通过改 tag 或增删一个字段互换。

Agent 的 portable evidence 由两个各自独立签名的对象承载：Agent Authority 对某一条 exact confirmed StreamCommit
状态的 state evidence，以及 Account Authority 的隐私最小化 controller gate attestation。两者各自在自己登记的
domain separation 下做本地 detached signature，都不复用共享的 Event proof leaf。raw public key 不是秘密；
Agent / controller private key、MLS private state、服务本地 `account_id` 与 raw account current state
永不进入 portable evidence。

`agent_authority_state_evidence` 的机读合同是 `ak.schema.agent_authority_state_evidence.v1`（[`agent-authority-evidence.schema.json`](../../artifacts/schemas/agent-authority-evidence.schema.json) 的 `agent_authority_state_evidence`）。它的 `state` 在 Agent Principal Control Realm 的一个 exact confirmed StreamCommit state 中同时承载完整
pcr_genesis_event、key_authorization_event、key authorization、key state witness 和 Agent lifecycle witness。`state_digest` 只对 state
做 RFC 8785/JCS SHA-256；`attestation` 由该 PCR 的权威 service DID 在独立 domain
`ak.agent_authority_state_evidence.v1` 下签名并逐字绑定 authority、verification method、state digest 与时窗。
该证明与下文 `ak.controller_account_gate.v1` 均用 `proof.signature` 承载 Ed25519 裸签名，输入为 UTF8(各自域 + LF) 后接删除整个 proof 的原对象 JCS 字节。不得留下空 proof 或添加 JOSE 头。
从 state 唯一的 `commits` 按位置导出从 key/status witness StreamCommit 至 `source_commit_id` 的完整、无重复 predecessor closure；unknown、fork、跨 Realm、缺 predecessor 或签名无效均拒绝。

authorization.accepted_at 是 key authorization 经 accepted_commit_id 生效的时点，MUST 等于 key_state_witness.authority commit.committed_at；accepted_commit_id、key_state_witness.commit_id 与 StreamCommit.id 必须相等。原 Event 的 producer proof 独立验证其 signer evidence；接收服务的存储时间不创造 runtime key 权限，covering StreamCommit 前不得把 key 当作已生效。

key `state_selector` MUST 精确等于 family-specific typed API
`derive_agent_key_current_key(agent_id, agent_key_id)` 派生的 `agent_key` current-row locator（registry 族
`agent_key`，见 [current-state.md §2](../sync/current-state.md)）；该 locator 只定位 row，不承载 authority。
`result_value` 是 closed、canonical sorted active tagged-set entry array，每项 tag 必须解析为 accepted Event 的 canonical
`<event_id>:<write_index>` dot，value 必须是 schema-valid authorize/revoke payload。Agent lifecycle `state_selector` MUST
由 `agent_id` 派生，`result_value` 是 closed lifecycle 值；`accepted_status_event`、provenance、registered reducer write、
StreamCommit delta/lineage 和 state leaf 必须互相重算一致。首次 active 的唯一 provenance 是 Agent delegated PCR
genesis `ak.realm.create` 在 `payload.object.purpose == "agent_control"` 上的条件写（subject 取
`envelope.actor_id`，`uninitialized -> active`，见 §1.3）；服务私有 row、FSM 默认值或
organization-governed PCR 都不能合成首次 active witness。

Portable lifecycle provenance 的每个 closed 分支只携对应的 accepted 状态 Event ID：genesis 的
`realm_create_event_id`、pause 的 `pause_event_id`、resume 的 `resume_event_id`、deactivate 的
`deactivate_event_id`。不得携 `agent_provision_event_id` 或 `predecessor_*_event_id` 等无独立证明载体的
历史引用；Event 也不携带任何指向上一条 lifecycle Event 的信封字段，lifecycle 次序由该 PCR stream 的 `StreamCommit.stream_position` 唯一给出。§1.3 的唯一 accepted
provision 反查仍是 genesis admission 的强制条件。Receiver MUST 验证状态 Event 的 原始 producer proof 与可携带授权
绑定与签名，并使用其中冻结的 `producer_signing_key_did` 验 controller producer proof；不得重新用当前
controller device 状态解析历史签名。随后 MUST 按 registry 从签名 Event 重算 lifecycle current state 与 transition，
绑定完整 ActorId、current state head/value，以及包含该 Event 的 signed StreamCommit 到目标 checkpoint 的 ancestry。


每个 state witness 都必须携带完整 signed StreamCommit 与 closed `result_value`。receiver 验证 StreamCommit id、
governance-Station signature、Realm 与 lineage，并把 `result_value` 与该 Commit 覆盖的 current state 逐字比较。
signed StreamCommit 绑定 accepted Event 与 stream 坐标，并不直接携带或承诺 current state value。
receiver MUST 重算 Commit ID、验证治理 Station signature 与 stream 链接，从原始已签 Event 的 registered
reducer write 重算对应状态，并验证独立 state attestation 对完整 witness/result 和 source cut 的绑定。
不能仅凭 Commit 签名接受任意 caller 提供的 value；source cut 处的状态有效性由该 PCR 权威签署的
完整 state assertion 确认，历史链本身不证明未来未发生撤销。
witness **MUST NOT** 携带或要求任何附加的聚合摘要、leaf digest/index/count 或 Merkle inclusion proof；
携带这类成员的 witness MUST 被拒绝，缺 signed StreamCommit/value 或 current state/subject/actor/controller
错配同样 fail closed。

`controller_account_gate_attestation` 的机读合同是 `ak.schema.controller_account_gate_attestation.v1`（同一 schema 文件的 `controller_account_gate_attestation`），`schema` 成员 MUST 逐字携带该 id。它由 Account Authority 在 domain `ak.controller_account_gate.v1` 下签名，只公开
controller principal `did_core_id`、六值 account status、`basis.kind` 对应的最小
binding/status digest 与时窗。`account_binding_default` 表示权威私有 binding 上尚无更严格 accepted status head；
`account_status_record` 绑定真实 issuer-ledger current head 的 `account_status_record_id` 与
`status_record_digest = SHA-256(JCS(完整原签 AccountStatusRecord))`；摘要包含 record id 与 proof。
AccountStatusRecord 不是 Event，不引用 StreamCommit、Station checkpoint 或新聚合 checkpoint。只有 `status=active` 允许接纳。由于 portable evidence 不公开 service-local account identity，任何 `account_id`、raw account current state 或
caller 自报 active 布尔值都是 schema violation。

签发新的 gate MUST 在同一个稳定的私有 ledger head、完整 binding 与 account 状态 cut 下判断 basis。
`account_binding_default` 只允许已确认尚无 ledger head，或与当前完整 AccountId/PCR、Account Authority、binding version
完全匹配的初始 `status_sequence=1,status=active`、无 predecessor record；同时当前 account 必须 active。
任何后继 head，包括 Pause 后恢复为 active 的 record，MUST 使用 `account_status_record`，不得退回 binding default。
AA MUST 使用此前已经接纳、不可变的原 signed record，验证其 record id、原历史 AA proof、完整私有 subject/binding
以及 current head 关系，且 gate.status MUST 等于该 record.status；缺失原件或不能证明上述关系时拒绝新签发。
不得把 record id 转型为 EventId、重建或重签 status record、以当前 DID/PCR 值填补历史缺材。

gate 的 `ak.controller_account_gate.v1` 签名 preimage、TTL、
部署内认证 operation 与 request-id exact replay 不变。exact durable replay 返回原已保存 gate bytes，不重新判断
当前 head，也不得修改历史签名字节；本次修正不使旧 `account_status_event` branch 成为新签发或新接纳依据。
接收方只验证 Gate 的 closed shape、basis、AA 历史 method 授权与独立签名、时窗、六状态
及原 controller/Station 关系；本 branch 不授权读取隐藏 signed record、完整 AccountId/PCR 或私有 ledger。
该 typed record id 与摘要会暴露同一私有 head 被重复引用时的相等性，不声称零元数据；它们不授予原件读取权。
记录摘要不是 AA current assertion 的独立证明：AA 对私有原件与 current cut 的正确性承担职责，接收方保留该残余信任。
本闭包复用 conformance vector `ak.vector.account_status.issuer_ledger.v1`，覆盖 initial default 与六状态 successor。
Record 先签名并成为 accepted head，Gate 后承诺其完整摘要；Record proof 不引用 Gate，因此不存在摘要循环。

Account Authority 是同一 owning Station 下的独立签名职责，可以使用专用 verification method，但没有独立 service DID（见 overview/architecture.md 与 sync/service-surface.md）。消费者从实际 Agent 完整 AccountId 独立取得 Station：gate.authority_id MUST 等于该 Station；controller 的完整 AccountId 从 key_authorization_event 的已验证原始 producer proof 与可携带授权 与 producer 身份取得，MUST 等于 {principal_id: binding.controller_principal_id, station_id: Agent AccountId.station_id}。同 principal 在另一 Station 的 Account 或 gate 自报 authority 均不能替代。controller binding 使用该 Event 冻结的 producer method/key 验签；设备 method 不要求出现在 Principal DID assertionMethod 中，不再携带独立 controller signer evidence ref。

Agent authority **不能自行合成 Account Authority evidence**。当签发或直接消费需要 current-query 语义的结果且缺少未过期、匹配 controller principal 的 gate 时，
`{request_id, principal_id, agent_authority_id}`。该请求走**部署内认证合同**：认证 MUST 绑定已配置的调用方、目标
Station、trust domain 与允许的 operation，Account Authority MUST 只从该已认证调用关系取得调用方身份。请求体不携带、
也不得重新引入任何 service resolution carrier；`Source-Service-ID`、客户端自报的 `internal` 字段、裸 DID、URL、bearer
或自报 public key 都不是身份来源。已认证 source、`agent_authority_id` 与 controller exact AccountId 的 Station 必须
相同，且 MUST 等于该 principal 当前 binding 指定的 authority；Account Authority 从自己的权威 account status/binding
取值，不接受 caller 自报的 account active 值。未知 principal、错误 authority 或无权 caller 返回不可枚举的
`not_found`。gate **响应**侧不随请求侧改为内部认证而削弱：attestation 签名、其 verification method 的公开 DID
assertion 授权、TTL 与 exact replay 全部保留，因为该响应进入外部 Agent 证据链，由 SDK 与外部 Station 独立验证。
gate 的正有效期 MUST 不超过 300 秒；相同 request id 与 canonical intent 的 replay 返回原字节，
不同 intent 为 `duplicate_conflict` 且零签发。有效 gate 可以跨 current 状态查询与同一适用关系的设备复用；直接 current 消费只在
缺失、到期或已观察状态变化时刷新，不增加 controller 审批。普通 Event 携带并验证的是原 observation 事实，gate 到期本身不要求 producer 刷新，也不要求 Account Authority 在线。

#### 可复用当前授权

当前 Realm 设备查询使用 `current_realm_device_selector`，仅接受同一冻结请求位置上的 `current_realm_device_signer_key_resolution` 或 `unavailable`。成功时仅返回 `status="resolved"`、`principal_kind="current_realm_device"` 和最小 Ed25519 公钥 `key`。禁止带接纳时间、用户证明包引用、治理流或 PCR 坐标、私有恢复材料。人类、Agent 和历史结果不得替代。响应字典 MUST 恰好覆盖本批用户端点成功结果实际引用且未被请求已知集合覆盖的证明包，无此类引用时 MUST 省略。不得借用管理人、创建人或管理服务的用户授权。

仅所属 Realm 治理站可解析。逐项核对主体所属 Realm 与 `stream_ref`、请求方与目标的当前成员资格及可见性、owner 和 governance 双 active 状态、适用的管理及安装绑定、授权世代与当前世代相等、有效期左闭右开、无撤销待办、永久撤销或围栏。主体、设备及 `<native_did>#<device_id>` 验证方法须逐字匹配。任何条件不满足只返回 `unavailable` 并拒绝当前准入。结果仅本次调用有效，不替代业务权限、MLS 名册或能力授权检查。

当前 Agent 查询使用 `current_agent_selector`。每个批次 MUST 按冻结的 `queries` 顺序逐项、等长匹配 `resolutions`，包括重复的 `unavailable`。调用方须核对同一 `request_id` 与 `stream_ref`，拒绝错位、合并或漏项。当前 Agent 只接受 `current_agent_signer_key_resolution` 或仅有 `status="unavailable"` 的拒绝结果。成功项仅有 `status="resolved"`、`principal_kind="current_agent"`、`key`（`query_signing_key`）与 `endpoint_bundle_ref`，MUST NOT 携带 `accepted_at` 或用历史 Agent、当前人类设备的结果替代。此结果仅用于本次调用，不得跨调用复用授权。

双方按[`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative)核验同响应字典或已声明已知的证明包，独立复算 JCS 的 SHA-256 摘要并核对包 ID。`endpoint_subject.kind` 必须为 `owned_agent_runtime`，逐项核对 Agent 主体与选择器账号的 principal、验证方法、签名公钥及授权提交、修订与治理世代。验证 controller 链、候选持钥签名、签发者签名和 `not_before <= now < expires_at`。Agent 暂停、停用、密钥撤销、过期、controller gate 关闭或证明缺失、失效时，本站 MUST 返回 `unavailable`，调用方 MUST 拒绝准入。当前结果不得替代跨站 Agent 证明、成员或名册权威、有效授权及 MLS 群状态核验，未经验证不得进入 MLS 或转授。

`current_admission` 是 [`signer-key-operations.schema.json`](../../artifacts/schemas/signer-key-operations.schema.json) 里 signer-key 查询 selector 上的 `verification_mode`（对偶取值是 `historical_event`），表示该材料在签发时来自 current basis；它**不是**签名证据对象的变体，该名称也不赋予普通 Event 周期租约语义。**证据对象的形态是封闭的两层（normative）**：`AuthenticatedSignerResolutionEvidence`（下称 ASRE）是**紧凑对象**，成员恰好六项——`signer_kind`、`subject_id`、`verification_method`、`public_key_jwk`、`authority_commit_id`、`resolved_at`——且 `additionalProperties: false`，三个 `oneOf` 分支之间只差 `signer_kind` 的 const。它只把一个已解析 key 绑定到一条 authority commit，MUST NOT 承载闭包、变体标签、attester ref 或 transparency 材料。可携带的冻结 Agent 授权闭包只有一个登记形态：[`agent-authority-evidence.schema.json`](../../artifacts/schemas/agent-authority-evidence.schema.json) 的 `agent_authority_state_evidence`（`{schema, state, attestation}`），它与 ASRE 是**兄弟**而不是嵌套关系；ASRE 与其 content ref 合成的封闭对象是 `agent_current_signer_evidence`。任何要求 ASRE 多带一个成员的表述都与该 closed schema 冲突，MUST 按本段收敛，MUST NOT 反过来放开 ASRE。 普通 human 设备的 [`account_device_signer_evidence`](../../artifacts/schemas/account-device-signer-evidence.schema.json) 是独立 closed sibling，包含已签设备投影与完整 Service method-native 历史，不是 ASRE 第四支；它的 `signer_evidence_ref` 同样对自己的完整对象作 RFC 8785 JCS SHA-256。human 设备签署的任何 Event 都按 [`device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative) 的单一 producer 规则解析：同站读本地 PCR，跨站只使用 `authority_forward` 携带的这一类型对象（`producer_device_evidence`）；不存在 Control 专用的 human signer root。Agent Authority 的唯一状态签名为
`agent_authority_state_evidence.attestation`，它绑定 exact authority、method、state digest 和观察时窗；独立的 controller
proof、Account Authority gate 和 StreamCommit 签名各自保留。不再定义 current observation、Agent outer 或 query response
签名。attestation `issued_at` MUST 是读取权威状态的真实时刻，`0 < expires_at-issued_at <= 300s`；转发、重新包装、重连、
磁盘恢复或重复签旧观察 MUST NOT 重新计时。直接 current-query 消费的有效截止为 attestation、gate、binding 与 key authorization 的所有已声明 expiry 最小值；有效开始为 attestation.issued_at、gate.issued_at、binding.issued_at、authorization.accepted_at 与 not_before 的最大值，共同窗口必须非空。普通 Event 将该时窗作为已签原始观察验证，不按接收时墙钟重新要求 current；其后由显式业务期限与已知撤销 fence 决定 live 接纳。

直接 current-query 消费与普通 Event 首次验证都 MUST 从可信来源核对完整 Agent AccountId、Agent PCR authority、controller exact AccountId、runtime
method/key、accepted authorize Event/dot 与 scope disclosure。state 中 controller binding 和独立 gate 的 principal
必须一致，authority routing 必须匹配完整 AccountId。裸摘要、同 principal 的另一 Station、同 owner 标记和另一端
的 verified 标志都不是授权。新操作仍从实际请求核对 operation/scope、Realm、当前 membership/generation 与授权
subset；有界缓存的 key、Agent lifecycle、controller account 均须 active。已观察 revoke/supersede、pause/deactivate、
account inactive 或相关冲突立即使当前 Agent 签名授权缓存失效，不等租约到期。membership ending/generation 变化立即使对应操作不再适用，由每消息的 membership/MLS 检查拒绝；它不改变 Agent 签名事实，不要求刷新同一 PCR state attestation。

自有关系在 accepted key authorization/首次入组时验证并保留完整材料。稳态多条 Signal MUST 复用仍有效的本地验证结果，
每条独立验证 producer signature、actor/endpoint、scope/group/epoch、TTL、AAD/AEAD 与 replay。普通重连、重新订阅、
恢复未过期可信状态不触发重新配对、完整取证或状态重签。到期只刷新状态；绑定变化或缺材料才验证相应新增材料。
刷新失败暂停需要当前授权的操作，历史验证不受影响。上下文只是派生验证结果：不得新增 context id、服务端登记表、
建立/确认握手或独立撤销链。多端共享同一已签事实，各端仍自行验证 session、设备授权、MLS 成员资格和消息。

Agent authority MUST 由完整 Agent ActorId 的 AccountId.station_id 独立确定；state.authority_id 必须与其相等，不得用响应自报 authority 作为 expected authority。Service signer leaf 验证完整 method-native history：resolution 来源按自身签发时刻验证，各个 Station proof 和 attestation/gate 按其实际签发/接纳时刻选择历史 method。历史方法不必仍存在于 current head；新 resolution 不得让旧签名追溯失效。

发送方 MUST 始终携带完整 `state`。接收方 MUST 重算其摘要，与 `attestation.state_digest` 精确比较并验证签名。Agent 身份取自 `authorization.agent_id`，必须与创世和授权 Event 的 actor 一致。运行时签名方法取自授权公钥的 `verification_method`。

稳定 state MUST 始终携带原始 pcr_genesis_event 与 exact key_authorization_event，二者均为已有完整 accepted Event，不是新 proof。前者必须是本 Agent 完整 Account actor 的唯一 ak.realm.create，event-derived Realm 必须等于 principal_control_realm_id，且本站 `H` 与外站 `G` 统一离线校验：① `pcr_genesis_event.authorization_ref == "ak.authority.owned_agent_birth_anchor.v1"`，从 `agent_id`（`ak:did_core:key:<multibase>`）解码 32 字节 Ed25519 出生公钥并验签 `pcr_genesis_event.payload.birth_anchor_assertion`（绑定 `pcr_genesis_event.executed_by`、`station_id`、`genesis_salt` 与 `requested_scope_digest`）与 generation-0 governance Station；② 后继授权与状态事件（`ak.agent.key.authorize`、`ak.agent.key.revoke`、`ak.agent.pause/resume/deactivate`、`ak.actor_profile.create/update`）的 `executed_by == pcr_genesis_event.executed_by` 且 `authorization_ref == pcr_genesis_event.event_id`。即使当前 lifecycle provenance 已是 resume/pause，仍须携带原 genesis，不能把后续状态 Event 当作 genesis。后者的 Event ID、完整 Agent actor、executed_by 的完整 controller Account、Agent/key、binding core digest 与授权 witness 必须逐字匹配。两者都独立验证唯一 producer proof 及其精确 signer evidence，再验证所属安全序列的确认；controller binding 的签名方法必须精确等于授权 Event 的 producer method，并使用同一已接纳 key 验证。不得改查当前设备或 Principal DID assertionMethod。

闭包的必需边**不在 ASRE 上**——ASRE 只有一条 `authority_commit_id`，没有 authority ref、没有 Account Authority ref、也没有 attester ref。必需边是 `agent_authority_state` 自己的登记成员：`source_commit_id`、`pcr_genesis_event`、`key_authorization_event`、`authorization`、`key_state_witness`、`agent_lifecycle_witness`、`commits`、`authority_bundle` 与 `producer_bindings`（显式承载 genesis、key authorization、lifecycle 原 Event 的 `signer_resolution_evidence_ref`，而非写入已冻结的 `producer_proof`）。Account Authority 这条边由独立的 `controller_account_gate_attestation` 承载，不是 ASRE 的成员。相同 ref 仅保留一次。用户管理的 Agent PCR StreamCommit 仅属于 accepted genesis 的同一 Station、generation0；其专用 authority bundle 不携 `authority_transitions`，禁止历史 handoff／跨站 governor。所有 Commit 和 state attestation 用原 Station DID 的各签名时刻历史 method 验证；Station 签名不得替代 controller 对 producer Event 的签名。缺少原 Event、历史签名 method、连续 authority history 或任一签名均为不完整闭包；不得以额外在线 DID 查询补足。未被实际 proof/ref 使用的材料仍为 surplus。闭包规模的唯一登记上限是 `agent_authority_state_evidence` 的 `x-arkret-max-canonical-bytes`（262144），MUST NOT 另立一个无机读表达的计数上限。

state 必须携带其确切 StreamCommit 集合与同一原账号 Station、generation0 的最小 accepted authority bundle。consumer 逐条校验 stream identity、连续 `previous_commit_id`、position、Event digest 与原 Station service signature；不得接受额外 signer 数组、controller 代签、跨 Station signer 或非零治理任期。

上述闭包的正式 closed 成员是 `commits`、`authority_bundle`、`signer_dependencies`、`producer_bindings`，字段顺序在 `agent-authority-evidence.schema.json#/$defs/agent_authority_state` 登记。`commits` MUST 为 genesis（position 0）至 `source_commit_id` 的同 PCR Realm stream 连续原件，按 `stream_position` 严格升序；`key_state_witness` 与 `agent_lifecycle_witness` 只携 `commit_id`（不重复内嵌 `commit`），各自到 `source_commit_id` 的线性路径直接从 `commits` 导出（不再携单独 `commit_lineages`）。重复 ID/position、断链、分叉、跨 stream、遗漏中间 Commit 或 source 之后的 surplus 均不得放行。`agent_lifecycle_witness.accepted_status_event` 在 `provenance.kind == "genesis"` 时禁止出现（含 `null`），消费者直接读取顶层唯一 `pcr_genesis_event`；在 `pause` / `resume` / `deactivate` 时必填。

`authority_bundle` 复用 `agent_accepted_authority_bundle` 定义的最小 accepted-at 投影：`{realm_id, signer_histories}`（创世 Event 唯一在顶层 `pcr_genesis_event`，创世 Commit 唯一在 `commits[0]`，不再重复 `genesis_event` / `genesis_commit`）。accepted genesis 固定原治理 Station，generation 为0，MUST NOT 携 `authority_transitions`（即使为空也拒绝）；method-native histories 在各原始签发/接纳时刻验签；不携在线 nonce/current assertion，也不因此授予实时 route 或其它 Event 权限。历史 resolution 仅保留实际签名所需记录；缺历史 unresolved，未使用记录 surplus。

现行 closed producer proof 不含 signer ref，MUST NOT 新增该字段或改写原始已签 bytes。原接纳事务的 signer 取材由 state 的 `producer_bindings` 显式承载：每项 closed `{event_id,accepted_commit_id,signer_resolution_evidence_ref}`，按完整 Event ID 的 UTF-8 字节严格升序；恰好覆盖 genesis、authorization 与 lifecycle 的去重原 Event 集。各 accepted Commit MUST 在 `commits` 中逐字绑定该 Event，`accepted_at` 仅取该 Commit 的 `committed_at`。binding 与来源材料在原接纳事务冻结并保留，由唯一 state attestation 认证，不能从当前设备状态重建。

`signer_dependencies` 按 `signer_resolution_evidence_ref` 的 UTF-8 字节严格升序，恰好包含上述 producer bindings 实际使用的递归依赖。机读 closed union 仅允许 human device root、service ASRE 加 method-native resolution、Agent sibling closure。human ref 寻址完整 device root；service/Agent ref 寻址六成员 ASRE，额外的闭包/历史是独立 sibling。不得把 ASRE 自报 key 当作已验证 authority。递归 Agent 的 accepted-at 由引用它的原 Event 对应 Commit 冻结，不能用接收时间；跨不同 AccountId、scope 或 cut 的同名方法不能代换。相同 ref 在同一依赖集合仅保留一次，同 ref 异内容、循环和 surplus 拒绝；缺项 unresolved。以完整 evidence 的 RFC 8785 JCS bytes 计唯一 262144-byte 上限，不另计一套 state 限额。大小检查须在递归展开之前进行，循环检查须在再次进入同一 ref 之前进行。

正式 peer ingress 只在 `authority_forward` 登记 `producer_agent_evidence`（`ak.schema.agent_producer_evidence.v1`）：`{authenticated_signer_evidence,agent_authority_state_evidence,controller_account_gate_attestation,authority_resolution}`。实际 producer 是 Agent runtime 时 required，human device/service 与其它 peer 分支 forbidden；实际 producer 取 `executed_by`（存在时），否则 `actor_id`，MLS 取 Commit Event。同携 device/Agent evidence、缺 required carrier 或 surplus 为 `schema_violation` 且零写入。该 producer 的 signer ref 由六字段 ASRE 的 JCS SHA-256 派生并在本次接纳事务保留，不能要求 Event proof 携不存在的 ref。ASRE method/key/subject/authority Commit 必须与完整 Agent AccountId、state authorization/source cut 一致，且其 key 必须验证原 producer proof。authenticated forwarding Station MUST 等于该 Agent AccountId.station_id；入口身份、producer proof、state attestation 与 controller gate 各自验证。`authority_resolution` 在 attestation/gate 的各观察时刻认证历史方法。

首接纳事务 MUST 原子保留完整 carrier/ref 与唯一 Event/StreamCommit。复制接收方保持既有治理签名消费职责，不重复首次 producer admission。独立 controller gate 不携 participation selection，完整授权包不替代动作时 participation current。

这些 authority records 是治理 Station 在原 StreamCommit admission 时独立核验并持久保留的接纳事实，由唯一 state attestation 连同该 state 的确切 StreamCommit 集合一并签名；不另造公证 receipt、签名或通用 device evidence。producer MUST 在原接纳事务保留来源，之后即使设备撤销、轮换或不在线也只能重用原记录，不能从当前设备状态重构历史 key。consumer 只能用该 authority bundle 验证本 state 的已接纳 StreamCommit，不得用它验证普通 Event、Signal、controller binding 或扩张 genesis delegation。不同合法 controller 设备可封存其他设备已提交的 Event，不要求重签 genesis 或重新授权 Agent runtime key。

#### 历史接纳

`historical_event` 是同一 selector 的另一个 `verification_mode`：它按 `event_id` 定位一条已接纳 Event，并要求按该 Event 接纳时刻冻结的完整 `agent_authority_state_evidence`——历史路径 MUST 完整交付 `state`。Event 的唯一 producer proof 指向原 signer evidence；receiver receipt 和接收时间均不授予作者权限。历史 wrapper 不需要另签消息准入证明，也不能改写冻结内容。

Agent Authority attestation 与 Account Authority gate 的签名按其 observation 依据验证；短缓存 TTL 不要求普通消息在线刷新。真实 key/delegation 的授权期限、Agent lifecycle、controller lifecycle 及适用关闭集合分别验证并取交集。后来发现撤销可使此前暂时接纳的普通 Event 隔离，不能声称所有已接纳历史永远有效。

原 genesis、key authorization 和 lifecycle Event 的 producer proof 必须独立验证，所需递归 refs 去重保留。设备签名 key 由原授权 evidence 解析，StreamCommit 签名按对应 generation 的治理 Station historical service key 验证；两者不得互换。缺必要依赖 unresolved，确定无权则拒绝/隔离。当前 DID head 和新服务签名均不能补造历史权限。

同一不可变 selector tuple 与完整内容摘要原子存储 root 和递归依赖；相同内容重试 no-op，异内容冲突拒绝。普通聊天沿已验证缓存继续，真正需要当前结果的会话、管理和安全操作执行各自 current gate。`ak.vector.agent.signer_evidence_binding.v1` 与 `ak.vector.agent.historical_evidence_materialization.v1` 覆盖上述区别。

- **Sidecar exposure 披露**：runtime key 授权 UI 必须说明，建立 Agent ownership 本身不会把 Agent 加入任何
  Sidecar。只有该 Agent 后来成为某个 exact Realm 的 active member 时，才会自动进入该 Realm 对应 Sidecar
  的派生 `desired_agent_ids`，并在该 Sidecar 自己的 MLS reconciliation 完成后进入 `effective_agent_ids`
  和取得 future epoch 内容；这不会影响 controller 在其它 Realm 的 Sidecar。该变化来自 accepted ownership、
  lifecycle 与 Realm member_state revisions，不依赖 UI 确认，也不存在需要调用方维护的 Sidecar roster 字段（见
  [`../models/sidecar.md` §5](../models/sidecar.md#5-参与者与有效访问)）。
- **Lifecycle**: `ak.agent.pause` / `ak.agent.resume` / `ak.agent.deactivate` 均经原账号站 `ak.self.events.command.submit.v1` 单 Event 分支提交至该 Agent PCR，写入唯一 lifecycle 轴（不设独立 HTTP 包装端点）。三者都是写入 `agent_status` 的 controller-only state-changing Event：接纳事务在同一 Agent PCR 锁内按 `payload.expected_commit_id`（必填非空 `StreamCommitId`，精确匹配当前 `agent_status` 行的 `revision.commit_id`）、`agent_status` 当前状态前置与合法迁移表校验（不在 Event 顶层增加 checkpoint），仅凭通用 submit 调用资格不能放行。Pause 保留 durable state 但拒绝新 session；Auth Server MUST 在 ≤60 秒的独立 freshness window 内对已签 session fail closed。Deactivate 是 terminal，只提交一个 controller-authorized lifecycle Event；accepted 后 lifecycle=active 成为所有 runtime key、session、capability grant、KeyPackage、presence 与未来 Event submission 的不可绕过 AND gate。历史 child Event 保留审计，显式 ak.agent.key.revoke / ak.capability.revoke 仅用于 parent 非 terminal 时的定点撤销。服务可异步 cleanup，但不得以 cleanup 成败阻塞 deactivated。运行密钥授权替换与 terminal status 并发时，以 accepted status checkpoint 为写屏障，终态后拒绝新的运行密钥授权、授权替换与续期。portable signer evidence 可用 lifecycle state witness 证明“因 parent terminal 而 ineffective”，无需伪造逐 key transition Event。

Agent projection MUST 分离三轴：`lifecycle=active|paused|deactivated` 是durable controller intent；generic
`readiness=ready|not_ready` 的 closed blockers 只含主体级 durable `runtime_key_missing`，
不得含session、KeyPackage、target grant/membership/reply或MLS blocker；`presence=online|offline|unknown`只表示
短期可达性。target-specific blockers只能出现在对应operation/SDK local plan。presence响应必须携
`expires_at`与`refresh_after`并由客户端jitter刷新；offline 不表示 Agent 已停用、缺少运行密钥或会话不存在。
### 1.2 Runtime key claim 与直签接纳（normative）

导入前 MUST 以已认证的 provision 结果或经独立确认的主人交付绑定目标。对已接纳的 Station describe 核对完整 Station base 和账号站身份，按已认证 Account Authority 的 origin、account_authority_base_url 与 gate 部署路径核服务绑定。粘贴内容不得自行建立信任。导入连接时逐项比较已冻结的五项目标，不得覆盖或隐式重定向。进入首次业务签名或发布前仍须核对本地运行密钥与 runtime_self 的当前证据。

目标配置（`agent-operations.schema.json#/$defs/agent_runtime_target_config`，闭合八项）由已接受的 provision 回执生成，固定包含 `station_base_url`、`account_authority_base_url`、`agent_account_id`、`controller_account_id` 、`principal_control_realm_id`、主人预分配的 `key_id`、当前 `controller_device_generation` 与授权范围 `proposed_key_scope`。空白远端依次导入目标配置、交付双证明包、导入接纳后的连接配置。已配置目标的 runtime 只执行后两次交付。连接配置（`agent-operations.schema.json#/$defs/agent_runtime_connection_config`，闭合八项）在确认 `ak.agent.key.authorize` 的 covering StreamCommit 后，在前五项基础上固定增加 exact `verification_method`、`authorized_event_id` 与 `authority_commit_id`（必须是该授权 Event 的 covering StreamCommit，而非后续 `control_commit_id`）；不携私钥或 bearer token。

Runtime 持久化本地 Ed25519 私钥，输出仅有 `kty`、`algorithm`、`key` 的公钥。后两层 proof 与 Event 公钥分别按其各自合同编码。Claim MUST 写明完整 `agent_account_id`、`controller_account_id` 和 `principal_control_realm_id`。Runtime 用同一新私钥在 `agent_runtime_enrollment_package` 内一次交付 `agent_runtime_key_claim` 与 `endpoint_capability_candidate_pop`（candidate 和 candidate_pop_signature）。后者按 [`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative) 独立签署，绑定主人账号、当前代次、owned_agent_runtime、Agent、运行公钥、预选 key_id、`<agent_did>#<key_id>`、范围摘要与 candidate_issued_at。主人必须重建目标，核实两份证明、时窗和同一 raw-key 指纹。改动代次、目标或范围必须重签。自动交付连接配置只允许经已认证通道。

PoP 签署 `UTF8(context + LF) || JCS({context, agent_account_id, controller_account_id, principal_control_realm_id, runtime_installation_id?, public_key_digest, signature_algorithm, created_at, expires_at})`。context 固定为 `ak.agent_runtime_key_claim_proof.v1`；`public_key_digest` 按已登记的 decoded 32-byte Ed25519 helper 计算；签名用 canonical unpadded Base64URL 的 64-byte Ed25519 原始值。权威首次接纳使用 canonical UTC 毫秒，按 `ak.time_tolerance.agent_runtime_claim.v1` 核验 created_at、正寿命和严格截止。

`runtime_installation_id` 是可选的物理安装审计标识，形式为 `ak:runtime_installation:<uuidv7>`。缺席时从 Claim、签名原像和授权 payload 同时省略，禁止 null。新钥提交时 Claim 与 Event payload 的值或存在性不一致，结构预检以 422 `schema_violation` 拒绝。控制者须核实已签安装标识后原样写入授权。

归属站在 PCR 接纳锁内按 `producer_allocated_identity_contract` 核实由首次授权原签确定的 mint_authority，并原子预留该域内的标识与完整 agent_account_id。该账号更换新钥或同钥续权可沿用它。同钥续权不携 Claim，安装标识的值与存在性必须保持不变。试图变更或在同一签发域绑定另一账号，均以 409 `failed_precondition` 零业务写入拒绝，跨账号冲突按 `same_authority_conflicting_binding` 隔离。不同签发域的相同字面值独立。

完整 `key_authorization_event` 和 `agent_key` 原样保留已签字段，`ak.self.agent.resource.get.v1` 的 `agent_key_authorization_state` 按原件投影。该字段不得进入 EndpointId、verification_method、EndpointCapabilityCertificate、六成员 AuthenticatedSignerResolutionEvidence、agent_authority_state.authorization 摘要、MLS KeyPackage、LeafNode 或 SignalSenderDomain。更换密钥仍须经 External Commit 或 Welcome 入群，新钥不得继承群私态或 Signal 序号。

新 raw key 的原 Claim MUST 位于单 Event `EventAdmissionSubmission.agent_runtime_key_claim`。同钥续权或其他 Event kind MUST 省略。Station 比较 Claim 与主人原签 Event 的完整身份、PCR 和 raw key。当 Event 为 `ak.agent.key.authorize` 时，提交禁止外层 `expected_commit_id`。Claim 仅计入 canonical `full_body` 摘要，不进入 EventId、StreamCommit 或副本。精确重试保留原完整提交字节；恢复已接纳结果不再校验旧 PoP 的当前时效或重跑接纳。未接受的请求仍核当前前态及 PoP。更换 Claim 形成不同的外层请求，既不能二次接纳同一 Event，也不构成 EventId 见证分歧。

Conformance vector：`ak.vector.agent.runtime_key_authorization.v1`。

### 1.3 Agent PCR genesis 的构造顺序（normative）

Agent PCR 的 `realm_id` 按 [Realm §2.5.0](../models/realm-and-space.md#250-realm_id-由-genesis-event-派生且自证normative) 从 `ak.realm.create` 的 `event_id` 派生。

1. 主人设备生成 `did:key` 出生锚并按 `ak.agent.birth_anchor_binding.v1` 签署 Agent、主人 Account、Station、genesis salt 及出生 scope 承诺。Station 不持有该私钥。
2. 主人按 did:key 确定性解析规则构造 `initial_resolution`。Station 在接纳时独立重算并验证主人会话、出生锚、Station 与私有 scope 承诺。
3. 主人设备冻结并自算 Agent PCR genesis 的 EventId，取 `retype(event_id)` 声明 Realm，不在此步提交。

4. **签署 `ak.agent.provision`**。payload 保留 `principal_control_realm_id`，其值就是上一步算出的 id；它是
   对一条**尚未提交**的 Event 的**前向声明**。这是 [`../conformance/encoding.md` §3.1](../conformance/encoding.md)
   的具名 C 类例外 `ak.exemption.preimage_identity.agent_provision_principal_control_realm_id.v1`：
   inception 不依赖 PCR；genesis 只依赖 accepted inception；provision 依赖已冻结 genesis 的派生 id，依赖
   方向严格单向，每个对象都可构造。
5. **一次提交** 主人用 `Idempotency-Key` 和同一请求内的 `provision_event`、`genesis_event` 交付两个完整原签单元。请求从 genesis 的完整 Account 读取 Agent 主体，由 genesis 的 Event ID 推导 PCR，两者必须与主人签署的声明逐字相符。请求顶层禁止重复 `agent_id` 和 `principal_control_realm_id`。仅限该专用入口。禁止普通单 Event、普通 Realm 引导或任意批次获得同等权限。Station 在同一串行化事务中验证两条原签、身份、初始解析、权限和所有唯一性约束。先暂存主人声明的四项投影，再由 genesis 在事务内反查本次 `ak.agent.provision`，其
   `payload.principal_control_realm_id` 逐字等于 `retype(本 create 的 event_id)`。无匹配 MUST 零写入拒绝。
   Station MUST 在同一事务核对 `genesis_event.payload.birth_anchor_assertion.requested_scope_digest`、
   `provision_event.payload.requested_scope_digest` 与初始范围承诺的 JCS SHA-256 摘要三者相等。
   范围承诺的闭合对象为 `{agent_id, controller_principal_id, kind, requested_scope}`，
   其中 `kind` 固定为 `ak.agent.requested_scope_commitment.v1`，`controller_principal_id` 来自主人完整 Account，
   `requested_scope` 使用本次请求的初始值。Station MUST 核实该承诺，
   并用出生锚公钥独立验签。任一缺失、错配或验签失败，两个 Event 均不得写入。
6. Station 接纳匹配的 genesis 后返回完整回执并发布已接受的 Agent 投影。回执只从 `initial_resolution.did` 提供完整 DID，必须与请求及原签 genesis 的初始解析完全相符。无需另一条 DID publication。

**出生锚离线验证**。创世事件的闭合 `payload.birth_anchor_assertion` 只含 `signature_algorithm`、
`requested_scope_digest`、`signature`，三者必填。验证方从 `agent_authority_state_evidence.state.pcr_genesis_event`
读取该断言的算法与初始摘要，从同一 Event 的 `actor_id.account_id` 取得 `agent_id` 和 `station_id`，
从 `executed_by.account_id` 取得 `controller_account_id`，从 `payload.object.genesis_salt` 取得 `genesis_salt`。
按 `ak.agent.birth_anchor_binding.v1` 登记，以域名与 LF 的 UTF-8 字节为前缀，拼接这六项的 JCS，
使用与该 Agent 对应的 `did:key` 出生公钥验证 Ed25519 原签。必须独立核对主体、控制关系与原站，
不向外站交付私有初始范围原文或主人 PCR 历史。后续授权变更不改变初始摘要，禁止使用当前
`agent_key_scope` 的摘要代替。旧断言缺字段、签名错误或上下文不符一律拒绝。

该 create **不再携带** `refs[] role=agent_provision`：provision 先于 create 成型，create 若引用它会在 create
被组装之前就要求知道一个不在冻结范围内的值，且反查已经提供同等且更强的绑定（ref 只声明"我指向某条
provision"，反查证明"某条 accepted provision 恰好声明了我"）。`delegated_pcr_genesis` 因此改由
`payload.object.purpose` 判别。

**声明唯一性（normative）**：同一 controller PCR 内，`ak.agent.provision` 以 `payload.principal_control_realm_id`
为 subject 写一个 `commit-ordered projection` 的 current state；两条 provision 声明同一 realm id 时第二条 MUST 被
拒绝且零写入。该 current state 只覆盖同一 controller PCR。跨 controller 的重复声明由 Station 的**本地唯一
索引**兜底：同一部署内任意两条 accepted provision MUST NOT 声明同一 `principal_control_realm_id`，冲突
MUST 零写入拒绝。两层合起来使"一个 realm id 至多一条 provision 声明"成立。

provision、结果与 key_state 均不得携带 DID URL 控制委托。主人以自身身份在主人 PCR 提交声明，声明不能授权后继控制事件。只有创世已接纳后才能以创世 EventId 引用授权。

**四个投影的家族名、subject 与 value（normative）**：一次 accepted reducer transaction 原子写入的四个 current state 各自封闭且最小，家族名与 subject 逐条固定如下。它们是**一个整体**：`ak.agent.provision.state_writes[]` MUST 同时登记这四行，按 [`../models/realm-and-space.md` §2.5.1](../models/realm-and-space.md) 的完整性规则，只登记其中一部分就是把这个 kind 描述错。

| # | 投影 | family | subject | value |
| --- | --- | --- | --- | --- |
| 1 | provisioning 事实 | `agent_provisioning` | `composite(payload.agent_id)` | `{controller_principal_id, principal_control_realm_id, requested_scope_digest}` |
| 2 | 问责背书 | `identity_accountability` | `(issuer principal, subject principal, 归一化 exact scope set)` | [`../models/actor.md` §3.3.1](../models/actor.md) 的六成员 canonical 业务值 |
| 3 | selector 绑定 | `agent_selector_claim` | `(controller principal, agent_slug)`，不含 Station | [`../models/actor.md` §3.3](../models/actor.md) |
| 4 | realm-id 声明 | `agent_pcr_genesis_declaration` | `composite(payload.principal_control_realm_id)` | `{agent_id}` |

第 1 项的 subject 是 **Agent DID 本身**，不是 Agent 的完整 account ActorId。这不是对 §1 末段「禁止退化为裸 DidCoreId 或 `composite(DidCoreId)`」的违反，而是那条禁令的适用范围问题：它约束的是 **lifecycle** subject，理由是同一 `principal_id` 在不同 `station_id` 下是不同 Account ActorId；这里该理由已被消解——本 current state 活在 **controller PCR** 里，而本节的「同 Station 承载」规则把 Agent PCR 钉在同一个 Station 上，于是 `(Realm, agent_id)` 唯一确定 Station。反过来，ActorId subject 在这个写入点**不可构造**：按 [`../models/actor.md` §3.3](../models/actor.md)，Agent 的完整 AccountId 是从 `payload.agent_id` 加本 Event 的 exact controller account / Station 派生、并在 genesis 完成后才与 `genesis.actor_id.account_id` 核对出来的，而本 Event 的 `actor_id` 是 **controller** 而不是 Agent。

第 1 项与第 4 项是同一出生事实的两个索引。genesis 准入从派生 Realm id 查第 4 项，得到 Agent id 后读第 1 项，验证主人、完整 Agent Account、授权来源和原 scope 承诺。完整 `requested_scope` 只在原账号站的私有 provision 载体内保存。

**声明唯一性也覆盖第 1 项（normative）**：`agent_provisioning` 是 commit-ordered projection；同一 controller PCR 中对已经 provision 的 agent_id 再次 provision 必须以 `agent_provisioning_already_declared` 零写入拒绝。身份出生承诺、原 PCR 与 DID binding 不可重建；后续扩权由新的主人原签 key authorization 承载。

这两处唯一性是 **admission 语义**，不是 `pre_state_requirements[]` 文法：已登记的三个谓词（`stored_field_present` / `stored_field_equals_payload` / `stored_field_matches_payload`）都是对**已存字段**的正向谓词，「该 subject 上没有行」表达不出来；为说这一句而新增一个缺席谓词，是没有第二个 kind 需要的文法扩张。

**同 Station 承载（normative）**：Agent PCR 与其 controller PCR MUST 由**同一个 Station** 承载。genesis admission 的反查是一次本地投影查询，跨服务器时它既没有可信的查询面，也没有可
线性化的唯一性判定点；上面的本地唯一索引同样是部署内事实。这不改变 PCR 的既有作用域语义——PCR 的
作用域本来就是 `(DID, Station)`。

**双流原子提交（normative）** 两条独立 Commit、四项投影、Agent 初态、唯一索引、私有 scope 和幂等结果同事务生效。任一步失败全部回滚，不发布中间状态或授权。超时按完整账号、操作、幂等键与规范请求重放原结果，异意图返回 `duplicate_conflict`。重新授权后才可披露，不得因重试追加任一流。

**genesis 是唯一的首次 active 写入（normative）**：`agent_status` 的 FSM 只有
`uninitialized -> active` 一条离开初始态的边，而 `ak.agent.pause` / `resume` / `deactivate` 都要求非
`uninitialized` 的前驱。因此 Agent PCR genesis `ak.realm.create` 在
`payload.object.purpose == "agent_control"` 时 MUST 条件写入该 current state，subject 取 `envelope.actor_id`
的完整 Agent account ActorId：先把 RFC 8785 JCS 文本作为唯一 composite 分量，再按 §9.5 的 canonical
composite 规则派生 subject；transition 为 `uninitialized -> active`。`ak.agent.pause` / `resume` /
`deactivate` MUST 使用完全相同的 subject。Agent principal 只由 `envelope.actor_id` 派生，controller 只由
`executed_by` 派生；lifecycle payload 不携 `agent_id` / `controller_principal_id`。非 `agent_control` 的 create MUST NOT 触发
该写入。服务私有 row、FSM 默认值或 organization-governed PCR 都不能合成首次 active witness。

Portable lifecycle provenance 的封闭分支及 Receiver 的历史验签、reducer／checkpoint 绑定，按上文[Agent signing-key binding 与 portable signer evidence](#agent-signing-key-binding-与-portable-signer-evidencenormative)执行。


**未完成 provision 不可撤销（normative）**：`ak.agent.provision` 一旦 accepted 就是 controller PCR 中不可删除、
不可重写的历史事实，其 `agent_slug` 与 `principal_control_realm_id` claim 也不得通过服务私有清理、超时或垃圾回收
释放。controller 必须持久化并恢复冻结的 genesis bytes，继续完成同一 provisioning；协议不提供第二条 HTTP
放弃通道。客户端若在 provision accepted 前放弃，只需丢弃尚未提交的本地 intent。
