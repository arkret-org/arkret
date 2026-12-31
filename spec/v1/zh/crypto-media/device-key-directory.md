---
title: Device Key Directory & Endpoint Authorization
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 设备公钥与信任状态目录（`keys/query`）

Arkret v1 全线采用 [`mls-keypackage-claim.md` §1](./mls-keypackage-claim.md#1-mls-keypackage-claim-api) 的 RFC 9420 MLS KeyPackage 承载异步单次入群握手，并采用设备投影上的 `hpke_key` 承载点对点与备份封装，不提供非 MLS（类 Olm／X3DH）one-time / fallback prekey 的上传、单次领取或跨站 prekey bundle 读取。设备公钥与信任状态目录仅暴露关系门控的查询接口：

```http
POST /_arkret/self/keys/lookup
```

`POST /_arkret/self/keys/lookup` 请求字段：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `device_key_selectors` | body | `array` | required | closed `{account_id: AccountId, device_ids: device_id[]}` entries，1..16 项，每项 `device_ids` 1..32 项；按 JCS(account_id) 无符号 UTF-8 字节排序，重复 AccountId 拒绝。同一项设备不得重复，批次超限整单拒绝，不限制账号设备总数。 |
| `timeout_ms` | body | `int` | optional | 查询等待上限。 |

完整 canonical 请求上限 64 KiB。上述数组界限与字节界限同时约束本面与 §1.2.1 的跨站转发；超界整体拒绝，MUST NOT 截断 selector 或只返回前缀结果。

服务端在处理 `keys/query` 时 MUST 先认证 requester，并且 MUST 仅在 requester AccountId 与被查询 `account_id` 之间存在当前有效的授权关系时返回目录记录：至少同属一个 requester 可见且 requester 仍为 `join` 的 Realm，或存在当前 Contact／call／session 明确定义的共享上下文（Contact 场景不要求存在共同 Realm）。否则 MUST 使用与不存在不可区分的失败形态（省略该 `(account_id, device_id)` 记录或写入 `failures` 的非枚举性失败），不得让任意已登录用户枚举其它 principal 的设备存在性 / 吊销状态。

响应字段：`device_keys: array` required，每项 `{account_id, device_keys}`，内层 `device_keys` 为 device ID → `device_key_view`；`failures: array` optional，账号级失败用 exact `account_id`；`device_generations: array` optional，每项 `{account_id, generation_state}`（§1.2 第 3 条的输入）。两个外层数组按 JCS(account_id) 无符号 UTF-8 字节排序，重复 AccountId MUST 拒绝，同 core 不同 Station 不得合并。每个 `(account_id, device_id)` 的 `device_key_view` 只携带 `trust_algorithms`、`device_projection` 与 `signer_evidence_ref`（见下方 §1.2）。设备公钥、状态与 authorization/generation 坐标只在 `device_projection` 内出现一次，不在 row 或更外层重复展开。schema 见 [`keys-operations.schema.json`](../../artifacts/schemas/keys-operations.schema.json) 的 `$defs/device_key_view`；Station↔Station 面的已签 row 是另一个类型 `$defs/peer_device_key_view`。

#### 1.2 设备验签公钥目录（normative）

`keys/query` 是**跨账号** 的关系门控面。它有两个**不同类型**的 device row，不得互相替代：客户端面的 `device_key_view` 与 Station↔Station 面（§1.2.1）的 `peer_device_key_view`。

客户端面的 `device_key_view` MUST 恰以 `endpoint_bundle_ref`、`trust_algorithms`与 `device_projection` 为成员；仅远端设备必须另附 `signer_evidence_ref`，本地设备必须省略。`device_projection` MUST 恰以 `device_signing_key_did`、`hpke_key`、`device_authorize_event_id`、`authorized_device_generation`、`attested_at`、`expires_at` 与 `authorization_window` 为成员。这些值在本 row 内只出现一次。远端的外层证明包 ID 必须等于原站签署的 ID。本地直接取已验授权包 ID，按相同授权有效期和代次限制计算投影窗口。该 row **MUST NOT** 携带 origin 的 `endpoint_liveness_attestation`，客户端也 MUST NOT 把 `device_projection` 当作可转交的 portable evidence。

Station↔Station 面的 `peer_device_key_view` MUST 恰以 `trust_algorithms`、`endpoint_liveness_attestation` 与 `signer_evidence_ref` 为成员；设备公钥、HPKE、世代与授权窗口已由内容寻址锁定的 `EndpointAuthBundle`（`endpoint_bundle_ref`）及 `device_authorize_event_id` 唯一确定，不再在活性证明中重复携带。

两个 row 的 `account_id` 都由外层 entry 定位、`device_id` 都由内层 map key 定位，不是 device row 的镜像字段，MUST NOT 作为冗余字段重复出现。设备 row 不得回显 DID Document 的设备或 service authority。

`endpoint_liveness_attestation`（签名域 `ak.endpoint_liveness_attestation.v1`）是 **origin Station `H` 对 exact `(endpoint_bundle_ref, device_authorize_event_id)` 当前存活状态的闭合 6+1 字段裸 64B Ed25519 签名证明**，固定成员为 `{endpoint_bundle_ref, device_authorize_event_id, attested_at, expires_at, owner_transfer_acceptance_intent_digest?, verification_method, signature}`——其中 `owner_transfer_acceptance_intent_digest` **唯独在 `ak.realm.owner.transfer`（`purpose=realm_owner_transfer_acceptance`）的继任者设备证据上必填携带，其余全部目录与跨站转发用途必须完全省略该键**。签发端 `H` 与首次接纳端 `G` **双方均 MUST 强制核验**：`0 < expires_at - attested_at <= 30000ms`；当 `EndpointAuthBundle` 委托链（`capability_certificates`）非空时 `expires_at <= min_chain_cert_expires_at`（不超过父链与叶证书中最早到期的证书，空链锚点仅受 30s 上限约束）；按 `ak.time_tolerance.endpoint_attestation.v1` 校验签发时间（时钟容差**仅用于 `attested_at` 签发时点检查，严禁延长 `expires_at`**）且 `G_now < expires_at`；**`G` 已知的任何更晚撤权或换代围栏无条件优先拒绝**。接收站依据 `(endpoint_bundle_ref, device_authorize_event_id)` 从已解析 `EndpointAuthBundle` 与授权事实确定性恢复被省略的 7 项端点投影属性（`account_id, device_id, device_signing_key_did, hpke_key, authorized_device_generation, authorization_window`），缺包或无法解析直接拒绝首次接纳。`signer_evidence_ref` MUST 定位包含该 exact `endpoint_liveness_attestation` 与 `service_resolution` 的不可变 [`account_device_signer_evidence`](../../artifacts/schemas/account-device-signer-evidence.schema.json)，其 ref 为完整对象的 `ak:signer_evidence:<44-char-base64url>`（`0x01 || SHA-256(RFC8785_JCS(evidence))` 的 44 字符无填充 Base64URL）。跨站 `authority_forward` 的 `producer_device_evidence`（§1.2.2）使用 `forward_account_device_signer_evidence`（与同请求的 `producer_service_resolution` 绑定）；在同设备未撤权、未换代前提下，`H` 可在剩余有效窗内复用已持久化的短窗活性证明。历史响应规则见 [`history-visibility.md`](../governance/history-visibility.md)。活性证明只证明 `attested_at` 当前站点存活，用户签发权须另验 §1.2.0 的端点证书包；PCR genesis、device authorization chain 与 accepted StreamCommit 不得经 keys/query 披露。

origin Station MUST 在签发时从同一耐久读取 cut 的 PCR typed `device_authorization` / `device_generation`、exact `ak.device.authorize` Event 与其 accepted StreamCommit 验证该 exact account-device 的授权实例、generation、状态及授权有效期：当前时刻按 §1.2.0 的即签或排期规则判定已生效，且原授权 `expires_at` 非空时 `now < expires_at`；仅有缓存的 `active` 标记不能替代这项检查。缺少对应 accepted 授权 Event、时间材料无法验证、授权尚未生效或已经到期时，MUST NOT 签发可用 row。`authorization_window` 必须逐字表达原 device grant 的 not_before 与可空 expires_at。证明的短 expires_at 只限制当前查询缓存，普通消息缓存复用按 authorization_window 与关闭证明判断，不要求每条消息重签。证明的 `attested_at` 表示本次当前投影检查的时刻，证明 `expires_at` MUST 晚于 `attested_at`，且 MUST NOT 晚于原授权非空的 `expires_at`；实现自定的短 TTL 只能进一步收紧此上界，不能延长原设备授权。没有有效剩余窗口时，按下述非枚举失败形态省略 row，不得通过重签证明、刷新缓存或依赖后台过期扫描延续授权。

目录客户端、本站、跨站接收方与缓存入口在每次在线使用时均按 `ak.time_tolerance.endpoint_attestation.v1` 校验。
原站复用时 MUST 预留预计传输与消费时间，余量不足须重新验权签发。更换外层 `request_id` 不改变已签截止或产生可信的在途计时。
治理站仅可用于本次准入，不得缓存为下次授权。历史认证适用 `ak.time_tolerance.endpoint_history.v1`。

普通 Event 的历史 signer evidence 认证与当前 `keys/query` 结果验收分开。历史认证 MUST 从完整来源证据按源签名 `attested_at` 验证当时的 method、assertion 能力、签名、精确 Account/设备授权实例及原授权窗口；MUST NOT 要求接收站曾在证明短 `expires_at` 前见过该原件，也不得把本地首次观察时间增加为授权坐标。相同完整证据 K 的接收站按相同关闭集合归约，首次取得证据时短缓存已过期不制造历史 revoke 或独立 origin 重签门槛。这里使用 `attested_at` 认证源在当时作出的事实，绝不冒充本地观察时间；新的 live 操作仍核真实授权期限及已知关闭，有限期历史仍执行 authority-commit existence anchor 规则。下列新鲜度门只约束本次当前设备查询结果及明确要求它的新 key-access / Signal / E2EE 动作。

自己 Station MUST 先对远端 origin 的已签 row 验证以下全部规则，验证通过后才可把它投影成客户端面的 `device_key_view`；**MUST NOT** 把未验证的 peer row 去掉 proof 当作已验证结果交给客户端。客户端消费该 Station 的结果时，只在 `device_projection` 上执行第 2–4 项的请求、密钥、generation 和状态绑定及有效期检查，不解析 origin DID history：

1. `endpoint_liveness_attestation.verification_method` 的 controller 投影必须等于外层 `account_id.station_id`。从已验证的 Service 历史确认该 method 在 `attested_at` 有 assertion 能力，验证 §1.2 的原签名、用途与全部时限；
2. peer row 仅从已验签的 `endpoint_liveness_attestation.endpoint_bundle_ref` 取得包标识。以该 ID 和 `device_authorize_event_id` 恢复并验证 §1.2.0 的用户授权链及原授权实例。账号必须精确等于外层 `account_id`，端点必须是内层 map key 指定的 Human Device。仅从该来源取得 `device_signing_key_did`、`hpke_key`、`authorized_device_generation` 与原 `authorization_window`，只投影当前授权仍有效的设备，原样保留证明的 `device_authorize_event_id`、`attested_at` 和 `expires_at`。缺包、冲突或无法验证时不得补位。客户端 MUST 核对账号与设备均匹配本次请求的 selector；
3. `authorized_device_generation` 等于同一响应 `device_generations` 中 exact 同一 AccountId 的 `generation_state` 内的 `current_device_generation`，且 `device_generation_status = active`；
4. 已撤销设备不得返回投影。

任一条不成立时 MUST NOT 把该 row 用于 E2EE / Signal 验签或 KeyPackage claim。反枚举失败形态不变：requester 与目标 AccountId 之间没有当前有效授权关系时，MUST 省略该 `(account_id, device_id)` 记录或写入非枚举性 `failures`；revoked 或 fenced 的设备同样按此处理，MUST NOT 降级成一条缺字段的 row。

`keys/query` 的 `failures[].reason_code` 是封闭两值词表，不得扩展、细分或按内部原因分裂：目标不存在、不可见、无当前授权关系、被撤销、被 fence 或被 policy 拒绝一律使用 `device_result_unavailable`；只有「本次未能取得或验证该 `(account_id, device_id)` 的当前已签投影」使用 `device_directory_unavailable`，它 MUST 只表达调用方自己 Station 的取材结果，MUST NOT 因目标状态而出现，也 MUST NOT 携带 origin 的内部原因。后者 MAY 携 `retry_after_ms`。取材失败 MUST NOT 被渲染成省略的 row、空 `device_keys` 或空设备列表——那会让调用方把「暂时取不到」误读成「对方没有设备」。

普通 Event proof method 继续按 [`device-lifecycle.md` §5.3](./device-lifecycle.md#53-event-proof-key-resolutionnormative) 解析：它是基于已验证 principal `did` 的 DID URL；receiver 取 bare `did` 经 adapter 验证并要求其投影等于 actor/principal `did_core_id`，再要求 fragment 逐字等于 `device_id`，不得从 actor core 拼接 fragment。

human Account 设备作为 Event 实际签名方时，producer 解析只有 §1.2.2 一条规则，不按 Control／Data／actor-private 分流；event-kind registry 的 `wire_scope`、`reducer_input` 或 authority-commit 分类都不改变该规则，也不存在 Control 专用的 signer root。native unit（`registration_anchor`、`pcr_recovery` 与 `ak.device.reanchor`）继续由其专用 verifier 处理。

验证方使用 `account_device` evidence 认证 human producer 时（§1.2.2 的跨站 `producer_device_evidence`，或历史响应按签名时刻验签），MUST 验证完整 attestation 及 Service attester 历史闭包，并逐字绑定 Event actual producer 的完整 `AccountId`、exact `device_id`、DID method/key、原 `ak.device.authorize` 实例、generation 和 Event 签名时刻所在的原 `authorization_window`；live 接纳仍按 §1.2.2 独立检查当前时刻与 current generation 及 revoked/expired/fenced/pending-revoke 状态。只有 session/transport authentication、`principal` 证据、错误 Account/Station、错误 device/method、错误授权实例，或签名时刻在授权窗口外时 MUST 拒绝。它只服务 actual producer 是普通 human Account device 的 Event，不允许 Agent/Service actor 借用 human device evidence，也不放宽 Event kind、payload、holder-only writer 或 actor-private 可见性校验。

本 evidence 的完整对象、内容地址与失败矩阵由 [`ak.vector.device.account_device_signer_evidence.v1`](../../artifacts/registry/vector-registry.json) 固定；缺 accepted covering Commit、错 Service 历史 assertion method、错 ref 均不得产生可用 row，也不得作为 `producer_device_evidence` 被接纳；跨站转发的正负例由 [`ak.vector.federation.authority_forward_producer_device_evidence.v1`](../../artifacts/registry/vector-registry.json) 固定。


ordinary human current self signer 查询复用本节既有 exact-device 目录验证，自己的 Station 验证 origin
projection 后只返回本次冻结操作的公钥；不披露 PCR 授权 Commit/history。结果形状与失败边界见
[server-trusted-results §5.6](../sync/server-trusted-results.md#56-按次-current-与精确历史签名公钥)。
Contact 列表的 peer_endpoint 只提供首次 exact device selector，不代替本节 current gates。

#### 1.2.0 用户锚定的端点授权（UAA，normative）

本节各项校验均为 MUST，验证失败 MUST NOT 产生准入或密钥分发效果。本节是 Human、其自有 Agent 与受限临时端点的授权来源。见 [EndpointAuthBundle](../../artifacts/schemas/endpoint-auth-bundle.schema.json)。下文及其他章节所称设备公钥、历史 fact、可信投影和 Station 活性证明均受本节约束。投影中的公钥仅供逐字节核对，绝不单独授予身份。Realm 原生主体和 Service 不得切换到用户分支。不得以缺证、缓存未命中、旧客户端或离线为由降级。

**注册、恢复与授权连续性。** 完整 AccountId 固定。每个验证端从预期 principal 的 SCID 独立校验 did_webvh_control_proof 的连续日志、预轮换、控制签名、见证和目标版本。注册时第一代 account_generation_certificate 由注册时有效的 updateKeys 冷根签署，两个 previous 摘要均为 null。锚点必须用新设备签名钥证明持钥。授权时间不得由提供证明的服务器单方选择。注册、换代后的首设备 authorize 必须携带该代证书，换代的 reanchor 也须携带完全相同的证书。accepted_device 和自有 Agent key authorize 分别必须携带对应 endpoint_capability_certificate。同代策略更新须在 recovery_policy_set_payload 附 recovery_policy_certificate。上述分支互斥，其他主体禁止夹带。证书、Event、PoP、世代、密钥、用途、主体和控制事件引用须一致，同一接纳事务验证并持久化。密码、Passkey、OIDC 和 SessionGrant 本身只允许登录、配对引导和恢复预检，不能产生用户签名能力。

1. generation_entries 从注册世代开始，不得缺代。每项包含 certificate 和按生效顺序排列的 policy_updates（包括当前代）。后继世代严格加一，previous_generation_cert_digest 绑定上代证书，previous_policy_digest 绑定上代最后有效策略核心。摘要均为 SHA-256(JCS(原件))。首次接触须保留从注册起的授权证明，后续可复用本地逐字验证并固定的前缀。单独 did_root 签名或前代摘要不能截断策略历史。旧日常委托可从当前包剪除，保留门限见证和历史验签原件。
2. initial_recovery_policy 与每次 recovery_policy_certificate.policy 必须是同一次已签 RecoveryPolicy 的确定投影。policy_digest 承诺完整策略，方法和参数逐项一致，缺省冷却为零，无到期为 null。methods 中存在 trusted_recovery_service 即标 enterprise_custodial，否则标 self_custodial；不得根据本地时钟改写模式。首代策略由注册冷根承诺。后续策略按完整账号持续递增，换代不重置，原样继承时摘要和版本均不变。同代变更必须附 recovery_policy_certificate，按 previous_policy_digest 连续验证；每次换代（世代号 ≥ 2）两槽证书的 initial_recovery_policy 必须逐字等于紧邻上一代最后有效策略核心，取其末次 policy_updates[].policy，无更新则取其 initial_recovery_policy。previous_policy_digest 必须为该核心的 SHA-256(JCS)。任何改写均在接纳前零写入拒绝，离线验链也必须拒绝。策略变更只允许换代前后独立提交同代 ak.policy.set。不得通过撤销再发布、过期、重锚或改托管属性绕开旧策略。沿用 [`recovery-policy.md` §1.1](../identity/recovery-policy.md#11-policy-生命周期) 的认证新鲜度、双签、CAS 和事务检查。
   - 受理托管恢复策略时，services 内的 authorization_verification_method 必须逐项唯一，即使 audience 或 service_id 不同也不得复用。每个方法的 bare DID 经登记适配器投影后必须精确等于本项 service_id。
   - 当且仅当 authority_proof.method 为 trusted_recovery_service 时必须带非空 recovery_service_audience，其他方法禁止携带。服务签名覆盖去掉 signatures 的完整证明，故该 audience 进入签名。验证者将 signer_kids[0] 的 bare DID 投影、recovery_service_audience 与完整 signer_kids[0] 分别匹配上个有效策略的 service_id、audience 和 authorization_verification_method，必须唯一命中。
   - 当且仅当任一世代证书或策略更新包含上述托管证明时，endpoint_auth_bundle 顶层必须携带 service_resolutions，使用 [认证服务解析原件](../../artifacts/schemas/identity-resolution.schema.json#/$defs/authenticated_service_resolution)，按 service_id 升序去重且恰好覆盖所引用的全部服务。该数组计入 endpoint_bundle_ref，位于各证书签名外。远端与客户端首次接收也必须独立验证原生方法历史及有效窗口。换代取 certificate.issued_at，策略更新取 policy.not_before，在该精确截点导出对应验证方法的 Ed25519 公钥并验证 signatures[0]。禁止使用今日在线公钥或 H 的验签结论替代。无法核准时拒绝，不得推进高水位。
   - 仅可缓存验链后的 endpoint_bundle_ref 与服务、方法、历史截点及公钥的静态绑定，每次使用仍须检查本地高水位与分歧。RecoverySession 的 challenge、trusted_recovery_service_proof、会话凭据和 proof_summary 仅限 PCR 私有验证，严禁放入公开证明。
3. 普通改策略或换代必须在原策略有效窗口、冷却和撤权规则下，满足**变更前**允许的一种完整方法。禁止锚点凭日常签发权单签改策略。did_root 仅在显式启用时核对签发时 DID 有效根；recovery_unlock 仅使用未失效的登记钥；trusted_recovery_service 核对精确服务、方法、audience、挑战与授权，不能由 H 替代。device_quorum 逐一核对原策略列名的不同有效人类设备，至少 min_device_count 票，按签名顺序逐一提供上代对应委托链（锚点为空链），禁用重复钥、撤权设备、Agent 和跨方法拼票。其他方法恰好一签且见证数组为空。恢复交易的原挑战、会话与验收证据仍按 PCR 私有验证；外部验证的是签署的授权连续性，不把公开证明当作可执行恢复请求。
   发布空方法集表示撤销。过期或已撤销策略不能授权恢复，也不得用于 account_generation_certificate。紧接空策略重新发布非空策略时，previous_policy_digest 仍必须绑定紧邻空策略。authority_proof 必须按最近非空策略的方法、签名和门限验证；以新策略 not_before 为验证时点，严格早于最近非空策略的 expires_at，不得引用更早的策略。此用途仅批准修改，不恢复世代、会话或旧权限。

   此种恢复策略证书 MUST 另带闭合的 republication_device_approval={approver_device_id,capability_path,signature}，其它策略更新不得携带。审批者必须是同账号现世代有效人类设备：原锚用空路径，普通设备用 1–2 跳 EndpointCapabilityCert 完整路径，在新策略 not_before 核绑定及每证书 not_before <= 时点 < expires_at；该签名不得当作旧策略 device_quorum 见证计数。签名使用 ak.endpoint_auth.recovery_policy_republication_device_approval.v1，对完整证书 RFC 8785 JCS 原像移除 authority_proof.signatures 和 republication_device_approval.signature；旧权威签名仍按原证书签名域覆盖其原审批对象。H 与 PCR 在同一 CAS 核批准者及委托路径在接纳截点仍有效、未撤权，并按 `ak.time_tolerance.policy_republication.v1` 验证新策略的已签生效起点；原发布的一次性批准仍须在自身有效窗口内。静态历史验证不得代替接受时复核；原样重试返回已接纳原结果，不重新批准或更新原截点。无合格因子则拒绝，并在撤销前提示可能永久失去恢复能力。
   更新与重发仅在同一份已验证 RecoveryPolicy 的 `not_before == issued_at` 时使用该双向窗口，包括空方法集撤销。证书投影缺少 `issued_at` 时必须核对原签策略，不能从摘要推定。若为排期或无法证明即签，禁止在 `not_before` 前落盘，须到时重新验证；不得提前替换旧策略或创建待生效槽。旧策略冷却、世代及撤权检查均满足后才可原子切换。
4. 按 AccountId 持久化已验 DID 版本与头摘要、世代与锚证书摘要、policy_revision 与策略核心摘要、已知撤权。仅在整套验证成功后原子推进。实时操作不得低于任一已知高水位，前缀必须与已固定历史一致；同代不同锚或同版本不同策略分别冻结为 account_generation_equivocation 或 recovery_policy_equivocation，保留冲突证据，禁止后到覆盖。历史验证不回写当前权限。没有独立新鲜度依据时不能声称已取得全网最新策略。

**证书与授权生效。** 世代证书 `issued_at`、端点证书和设备授权窗口的 `not_before` 分别适用
`ak.time_tolerance.generation_cert.v1`、`ak.time_tolerance.endpoint_cert.v1` 与 `ak.time_tolerance.device_window.v1`。
仅签名原件可证即签即用时，接纳、当前投影及历史核验才可在各自截点使用对应的未来容差。
例如批准 Event 绑定同一证书和窗口，且签发即生效的 `not_before` 等于已验批准签发时刻。
不得以候选 PoP 时间或收件时间补造签发时刻。显式排期、缺少可验证区分依据时 MUST 满足 `not_before <= cut`。
任一父授权在截点未生效、过期或撤销，或子窗口越出父窗口均 MUST 拒绝。历史截点不得改用今日时钟。

**端点签发和换机。** 锚点为深度 0，无委托证书。仅深度 0 或 1 的有效人类设备可批准，逐跳核对同账号同世代、issuer_device_id、前一跳签名钥和深度加一。身份由末张 endpoint_subject 确定，空 capability_certificates 仅代表本代人类锚点。禁止设备自签循环和重复设备。所有二级端点、Agent 和临时会话没有转签权。二级人类设备可发起请求并提示可用签发设备确认。Human 绑定设备、Ed25519 签名钥、X25519 HPKE 钥及去重升序算法，钥为无填充 base64url 原始 32 字节。Agent 还必须验证 owner 与 Agent PCR 的当前控制关系、agent_id、key_id、方法、scope 的 JCS 摘要、audience 及动作。session_endpoint_digest 绑定会话端点公开标识的 JCS SHA-256，不得包含 bearer 材料。临时会话仅可使用明确允许的 scope，禁止 MLS、备份和控制授权。证书不得混入昵称、型号、地址或配对秘密。

- 签发端冻结七项候选投影并发起双签时写入 not_before，按 `ak.time_tolerance.certificate_signing.v1` 限制预签，接纳端须按下述即签或排期规则核验起点，并严格早于 expires_at。人类及 Agent 最长 90 天，临时会话最长 24 小时，子窗口完全包含于父窗口。父级过期、待撤或已撤立即阻断依赖它的路径。独立换发须重新核准。续签双方及接纳站重验当前世代、状态、作用域和持钥，禁止按同钥静默恢复失权设备。锚点离线期间仅未到期有效路径可用。
- 换机或锚点失陷按原恢复策略推进世代并隔离整个旧代。用户逐项确认幸存设备和 Agent，在线者可在同一事务双签新证书。离线者只保留原站受限待确认记录，不生成生效授权；上线后核对已确认的原公钥与身份，完成新世代持钥签名和新锚点批准再接纳，无需重新扫码。拒绝复活已撤或疑似失陷钥。无合格签发者时暂停并提示恢复。不得自动继承旧群叶、历史解密权或 Agent 业务权限。
- 所有 UAA 转录为 UTF8(登记域 + LF) || JCS(投影)，Ed25519 原签名编码为无填充 base64url 64 字节。锚点 PoP 去掉 anchor_device_pop_signature 和 authority_proof，候选 PoP 仅取 account_id、device_generation、endpoint_subject 和 candidate_issued_at。签发人仅剥离 issuer_signature，覆盖其余全部证书字段和候选原签。换代和策略批准保留 method、签名人有序方法清单及见证，仅剥离各签名值。signer_kids 按验证方法 UTF-8 升序去重，signatures 数量必须相等且按下标对应。签名覆盖整个 authority_proof，仅删除 signatures 数组。具体投影见 [转录注册表](../../artifacts/registry/proof-context-registry.json)。不得复用旧世代、旧窗口或其他用途的 PoP。

**冻结与双签。** 候选端先从 `onboarding.v1`（或恢复／重确认前缀）验证当前 `device_generation`，按 UTF-8 字节序预先排序并去重 `algorithms`，再以 `ak.endpoint_auth.capability_candidate_pop.v1` 直接签署四项候选对象 `endpoint_capability_candidate = {account_id, device_generation, endpoint_subject, candidate_issued_at}`。验签方须直接对收到的原件验签，**严禁先改写／重排 `algorithms`、补默认值或保留任何从旧七／八项 `endpoint_capability_proposal` 重建候选证明的回退分支**。签发人核对账号、当前世代、完整端点和原签后确定签发设备、深度及证书窗口，签署包括候选原签和候选时间在内的完整 `endpoint_capability_certificate`。需要交换候选对象的重确认流程以四项 `endpoint_capability_candidate` 的 JCS SHA-256 为 `candidate_digest`，不能用该摘要代替持钥证明。

接收方及客户端核验候选签发时间时 MUST 对配对创建使用 `ak.time_tolerance.candidate_issue.v1`，对首次发证与重确认交换使用 `ak.time_tolerance.candidate_exchange.v1`，且证书起点仍须单独通过下述即签或排期检查。人类配对、自有 Agent 和重确认首次接纳均要求 `delegation_depth == parent_depth + 1 <= 2`，并满足 `accepted_at < min(candidate_issued_at + 900000ms, parent_cert.expires_at?, cert.expires_at, flow_request_expires_at?)`。上界取所有适用项中最早者，等号拒绝。父链各层须在接纳时有效。精确重试只重放冻结结果。历史核验缺乏私有请求期限时分项报告已核实证书窗口与不可核请求窗口，不得宣称已核验私有请求期限。

- 人类配对在 `create.v1` 一次性冻结 `target_proof`（无 `device_generation`）与 `candidate_pop`（含 `device_generation`），直接进入 `ready_for_claim`；批准设备经同账号认证 `resolve.v1` 只读预览或 `claim_code.v1` 取回双证明并独立验签后，在一次用户确认下直接调用 `approve.v1` 完成双签证书与 `ak.device.authorize` 原子提交。
- 自有 Agent 交付运行钥声明后，控制者把候选连同完整 agent_key_scope 交给 Runtime。Runtime 核准 key_id、方法、目标、运行钥及范围的 JCS SHA-256，再回交持钥签名。外部交付不授予业务权。
- 换代后逐项核准的幸存端点登记 pending_reconfirmation，绑定账号、新代、旧端点身份、原始公钥指纹与冻结投影。上线端点以原私钥持钥认证，仅可取本人记录、新代锚点前缀及回交持钥签名。独立验链且新代严格前进后方可签名。新代合格签发者复核批准记录与双签，拒绝未列入清单及已撤端点。未完成前绝不授予业务会话或发言权。
- 当前人类签发设备经会话和 DPoP 向原站 `POST /_arkret/self/endpoint-reconfirmations/register` 登记已逐项批准的候选。站核验签发设备、前代已授权身份、原公钥、未撤销状态与当前代。相同投影可取得当前回签；只有过期候选才可重新冻结，旧签名不可沿用。
- 旧端只可向原站 `POST /_arkret/gate/station/endpoint-reconfirmations/exchange`。每次用原 Ed25519 私钥对 `UTF8("ak.endpoint_auth.reconfirmation_holder.v1" + LF) || JCS(请求去掉 holder_signature)` 签名，包含账号、端点、时间与随机 32 字节无填充 base64url nonce。每次（含重试）均须核验 holder_signature 与绝对时间差不超过 60 秒。原站 MUST 原子绑定已验证主体、操作、nonce、Idempotency-Key 和规范请求，至少保留至签名失效。跨意图复用或同键异请求必须拒绝。相同请求重试仍须通过当前资格门，仅返回原结果。只读时省略候选摘要与候选证明签名，仍须提交 holder_signature，回交时两项同时提供，必须与冻结投影一致。每次重新检查批准和撤销状态，未知或不匹配统一返回 not_found。
- 旧人类设备重确认的终态由新代合格设备在原账号主控流签署 ak.device.authorize，authorization_binding_kind 为 reconfirmation，authorized_by 为签发设备。必须携 endpoint_capability_certificate，禁止顶层 device_signature。接纳站与历史验证方独立验证旧设备 candidate_pop_signature、新代签发设备 issuer_signature 与 producer_proof，按 ak.endpoint_auth.capability_candidate_pop.v1 域复核候选四项投影。账号取 Event actor，设备、签名钥、HPKE、算法、世代、签发者和有效期必须与证书逐项相等，新代至少为 2。不得附带 pairing_proof_context、pairing_challenge_transcript_digest、recovery_session_id 或 account_generation_certificate。站在同一接纳事务检查原批准、旧公钥指纹、未撤销状态、逐字一致的 pending_reconfirmation 与双签及 900 秒交换窗，原子消费该记录。不得使用普通配对或旧代签名作为重确认。
- 两命令要求 Idempotency-Key。相同身份、幂等键和规范请求只能有一次状态效果，不得以重试替换已确认签名；交换以签名请求的 SHA-256(JCS) 摘要作为幂等键，登记以 candidate_digest 绑定冻结原文。响应交付候选原件与完整当前代空委托前缀，省略 `candidate_digest`。交换请求携带摘要时，接收方必须从响应的 `candidate` 重算摘要并与请求核对。仅允许长期人类设备与自有 Agent；临时会话不得重确认。

- 仅经 DPoP 与 session_grant_cnf_jkt 绑定且未过期的 RecoverySession 自读交付 current_endpoint_auth_bundle，账号及最后一代与会话一致，capability_certificates 为空。从第一代重验完整控制链与恢复策略并对照本地前缀，重算 previous_generation_cert_digest 与 previous_policy_digest，按旧策略批准后才能签下一代、换锚和初始设备授权。不得据此取得旧锚或业务权限。

**交付和验证。** endpoint_bundle_ref 为 `ak:endpoint_bundle:<44-char-base64url>`（`0x01 || SHA-256(RFC8785_JCS(bundle))` 的 44 字符无填充 Base64URL），外层字典不入摘要。查询、转发、复制、历史读取、领包和名册在现有响应或请求携带 endpoint_auth_bundles，按 ID 升序唯一，精确覆盖所需未缓存原件，不得夹带无关账号。known_endpoint_bundle_refs 只表达请求者已持有的原件，不表达权限。仅在已明确缓存时可省略原件，引用始终保留。超过既有页限不得截断证明。明确缓存只免原件传输，不省略签名引用。活性证明在原需验站签的边界验证；self 不重复交付站点私有来源，本站须先验站签，客户端另验用户链与本地围栏。目录、转发证明、KeyPackage claim 和 signer 结果涉及上述用户端点时必须绑定该 ID，服务签名覆盖绑定。相同上下文所有引用一致。对缓存只复用静态验链；缺证、异文、冲突、身份或权限不符一律拒绝，不更新状态。

成员站接收[创世首包](../sync/authority-commit-log.md)时，按 `known_endpoint_bundle_refs` 的精确命中取静态已验缓存，未命中只取 `endpoint_auth_bundles` 中唯一匹配原包。核对字典键、事实引用和重算 ID，按签署事实 `F` 的分支执行 `VerifyUserAuthBundle`：Human 设备事实（`account_device_historical_signer_fact`）保留原设备授权 PCR 提交时间 `F.accepted_at`（同站创世 `F.accepted_at <= genesis_commit.committed_at`，跨站私聊创世满足 `ak.time_tolerance.content_fact.v1`），先在原授权截点 `F.accepted_at` 完整验证完整账号、SCID、`did_webvh_control_proof`、从第一代起的连续世代及恢复策略摘要链、至签署端点的委托链、候选与签发双签以及证书有效窗口，再独立核验该世代与委托证书链在创世业务提交截点 `genesis_commit.committed_at` 仍有效且未到期（严禁篡改 `F.accepted_at` 或重签原件消除时间差）；Owned Agent 运行端事实（`agent_runtime_historical_signer_fact`）保留 `F.accepted_at == genesis_commit.committed_at` 并在该截点执行 `VerifyUserAuthBundle`。导出的 32 字节公钥须与签署事实逐字相符并验通创世原签。创世提交后的设备撤销、自然过期或账号换代不追溯否定原签；成员站本地若已先固定同一账号更高世代或更新策略前缀，仅核对两者的公共前缀一致性，不得将较早历史包误判为回滚，但公共前缀内的同代异锚、同版异策或控制链分叉必须分别按 `account_generation_equivocation`、`recovery_policy_equivocation` 或控制分叉失败关闭，禁止覆盖已固定前缀。只固定历史静态前缀，不要求今日 `VerifyServerLiveness`，也不授予任何当前实时权限。

接纳站、复制站及最终客户端分别执行 VerifyUserAuthBundle。独立导出终端公钥，核准完整主体、方法、端点、用途及原授权坐标，验证实际 Event.producer_proof 或 SignalEnvelope.proof。实时接纳、续签和新秘密分发另需 VerifyServerLiveness，核对 H 对精确 ID 和请求上下文的未过期 active 证明、现有 PCR 与群权限、所有时间窗及本地围栏。历史读取按原 Commit、fact 与原提交切面验证，不使用今天的活性替代历史证据。静态正确不等于当前获准。

规范向量包括 `ak.vector.endpoint_auth.uaa_chain_and_compaction.v1`、`ak.vector.endpoint_auth.multi_generation_recovery_policy.v1`、`ak.vector.mls.leaf_credential_all_entrypoints_guard.v1`、`ak.vector.federation.governor_forged_and_backdated_signer_rejection.v1`。

**恢复策略原签设备授权路径。** [`recovery-policy.md` §1.1](../identity/recovery-policy.md#11-policy-生命周期) 的受限策略读必须在已验世代链中定位首次引入该策略完整投影的世代。修订号 1 取第 1 代，否则取唯一在 `policy_updates[].policy` 中引入该投影的世代。后继世代的原样继承不改变原签字节、签署世代或验签锚点。原签者为该原始世代的锚设备时，`policy_signer_capability_path` 必须为 `[]`，取该世代的 `anchor_signing_key`。冷根可以签署世代证书，禁止代签策略本体。

普通人类设备原签时，路径必须恰为所属世代锚点至签署设备的唯一最短委托链，按父子顺序一至两张证书。逐张核对完整账号、所属世代、从 1 连增的 `delegation_depth` 和 `human_device` 主体，核对 `issuer_device_id` 并从世代锚公钥起逐跳验通 `issuer_signature` 和每张证书的 `candidate_pop_signature`。末证书设备必须逐字匹配原签 `verification_method` 中已验 DID 后的设备片段。每跳均须满足 `not_before <= policy.issued_at < expires_at`，另有接纳时点时按 `ak.time_tolerance.endpoint_cert.v1` 核验接纳窗口。事后撤权或自然过期不追溯否定已接纳且未被替换的策略原签，也不恢复设备当前权限。

#### 1.2.1 跨站 peer 设备目录查询（normative）

`keys/query` 的目标 AccountId 的 `station_id` 不是本 Station 时，本 Station MUST 通过
`ak.peer.keys.read.lookup.v1`（`POST /_arkret/peer/keys/lookup`）向该 exact `station_id` 取材，验证后把受限
typed 结果放进同一个 `keys_query_response_body`。客户端 MUST NOT 直接调用任何 peer 面，本 Station MUST NOT 转发
客户端的 SessionGrant、DPoP 或任何本地 bearer；peer 调用只使用本 Station 自己的 RFC 9421 service signature 与
`Source-Service-ID` / `Destination-Service-ID` / `Content-Digest` header profile；
该 operation 绑定 canonical 合同的 `ak.http_signature.scenario.service_to_service.v1`，
覆盖集与时效窗口（共享的 `ak.http_signature.freshness.v1`）的判据与数值见
[`../sync/service-http-binding.md` §8.1 / §8.3](../sync/service-http-binding.md)，本节不复制。

**既有操作已覆盖的范围（normative 盘点）**：`ak.peer.keys.keypackages.command.claim.v1` 是跨站单次 MLS 材料的
**唯一**原子领取合同；跨站 Event 接纳所需的 producer 设备证据只随 `authority_forward` 携带（§1.2.2），不经任何
peer 读取面交付。本节只负责它们都不覆盖的那段：**跨站设备公钥与信任状态目录的只读取材**。

请求字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `request_id` | `id:request` | required | 调用方 Station 为本次取材生成的稳定 id；destination 只用于关联与限速，不建立 durable ledger。 |
| `requester_account_id` | `AccountId` | conditional | 与 `requester_actor_id` 恰选一项；本分支为发起查询的 exact 完整账号，其 `station_id` MUST 逐字等于已认证 `Source-Service-ID`。destination MUST NOT 从 principal 分量、路由或会话推断它。 |
| `requester_actor_id` | `ActorId(kind=realm)` | conditional | 与 `requester_account_id` 恰选一项，只允许完整 Realm ActorId。仅用于 `mls_group_admission`，且 relationship 必须是该 actor 所属 Realm 的 `realm_membership`。 |
| `purpose` | `enum(e2ee_message_encryption, mls_group_admission, call_media, realm_owner_transfer_acceptance)` | required | 本次取材的用途；destination 按用途独立判定授权，不得按最宽用途一次性放行。 |
| `relationship_basis` | closed XOR | required | `{kind:"realm_membership", realm_id}`、`{kind:"contact"}`。 |
| `device_key_selectors` | `array` | required | closed `{account_id: AccountId, device_ids: device_id[]}` entries，1..16 项、每项 1..32 个 device；账号排序、唯一性和设备去重同 self，单选用途仍限一账号一设备。每个 `account_id.station_id` MUST 逐字等于已认证 `Destination-Service-ID`。 |
| `owner_transfer_acceptance` | object | optional | 所有者转移的 intent 与 acceptance 配对提交。 |

完整 canonical 请求上限 64 KiB，完整响应上限 512 KiB；超界整体失败，不得截断或分页。常规目录响应为 closed
`{request_id, requester_account_id?, requester_actor_id?, device_keys[], device_generations[]?, failures[]?}`，
请求与响应的两个 requester 字段均必须恰选一项，显式 null、双填、漏填一律拒绝；响应逐字回显请求的
`request_id` 与完整 requester 分支。本面的 device row 类型是 `peer_device_key_view`——origin 自签的
`endpoint_liveness_attestation` 与 §1.2 所列的 `endpoint_bundle_ref`、`trust_algorithms`、`signer_evidence_ref`；`failures[]`
与 `device_generations[]` 的形态与 §1.2 逐字相同。

destination MUST 在读取任何目标状态**之前**完成 transport 认证与 header/body 绑定，然后独立判定授权，
MUST NOT 采信调用方自报的关系：

- `realm_membership`：完整 requester ActorId（Account 分支投影为 account ActorId）与每个目标 `account_id` 在该 exact `realm_id` 上都是 destination
  自己 accepted 状态下的 current effective joined member。
- `contact`：目标账号自己当前 effective 的对 `requester_account_id` 方向 Contact head 授予的 scope 满足本次
  `purpose`——`e2ee_message_encryption` 需 `direct_message`，`mls_group_admission` 需 `invite`，`call_media` 需
  `voice_call` 或 `video_call`。该分支 MUST NOT 要求存在共同 Realm；反过来，requester 单方面的 Contact 事实、
  历史成员身份、目录命中或 Consent quarantine 都不构成授权。

Realm requester 分支的来源必须是该 Realm 经完整 authority bundle／连续交接链及 fresh current assertion
验证的当前治理 Station；不能仅比较 RealmId、AppletId 或相信来源自报。来源治理方在发起前验证真实
Realm Device、授权实例／generation、当前安装／grant、双 gate 与实际 Realm scope。
MLS 执行仍只按既有 `ak.mls.commit`、membership 与 policy 规则；本分支不新增 Bot 专用权限、审批或角色。
它不授予成员准入、目标设备授权或任何管理权。目标仍仅限普通 Account Device selectors，不开放 Realm
Bot 或桥接网关设备目录、私有控制流或 Contact／call 用途，不转发设备凭据。

**Owner-transfer successor 的有限当前来源（normative）**：`purpose="realm_owner_transfer_acceptance"` 仍使用本 operation／请求／响应。它额外 required closed `owner_transfer_acceptance={intent,acceptance}`，两项分别为 `realm_owner_transfer_acceptance_transcript` 和原 successor detached signature；其它 purpose 必须省略此对象。本用途只接受 `requester_account_id`、同目标 `relationship_basis={kind:"realm_membership",realm_id}` 及恰一个完整 successor Account／一个 Device selector。intent.actor_id 必须是该 exact requester Account；intent.scope_ref.realm_id 与 relationship Realm 必须一致，目标必须逐字等于 patch.controller_actor_id，Device 必须等于原 acceptance.verification_method fragment。Contact、Realm requester、批量 selector、别名 principal 或错 Station 均不得进入此用途。

A 为原作者自己的 Station，C 为 successor 的 Account Station，G 为治理 Station。只能 A 以原 requester Account／Source-Service-ID=A 正当查询 C；G 不得假冒 A／创建 GovAccount，也不新增私有路径。C 在自己的真实当前 PCR／Account cut 独立核双方 current joined membership，并按 [capabilities §3.2](../authz/capabilities.md#32-首发-grant-的-issuer-自身权限上界normative) 核 successor 的 native Human Account Device、原授权／generation／未撤销／生命周期、原 Device key scopes 与原 successor Ed25519 签名；proof.created_at 与当前判定时点必须均在原 authorization_window。该有限用途不要求 prospective 已有 root action；不知道原 scopes 或分类不能凭签名数学正确放行。

C 全部通过后签发闭合 6+1 字段 `endpoint_liveness_attestation`，其中必填携带 `owner_transfer_acceptance_intent_digest=SHA256(JCS(intent))` 并由 C 的裸 64 字节 Ed25519 `signature` 覆盖；其余全部目录与普通跨站转发用途必须完全省略 `owner_transfer_acceptance_intent_digest`（不得串为 null）。不回传 raw scopes、用途镜像或 verified bool。C 与接收站 G 双方均强制校验 `0 < expires_at - attested_at <= 30000ms`、非空链 `expires_at <= min_chain_cert_expires_at`、按 `ak.time_tolerance.endpoint_attestation.v1` 校验签发时间（仅容忍签发时点微偏、不延长 `expires_at`）及 `G_now < expires_at`，G 已知任何更晚撤权／换代围栏无条件优先拒绝；它是 C 的短期当前活性观察，不是分布式租约或即时全局原子性。

A 按现 Service resolver 独立取得 C 在 attested_at 合法的 method-native resolution，保留 C attestation 原字节，组成现 closed `AccountDeviceSignerEvidence` 并计算本次完整 wrapper 自己的精确 ref。C 的 peer row.signer_evidence_ref 承诺 C 原先存的 wrapper；A 的合法 resolution bytes 不同时，本次 wrapper ref 也不同，MUST NOT 套用 C 原授权 ref／裁剪原像／重签 C。无法合法取得历史方法或有 unknown／surplus 来源则保持不可用，不添加按 ref 私有查询或完整响应镜像。

仅 `ak.realm.owner.transfer` 的 authority_forward 单 Event 分支 required `successor_device_evidence`，类型是上述完整 evidence；其它 kind／MLS／atomic／replication 禁带。G 独立验 C 身份、原历史方法／原签、完整 Account／Device／generation／window、exact intent digest 与 successor 签名，原作者 producer_device_evidence 保留原实际作者语义。G==A 也须走同一真实 C 来源门，C==A 可复用现本地同 cut PCR 检查。在最后全部接纳锁／等待后重核 now 严格早于 C.expires_at、原 authorization_window 与所有已知 terminal；过窗必须回滚并重取本既有用途，不能延长原证据，亦不得持业务锁跨站 RPC。原 root／current／approval／quota 门保持。 W1 与原 Device authorization_window 必须同时覆盖已签 Commit.committed_at 及最终锁后 actualNow，按 `ak.time_tolerance.owner_transfer.v1` 分别检查两截点的签发上界，两截点均严格早于 `expires_at`。必须先取材／验真再冻结 candidate 时间；candidate 不满足时整体退出原 prepare 循环，用实际时钟重新构造／重签完整 candidate，不得只改时间／ID／签名或 bump 未来，原 Event／B proof 保持。历史验真按原接受 Commit 时间核原 W1，不要求今天仍 fresh。

证明只绑定有限 intent，不签后发 EventId。新尝试可刷新 C／primary transport evidence，但原 B proof 和 A 完整 Event 保持 byte-identical。单 Event `forward_body_digest`／业务幂等前像在原排除 producer_device_evidence 的基础上另排除 successor_device_evidence；HTTP service authentication 的完整 body digest 不排除此成员，atomic／其它原投影不变。否则 30s 后刷新来源会与同一旧 Event 自冲突。exact 已 accepted Event 在新准入时效检查前返回原 outcome，当前 HTTP 身份／披露权限独立。

first acceptance 必须在原事务把本次 C 原签／Service resolution 的完整实际 wrapper、自身精确 ref、原 B proof／intent 与 accepted Event／Commit 耐久绑定；不得在 replay 覆盖为新的 C core。治理 handoff／备份恢复沿既有私有原件／审计来源机制承运，不新增 authority ledger。`Commit.producer_signer_fact_digest` 与现 signer-key query 仅对应实际作者 A，不能冒称它们可返回 B 历史 key。B 历史材料无法合法获得时，相关独立验签／审计返回原不可用，不取 current 新 key 解释旧接受；不发明未登记公开历史查询接口。

判定通过的每个 `(account_id, device_id)` 返回完整已签 `peer_device_key_view`。**未通过、目标不存在、不可见、已撤销、
已 fence 或 policy 拒绝一律收敛为同一形态**：省略该 row 或写入 `reason_code=device_result_unavailable` 的
`failures` 项；destination MUST NOT 用 HTTP 状态码、响应大小或 per-target reason 区分它们，并 MUST 对
`(Source-Service-ID, 完整 requester 分支)` 与 `(Source-Service-ID, target account_id)` 分别限速，不得按裸 principal 合并不同身份。transport
认证失败在读取任何目标状态前返回通用 `unauthenticated` / `signature_invalid`，对任意 selector 完全相同。

调用方 Station 对每条返回 row MUST 执行 §1.2 的四条验证；任一条不成立、peer 调用失败、超时、签名不可验证或
超出预算时，MUST 就该 `(account_id, device_id)` 写入 `reason_code=device_directory_unavailable`，MUST NOT
省略成空结果、MUST NOT 沿用过期缓存、MUST NOT 延长任何 attestation 的 `expires_at`，也 MUST NOT 用裸缓存
公钥补位。结果只按 `(requester AccountId, 自己 Station 会话)` 缓存，账号或 Station 切换、已知撤销与 generation
变化立即失效；迟到响应不得安装到另一个会话。常规目录查询的 destination 不对结果重新签名；调用方 Station 验签 origin 自己签的
`endpoint_liveness_attestation` 并验证用户授权链之后，按 §1.2 第 2 条形成客户端面的 `device_projection`，并原样转交
同一个 `signer_evidence_ref`，不得代签、重建或补造证据闭包，也不得把 attestation 或其 proof 交给客户端。

Realm requester 的材料只用于这次 exact MLS 设备核验，不进入普通账号会话缓存。来源治理方必须将
设备授权 Event 与实际 KeyPackage／LeafNode 签名 key 按 [`mls-keypackage-claim.md` §1.2](./mls-keypackage-claim.md#12-跨-station-原子-claimnormative) 精确绑定，最终交付前重核实际
Realm Device／scope 的当前门及材料时限。治理交接后由已验证的新治理方重新认证，ActorId 不变；
旧治理方不因历史身份继续取得此读取权，响应 requester 代换或材料不可验证均失败关闭。

本操作 MUST NOT 恢复客户端 DID resolver、远端 attestation 历史重放或任何私有服务端 API；它也不披露 PCR
genesis、authorization chain、StreamCommit 或目标的 Realm/Contact 清单。

实现 MUST 通过 [`ak.vector.device.peer_directory_lookup_blinding.v1`](../../artifacts/registry/vector-registry.json)
与 [`ak.vector.device.directory_unavailable_not_empty.v1`](../../artifacts/registry/vector-registry.json)：前者证明
不存在／不可见／无关系／已撤销／已 fence／policy 拒绝在响应体、状态码与时序上完全同形，且 transport 认证在读取任何
目标状态前判定；后者证明取材失败与"对方没有设备"是两件事，且不得靠缓存、空列表或延长有效期掩盖。

#### 1.2.2 真实 Account Device producer 解析（normative）

普通 Account Device 签署的 Event 使用本节 producer 来源合同，不按 Control／Data／actor-private 或 event kind 分流；本节只证明真实 Device 来源，不新增业务 kind 或 operation 权限。native unit（`registration_anchor`、`pcr_recovery`、`ak.device.reanchor` 以及 [`device-lifecycle.md` §5.3](./device-lifecycle.md#53-event-proof-key-resolutionnormative) 的 managed Device authorize）继续由各自专用 verifier 处理，不适用本节。

治理 Station 接纳真实 Account Device producer 的 Event 时，MUST 解析实际签名方（有 `executed_by` 时取它，否则取 `actor_id`）的 exact `AccountId`、`device_id`、签名 key、授权实例（`device_authorize_event_id`）、generation 与状态，并 MUST 在 commit 位置独立判定 membership、capability、policy 与领域 revision；设备证据只证明 exact signer 在该 generation 的授权来源，不替代这些判定。取材只有两条路径：

- **同站**：producer 的 `account_id.station_id` 等于本治理 Station 时，MUST 在接纳事务的同一耐久 cut 读取本地 PCR 的 `device_authorization`／`device_generation` current state（[`device-lifecycle.md` §5.5.1](./device-lifecycle.md#551-device-authorization-current-state-的封闭-valuenormative)、[`device-lifecycle.md` §5.5.4](./device-lifecycle.md#554-generation-result-与-genesis-同批登记normative)）完成解析；请求不携带任何设备证据。
- **跨站**：否则 MUST 且只能使用 `ak.peer.events.command.submit.v1` 的 `authority_forward` 分支携带的 `producer_device_evidence`。session、transport 认证、`keys/query` 结果、缓存公钥、`principal` 证据或其它 Service attestation 都 MUST NOT 替代它。

**载体**：`producer_device_evidence` 位于 `peer_submit_request_body` 的 `authority_forward` 分支，与 `event_submission`、`mls_submission` 并列，类型为 [`forward_account_device_signer_evidence`](../../artifacts/schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence)，与 §1.2 一般目录的根定义严格分开；其它两个分支 MUST NOT 携带它。它的有无完全由 Event 决定，不是可选字段：实际签名方是 Account 且 `proof.verification_method` 的 fragment 是 `ak:device:` 形态时 MUST 携带，其它情况（例如 Agent、Service 或 principal controller method 签名的 Event）MUST NOT 携带；MLS submission 以其 Commit Event 的实际签名方为准。schema 只能表达分支归属，“由 Event 决定必带或禁带”由治理 Station 在解析 producer 后检查，缺失、多余或形状错误均以 `schema_violation` 零写入拒绝。

**MIMI 请求预像（normative）**：`ak.peer.mimi.message.command.submit.v1` 的跨站 Account Device 分支复用该证据类型。原站和治理站 MUST 对完整 MIMI 请求仅删除顶层 `producer_device_evidence` 后取 RFC 8785 JCS 的 SHA-256，始终纳入其它字段与原签 Event。加密槽有无均按这一个预像，目标绑定到已认证的 Destination-Service-ID。详见 [`mimi-interop.md` §7](../extensions/mimi-interop.md)。

**原生来源与职责（normative）**：角色 MUST 从 accepted PCR purpose 与真实原授权来源判定，不得按 DID、proof fragment、Applet 标签或裸历史 fact 猜测。Human 沿原 regular／accepted_device 授权。缺失、冲突或未知来源 MUST 零写拒绝，不得借 Human Account 行、缓存 current key、Service transport 或 controller／Agent method 补位。

origin MUST 在同一锁定 PCR cut 验完整 producer Event／本人 Device 签名及自己负责的 current Device 门。多资源与 MLS 逐真实资源验证，不跨 pair 拼接，不把 metadata 当资源归属。governor MUST 独立验证 current membership、真实 Service lineage／terminal child、Applet／安装、Policy／管理与动作审批、quota 及领域 revision；Realm actor 不进入本 Account forward 分支，按 §1.2.2.1 验证。origin 的设备 cut 不代表远端业务 current cut。两站的职责 MUST 求 AND。

**生产（forwarding Station A）**：A 是 producer 的 account Station。每次新转发前，A MUST 在同一耐久 cut 重查原生授权与当前状态。仅当同一设备授权实例仍有效，且满足 §1.2 全部时限和用途要求时，才可复用同一份普通 `endpoint_liveness_attestation`。A MUST 为每个原件独立组装 `event_authorization`，附上本次 `producer_service_resolution`，先持久化完整证据与引用，再对本次请求作 Service 签名。不得以目录 row 代替转发证据。设备已不可用时拒绝转发；暂时无法取材时返回 `temporarily_unavailable`。丢失响应时，可逐字节重放原 body。

**验证（治理 Station B）**：B MUST 在任何写入前完成下列全部检查，任一步失败即零写入：

1. 已认证的 `Source-Service-ID` 等于实际 producer 的 `account_id.station_id`，且等于按 `producer_service_resolution` 解析的 Service；
2. 用本请求的 `producer_service_resolution`验证 `attested_at` 的 assertion method、Station 身份与活性签名，按 §1.2.0 独立验证用户授权链；
3. 满足 §1.2 的活性、用途和撤权优先规则。按签名中的包 ID 与授权 Event ID 还原同一授权实例，核对 `event_authorization.authorization_ref.event_id` 等于该授权 Event ID；
4. 核对 `event_authorization` 的实际 Event、签名 method、目标 Service、转发摘要与原站 PCR 坐标。原授权窗口须覆盖 Event 创建、签名和首次接纳时刻，设备仍有效；
5. 还原的账号、设备与实际 producer 及 proof fragment 精确匹配，使用授权链锁定的设备公钥验证完整 producer proof。

**幂等**：exact 重复的 Event 先返回原 outcome，再检查证据时效。过期证据不会把已提交的 Event 改判为失败；A 为同一 Event 现签新证据的新尝试同样返回原 outcome，不产生第二个 `StreamCommit`。尚未被接纳的 Event 仍按上述五步判定。

**留存**：B MUST 在接纳事务内持久化完整 evidence 与其 ref，仅供审计；本节不新增任何读取面。历史 replay 以 B 的 `StreamCommit` 与治理权威链为准，不重验 attestation 时效。

**非治理接收方**：`committed_replication` 成员 Station、邀请投递接收方与其它非治理的 committed Event 消费方不执行本节的**实时来源准入与服务器活性重验**（不携带或重验 `producer_device_evidence`／`VerifyServerLiveness`，不调用跨站设备目录查询，也不重放远端 PCR 或入群前 Realm 授权闭包）；但凡消费普通 Human Account Device 签署的 Full Event（含 `ak.peer.invites.command.submit.v1` 的定向 `ak.invite.create`），它们仍 MUST 按 [`../sync/federation.md` §3](../sync/federation.md) 在任何本地或持有人写入前同时核对：producer proof 自身一致、治理 `StreamCommit` 签名及其签发方为当时的 current governance Station、适用的连续性或精确事件绑定、随附不可变 `producer_signer_fact` 与 `producer_signer_fact_digest`，以及用随附或已验缓存的唯一匹配 `EndpointAuthBundle` 在历史授权切点 `producer_signer_fact.accepted_at` 执行 §1.2.0 静态 `VerifyUserAuthBundle` 并以导出公钥验真 `producer_proof`。producer 为本站托管账号时同样按原不可变历史授权事实与原包静态验签，不得以今日 PCR 当前状态改写历史判断。

**错误码**（全部复用已激活码；同站由治理 Station 从本地 PCR 判定，跨站的撤销、撤销待定与 fence 由 A 在现签前判定，B 只从证据判定其余各项）：

| 情形 | 码 |
| --- | --- |
| 证据缺失或多余、形状错误 | `schema_violation` |
| 签名、key 或 Service 历史不符；来源 Station 不符 | `signature_invalid` |
| 设备未授权、窗口外或证据过期 | `device_unauthorized` |
| 已撤销 | `device_revoked` |
| generation 被 fence | `device_generation_fenced` |
| A 暂时无法取材 | `temporarily_unavailable` |

该风险由本节 UAA 双重验证阻断。恶意站点隐瞒已签旧状态的限制见[服务器威胁模型](../security/server-threat-model.md)。

本节正负例由 [`ak.vector.federation.authority_forward_producer_device_evidence.v1`](../../artifacts/registry/vector-registry.json) 固定。

#### 1.2.2.1 Realm actor 业务来源（normative）

Realm Bot 或桥接网关的身份、Device 与业务治理位于同一所属 Realm，首次接纳直达当前治理方。
其来源是本 Realm 控制流的真实 accepted control／Device 状态，不再附 foreign Account managed provenance。
业务复制与历史验签只携原 Commit 固定的最小 realm_device fact，不披露混合控制流坐标。
详见 [Realm actors §8](../extensions/realm-actors.md#8-exact-控制材料与历史验签)。

#### 1.3 客户端设备信任（normative）

`ak.self.keys.read.lookup.v1` 对本站设备只读已验设备投影，MUST NOT 为裁剪响应签发或写库 `account_device_signer_evidence`。跨站原件仍须先验证便携证据再投影，peer lookup 与 authority_forward 继续按各自合同签发和留存。

客户端信任自己已认证 Station 确认的 exact account-device 当前授权投影。远端 origin Station 的 attestation 及其 assertion key/history 由自己 Station 验证；客户端不执行 DID/PCR 历史验证，不将任意服务直接返回的设备公钥视为本账号服务器结果。跨站目标的取材由自己 Station 按 §1.2.1 完成；客户端 MUST NOT 直连 origin Station 的 peer 面，也 MUST NOT 把自己的 SessionGrant / DPoP 交给任何其它服务。

客户端 MUST 核对请求的完整 AccountId、device_id、密钥、generation、状态和有效期，并保留 KeyPackage/MLS/消息认证与 [`device-trust-and-recovery.md` §2.1](./device-trust-and-recovery.md#21-verification-checkpointnormative) 的带外 verification checkpoint。服务器确认授权不能将未带外确认的新设备或替换密钥标为用户已验证。缓存按账号/自己 Station 会话隔离，已知撤销或 generation 变化立即失效，不越过 `expires_at`。收到 `device_directory_unavailable` 时，客户端 MUST 把该 `(account_id, device_id)` 视为**本次不可用**并保持等待或重试，MUST NOT 解释为该设备不存在、已撤销或对方无设备，MUST NOT 据此降级加密、跳过收件人或推进任何带外验证状态。

客户端把 `keys/query` 结果落到本地 authoring 授权状态时，只 MUST 保存这份可信 self 投影及后续确实使用的 `signer_evidence_ref` 与时态；**MUST NOT** 把未签名的 `device_projection` 填进任何声明为完整签名证据的位置，特别是 `producer_device_evidence` 或任何 `account_device_signer_evidence` 位置——`signer_evidence_ref` 所指对象始终是 origin 那份含完整 attestation 的不可变 evidence。重启恢复按同一规则从 durable 状态重建，不得用缓存投影冒充证据。若某个 self 入口实际承担 portable evidence 交付，该入口保持完整；本节只裁剪不承担交付的 `keys/query` 普通结果。

跨账号查询不得披露 PCR genesis / authorization chain / StreamCommit。服务间 attestation 继续是 origin 可归责的已签载体；客户端无需复制其历史证据闭包。

**部署内当前设备门。** 仅当部署已允许查询时，消费方按 `ak.time_tolerance.private_current_device.v1` 核 `PrivateCurrentDeviceResponse.linearized_at`，
签名 MUST 绑定本次请求签名及 `intent_digest`，请求前启动单调计时并在准入消费时检查，禁止跨请求复用。
肯定响应且 `delegation_depth > 0` 时，必须有 `min_chain_cert_expires_at` 且响应截止不得晚于它。
锚设备空链和否定响应允许缺省该字段。否定响应永不授予权限，已知撤销、待撤、换代立即优先。


## Foreign Account Device event authorization source (Normative)

本节定义 Human Account Device 跨站 `authority_forward` 的活性来源（[`forward_account_device_signer_evidence`](../../artifacts/schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence)）；Realm Bot 或桥接网关直接由所属治理方核验私有控制状态，不使用此来源，逐角色遵守 §1.2.2 原生授权与职责。`forward_account_device_signer_evidence` 由闭合 6 字段 `endpoint_liveness_attestation`（普通转发与 MIMI 严禁携带 `owner_transfer_acceptance_intent_digest`，可在 `<= 30000ms` 剩余有效窗内跨连续事件复用而不重签）、同请求的 `producer_service_resolution` 以及携带单事件与原站 PCR 历史授权四坐标的 `event_authorization`（`{event_id, verification_method, destination_service_id, forward_body_digest, authorization_ref, revision, governance_generation, accepted_at}`，满足 `authorization_ref.event_id == endpoint_liveness_attestation.device_authorize_event_id`）组成，剥离了已被随附／已缓存 `EndpointAuthBundle`（`endpoint_bundle_ref`）及 `device_authorize_event_id` 唯一锁定的 7 项重复端点属性。

签发站 `H` 与首次接纳治理站 `G` **均 MUST 在各自边界强制核验**：`0 < expires_at - attested_at <= 30000ms`；当 `EndpointAuthBundle` 委托链非空时 `expires_at <= min_chain_cert_expires_at`（任何寿命 `<= 30s` 但晚于父证书／叶证书最早到期点的证明，`G` 首次接纳必拒）；按 `ak.time_tolerance.endpoint_attestation.v1` 校验签发时间（容差仅用于签发时间微偏校验，绝不延长 `expires_at`）且 `G_now < expires_at`；**`G` 已知的任何更晚撤权或换代围栏无条件优先拒绝**。`G` 依据 `(endpoint_bundle_ref, device_authorize_event_id)` 恢复完整 7 项端点投影并校验实际 `Event.producer_proof`，缺包或坐标冲突首次准入零写入；已接纳 Event 的精确重试仍按原账本恢复，不重验活性时效。外层请求完整性与目标绑定继续由 `H -> G` 的 RFC 9421 `service_to_service.v1` 实时签名与 `Content-Digest` 保障。



## 2. Applet Device Delegation

Applet Realm Bot 或桥接网关使用所属 Realm 私有控制流上的端点集合。创建及替换均需端点持钥证明和 Service 原签，按 [Realm actors §5](../extensions/realm-actors.md#5-devicehttp-与业务身份) 验证。不得以 Account Device 操作修改该集合。


## 3. Applet受限设备的无session认证与scope资格

Bot 或桥接网关的设备请求认证 **MUST** 按 [Applet integration §18](../extensions/applet-integration.md) 的applet_managed_device HTTP签名、closed metadata和operation allowlist执行。泛称device proof不构成其它self operation的认证例外。设备creation provenance不等于全局liveness：每个业务scope独立验证active installation与原签设备scope，撤创建scope不自动撤其它合法scope。范围扩大须重新验证安装、显式授权及端点资格；human/Agent SessionGrant合同保持。

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.applet_managed_device.v1 -->

`@method`, `@target-uri`, `@authority`, `arkret-managed-device`, `destination-service-id`, `content-digest`, `idempotency-key`。body有则content-digest，有幂等键则idempotency-key；签名参数与时窗沿canonical common contract。

<!-- END ak-http-signature-covered-set -->

### 3.1 原签 scope／action 配对（normative）

按当前安装和有效授权导出该端点的 effective_scope 与 actions 配对。各项仅含一个 Realm scope 和该范围内已登记的动作。不得跨范围组合。

实际请求所需的每个 `(effective_scope, action)` MUST 在同一个原签项中命中。一个请求需要
多个 action 时须全部命中该 scope 项；多个资源／queue item／Event 则分别验证全部实际 scope。
`A/X + B/Y` 不授权 A/Y 或 B/X。每个条目仅授权所列 Realm 中的操作。
此合同不授权 Sidecar：Sidecar 有独立参与及披露合同，MUST NOT 借其 parent Realm 安装、
metadata 或 `ak.event.read` 放行。新增支持必须先正式登记合同。

目标资源的 scope MUST 来自权威 Event／对象／stream／signed MLS group／KeyPackage claim／
原 durable queue item 或 Blob 的真实用途绑定，且 metadata.effective_scope MUST 与之相等；
同一次请求含异 scope 内容时应按 exact scope 分请求，不得用调用人自报值替代资源归属。
Realm 的 Strand、Message、附件及 MLS 材料按各自已接纳的原始 Realm 核验；
公开 signer／历史依赖仍须绑定本次合法业务所需的最小引用，不授予私有 PCR 全流。
未知、缺失、冲突或无法权威确定的归属 MUST fail closed，不按 Realm 默认补全。

**首次 Blob 用途建立**：Realm Bot 或桥接网关首次上传时尚无引用该 Blob 的 accepted 消息。
仅在此创建阶段，已签 `metadata.effective_scope` MUST 解释为拟创建目标；治理方 MUST 独立解析
accepted Realm，核上传 body 的 owning Realm 与已签范围一致，并在同一授权 cut 核当前成员、
原签 scope／上传 action、Device 实例／generation／期限、当前安装、E2EE 同意、管理 Policy 与配额。
不得把 metadata 自报目标当作已验证归属。接受事务 MUST 同时保存 Blob metadata 与不可变私有上传
绑定：完整 BlobRef、exact ScopeRef、实际 Realm Actor、原 Device／authorization 实例及接受时间。
同 BlobRef 重试 MUST 保留原绑定，不能改 scope、上传者或原授权实例；已有 Blob 缺此绑定时不得按
Realm 默认补建或覆盖其它合法来源。跨 scope 使用仍须遵守附件重新加密／重新上传规则。
绑定只证明存储用途，不授发布、读取或管理权；后续提交另验内容动作，读取另验 accepted 内容来源、
history 与当前全部门。绑定随 Blob 和私有接纳账本治理交接，不增加 wire 字段、权限或审批。
本例外不改变普通 Account 上传合同，也不向 Blob storage 提供完整附件 descriptor、MLS 密钥或正文。

### 3.2 已登记 operation 的配对消费（normative）

唯一机器映射为 [applet-managed-authority-registry](../../artifacts/registry/applet-managed-authority-registry.json)
的 `device_authentication.operation_scope_rules`，必须与当前 operation allowlist 一一对应。
`all_actions` 要求同一 scope 项含全部 actions；其中 Blob presign/get/head 同时要求自身服务动作与
`ak.object.read_content`。Blob upload 要求自身服务动作，提交其引用时另验实际内容动作。
普通 read／stream（包括 KeyPackage claim/query、Device queue list、MLS／signer／current／
Event／snapshot）均要求实际目标 scope 的 `ak.event.read`，并保留 membership、history、
parent 上界及内容读取的 `ak.object.read_content` 附加门。`submitted_business_actions` 从每条
实际 Event 的正式 action 映射或完整 MLS submission 派生所有所需动作；MUST NOT 把 self/events
operation 字符串当作任意 Event 权限，禁止以 Device 提交新增 Device、扩权或管理员控制。

`device_control` 只登记五个窄例外，不铸造通用业务 action：upload 只发布本人 Device、exact scope
绑定的 KeyPackage，须该 scope 原签项、有效安装及原 E2EE 同意；revoke 只收回本人原 KeyPackage；
consume 只消费本人已经验证并耐久接收的 exact Welcome／claim receipt；ACK 只确认本人已合法交付的
exact durable items；material 只读取本人 exact Device 授权原件，不授其它控制原件或历史回放。这些分支均须 exact scope 原签项、原 Realm Actor／Device／authorization 实例及各自原生
签名／幂等合同；revoke／consume／ACK 可在安装失效后仅作收权／完成旧交付，不返回新群材料或新内容。
queue list 及每个新 item 始终逐 scope 执行当前全部交付屏障。

受管 Device 不得访问账号备份，DeviceAuthorize 不得签入 `keys.backup.*`。

配对命中只证明原 Device 授权上界，不替代 HTTP allowlist、current Device／generation／期限、
各操作实际适用的 membership／history、当前安装与 Policy；这些条件 MUST 求 AND。普通业务还必须独立验证
实际业务 grant。撤销 A 安装不误撤
独立合法的 B；新增 B 安装不扩展只签 A 的 Device。扩 B 必须由 Principal 原签 replacement authorize，
候选 Device 再签包含完整新列表的原 possession transcript，沿所属 Realm 私有控制流的 generation／revision CAS 接纳。
不新增签名域或预像，typed current 原样保留该列表；历史 accepted 事实按原时点和原授权实例复验。

`ak.vector.applet.device_scopes.v1` 用真实合法 ScopeRef／动作执行正反例，向量输入见 [paired scope fixture](../../artifacts/fixtures/applet-device-scope-fixture.json)。

原签 managed forward 闭包的正负验收由 [`ak.vector.realm_actor.contract.v1`](../../artifacts/registry/vector-registry.json) 固定。


## 4. Realm actor 管理材料

Realm Bot 或桥接网关的 current、控制原件及 exact 结果只通过
[Realm actor material](../extensions/realm-actors.md#8-exact-控制材料与历史验签)披露。
不存在跨 Applet Account Station 的 source 包或 Device scope confirmation。
原管理 Service 身份可作材料读取认证，不可替代主体控制方法或 Device 原签。
