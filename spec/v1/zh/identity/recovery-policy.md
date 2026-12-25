---
title: Recovery Policy & Compromise Response
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

**恢复授权连续性。** [用户锚定端点授权](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative)适用于人类及自有 Agent。恢复策略发布与换代须分别满足本章原有接纳程序和旧策略授权。空策略停用与重新发布适用 [`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative) 的修改权限制。首版注册以外的增删因子、降门限、变更托管、撤销及重建均不得由锚点单签绕过旧条件。did_root 仅在已启用时可恢复。自有 Agent 还需逐项重验业务 scope 和控制关系。

## 1. Recovery Policy

Recovery policy 是 PCR control state。Genesis policy 只能由 founding accepted device 签发；后续 policy 的发布、轮换与撤销只由 current generation accepted device 签发，并必须受 `policy_revision` ratchet、accepted StreamCommit 与 generation fence 约束；v1 不定义以旧 policy 的 `device_quorum` 多签授权 policy 更新的路径。DID Document 中任意 verification method、账号登录或服务端 transport identity都不能单独授权 policy 更新。

### 1.1 Policy 生命周期

原账号 Station 通过 ak.operation_bundle.station.recovery.v1 提供恢复策略读取，以及恢复会话创建、读取和提交证明。恢复会话操作必须使用专用 recovery_session grant 与匹配的 DPoP，精确绑定 grant id 和 cnf.jkt。恢复策略读取按持有者及受权的读取合同验证 SessionGrant 与 DPoP。Human PCR 的治理代始终为 0。

**账号边界（normative）**：recovery policy、proof、session 与 device re-anchor 只恢复其绑定的 exact
AccountId，MUST 遵守 [`common-fields.md` §4.2](../models/common-fields.md#42-主体引用字段)。另一 Station
上相同 principal 的账号、设备授权、PCR 或 session 没有替代效力；持有相同 DID control key 也不产生
跨账号恢复权。显式启用的 DID-root proof 仍须完整满足目标 Account 自己的已接受 policy 与 transcript，
MUST NOT 将其解释为另一账号的权限继承或跨 Station 迁移。原 Station 永久停止服务不提供跨 Station
re-anchor 出口。

Recovery policy 的所有发布、轮换和撤销均进入 PCR control stream。签名设备必须满足 `authorized_device_generation == current_device_generation` 与未撤销状态；`signature_proof` 只承载该设备的单一签名。

Policy 签名输入固定为 `UTF8("ak.identity.recovery_policy.signature.v1\n") || RFC8785_JCS(policy 的全部实际存在顶层成员，排除 signature_proof)`。schema 允许的 optional 成员出现时自动进入投影，缺席时省略；只有 schema 明确允许 `null` 的位置才能保留 `null`。wire 上不携字段名清单，receiver 不得按调用方自报清单缩小投影。

- **publish**：首次发布或后续无中断更新。新 envelope 的 `policy_revision` MUST 严格大于当前 accepted policy 的 `policy_revision`（单调性以完整 `account_id` 的已接纳策略历史为范围，新 `policy_id` 接替旧策略时继续递增，不得重置计数，违反时拒绝 `recovery_policy_revision_not_monotonic`），`supersedes_id` MUST 引用前一份 `policy_id`（首版为 `null` 且 `policy_revision=1`）。
- **rotate**：用于更换 `methods[]` 中的 key、成员设备或恢复授权方；出现的成员自动进入上述完整 policy 投影。轮换期内的 in-flight recovery session（参见 [`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery)）MUST 使用其 `issued_at` 时点的 policy；服务端 MUST 拒绝跨 policy 版本拼接材料。
- **revoke key**：当某把 `recovery_unlock` key 被怀疑泄露时，policy holder 发布只更新该 entry `revoked_at` 的 rotate envelope。receiver MUST 拒绝任何 `revoked_at != null` 的 entry，即便签名本身有效；该拒绝 MUST NOT 影响同一 policy 中未被撤销的其它独立 OR 方法。
- **revoke policy**：唯一显式形式是发布下一版本 `methods=[]`；它使未完成 session、尚有效 publication lease 和尚未 accepted reanchor 全部失效。后续只有发布新的 active policy 才能恢复。`expires_at` 表达自然过期：到期不得创建或推进恢复 session，也不得新接受恢复 publication；它不是另一种撤销编码。普通 rotate 允许未被显式撤销且未过期的 in-flight session 继续使用创建时 frozen policy；不得跨版本拼接材料。 session 授权消费 MUST 重查该完整 AccountId 的 accepted policy 历史；一次明确 revoke 不能被后续重新启用 policy 消除。session verified 转换、backup unlock/delete、恢复 transaction step 与首次 reanchor 接纳必须把该检查和相应写入置于同一共享耐久事务边界，使用与 policy 发布一致的账户锁序；仅 HTTP 预检查不足以阻止并发撤销。`recovery_unlock` key 的显式 `revoked_at` 必须对尚未 accepted 的恢复及时生效，不能借 frozen snapshot 绕过泄露撤销。已接受的 reanchor 不因事后 policy revoke 回滚。

**唯一方法来源**：signed policy 只有 `methods[]`，tag 每种最多一条，v1 的封闭四项是 `did_root {}`、`recovery_unlock {keys[]}`、`device_quorum {min_device_count,member_ids[]}`、`trusted_recovery_service {services[]}`。每个 entry 是独立 OR 恢复方法。device_quorum 必须按不同有效设备去重并满足 2 ≤ min_device_count ≤ n。trusted_recovery_service 的 `services[]` 之间也是 OR：恰好一条 entry 的 `service_id`、`authorization_verification_method` 与 `audience` MUST 与提交的授权逐字相等，没有跨 entry 门限，也不存在部署级恢复签发方；不能用 DID Document membership 或任意字段“提及”替代。did_root 只声明 opt-in，由 DID history/pre-rotation 验证当前 root，不钉一把跨代静态 root，也不接受设备 key 代替。一个方法的证明不得拼给另一个方法凑门限。

`recovery_unlock` proof 的唯一 key selector 是其已签名 `verification_method`。接收方 MUST 在 session 冻结的
accepted policy/policy_revision 中按该 DID URL 逐字选择**恰好一条** `recovery_unlock.keys[]` entry，并在 session
`created_at` 检查其算法、公钥、`not_before` / `expires_at` / `revoked_at`，同时按本节撤销规则重查后继显式撤销；
零条或多条匹配都 fail closed。不得从 current DID Document、current policy、调用方自报公钥或 deployment
fallback 选 key。proof 与其 signature-independent body 均不携 `recovery_secret_ref` 或 `unlock_commitment`：前者
没有 policy/session 中的规范映射，后者只是任何人都可对已签公开 transcript 重算的无密钥 hash，不增加持钥、
freshness、authorization 或 replay protection。`signature` 是唯一持钥证明，并覆盖完整
`generic_recovery_transcript`；其 proof body 只删除 `signature`，不得以 null 或兼容别名替代。

publication authority、UI 与 session verifier MUST 从该 entry 同源派生：rule id = kind，role 固定 identity_recovery，action 固定 ak.device.reanchor；recovery_unlock 的 issuer = active keys、门限 1；device_quorum issuer 来自该 accepted basis 上 member_ids 对应 active device methods、门限 min_device_count；trusted service issuer 为 `services[]` 的 exact `authorization_verification_method` 集合、门限 1；did_root 从 accepted DID history 取 root authority。排序去重与有效期检查在计算 authority_set_digest 前完成。衍生 rule 不是 policy 中第二份可编辑配置。

**可执行性与失败合同**：v1 没有通用 approval AND 层、announcement 等待或部署级支持矩阵；`min_approvals`、`announcement_required`、`attestation_required` 与服务 k-of-n 都不是 v1 wire 字段，实现 MUST NOT 复活它们。
policy 的唯一附加约束是顶层 `cooldown_ms`：出现即 MUST 执行，接收方 MUST 拒绝在恢复会话 `created_at` 起未满该毫秒数时提交的 proof。 冷却必须短于 900 秒。发布时无法留出完成窗口按不可执行策略拒绝。创建时以策略、原凭据和会话最早到期为界，冷却加完成预留须严格小于剩余时间，不得截断等待或续命。

**后续发布批准**（仅 `policy_revision >= 2`）：客户端先签出完整的 `ak.policy.set` Event，然后以当前 Human Device
Standard SessionGrant 和针对 Account Authority 的 DPoP 证明调用
`POST /_arkret/gate/account/recovery-policy-approvals`。Account Authority 只从自身仍活动的
认证会话判断新鲜度，最后一次成功认证距签发不得超过 300 秒；签发或续期 SessionGrant
不刷新该时点。签发端从 grant 的权威记录派生完整 AccountId、Station、授权 Device 和
持有者 JKT，并核对目标 Human PCR。批准的有效期不得超过 120 秒、对应 grant 的有效期
或原认证新鲜度截止点中的最早者。批准签名使用该 issuer 在 Service DID 中登记的
Account Authority assertion key，签名转录与闭合字段见 `recovery-policy.schema.json`。

客户端用同一 grant、针对 Station 的新 DPoP 证明及原签 Event，通过
`POST /_arkret/self/events` 携带 `recovery_policy_approval`。Station 直接比对 grant
引用、JKT、Device、Account、目标 Station、PCR、Event ID 及完整已签 Event 的
JCS SHA256；发布方与当前代有效 Device 的授权、策略 CAS 和原有双签名检查仍适用。
批准只对 `ak.policy.set` 且 `value.schema=ak.schema.recovery_policy.v1` 的 Human PCR
分支有效。其余 Event 以及 managed Device、Service、peer 和 batch 入口不得接纳此载体。
持有者通过当前来请求的认证后，相同批准与原始 Event 的精确重放返回原签 StreamCommit。
首发必须在批准有效期内，Station 在接纳事务中按 issuer 与 approval_nonce 单次消费并保留私有证据。失败不消费
批准或推进 PCR。仅签发响应丢失且 Event 尚未发出时，原持有者可用同一 grant 与新 DPoP 为同一签名目标重取新批准，重新核验新鲜度及全部期限。已提交结果不明只按原批准及原 Event 恢复。更换批准不得产生第二次接纳。

发布（publish / rotate）时接收方 MUST 拒绝自身不可执行的 policy，而不是接受后在真正恢复时才暴露：`device_quorum.min_device_count` 大于去重后的有效成员数、`recovery_unlock` entry 的有效期或 `backup_hpke` ref 自相矛盾、`trusted_recovery_service` entry 的 `authorization_verification_method` 的 controller 投影不等于同 entry 的 `service_id`，都 MUST reject，且这一类**发布期**拒绝 MUST 使用 `failed_precondition`——它判定的是这份 policy 自身不可执行，不是某次恢复证明与 policy 不匹配，MUST NOT 复用下文的 `recovery_policy_mismatch`。**恢复执行期**的四类失败必须稳定可分且只使用 [`error-code-registry.json`](../../artifacts/registry/error-code-registry.json) 已登记的 code：不支持用 `recovery_proof_kind_unimplemented`（501），policy 不允许该 kind 用 `recovery_proof_kind_not_allowed`（409），授权条件未满足（冷却未到、门限不足、逐字匹配失败、设备未授权）用 `recovery_policy_mismatch` / `recovery_policy_device_unauthorized`（409），签名不验证用 `signature_invalid`（401），失效或撤销用 `recovery_policy_revoked`（409）与 `auth_expired`（401）。已签的约束 MUST NOT 被静默忽略：无法执行时 fail closed，不得把多因素授权降级成单因素。部署能力仍复用既有 ServiceDescribe 能力声明与协商，MUST NOT 另建第二套恢复策略来源或方法支持矩阵。

恢复权限只授权受限 reanchor/unlock，MUST NOT 自动授予历史内容解密、active backup 删除或任意内容发布；高风险删除仍执行 [`key-backup.md` §1.8.1](./key-backup.md#181-高风险删除的-challenge-与-canonical-delete-intent-transcript) 的独立 intent 与权限条件，历史内容解密仍以 MLS 与 backup envelope 自身的授权与密钥要求为准。恢复通过不等于备份或历史消息已恢复。

创建请求必须绑定完整账号与受限 grant，尚无会话标识及服务端挑战。内联证明只按 [`device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 绑定完整 possession、当前已生效政策引用、下一设备世代、发布上下文、受众、一次性 nonce 和时间窗；仅限冷却期为零且该单因子足以独立授权。

异步提交端点 `ak.self.recovery_session.proof.command.submit.v1` 的四类因子（did_root / recovery_unlock / device_quorum / trusted_recovery_service）的 session state 与 proof transcript MUST 绑定 exact closed `account_id: AccountId {principal_id, station_id}`，以及 `(policy_id, policy_revision, recovery_session_id)`；create wire 不接受旧顶层 `principal_id`。接收方 MUST 要求 `account_id.station_id` 等于自身 authenticated service DID，并以完整 pair 选择唯一 lifetime PCR lineage，unknown/wrong-service/mismatch fail closed。不绑定的 proof MUST `recovery_evidence_unbound`。Device recovery 场景还 MUST 使用 [`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 定义的 canonical transcript，其字段集同时绑定 create `request_id`、认证该 create 的 `recovery_session` SessionGrantRef、该grant 的 `cnf.jkt`、`requesting_device_id`、`requesting_device_public_key_did`、`trust_domain`、`identity_model="pcr_policy"`、`device_generation`、session `challenge`、session `created_at` 与 `expires_at`；`device_generation` 必须等于 PCR current device generation，且不得由 DID `versionId` 推导。RecoverySession get、proof submit、backup unlock与RecoveryTransaction首次create MUST出示同一原issuer grant ref/JKT；transport grant、session state 或 proof transcript 任一 binding 不同都必须 `recovery_evidence_unbound`。`did_root` 仅在冻结 policy 显式启用时成立。

**恢复发布权限快照。** 仅本账号已认证的人类设备会话或本账号未过期、未撤销且 DPoP `cnf.jkt` 匹配的受限 RecoverySession grant 可调用 `GET /_arkret/self/recovery-policy`。匿名及跨账号分别拒绝 401、403，禁止通过匿名探测暴露因子、公钥或设备世代。存在 `active_policy` 时必须同时返回 `account_id`、`recovery_policy_ref`、`evaluated_at`、`authority_stream_head` 和同一 PCR 切面的 `current_device_generation`。流头检查点必须直接使用标准 `CommitStreamHead` 三元组，`stream_ref` 限该账号的 PCR Realm 流，`stream_position` 和 `commit_id` 对应评估时的最新已提交位置。外层 `evaluated_at` 是切面的唯一时间戳。缺字段或附带任何额外字段均按 `schema_violation` 拒绝。至少一条规则可执行时必须同时给出 `publication_authority_context` 和 `publication_authority_context_digest = "sha256:" + lowercase_hex(SHA-256(JCS(publication_authority_context)))`，否则两者均省略。

受限读不设部分披露模式。无权读取原件者返回 401 或 403，不得披露策略是否存在、摘要或方法。已授权但没有已接纳策略时返回 200 和 `active_policy: null`，省略切面、世代束、原签路径与发布上下文。其余已授权读取均返回 200 和完整原签 `active_policy.policy`，包括 `methods: []` 的显式撤销策略，撤销时省略发布上下文及其摘要。接收方必须逐项比对摘要与原件的 `policy_id`、`account_id`、`policy_revision`、`trust_domain`、`supersedes_id`、`issued_at`、`expires_at`、`methods` 及顶层账号和策略引用。原件缺失、字段冲突或投影不一致按协议校验失败拒绝，禁止签署证明、创建会话或构造交易。

策略原签方法固定为原始发布世代已授权人类设备的 `<principal_did>#<ak:device:...>`。创世后所有变更只允许通过独立的同代 `ak.policy.set` 提交完整原件、`recovery_policy_certificate` 及 self 提交所需 `recovery_policy_approval`，验签及重算投影后与 PCR 提交原子持久化。换代必须原样继承上一代最后有效核心及其摘要，不允许随换代改变策略。跨代验签始终从首次引入该投影的世代追溯原签设备，禁止使用后继世代锚点替代。

当 `active_policy` 非空时，受限读 MUST 在同一 `authority_stream_head` 切面交付 `current_endpoint_auth_bundle` 和 `policy_signer_capability_path`。前者包含从创世至 `current_device_generation` 的完整世代、策略更新及匹配的 `did_webvh_control_proof`，顶层 `capability_certificates` 固定为 `[]`。后者只含策略原签设备的最短历史授权路径，禁止携无关设备或另报裸公钥。`active_policy=null` 时两项均 MUST 缺席。

签署内联证明、提交异步证明或构造恢复交易前，候选端 MUST 先以交接确认的 SCID 和 DID 离线验证上述世代束，包括创世冷根签名、历代 `previous_generation_cert_digest`、`previous_policy_digest` 和每次 `authority_proof`。链尾世代号必须等于 `current_device_generation`，链尾策略与重算的 `active_policy.policy` 核心投影（含 `policy_digest`）必须逐字节相等。已取得的交接世代束必须是同账号历史前缀，已知证书和策略更新不得替换、回退或分叉。再依 [`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative) 核验原签路径，仅用由该链导出的唯一受权公钥在 `ak.identity.recovery_policy.signature.v1` 域验通完整策略原签。任一步失败立即中止。

候选恢复端必须以经认证且匹配 DPoP 的 Account Authority 交接中 `binding.state="bound"` 的 `binding.principal_control_realm_id` 为独立 PCR 锚点。必须核验绑定 DID 投影等于 `principal_id`、目标 Station 的已认证服务身份等于 `account_id.station_id == audience_id`，并与已有本地 PCR 固定值逐字一致；不一致时本地中止，禁止覆盖。公开 DID 文档、匿名或跨账号解析不得披露此值，受限恢复凭据不得获得普通目录、内部解析审计或普通 PCR 流读权。

每次恢复读取必须校验完整账号、已接纳策略原签 `signature_proof`、流头及发布授权内外 `scope_ref` 所属 Realm 与独立锚点一致，并重算发布授权 JCS 摘要。不得从同一响应自证 PCR。跨次读取、冻结恢复会话和恢复收据前驱必须同流，位置回退、同位置异提交或分叉必须在签署内联或异步证明、提交恢复交易前中止。仅严格前进时可重新获取最新切面并重算准备参数。Station 在策略查询、会话创建、查验、证明和恢复交易创建时必须逐字核验受限授权元数据中的 PCR 与本站账号权威记录一致，冲突一律 `409 recovery_evidence_unbound`，零写入。

流头示例如下。

```json fragment
{
  "authority_stream_head": {
    "stream_ref": {"kind": "realm", "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"},
    "stream_position": 7,
    "commit_id": "ak:stream_commit:AQMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"
  }
}
```


读取使用 `evaluated_at`，创建使用 `created_at`，同一次求值不得混用时刻。外层 `authority_commit_id` 与内层 `source_commit_id` 均为 `active_policy.acceptance_basis_commit_id`，普通 PCR 流头推进不改变该值。内外 `scope_ref` 均为该账号的 PCR Realm。内层策略固定使用 `ak.schema.authority_set_policy.v1`、`ak.authority_set.recovery.identity_reanchor.v1` 与 `principal_control`；外层及每条规则仅允许 `["ak.device.reanchor"]`。每个已声明方法产生至多一条规则，`rule_key` 为方法种类。

| rule_key | issuer_role | 签发者与门限 |
|---|---|---|
| device_quorum | accepted_device | 当前世代已接纳、未吊销且授权窗覆盖求值时刻的政策成员，使用已验证主体 DID 与设备 ID 构成的 `<principal_did>#<device_id>`，门限 `min_device_count` |
| did_root | identity_recovery | 当前已验证 DID 文档中有效的根控制或恢复方法，门限 1 |
| recovery_unlock | identity_recovery | `not_before <= T < expires_at` 且未到 `revoked_at` 的解锁方法，门限 1 |
| trusted_recovery_service | identity_recovery | 全部登记的 `authorization_verification_method`，门限 1 |

每条规则内 `issuers` 按 `verification_method` 的 UTF-8 字节去重并严格升序排列。仅省略不同签发者数量未达门限的规则。保留规则按 `rule_key` 的 UTF-8 字节严格升序排列。所有规则均不可执行时，创建必须以 `409 recovery_publication_authority_invalid` 零写入拒绝。

`recovery-session.schema.json#/$defs/publication_authority_context` 的 schema identity 固定
`pcr_policy` authority model，因此该内嵌 context 不携 `identity_model`；session state 与 proof transcript
中进入签名/绑定原像的 `identity_model` 仍保留，consumer 不得用前者的省略删除后者。

### 1.2 恢复授权方与精确授权（normative）

`RecoveryKeyAgreementEntry.not_before` 等于所属已验策略 `issued_at` 且策略已按
`ak.time_tolerance.policy_republication.v1` 原子生效时，按 `ak.time_tolerance.recovery_key.v1` 与策略同时启用。
排期密钥必须到达自身起点，过期和撤销立即生效。

产品自行完成人脸、身份证明、人工审核、企业审批、通知等待等身份核验；这些流程、材料与证据 MUST NOT 进入协议，接收方也 MUST NOT 接收或校验它们。协议只回答三件事：账号是否**事先**授权了这位恢复授权方，该授权方是否为**本次**账号控制权变更签发了有效且精确绑定的授权，以及这次执行**现在**是否仍被允许。

**事先授权**：恢复授权方只能由账号自己经既有合法授权路径写入 accepted recovery policy 的 `methods[kind=trusted_recovery_service].services[]`。产品、部署管理员或 Station MUST NOT 因完成了身份审核而对任意账号取得恢复权；不在该账号 accepted policy 中逐字登记的签发方一律 fail closed。产品内的登录找回与整个账号控制权恢复是两件事，产品授权界面 MUST 明确区分；多个产品共享同一账号时，MUST NOT 默认每个产品都持有整账号恢复权。

**异步提交的精确授权**：授权 MUST 由 `services[]` 中某一条 entry 的 `authorization_verification_method` 签名，且该 entry 的 `service_id` 与 `audience` MUST 与提交值逐字相等。授权进入签名的 transcript MUST 同时绑定完整 `account_id: AccountId {principal_id, station_id}`、目标新控制密钥（`requesting_device_id` 与冻结的 `requesting_device_public_key_did`）、具体动作（`ak.device.reanchor`）、接收方（`trust_domain` 与 `account_id.station_id`）、本次会话与 challenge（`recovery_session_id`、`policy_id`、`policy_revision`、`challenge`、`session_grant_ref`、`session_grant_cnf_jkt`）以及明确有效期（`created_at` / `expires_at`）。字段集与字节序按 §1.1 与 [`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 的 canonical transcript。任一绑定不同都 MUST `recovery_evidence_unbound`；该授权 MUST NOT 被挪用到另一账号、另一目标密钥、另一动作、另一部署或另一会话。

**创建时受托授权**：内联证明的 `verification_method` 必须精确命中当前政策受托服务列表中唯一一项的 `authorization_verification_method`，去掉片段后的 DID 投影必须等于其 `service_id`，并使用当前有效 DID 文档中的对应公钥验签。该项 `audience` 与证明 `audience_id` 均须逐字等于 `account_id.station_id`。零命中、多命中、主体或受众不符均以 `409 recovery_policy_mismatch` 拒绝且零写入。

**异步提交的请求方设备绑定**：`recovery_session_id` MUST 来自接收方为本次会话签发的 challenge，MUST NOT 接受调用方自造的 session id。

- `device_quorum`：每个签名设备 MUST 是该 accepted basis 上未撤销的 accepted device，并按不同设备去重后满足 `min_device_count`。 四种因子通过时原子保存并返回同一 proof_summary，响应省略路径中的 recovery_session_id，后续状态和 RecoveryReceipt 原样复用其 kind 与 proof_digest。方法、人数与资格只从已验证原证明及策略计算。摘要不能替代原签或完整请求重放比较。
- `recovery_unlock` / `trusted_recovery_service` / `did_root`：请求方设备 MAY 是尚未授权的新设备。接收方 MUST 验证 `recovery_session_id`、当前 `policy_id` / `policy_revision`、identity model 与 model generation、请求方设备 key 的 proof-of-possession、session challenge、`requesting_device_id` 与冻结的 `requesting_device_public_key_did` 全部一致，MUST NOT 要求该新设备预先存在于 control stream。
- 没有 accepted device 时，恢复完成出口 MUST 按 [`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 提交由同一 replacement device identity key 签署两条 Event 的原子 unit；不得追加 DID-root Event 签名条件。

**执行仍被允许**：签名验证通过不足以放行。接收方 MUST 在同一共享耐久事务边界内按 §1.1 重查 bound policy 是否自然到期、后续任一 accepted 版本是否显式撤销、本次所用 key 是否 `revoked_at`，并原子消费该授权以防重放。冻结 session MUST NOT 绕过自然到期与显式撤销；撤销后重新启用 policy MUST NOT 复活旧 session；已完成动作的精确只读回执不构成重新授权。

## 2. 泄露响应

当怀疑密钥泄露时，客户端 SHOULD：

1. 立即发布 device revocation 或 key rotation。
2. 停止接受已撤销设备/session 的新写入。
3. 对 E2EE Realm 触发 MLS Remove / Update。
4. 标记泄露窗口内的高风险 Operation。
5. 提醒用户检查未知设备、session 和 agent grant。

单代 identity root 瞬态泄露但 recovery secret 安全时，必须用已预承诺下一 root 推进 DID，并处理可能的同高度 sibling；不得把 pre-rotation 宣称为无 witness 的唯一性保证。
recovery secret 疑似泄露时 MUST 按 [`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键) 分流：有独立权威才允许两-entry handoff；没有独立权威则原 DID 不可逆 compromised，必须重铸并重新建立外部信任。


备份接收密钥或 backup envelope 解锁材料疑似泄露时的组合恢复流程见 [`key-backup.md` §2](./key-backup.md#2-备份子系统泄露的组合恢复流程normative)。

## 3. 强制完整PCR内容恢复

个人PCR的当前有效24词须是充分本地恢复凭证，不附加backup口令／旧设备／独立在线批准者；BIP39额外passphrase为空。
启用时校验同词派生的recovery-proof／backup公钥并登记accepted policy；未完成不得宣称恢复配置ready。
PCR 从 genesis 起的控制 Event、连续 Commit、原授权和历史签名依据必须耐久保留；PCR 没有 MLS、专用内容根或 coverage，已作废展示附件不承担额外强留存。账户包装根及加密值按各自实际用途恢复。
恢复先原子提交 policy unit／generation fence，正式普通 SessionGrant 签发后立即开放当前授权的账号管理；历史读取不能覆盖 current 设备目录。业务 scope 收尾与整体隔离声明独立，不以外站等待阻断账号。
已退群／不可逆终止scope按可恢复内容§10.1保留库存并取得窄终态证明，不因此重入或取得新根；普通群聊不适用PCR的强制全历史保证。
详细格式／carrier／current cut／故障重试及Agent例外统一见[可恢复内容](../crypto-media/content-history.md)。

首次 PUT 在 H 原子冻结实际 Agent 运行端的授权 Event、覆盖提交和原验签公钥。主人 current_device 领取原包时按[内容历史 §3.3](../crypto-media/content-history.md)核对内联 deposit_signer_key 与精确包、签名方法和完整账号，再独立验原签及解封用途。换钥不改写旧包，Human Device 重封的替代包只走标准人类设备分支。

个人 Sidecar 聊天根已覆盖的判据和首发竞争处理见[内容历史 §3.3](../crypto-media/content-history.md)。仅能向当前获准的运行端返回匹配包 ID 和根引用，重叠策略下须核对实际主目标公钥。对 Sidecar scope 的 `content_epoch_root` 寄存，Agent 运行端可通过 `sidecar_agent_runtime_deposit` 提交单根 `content_epoch_root` 寄存包（使用 `sidecar_deposit_backup_unlock_response_body` 解锁），严格限定 `scope=sidecar` 且不得访问人类控制链或覆盖核心 `KeyBackup`。controller 角色本身不授解密权，runtime 不取得 controller 的 24 词或 backup 私钥。

恢复结果按真实权威分面判断，不使用全局 ready 阻断所有操作：

| 故障 | 可继续 | 必须等待或拒绝 | 判定者 |
| --- | --- | --- | --- |
| 替换设备及普通会话已接纳，外群失联 | 当前获权账号管理、健康群 | 失联群完整隔离声明 | 原账号站核控制、群治理站核本群 |
| 备份副本暂不可达 | 控制操作及其它健康 scope | 对应历史读取，显示可重试 | 站点核材料可取性，端侧核解密 |
| 特定旧密钥已核实永久缺失且无合法来源 | 当前合法新周期操作 | 对应旧内容，禁止伪造空历史 | 持钥客户端逐对象判断 |
| 当前设备、代次或唯一写权无法证明 | 获准缓存及明确截止点 | 依赖该事实的新控制写 | 原账号站 |
| 原账号站永久丢失 | 获准本地资料 | 跨站接管原 Human PCR | 原固定治理边界 |
