---
title: Key Management
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

**恢复授权连续性。** [用户锚定端点授权](../crypto-media/device-lifecycle.md)适用于人类及自有 Agent。恢复策略发布与换代须分别满足本章原有接纳程序和旧策略授权。空策略停用与重新发布适用设备生命周期 §8.2.0 的修改权限制。首版注册以外的增删因子、降门限、变更托管、撤销及重建均不得由锚点单签绕过旧条件。did_root 仅在已启用时可恢复。自有 Agent 还需逐项重验业务 scope 和控制关系。

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

Human 的 PCR、设备／恢复策略、identity-resolution successor 与 KeyPackage current 固定由完整 AccountId 的 owning Station 治理；注册后的 DID 更新、恢复或 controller 委托不构成跨 Station 迁移或主体改判。Station 的合法 key／endpoint／部署更新继续验证原服务身份与历史证据，不推进 PCR 治理任期。用户管理的 Agent 的完整 Account／controller pair 与 accepted PCR 同样固定原 Station、generation0，禁止独立跨站 handoff；独立组织 PCR 与普通 Collaboration 按各自 accepted 来源执行共享 handoff，Realm Bot／Ghost 的控制域随所属 Realm。部署、账号、治理、runtime 与本地密钥的迁移分类见 [`authority-commit-log.md` §8.2](../sync/authority-commit-log.md#82-迁移与交接边界总表normative)；完整边界见 [`authority-commit-log.md` §8.1](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative)。

身份层定义“谁是主体”，加密层定义“如何保护内容”，但真正能让系统安全运行的是密钥管理。

本文定义 Arkret 的密钥生命周期：

- identity root key
- principal 高权限签署规则（v1 不新增独立 key）
- recovery secret 与域分隔子键
- device key
- session key
- agent key
- MLS KeyPackage
- backup / restore key

## 2. 基本原则

### 2.1 主体不等于设备

一个 DID principal MAY 拥有多个设备。
设备可以签名、同步和解密，但设备不是协议层主身份。

协议层主体仍然是 DID。设备权力来自：

- DID Document 当前控制密钥
- DID method history / key log / operation log
- device authorization event
- capability grant
- recovery policy

### 2.2 长期密钥与日常密钥分离

实现 MUST 区分：

- 长期身份锚点
- 日常签名密钥
- 设备密钥
- 会话密钥
- 加密群组密钥
- 恢复密钥

长期身份锚点不得用于日常签名。human DID control 只直接参与注册锚、method successor、current external claim，以及 policy 显式启用的可选 DID-root recovery factor；普通授权、recovery policy、capability 与业务 Event 必须由当前 PCR generation 的 accepted device、policy quorum 或短期 session/device key 路径完成。

### 2.3 所有授权都必须可撤销

设备、agent、session 和企业网关颁发的权限 MUST 有明确失效条件：

- `expires_at`
- revoke event、status event 或 profile 注册的 credential status mechanism
- `agent_key_scope`
- `audience`
- `not_before`

无限期、无 scope 的委托只允许用于极少数离线恢复场景，并且 SHOULD 有多签或门限保护。

## 3. 密钥类型

### 3.1 Identity Root Key

本节普通账号 root 的冷持有、禁止服务器托管及 PCR 签名白名单保持不变。Applet 的 Bot 和受管网关的独立 DID 更新 key 按 [Realm 主体§10](../extensions/realm-actors.md) 由 Applet 隔离保管，仅签原生日志；其日常 control／Device key 与 native update key 分离，不沿用 Human PCR root Event 权限。

identity root key 表示 DID method 的初始与后继更新控制材料。对 Arkret v1 默认的 `did:webvh` principal，entry i 的 `updateKeys[0]` 是 `root_i` 公钥，`nextKeyHashes[0]` 是 `root_{i+1}` 公钥的哈希；它们不是同一把 key 的两个表示位置。pre-rotation 启用时，entry i+1 的 controller proof MUST 由 entry i+1 中当前 active 的 `root_{i+1}` 签发，并验证其公钥命中 entry i 的 `nextKeyHashes` 承诺。

要求：

- root private key MUST 从生成起冷持有，不得由服务端生成或持有，也不得在任何设备上长期驻留；
- root public key MUST NOT 出现在 principal DID Document 的 `verificationMethod` 中，root private key MUST NOT 充当 device key、MLS leaf key、KeyPackage key、session key 或入册权威 key；
- root 的 Event 签名权限是封闭白名单：仅允许签自体 principal 的 PCR genesis `ak.realm.create`；包括 `ak.device.reanchor` 在内的其它 Event，即使携带 DID entry ref 也不得启用 root-anchor 验签路径；
- root 还可签合规 DID log controller proof，或在 accepted PCR recovery policy 显式启用 `did_root` factor 时签该 factor 的 recovery-session transcript。后者只满足 policy 条件，不成为 Event signer；恢复 unit 的两条 Event 均由 session 冻结的 replacement device identity key 签署（`crypto-media/device-lifecycle.md` §14）；
- 每个后继 root 公钥 MUST 不同于全部已激活 root；一代 root 被后继 entry 取代后即 spent，MUST NOT 再出现在任何后继 `updateKeys` 或 `nextKeyHashes` 中。

### 3.2 Principal High-Privilege Signing

Arkret v1 不定义独立的账户级设备签名层级。高权限 PCR Event 由当前 generation 的 accepted device 签署；全设备丢失时只允许 §14 的 replacement-device-signed recovery unit 特例。recovery policy 的 quorum/signer 验证 session factor，不能代签该 unit。identity root 仅承担 §3.1 的封闭用途。任何实现都不得从 DID Document 的普通 verification method 推导设备授权。

v1 的密钥类型与 proof kind 是闭集。需要当前设备持有证明的普通操作使用明确的 current-device 分支；需要恢复权威的操作使用 `did_root`、`recovery_unlock`、`device_quorum` 或 `trusted_recovery_service` 中实际被 recovery policy 接受的分支。实现不得以未登记名称扩展该闭集，也不得让一把日常 device key 因名称含混而取得恢复或高风险销毁权限。

### 3.3 Recovery Secret 与域分隔子键

recovery secret 是派生源，不是可跨用途复用的一把 recovery private key。Arkret v1 的派生合同隔离代际 DID update root、稳定 recovery-session proof key 与稳定 backup HPKE key。客户端 MAY 在首次配置时由同一 secret 派生这些角色，但 accepted PCR recovery policy MAY 独立登记由另一 secret 派生的 recovery-session proof key；后者不得被要求等于或控制注册 DID 的 root。客户端恢复 UI MAY 把 secret 呈现为 24 词 BIP-39 助记词，但 MUST NOT 上传助记词、BIP-39 seed、PRK 或任何派生 private key；本地 MAY 仅保留不可逆指纹用于输入校验。恢复 policy key 不授予 DID update authority；备份解锁仍须满足该备份自身的 key binding。

24 词助记词与“至少 32-byte 均匀随机 secret”是两条互斥的**本地输入表示路径**，不是两种 wire recovery key。若产品把 raw secret 显示为 Crockford/Base32 等可抄录文本，其 codec MUST 无损往返全部 secret bits，KDF 输入 MUST 是解码后的原始 bytes，MUST NOT 是编码文本的 UTF-8 bytes。`ak.schema.key_backup.v1` 的 `recipient_kind="passphrase_kdf"` 所用产品自选 backup passphrase 是另一类本地凭证；实现 MUST NOT 把它命名或解释为本节 identity recovery secret，也 MUST NOT 将其送入本节 identity recovery KDF。标准内容恢复凭证与 backup-HPKE 关系仍以 §7.5.2 为准。

24 词路径 MUST 严格按 BIP-39 对 mnemonic 与 passphrase 做 NFKD/UTF-8 处理并得到 64-byte seed；未提供附加 passphrase 时 passphrase 是空字符串。非助记词路径 MUST 输入至少 32-byte 均匀随机 secret。所得原始 bytes 直接作为 `recovery_secret_bytes`，不得先转成 hex/Base64 文本。byte-exact KDF 为：

```text
PRK = HKDF-Extract(
  hash = SHA-256,
  salt = utf8("arkret-identity-recovery-kdf-v1"),
  IKM  = recovery_secret_bytes
)

root_seed_i = HKDF-Expand(PRK,
  info = utf8("arkret/did-update/root/v1") || u64be(i), L = 32)

recovery_proof_seed = HKDF-Expand(PRK,
  info = utf8("arkret/recovery-proof/v1"), L = 32)

backup_hpke_ikm = HKDF-Expand(PRK,
  info = utf8("arkret/backup-hpke/v1"), L = 32)
```

`root_seed_i` 与 `recovery_proof_seed` 分别是独立 Ed25519 seed。`backup_hpke_ikm` MUST 作为 v1 default HPKE suite `DHKEM(X25519, HKDF-SHA256).DeriveKeyPair` 的 IKM，不得把任一 Ed25519 seed 转换或复用成 X25519 private key。对 X25519，KAT 必须区分 RFC 9180 §7.1.3 `DeriveKeyPair` 中 `LabeledExpand(..., "sk", ..., 32)` 的原始 32-byte `derived_sk`，与 §7.1.2 `SerializePrivateKey(derived_sk)` 按 RFC 7748 clamp 后的 32-byte serialized private key；不得把两种表示混为一个字段。`i` 是从 0 开始、不回绕的 unsigned 64-bit big-endian root generation；它 MUST 从已验证 canonical DID history 重建，不能信任设备本地可变计数器。Ed25519 root 公钥的 DID wire 表示 MUST 是 Ed25519 multicodec 前缀 `0xed01` 加 32-byte raw public key 后的 Base58BTC multikey。did:webvh `nextKeyHashes` 值 MUST 是 `Base58BTC(multihash(sha2-256, UTF8(multikey))))`；不得对 raw public key 直接求哈希，也不得添加 `sha256:` 前缀。实现 MUST 通过规范 KAT 逐字节验证 PRK、`root_seed_0`、`root_seed_1`、`recovery_proof_seed`、`backup_hpke_ikm`、HPKE raw/serialized private-key 表示、对应 raw public key、multikey 与 canonical `nextKeyHash(root_1)`。

本节密码学闭包由 `ak.vector.identity.recovery_kdf.v1` 执行验证；recovery secret 换代的全局 index 与崩溃续跑由 `ak.vector.identity.recovery_secret_handoff.v1` 验证。

普通 root 轮换只推进 `root/<i>`。root index 是该 DID canonical history 的**全局**单调计数，不因 recovery secret handoff 归零。recovery secret 疑似泄露时：若没有预先存在且能拒绝“旧 secret 单签”的独立 guardian/witness/组织策略，原 DID MUST 视为不可逆 compromised，停止建立新信任并用新 secret 重铸 DID；旧 DID deactivation 只能 best-effort，不能作为安全迁移前提。若存在独立策略，MUST 走可续跑的两-entry handoff：设当前 entry 激活 `root_i` 且已承诺旧 secret 的 `root_{i+1}`；先确认新 secret 保管；entry i+1 在独立策略批准下激活旧 `root_{i+1}`，并承诺由新 secret 以**全局索引 i+2**派生的 `root'_{i+2}`；entry i+2 激活 `root'_{i+2}`、承诺 `root'_{i+3}`；随后独立按 accepted PCR policy 执行 §5.0.3 recovery unit（不得把 entry i+2 当作恢复授权）、发布新 recovery-proof policy、为所有引用旧 backup-HPKE recipient 的 active envelope 建新 series 并推进 signed active-series pointer，验证后再撤销旧 policy key。不得把新 secret 的局部 `root'_0` 填入既有 DID history；恢复者从 canonical entry 数重建同一全局 index。每一步 MUST 有 durable checkpoint 并支持幂等续跑。

### 3.4 Device Key

每台设备 SHOULD 本地生成独立 device key。

device key 用于：

- 日常 Operation 签名
- Events API / sync 认证
- device-to-device pairing
- MLS KeyPackage 身份绑定

device key MUST 通过 device authorization event 或 capability grant 绑定到 principal DID。

普通 human endpoint 不另建 principal signing key 或 ordinary MLS leaf signer。相同 device Ed25519 key material MAY 用于上述签名职责，但每个 operation 必须使用其登记的不可互换 context/transcript，并独立校验完整 AccountId、device generation、capability、audience、scope、freshness 与撤销状态。设备的 HPKE/X25519 密封 key 是不同算法与权能，MUST NOT 与该签名 key 转换或复用。

### 3.5 Session Key

session key 是短期在线密钥，常用于 Web、SSO、临时容器或远程执行环境。

要求：

- MUST 有短失效时间
- MUST 绑定 audience / origin / service
- SHOULD 绑定 device id 或 browser instance
- MUST NOT 被用于恢复 DID 或签发长期 grant

### 3.6 Agent Key

agent key 用于 AI agent、bot、CI 或 automation。

要求：

- MUST 有明确 agent_key_scope
- MUST 有 `expires_at` 或 revocation check
- MUST 绑定 accountable actor
- SHOULD 使用 proposal / approval 约束执行高风险动作

`key_id` 是精确 `agent_id` 下的非 typed signing-key selector。authorize、revoke、`supersedes[]`、current authorization、authority evidence 与 current selector MUST 共用 `event-payload.schema.json#/$defs/agent_key_id`，保留同一原文字面量：1–256 个 Unicode code points、不得以 `ak:` 开头，并保持该 terminal 的 DID URL／local token 词法。`verification_method` 仍为独立 DID URL carrier；其值超出 selector 上界时 MUST 选择符合该上界的本地 key selector，不得截断或正规化 DID URL。key selector 不能单独证明身份、授权或替代 accepted authorize Event／covering StreamCommit。

agent key 的授权、轮换和撤销 MUST 进入可审计状态，而不能只存在于服务端配置。标准事件为：

| 事件 | 用途 | 必要授权 |
| --- | --- | --- |
| `ak.agent.key.authorize` | Payload MUST validate as `event-payload.schema.json#/$defs/agent_key_authorize_payload`，绑定 `agent_id` / `key_id` / `verification_method` / `accountable_principal_id` / `agent_key_scope` / `audience` / `issued_at` / `expected_control_commit_id`，以及可选 `expires_at`（省略时仍受端点能力证书及控制者上限约束）。 | `ak.agent.key.authorize` |
| `ak.agent.key.revoke` | Payload MUST validate as `agent_key_revoke_payload`，绑定 `agent_id` / `key_id` / `revoked_at` / `revoked_by`；撤销的控制面基准取当前已接受的 authority-committed state，payload 不携带 checkpoint；自被 accepted StreamCommit 覆盖起使后续 session / protocol action proof fail closed。 | `ak.agent.key.revoke` |

主人设备通过 Agent GET 读取同一已接纳截点的 `control_commit_id` 与全部 active authorize dots。该修订初值为 Agent PCR genesis 的 covering StreamCommit，此后取最新的 accepted key authorize、revoke 或 lifecycle transition 的 covering Commit。Profile、业务与其他 Realm 写入不推进该修订。每个 authorize payload MUST 签入该 `expected_control_commit_id` 及完整 `supersedes[]`。该数组最多 256 项，每项为不可变 `{key_id, authorized_event_id}`，按二元组 UTF-8 字节序排序，active 集为空时省略。治理站在同一接受事务比较修订与完整集合，拒绝失配（`cas_conflict`，零效果）。空集合也有修订，旧的空前态授权不得越过已经发生的授权、撤销或 pause/resume。成功后原子移除全部 observed dots、加入新 dot、推进控制修订并冻结旧授权的使用资格。外层提交及 Event 根不得携带另一份 `expected_commit_id`。

作为 [EndpointId](../models/common-fields.md) 的 Agent 运行端必须使用本地 key_id 片段，verification_method 逐字等于已验证的 Agent DID、一个 # 和该片段。一般 selector 可表示完整 DID URL 的词法不授权将其拼成双片段，也不得拆改已签 selector。H 在同一授权事务按完整 Agent 核历史首次绑定，已撤销的 key_id 不能重新指向不同原始公钥。历史绑定与当前实例分开保存，不能以当前集合为空证明从未使用。自有 Agent 的方法基址是经出生绑定核准的 did:key。运行端片段只选择该 Agent PCR 的授权密钥，禁止使用重复出生 multibase 的默认自证片段。运行端 Ed25519 公钥只取确切已接纳授权的 payload.public_key，verification_method 与方法逐字相等，不能从出生锚解出或用其公钥替换。历史用途固定当时原件，当前用途另验有效授权。

同一 active key 的续权沿用其 `key_id`、method 和 raw key，仍由主人设备签署并替换完整 active 集合。已有 key 的 Signal durable 序号状态丢失时必须换新 raw key。历史 raw key 即使已经撤销也不得作为新 key 重用。首次绑定、撤销后重绑和换 raw key 统一按 §3.6.2 处理。旧运行端不需要在线。

agent key 行使的 capability grant 无论 action 风险级别都与其它主体适用同一套规则（[`../authz/capabilities.md` §8](../authz/capabilities.md)），不附加 Agent 专属的审批、期限、resource selector 或证据约束，行使时按 revocation freshness 重验。`expires_at` 仅在 action registry `required_constraints` 列出时必需，其余情况下是可选的附加约束，授权失效控制以撤销链与 lifecycle 级联为权威。只声明 API token 或本地环境变量而没有上述事件链的 agent key 不得用于 v1 standard operation。

#### 3.6.1 Agent runtime 授权与 session（normative）

`ak.profile.agent_provisioning.v1` 的 provision 以主人设备生成的 `did:key` 为自证出生锚。完成以两次独立接受为准，先接纳主人 PCR 的 `ak.agent.provision`，再接纳声明的 Agent PCR genesis。主人提供的 canonical `requested_scope` 由原账号站在 provision 验证 floor 和承诺，保存私有原文与已接纳来源；genesis 必须验证同一摘要及完整 Agent Account、主人 Account 和 PCR。该出生承诺不提供业务权限。后续主人可在同一 Agent 上通过新原签 `agent_key_scope` 明示扩大权限；旧授权或旧会话不会自动扩大。

所有 runtime key 授权都由主人受控设备为该 Agent PCR 原签并直交 `ak.self.events.command.submit.v1`。Station MUST 在一次接受中校验主人当前权限、执行委派、完整出生绑定、前态、lifecycle、scope、历史 raw-key 指纹及适用 PoP，并接受控制 Event 和 covering StreamCommit。只有已接受的 Commit 和可构造的 signer evidence 才构成启动结果。Agent paused 时允许安装新 key 并保持 paused，resume 之前禁止签发；terminal 不接受新授权。

Agent runtime 使用 `ak.gate.account.session_grant.command.issue.v1` 的 `agent_key_proof` 分支。它必须提供精确 `agent_key_authorization_event_id` 和 DPoP holder proof。owning Account Authority 使用已登记的 service 身份，向原账号站的 `ak.self.agent.resource.get.v1` 取得经认证的 `issuer` 投影。投影同一截点交付完整 Agent／主人 Account、PCR、已验证的出生对象 `verified_birth`（accepted provision 和 genesis ref 及出生承诺摘要）、lifecycle、控制修订、当前授权 Event 与 covering Commit，以及 `current_signer_evidence`（其内含 `signer_resolution_evidence_id` 与六成员 `authenticated_signer_evidence`，不在同级重复 `signer_resolution_evidence_id`）。Station 只有验证出生来源和当前有效授权后才交付。发行方 MUST 核对调用角色和目标、身份、授权引用、scope、audience、expiry、method、raw key、当前账号状态及本次 Runtime proof 和 DPoP。出生 scope 原文不向发行方或 Runtime 交付。首签请求不携 `requested_scope_disclosure`。会话 ceiling 取本次请求、当前原签 key scope、已登记的实际资源授权路径和各独立当前门的交集。无法证明当前有效来源则拒绝。原发行账本处理 exact replay，资源侧每次使用重验 exact authorization；签发响应与撤销交错时，旧授权的凭据不得通过资源门。正常会话续签不要求主人在线。

`ak.self.agent.resource.get.v1` 根据认证角色返回必填 `projection_kind` 的三个封闭响应。主人 `controller` 取得管理视图与同截点控制前态；已登记发行方取得 `issuer` 视图；有效的 holder-bound Agent 会话取得 `runtime_self` 的最小证据视图。三个视图（`key_state`、`agent_issuer_view`、`agent_runtime_self_view`）均只在 `current_signer_evidence` 内部携带唯一 `signer_resolution_evidence_id`，不再携带同级重复字段。该自读权绑定 session 的完整 Agent Account、原账号站、method 与 exact 当前授权 Event，属于自身 Account Station 最小自读合同，不要求 Runtime 拉取或回放便携历史闭包 `agent_authority_state_evidence`。它不依赖业务 grant、MLS 或已有 signer evidence。响应必须含 Agent Account、PCR、method、当前授权引用、`current_signer_evidence`、`current_key_authorization` 原件、`endpoint_bundle_id` 与精确一项的 `endpoint_auth_bundles`。其他角色的私有字段不得混入。错误主体按不可枚举边界拒绝；旧凭据不得取得新授权证据。Runtime MUST 校验 `agent_account_id`（含原账号站）、`principal_control_realm_id`、`verification_method`、`authorized_event_id`，以及 `current_signer_evidence.authenticated_signer_evidence` 的 `signer_kind`、`subject_id`、`verification_method`、解码后的 32 字节本地 raw key 与 `authority_commit_id`（即 `ak.agent.key.authorize` 的 covering StreamCommit，而非后续 `control_commit_id`），并重算 `signer_resolution_evidence_id` 逐字比对，然后原子持久化再签普通 Event 或发布 MLS KeyPackage。通用 Agent 视图分离 lifecycle、readiness 与 presence。主体级 readiness 仅使用 `runtime_key_missing` 表达缺少有效 key。

**Runtime 自检与换代（normative）。** 启动、续权、换代及受限操作前以本次 holder-bound 会话取得的 `runtime_self` 自检。禁止用自身 PCR 上的 `current_agent` 查询代替，后者仅供普通协作 Realm 内验证方。八项连接配置仅是初次接入坐标，不是授权来源。验证失败不得发言、发布 KeyPackage、读取受限资源或更新本地授权。

- 从独立冻结的完整控制者 Account 出发，按设备生命周期 §8.2.0 重算唯一证明包摘要并核对 ID，验证 SCID、控制历史、连续世代及策略、签发链、候选和签发者双签、当下有效窗口与本地按完整控制者 Account 持久化的高水位。不得接受旧代或同版本异文。
- `current_key_authorization` 必须为 Full，原件必须是同一 Agent PCR 的 `ak.agent.key.authorize` 及覆盖它的 StreamCommit。以已验证链中签发人类设备的签名钥独立验证控制者原签，以已认证的 Station 服务钥验证 Commit。Event ID 与视图、会话授权引用一致，Commit ID 与 signer evidence 的 authority_commit_id 一致，初次还必须与连接配置两项引用一致。
- 逐项核对控制者 principal、Agent 主体、key_id、方法、解码后本地 32 字节运行公钥与授权原件、证书及签名证据的对应值。授权中的 endpoint_capability_certificate 必须与末张 owned_agent_runtime 证书规范字节一致。以原签 agent_key_scope 的 JCS SHA-256 核对证书摘要，不得用会话或出生范围代替。授权必须尚未到期并覆盖目标站受众。会话可比密钥范围窄，所有动作必须在两者交集内，同时检查资源与约束。
- 主人换代即围栏旧授权。幸存 Agent 与合格人类设备完成新代双签，由主人提交 supersedes 原授权的新授权。以新的授权 Event ID 换取新会话并重新自读，完整验签且世代严格前进后原子切换高水位和活动授权，不要求重新扫码或导入连接配置。旧证书或旧会话不得再次生效。


- **Agent runtime capability 选择与最小服务面（normative）**：唯一机读规则见 `../../artifacts/registry/agent-runtime-scope-registry.json`。初始 provision 按自身 intent 校验完整 floor；新 key authorization 按该次主人原签 `agent_key_scope.actions[]` 的 exact activation_operations 选择 capability，session 继承该 exact accepted key 的选择集。interactive_chat 的 submit、scan、subscribe 任一出现均须完整覆盖该组 mandatory_operations；e2ee 按 registry 要求 KeyPackage upload、read.claim、consume 与 read.disposal，查销钥不得阻塞正常交付。realtime_call 仅由 ICE 配置、定向邀请或媒体令牌兑换激活。激活后，授权和会话必须完整覆盖 ICE 配置、定向邀请、信令发送与订阅。只用通用信令的在线状态、打字提示或流式文本不激活通话能力。使用 SFU 还必须显式具有令牌兑换操作。参与通话必须在当前密钥及会话均具有 `ak.call.join`、`ak.call.signal.send`。发布屏幕共享、端侧录制和端侧转写分别另核 `ak.call.screen_share`、`ak.call.record` 和 `ak.call.transcribe`。不能由少报 session scope、内容 action、runtime attestation、Realm grant 或 participation 取消已选 floor。现行单包 revoke 仍是 device-only；Agent 不构造假 Device。内容读写还必须满足资源的独立合法来源与当前 gate。
初始 provision 的不完整范围必须在预留／提交前拒绝；key 缺项返回 `failed_precondition` / `agent_key_scope_reauthorization_required`，session 缺项返回 `failed_precondition` / `agent_session_scope_refresh_required`。同一 Agent 的新增范围由主人签新 key authorization 明示，不以出生范围否决。fresh issue 可在该 accepted key 上界内请求新增会话范围；refresh 只继承或收窄 predecessor 的既有范围，不接收新 scope intent。重试返回原结果，不静默扩大旧 key／session。
- **Agent MLS runtime endpoint 与持久化**：新授权接纳后，runtime MUST 以 `(agent_id, exact agent_verification_method, current agent_key_authorize_event_id)` 创建或恢复 Agent MLS endpoint，并在发布任何 KeyPackage 前持久化 identity/private KeyPackage state。Agent branch 不创建、不携带也不从 session/token 派生 synthetic `device_id`；它与 human-device branch 在 KeyPackage、claim、Welcome、durable receipt 与 consume 中严格 XOR。runtime MUST 使用 current authorization 对应的同一 Ed25519 private signing capability 构造 MLS identity；该 private key MAY 位于不可导出的硬件或进程外 signer 中，协议不得要求导出 seed。MLS LeafNode signature key、§9 upload publish signature与 `ak.agent.key.authorize.verification_method` 必须是同一 key。authorization replacement 完成时，旧 session 必须失效，旧 authorization 下 published/claimed 未消费 pool 必须立即不可领取或消费，旧 Welcome/claim 必须拒绝；pool 的物理清理可异步执行，不要求调用 device-only 单包 revoke；runtime 以新 verification method/key/current authorize Event 重建 identity/pool。Welcome routing与 consume只保留上述 Agent authority 三元组，不得 fallback 到 controller device、普通 device authorization 或假 Device endpoint。canonical signing bytes以 [`device-lifecycle.md` §9.0](../crypto-media/device-lifecycle.md) 为唯一合同。
- **Session TTL**:Agent session grant 默认最大 TTL SHOULD 为 15 分钟；若 deployment profile 显式声明更长，不应超过 60 分钟。Controller 进入 `deactivated` / `suspended` 后，其 accountable agent 的 active sessions MUST 通过 account lifecycle / revocation 链失效。单次 `agent_key_proof` / refresh proof 的接收窗口 MUST 与已签发 session TTL 分离：proof 的 `expires_at-issued_at` MUST `<=300s`，用于限制一次性证明的重放窗口；Account Authority 不得因此把成功签发的 Agent session TTL 静默收窄到该 proof 剩余窗口。runtime SHOULD 在 grant 到期前自动轮换；正常轮换不得要求 controller 在线或人工批准。
- Agent 运行钥授权与单次会话寿命分别求值。有效截止取可选 `expires_at`、必填 `endpoint_capability_certificate.expires_at`（证书最长 90 天）及控制者签发上限中最早的时刻。每次签发、续期和使用均须检查当前授权、撤销、暂停、控制者状态及 scope 和 audience。会话期限不得突破上述上限，重签不延长父授权。
- **High-risk approval**:Auth Server MUST NOT 给 agent runtime 展示 CAPTCHA / OTP 页面；需要人类批准时返回RFC 9457 Problem（`type=https://arkret.org/problems/claim_required`），并令顶层扩展成员严格匹配 `agent-operations.schema.json#/$defs/agent_human_approval_problem_extensions`：`reason_code=human_approval_required`、`approval_request_id=<opaque>`。Controller 在带外 UI 完成批准，产生 capability / delegation / approval event,agent retry 时引用该 event。该分支由 `ak.vector.agent_auth.human_approval_required.v1` 固化。 本分支的可批准条件与 accepted 授权引用严格按 [owned-agent-authority §2](../authz/owned-agent-authority.md) 的内容会话带外批准合同执行；不能从 runtime 自报的 risk 标签、participation 请求或 opaque handle 推导授权。
- **E2EE access**（conformance vector `ak.vector.agent.mls_keypackage_authorization.v1`）:Agent MUST 作为独立 MLS member 参与，不得伪装成 controller 的 delegated device。Agent MLS KeyPackage MUST 由其当前 active accepted `ak.agent.key.authorize.verification_method` 对应的同一 Ed25519 key 生成 MLS LeafNode signature key并签署发布 transcript；claim / Welcome 的 claimed-endpoint trust binding MUST 使用 `agent_key_authorize_event_id` 引用该 authorize Event，并携 exact Agent method，且与普通设备使用的 `device_id + device_authorize_event_id` 精确互斥。Agent 分支禁止 `device_id`。authorize 被 revoke、supersede、过期或 key 不匹配时必须使未消费 claim fail closed，从而使 key authorization、session proof 与 MLS membership 落在同一审计链。

##### Agent 初次 session proof、holder 出示与重试（normative）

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
所有其它实际存在成员，包括 `holder_jkt`、发证方、操作、方法、规范外部目标 URI、资源 `audience_id`、scope、`agent_key_authorization_event_id`、`challenge`、两个时间与全部实际可选披露成员，均进入长期 `agent_key_proof` 签名摘要；缺席 optional 不补 `null`。runtime 使用当前 accepted Agent key 对 `UTF8("ak.agent_session_grant_request_signature.v1") || 0x0A || JCS(proof 删除 signature)` 直接作 Ed25519 签名，signature 使用无 padding 的 canonical Base64URL 编码的 64-byte raw signature。proof_kind 与 request digest 都在签名内；不得套用 Event 签名输入 或添加私有前缀。接收方从收到的完整 typed 请求独立重算两段 bytes。

在长期 `agent_key_proof` 已完整绑定上述 `holder_jkt`、发证方、操作、方法、规范外部目标、受众、scope、授权引用与 `challenge` 的前提下，请求体不再重复携带内嵌 `dpop_binding_proof.proof_jwt`；逐次 HTTP `DPoP` header 仍 MUST 独立验证同一 `holder_jkt`、当前规范外部目标、适用 nonce、`jti` 与独立 HTTP 新鲜度窗口（**MUST NOT** 把最长 300 秒的长期 `agent_key_proof` 窗口当作 HTTP 传输新鲜度）。换用新鲜 HTTP `DPoP` header 重试时保持冻结请求体与请求身份不变；命中 §6.2 已完成 issuance record 后，仍须重验当前 HTTP `DPoP` header 与原 `holder_jkt`、method/target、issuer/audience、canonical request digest 及 exact intent，未决与已完成精确重取严格分开，失效不重发。

Agent 初次签发的 request identity 由完整
`(principal_id, agent_key_authorization_event_id, verification_method, challenge)` 确定，并由 §6.2
的 issuer/operation namespace 隔离。immutable intent 绑定完整冻结请求和已验证 holder JKT，
不包含可轮换的 HTTP header JWT。同 identity + 同 intent 只能恢复原结果；不同 intent 必须
`duplicate_conflict`。初次 proof 消费与 issuance 的事务/恢复必须保证失败或崩溃不会留下无法
恢复的 burnt challenge；有 pending record 但尚无已验证结果时，不得视作已完成或跳过首次验证。
已完成结果的 expired/revoked/superseded/indeterminate 处理遵循 §6.2，不重新签发。

##### Agent signing-key binding 与 portable signer evidence（normative）

本节 portable evidence 的消费、attestation 直接查询窗口和治理验证规则适用于 Station/peer 验证者。普通客户端使用
[server-trusted-results §5.6](../sync/server-trusted-results.md#56-按次-current-与精确历史签名公钥)
的 self key 结果，current 每次查询且不跨未来 Signal/操作复用，historical 精确绑定原 Event/receiver；
不缓存或 hydrate 本节完整 authority 闭包。controller签署完整authorize Event与客户端真实内容验签不变。

每次直签授权或 same-key re-authorization 都只用一个 controller-signed `ak.agent.key.authorize` 认证完整公开 key：payload的 `public_key` 使用唯一 closed Ed25519 PublicKey profile（`kty`、`verification_method`、`algorithm`、`key`），内层 `public_key.verification_method` MUST 等于外层 `verification_method`，method经注册DID adapter投影为 `agent_id`，raw key恰为32 bytes。Event同时认证accountable controller、scope、audience、issued_at、expiry和控制修订；不另发公开key-binding对象、第二份controller签名或binding-core摘要。portable verifier从完整accepted Event、原producer proof、producer signer evidence 与已确认 StreamCommit/state witness验证同一事实；不得改删已签Event字段再复用签名。私有出生 scope、PoP 和 session material不进入公开Event。

raw-key索引与显示只允许 SDK唯一 `agent_signing_public_key_digest` 对decoded 32-byte Ed25519 bytes计算SHA-256，不hash PublicKey DTO/JWK/multibase/hex文本。runtime claim 也使用该 raw-key helper；固定profile与完整method/kid约束在schema/admission独立校验，不保留第二套DTO digest。普通自己Station的self key结果继续遵循server-trusted-results；它们不要求客户端携完整portable evidence。

`agent_key` 的 registered reducer projection 是 portable state witness 的唯一状态来源，不能只把 key Event 写入历史。typed current row locator MUST 使用 `event-kind-registry.json#typed_current_key_derivations` 登记的 family-specific typed API `derive_agent_key_current_key(agent_id, key_id)`；不得使用任何通用复合键 helper、字符串拼接、diagnostic subject 或调用方自选 component。每个 `ak.agent.key.authorize` 的 reducer MUST 先对 `payload.supersedes[]` 逐项在对应旧 key current state 投影 `remove(tag=authorized_event_id 对应的 observed canonical Event dot)`，再在当前 key current state 投影 `add(tag=canonical_event_dot(event_id, write_index), value=完整 authorize payload)`；authorization 元素的稳定 tag 是 [`event-and-patch.md` §2.4.2](../models/event-and-patch.md) 定义的 `<event_id>:<write_index>`，绝不是裸 `event_id`。`ak.agent.key.revoke` MUST 在当前已接受的 authority-committed state 观察到的对应 key current state 中移除全部 active authorize dot，并加入 `add(tag=canonical_event_dot(event_id, write_index), value=完整 revoke payload)` 的 transition marker；marker 只保留可见证的撤销边界，不是 active authorization。**「全部 active authorize dot」这个过滤器的登记写法是唯一的（normative）**：`ak.agent.key.revoke.state_writes[0]` 的 `state_projection` 是 `keyed_set_remove_observed`，其 `match` 取**存在性谓词** `{"element_field": "verification_method", "present": true}`。`match` 只有两种登记形态——`{element_field, source}` 是等值谓词，`{element_field, present: true}` 是存在性谓词；`present: false` **不予登记**，因为它取的是「缺该成员」的补集，正好会删掉本节要求保留的撤销边界 marker。选存在性谓词的理由是机械的：`agent_key_authorization_entry.value` 是 `agent_key_authorize_payload` 与 `agent_key_revoke_payload` 的 `oneOf`，两分支都 `additionalProperties: false` 且 required 集合不相交，所以 `verification_method` 在每个 authorize 元素上必存、在每个 marker 上必无——判别是确定的；而 revoke payload 里没有任何成员等于 authorize 独有的元素成员，等值谓词表达不出这个过滤器。**省略 `match` 的形态 MUST NOT 用在本 family 上**：它会取走 scope 下全部 observed 元素（见 [`../models/pins.md` §4.1](../models/pins.md)），而本节上文与本节的 active 集合规则（先 revoke 后重新 attach 时 active 集为空、旧 marker 仍在 observed 集里）要求旧 marker 存活。marker 的极性不是元素字段：按 [`../models/common-fields.md` §2](../models/common-fields.md)，keyed-set family 的极性与断言者一律从签名 envelope 读出。Station MUST 在接受前从 `kind + payload` 重建并逐项校验这些 canonical writes；write 缺失、多余、current state/tag/value/顺序不一致均须 `reducer_projection_failed`。这样 authorize、same-key re-authorization、replacement supersede 与 explicit revoke 都能从签名 StreamCommit 的 resolved current state 独立证明，不依赖服务端私有投影。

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
`envelope.actor_id`，`uninitialized -> active`，见 §3.6.3）；服务私有 row、FSM 默认值或
organization-governed PCR 都不能合成首次 active witness。

Portable lifecycle provenance 的每个 closed 分支只携对应的 accepted 状态 Event ID：genesis 的
`realm_create_event_id`、pause 的 `pause_event_id`、resume 的 `resume_event_id`、deactivate 的
`deactivate_event_id`。不得携 `agent_provision_event_id` 或 `predecessor_*_event_id` 等无独立证明载体的
历史引用；Event 也不携带任何指向上一条 lifecycle Event 的信封字段，lifecycle 次序由该 PCR stream 的 `StreamCommit.stream_position` 唯一给出。§3.6.3 的唯一 accepted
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
controller principal `did_core_id`、closed active/inactive eligibility、六值 account status、`basis.kind` 对应的最小
binding/status digest 与时窗。`account_binding_default` 表示权威私有 binding 上尚无更严格 accepted status head；
`account_status_record` 绑定真实 issuer-ledger current head 的 `account_status_record_id` 与
`status_record_digest = SHA-256(JCS(完整原签 AccountStatusRecord))`；摘要包含 record id 与 proof。
AccountStatusRecord 不是 Event，不引用 StreamCommit、Station checkpoint 或新聚合 checkpoint。`status=active` 当且仅当 `eligibility=active`；其它状态
全部 inactive。由于 portable evidence 不公开 service-local account identity，任何 `account_id`、raw account current state 或
caller 自报 active 布尔值都是 schema violation。

签发新的 gate MUST 在同一个稳定的私有 ledger head、完整 binding 与 account 状态 cut 下判断 basis。
`account_binding_default` 只允许已确认尚无 ledger head，或与当前完整 AccountId/PCR、Account Authority、binding version
完全匹配的初始 `status_sequence=1,status=active`、无 predecessor record；同时当前 account 必须 active。
任何后继 head，包括 Pause 后恢复为 active 的 record，MUST 使用 `account_status_record`，不得退回 binding default。
AA MUST 使用此前已经接纳、不可变的原 signed record，验证其 record id、原历史 AA proof、完整私有 subject/binding
以及 current head 关系，且 gate.status MUST 等于该 record.status；缺失原件或不能证明上述关系时拒绝新签发。
不得把 record id 转型为 EventId、重建或重签 status record、以当前 DID/PCR 值填补历史缺材。

`basis_digest` 的唯一 preimage 明确为下面的公开字段投影（不带 domain prefix）：
`SHA-256(JCS({principal_id: gate.principal_id, accepted_id: gate.authority_id, status: gate.status, basis: gate.basis}))`。
这里 `accepted_id` 只是该既有投影的派生键，不是新增 wire 成员；它代表原部署内请求的 `agent_authority_id`，
既有接纳门已经要求其等于 owning AA/Station，不能由调用方另填或从隐藏 local account 猜测。
接收 SDK MUST 从原 Gate 公开字段重新计算并精确比较 `basis_digest`；即使 AA 签名有效，摘要不匹配也拒绝。
该可计算性不证明隐藏 Record 的原件/私有 current cut，不能借此扩大读取权。
gate 的 `ak.controller_account_gate.v1` 签名 preimage、TTL、
部署内认证 operation 与 request-id exact replay 不变。exact durable replay 返回原已保存 gate bytes，不重新判断
当前 head，也不得修改历史签名字节；本次修正不使旧 `account_status_event` branch 成为新签发或新接纳依据。
接收方只验证 Gate 的 closed shape、basis digest、AA 历史 method 授权与独立签名、时窗、六状态/eligibility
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

当前 Agent 查询使用 `current_agent_selector`。每个批次 MUST 按冻结的 `queries` 顺序逐项、等长匹配 `resolutions`，包括重复的 `unavailable`。调用方须核对同一 `request_id` 与 `stream_ref`，拒绝错位、合并或漏项。当前 Agent 只接受 `current_agent_signer_key_resolution` 或仅有 `status="unavailable"` 的拒绝结果。成功项仅有 `status="resolved"`、`principal_kind="current_agent"`、`key`（`query_signing_key`）与 `endpoint_bundle_id`，MUST NOT 携带 `accepted_at` 或用历史 Agent、当前人类设备的结果替代。此结果仅用于本次调用，不得跨调用复用授权。

双方按[设备生命周期 §8.2.0](../crypto-media/device-lifecycle.md)核验同响应字典或已声明已知的证明包，独立复算 JCS 的 SHA-256 摘要并核对包 ID。`endpoint_subject.kind` 必须为 `owned_agent_runtime`，逐项核对 Agent 主体与选择器账号的 principal、验证方法、签名公钥及授权提交、修订与治理世代。验证 controller 链、候选持钥签名、签发者签名和 `not_before <= now < expires_at`。Agent 暂停、停用、密钥撤销、过期、controller gate 关闭或证明缺失、失效时，本站 MUST 返回 `unavailable`，调用方 MUST 拒绝准入。当前结果不得替代跨站 Agent 证明、成员或名册权威、有效授权及 MLS 群状态核验，未经验证不得进入 MLS 或转授。

`current_admission` 是 [`signer-key-operations.schema.json`](../../artifacts/schemas/signer-key-operations.schema.json) 里 signer-key 查询 selector 上的 `verification_mode`（对偶取值是 `historical_event`），表示该材料在签发时来自 current basis；它**不是**签名证据对象的变体，该名称也不赋予普通 Event 周期租约语义。**证据对象的形态是封闭的两层（normative）**：`AuthenticatedSignerResolutionEvidence`（下称 ASRE）是**紧凑对象**，成员恰好六项——`signer_kind`、`subject_id`、`verification_method`、`public_key_jwk`、`authority_commit_id`、`resolved_at`——且 `additionalProperties: false`，三个 `oneOf` 分支之间只差 `signer_kind` 的 const。它只把一个已解析 key 绑定到一条 authority commit，MUST NOT 承载闭包、变体标签、attester ref 或 transparency 材料。可携带的冻结 Agent 授权闭包只有一个登记形态：[`agent-authority-evidence.schema.json`](../../artifacts/schemas/agent-authority-evidence.schema.json) 的 `agent_authority_state_evidence`（`{schema, state?, state_digest, attestation}`），它与 ASRE 是**兄弟**而不是嵌套关系；ASRE 与其 content ref 合成的封闭对象是 `agent_current_signer_evidence`。任何要求 ASRE 多带一个成员的表述都与该 closed schema 冲突，MUST 按本段收敛，MUST NOT 反过来放开 ASRE。 普通 human 设备的 [`account_device_signer_evidence`](../../artifacts/schemas/account-device-signer-evidence.schema.json) 是独立 closed sibling，包含已签设备投影与完整 Service method-native 历史，不是 ASRE 第四支；它的 `signer_evidence_id` 同样对自己的完整对象作 RFC 8785 JCS SHA-256。human 设备签署的任何 Event 都按 [`device-lifecycle.md` §8.2.2](../crypto-media/device-lifecycle.md) 的单一 producer 规则解析：同站读本地 PCR，跨站只使用 `authority_forward` 携带的这一类型对象（`producer_device_evidence`）；不存在 Control 专用的 human signer root。Agent Authority 的唯一状态签名为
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

compact 省略机制由 `agent_authority_state_evidence` 自身的形态承载，**不存在任何请求侧的 known-digest 清单**：`state_digest` 是 required、`state` 是 optional，因此已完整验证过该 exact digest 的接收端可以
收到省略 `state` 的 compact transport root。接收端 MUST 先按 `state_digest` 从本地补回完整 `state`，再重算摘要并验证 `attestation`；compact bytes 不是 canonical signer-evidence 对象，也不能存入
canonical CAS。`state` 变更必须完整交付，冷缓存收不到可省略形态。闭包内已验证过的依赖同理由消费者自己的缓存补齐，缺项仍 unresolved；协议 MUST NOT 新增 known-digest 请求字段，也不新增取回端点。
稳定材料不重复验签，authority 观察更新只验证新 attestation/gate。

稳定 state MUST 始终携带原始 pcr_genesis_event 与 exact key_authorization_event，二者均为已有完整 accepted Event，不是新 proof。前者必须是本 Agent 完整 Account actor 的唯一 ak.realm.create，event-derived Realm 必须等于 principal_control_realm_id，且本站 `H` 与外站 `G` 统一离线校验：① `pcr_genesis_event.authorization_ref == "ak.authority.owned_agent_birth_anchor.v1"`，从 `agent_id`（`ak:did_core:key:<multibase>`）解码 32 字节 Ed25519 出生公钥并验签 `pcr_genesis_event.payload.birth_anchor_assertion`（绑定 `pcr_genesis_event.executed_by`、`station_id`、`genesis_salt` 与 `requested_scope_digest`）与 generation-0 governance Station；② 后继授权与状态事件（`ak.agent.key.authorize`、`ak.agent.key.revoke`、`ak.agent.pause/resume/deactivate`、`ak.actor_profile.create/update`）的 `executed_by == pcr_genesis_event.executed_by` 且 `authorization_ref == pcr_genesis_event.event_id`。即使当前 lifecycle provenance 已是 resume/pause，仍须携带原 genesis，不能把后续状态 Event 当作 genesis。后者的 Event ID、完整 Agent actor、executed_by 的完整 controller Account、Agent/key、binding core digest 与授权 witness 必须逐字匹配。两者都独立验证唯一 producer proof 及其精确 signer evidence，再验证所属安全序列的确认；controller binding 的签名方法必须精确等于授权 Event 的 producer method，并使用同一已接纳 key 验证。不得改查当前设备或 Principal DID assertionMethod。

闭包的必需边**不在 ASRE 上**——ASRE 只有一条 `authority_commit_id`，没有 authority ref、没有 Account Authority ref、也没有 attester ref。必需边是 `agent_authority_state` 自己的登记成员：`source_commit_id`、`pcr_genesis_event`、`key_authorization_event`、`authorization`、`key_state_witness`、`agent_lifecycle_witness`、`commits`、`authority_bundle` 与 `producer_bindings`（显式承载 genesis、key authorization、lifecycle 原 Event 的 `signer_resolution_evidence_id`，而非写入已冻结的 `producer_proof`）。Account Authority 这条边由独立的 `controller_account_gate_attestation` 承载，不是 ASRE 的成员。相同 ref 仅保留一次。用户管理的 Agent PCR StreamCommit 仅属于 accepted genesis 的同一 Station、generation0；其专用 authority bundle 不携 `authority_transitions`，禁止历史 handoff／跨站 governor。所有 Commit 和 state attestation 用原 Station DID 的各签名时刻历史 method 验证；Station 签名不得替代 controller 对 producer Event 的签名。缺少原 Event、历史签名 method、连续 authority history 或任一签名均为不完整闭包；不得以额外在线 DID 查询补足。未被实际 proof/ref 使用的材料仍为 surplus。闭包规模的唯一登记上限是 `agent_authority_state_evidence` 的 `x-arkret-max-canonical-bytes`（262144），MUST NOT 另立一个无机读表达的计数上限。

state 必须携带其确切 StreamCommit 集合与同一原账号 Station、generation0 的最小 accepted authority bundle。consumer 逐条校验 stream identity、连续 `previous_commit_id`、position、Event digest 与原 Station service signature；不得接受额外 signer 数组、controller 代签、跨 Station signer 或非零治理任期。

上述闭包的正式 closed 成员是 `commits`、`authority_bundle`、`signer_dependencies`、`producer_bindings`，字段顺序在 `agent-authority-evidence.schema.json#/$defs/agent_authority_state` 登记。`commits` MUST 为 genesis（position 0）至 `source_commit_id` 的同 PCR Realm stream 连续原件，按 `stream_position` 严格升序；`key_state_witness` 与 `agent_lifecycle_witness` 只携 `commit_id`（不重复内嵌 `commit`），各自到 `source_commit_id` 的线性路径直接从 `commits` 导出（不再携单独 `commit_lineages`）。重复 ID/position、断链、分叉、跨 stream、遗漏中间 Commit 或 source 之后的 surplus 均不得放行。`agent_lifecycle_witness.accepted_status_event` 在 `provenance.kind == "genesis"` 时禁止出现（含 `null`），消费者直接读取顶层唯一 `pcr_genesis_event`；在 `pause` / `resume` / `deactivate` 时必填。

`authority_bundle` 复用 `agent_accepted_authority_bundle` 定义的最小 accepted-at 投影：`{realm_id, signer_histories}`（创世 Event 唯一在顶层 `pcr_genesis_event`，创世 Commit 唯一在 `commits[0]`，不再重复 `genesis_event` / `genesis_commit`）。accepted genesis 固定原治理 Station，generation 为0，MUST NOT 携 `authority_transitions`（即使为空也拒绝）；method-native histories 在各原始签发/接纳时刻验签；不携在线 nonce/current assertion，也不因此授予实时 route 或其它 Event 权限。历史 resolution 仅保留实际签名所需记录；缺历史 unresolved，未使用记录 surplus。

现行 closed producer proof 不含 signer ref，MUST NOT 新增该字段或改写原始已签 bytes。原接纳事务的 signer 取材由 state 的 `producer_bindings` 显式承载：每项 closed `{event_id,accepted_commit_id,signer_resolution_evidence_id}`，按完整 Event ID 的 UTF-8 字节严格升序；恰好覆盖 genesis、authorization 与 lifecycle 的去重原 Event 集。各 accepted Commit MUST 在 `commits` 中逐字绑定该 Event，`accepted_at` 仅取该 Commit 的 `committed_at`。binding 与来源材料在原接纳事务冻结并保留，由唯一 state attestation 认证，不能从当前设备状态重建。

`signer_dependencies` 按 `signer_resolution_evidence_id` 的 UTF-8 字节严格升序，恰好包含上述 producer bindings 实际使用的递归依赖。机读 closed union 仅允许 human device root、service ASRE 加 method-native resolution、Agent sibling closure。human ref 寻址完整 device root；service/Agent ref 寻址六成员 ASRE，额外的闭包/历史是独立 sibling。不得把 ASRE 自报 key 当作已验证 authority。递归 Agent 的 accepted-at 由引用它的原 Event 对应 Commit 冻结，不能用接收时间；跨不同 AccountId、scope 或 cut 的同名方法不能代换。相同 ref 在同一依赖集合仅保留一次，同 ref 异内容、循环和 surplus 拒绝；缺项 unresolved。恢复 compact 后以完整 evidence 的 RFC 8785 JCS bytes 计唯一 262144-byte 上限，不另计一套 state 限额。大小检查须在递归展开之前进行，循环检查须在再次进入同一 ref 之前进行。

正式 peer ingress 只在 `authority_forward` 登记 `producer_agent_evidence`（`ak.schema.agent_producer_evidence.v1`）：`{authenticated_signer_evidence,agent_authority_state_evidence,controller_account_gate_attestation,authority_resolution}`。实际 producer 是 Agent runtime 时 required，human device/service 与其它 peer 分支 forbidden；实际 producer 取 `executed_by`（存在时），否则 `actor_id`，MLS 取 Commit Event。同携 device/Agent evidence、缺 required carrier 或 surplus 为 `schema_violation` 且零写入。该 producer 的 signer ref 由六字段 ASRE 的 JCS SHA-256 派生并在本次接纳事务保留，不能要求 Event proof 携不存在的 ref。ASRE method/key/subject/authority Commit 必须与完整 Agent AccountId、state authorization/source cut 一致，且其 key 必须验证原 producer proof。authenticated forwarding Station MUST 等于该 Agent AccountId.station_id；入口身份、producer proof、state attestation 与 controller gate 各自验证。`authority_resolution` 在 attestation/gate 的各观察时刻认证历史方法。

冷缓存发送完整 state；compact 仅由接收方本地已完整验证的 exact digest 恢复，cache miss 为既有 `dependency_missing` 且零接纳，不在线取回。发送方可经同一正式入口重新提交完整 body；canonical_hash 因 body 改变而为新请求，Event 的 exact replay 仍返回原 committed outcome。首接纳事务 MUST 原子保留恢复后的完整 carrier/ref 与唯一 Event/StreamCommit，不能持久化 compact 为 canonical signer evidence。复制接收方保持既有治理签名消费职责，不重复首次 producer admission。独立 controller gate 不携 participation selection，完整授权包不替代动作时 participation current。

这些 authority records 是治理 Station 在原 StreamCommit admission 时独立核验并持久保留的接纳事实，由唯一 state attestation 连同该 state 的确切 StreamCommit 集合一并签名；不另造公证 receipt、签名或通用 device evidence。producer MUST 在原接纳事务保留来源，之后即使设备撤销、轮换或不在线也只能重用原记录，不能从当前设备状态重构历史 key。consumer 只能用该 authority bundle 验证本 state 的已接纳 StreamCommit，不得用它验证普通 Event、Signal、controller binding 或扩张 genesis delegation。不同合法 controller 设备可封存其他设备已提交的 Event，不要求重签 genesis 或重新授权 Agent runtime key。

#### 历史接纳

`historical_event` 是同一 selector 的另一个 `verification_mode`：它按 `event_id` 定位一条已接纳 Event，并要求按该 Event 接纳时刻冻结的完整 `agent_authority_state_evidence`——历史路径 MUST 完整交付 `state`，MUST NOT 使用 compact 省略形态，因为验证方对历史 digest 没有可信本地副本。Event 的唯一 producer proof 指向原 signer evidence；receiver receipt 和接收时间均不授予作者权限。历史 wrapper 不需要另签消息准入证明，也不能改写冻结内容。

Agent Authority attestation 与 Account Authority gate 的签名按其 observation 依据验证；短缓存 TTL 不要求普通消息在线刷新。真实 key/delegation 的授权期限、Agent lifecycle、controller lifecycle 及适用关闭集合分别验证并取交集。后来发现撤销可使此前暂时接纳的普通 Event 隔离，不能声称所有已接纳历史永远有效。

原 genesis、key authorization 和 lifecycle Event 的 producer proof 必须独立验证，所需递归 refs 去重保留。设备签名 key 由原授权 evidence 解析，StreamCommit 签名按对应 generation 的治理 Station historical service key 验证；两者不得互换。缺必要依赖 unresolved，确定无权则拒绝/隔离。当前 DID head 和新服务签名均不能补造历史权限。

同一不可变 selector tuple 与完整内容摘要原子存储 root 和递归依赖；相同内容重试 no-op，异内容冲突拒绝。普通聊天沿已验证缓存继续，真正需要当前结果的会话、管理和安全操作执行各自 current gate。`ak.vector.agent.signer_evidence_binding.v1` 与 `ak.vector.agent.historical_evidence_materialization.v1` 覆盖上述区别。

- **Sidecar exposure 披露**：runtime key 授权 UI 必须说明，建立 Agent ownership 本身不会把 Agent 加入任何
  Sidecar。只有该 Agent 后来成为某个 exact Realm 的 active member 时，才会自动进入该 Realm 对应 Sidecar
  的派生 `desired_agent_ids`，并在该 Sidecar 自己的 MLS reconciliation 完成后进入 `effective_agent_ids`
  和取得 future epoch 内容；这不会影响 controller 在其它 Realm 的 Sidecar。该变化来自 accepted ownership、
  lifecycle 与 Realm member_state revisions，不依赖 UI 确认，也不存在需要调用方维护的 Sidecar roster 字段（见
  [`../models/sidecar.md` §5](../models/sidecar.md#5-参与者与有效访问)）。
- **Lifecycle**: `ak.agent.pause` / `ak.agent.resume` / `ak.agent.deactivate` 均经原账号站 `ak.self.events.command.submit.v1` 单 Event 分支提交至该 Agent PCR，写入唯一 lifecycle 轴（不设独立 HTTP 包装端点）。三者都是写入 `agent_status` 的 controller-only state-changing Event：接纳事务按 `agent_status` 当前状态前置与合法迁移表校验（`payload` 与 Event 顶层均不携带 `expected_commit_id`，提交请求层的可选 `expected_commit_id` 见 `EventAdmissionSubmission`），仅凭通用 submit 调用资格不能放行。Pause 保留 durable state 但拒绝新 session；Auth Server MUST 在 ≤60 秒的独立 freshness window 内对已签 session fail closed。Deactivate 是 terminal，只提交一个 controller-authorized lifecycle Event；accepted 后 lifecycle=active 成为所有 runtime key、session、capability grant、KeyPackage、presence 与未来 Event submission 的不可绕过 AND gate。历史 child Event 保留审计，显式 ak.agent.key.revoke / ak.capability.revoke 仅用于 parent 非 terminal 时的定点撤销。服务可异步 cleanup，但不得以 cleanup 成败阻塞 deactivated。运行密钥授权替换与 terminal status 并发时，以 accepted status checkpoint 为写屏障，终态后拒绝新的运行密钥授权、授权替换与续期。portable signer evidence 可用 lifecycle state witness 证明“因 parent terminal 而 ineffective”，无需伪造逐 key transition Event。

Agent projection MUST 分离三轴：`lifecycle=active|paused|deactivated` 是durable controller intent；generic
`readiness=ready|not_ready` 的 closed blockers 只含主体级 durable `runtime_key_missing`，
不得含session、KeyPackage、target grant/membership/reply或MLS blocker；`presence=online|offline|unknown`只表示
短期可达性。target-specific blockers只能出现在对应operation/SDK local plan。presence响应必须携
`expires_at`与`refresh_after`并由客户端jitter刷新；offline 不表示 Agent 已停用、缺少运行密钥或会话不存在。
#### 3.6.2 Runtime key claim 与直签接纳（normative）

导入前 MUST 以已认证的 provision 结果或经独立确认的主人交付绑定目标。对已接纳的 Station describe 核对完整 Station base 和账号站身份，按已认证 Account Authority 的 origin、account_authority_base_url 与 gate 部署路径核服务绑定。粘贴内容不得自行建立信任。导入连接时逐项比较已冻结的五项目标，不得覆盖或隐式重定向。进入首次业务签名或发布前仍须核对本地运行密钥与 runtime_self 的当前证据。

目标配置（`agent-operations.schema.json#/$defs/agent_runtime_target_config`，闭合八项）由已接受的 provision 回执生成，固定包含 `station_base_url`、`account_authority_base_url`、`agent_account_id`、`controller_account_id` 、`principal_control_realm_id`、主人预分配的 `key_id`、当前 `controller_device_generation` 与授权范围 `proposed_key_scope`。空白远端依次导入目标配置、交付双证明包、导入接纳后的连接配置。已配置目标的 runtime 只执行后两次交付。连接配置（`agent-operations.schema.json#/$defs/agent_runtime_connection_config`，闭合八项）在确认 `ak.agent.key.authorize` 的 covering StreamCommit 后，在前五项基础上固定增加 exact `verification_method`、`authorized_event_id` 与 `authority_commit_id`（必须是该授权 Event 的 covering StreamCommit，而非后续 `control_commit_id`）；不携私钥或 bearer token。

Runtime 持久化本地 Ed25519 私钥，输出仅有 `kty`、`algorithm`、`key` 的公钥。后两层 proof 与 Event 公钥分别按其各自合同编码。Claim MUST 写明完整 `agent_account_id`、`controller_account_id` 和 `principal_control_realm_id`。Runtime 用同一新私钥在 `agent_runtime_enrollment_package` 内一次交付 `agent_runtime_key_claim` 与 `endpoint_capability_candidate_pop`（candidate 和 candidate_pop_signature）。后者按设备生命周期 §8.2.0 独立签署，绑定主人账号、当前代次、owned_agent_runtime、Agent、运行公钥、预选 key_id、`<agent_did>#<key_id>`、范围摘要与 candidate_issued_at。主人必须重建目标，核实两份证明、时窗和同一 raw-key 指纹。改动代次、目标或范围必须重签。自动交付连接配置只允许经已认证通道。

PoP 签署 `JCS({context, agent_account_id, controller_account_id, principal_control_realm_id, public_key_digest, attestation_digest?, signature_algorithm, created_at, expires_at})`。context 固定为 `ak.agent_runtime_key_claim_proof.v1`；`public_key_digest` 按已登记的 decoded 32-byte Ed25519 helper 计算；可选 attestation 用其 canonical JCS 摘要，缺席时略去该成员。签名用 canonical unpadded Base64URL 的 64-byte Ed25519 原始值。权威首次接纳使用 canonical UTC 毫秒，按 `ak.time_tolerance.agent_runtime_claim.v1` 核验 created_at、正寿命和严格截止。attestation 本身不授予权限。

新 raw key 的原 Claim MUST 位于单 Event `EventAdmissionSubmission.agent_runtime_key_claim`。同钥续权或其他 Event kind MUST 省略。Station 比较 Claim 与主人原签 Event 的完整身份、PCR 和 raw key。当 Event 为 `ak.agent.key.authorize` 时，提交禁止外层 `expected_commit_id`。Claim 仅计入 canonical `full_body` 摘要，不进入 EventId、StreamCommit 或副本。精确重试保留原完整提交字节；恢复已接纳结果不再校验旧 PoP 的当前时效或重跑接纳。未接受的请求仍核当前前态及 PoP。更换 Claim 形成不同的外层请求，既不能二次接纳同一 Event，也不构成 EventId 见证分歧。

Conformance vector：`ak.vector.agent.runtime_key_authorization.v1`。

#### 3.6.3 Agent PCR genesis 的构造顺序（normative）

Agent PCR 的 `realm_id` 按 [Realm §2.5.0](../models/realm-and-space.md#250-realm_id-由-genesis-event-派生且自证normative) 从 `ak.realm.create` 的 `event_id` 派生。

1. 主人设备生成 `did:key` 出生锚并按 `ak.agent.birth_anchor_binding.v1` 签署 Agent、主人 Account、Station、genesis salt 及出生 scope 承诺。Station 不持有该私钥。
2. 主人按 did:key 确定性解析规则构造 `initial_resolution`。Station 在接纳时独立重算并验证主人会话、出生锚、Station 与私有 scope 承诺。
3. 主人设备冻结并自算 Agent PCR genesis 的 EventId，取 `retype(event_id)` 声明 Realm，不在此步提交。

4. **签署 `ak.agent.provision`**。payload 保留 `principal_control_realm_id`，其值就是上一步算出的 id；它是
   对一条**尚未提交**的 Event 的**前向声明**。这是 [`../conformance/encoding.md` §3.1](../conformance/encoding.md)
   的具名 C 类例外 `ak.exemption.preimage_identity.agent_provision_principal_control_realm_id.v1`：
   inception 不依赖 PCR；genesis 只依赖 accepted inception；provision 依赖已冻结 genesis 的派生 id，依赖
   方向严格单向，每个对象都可构造。
5. **一次提交** 主人用 `Idempotency-Key` 和同一请求内的 `provision_event`、`genesis_event` 交付两个完整原签单元。仅限该专用入口。禁止普通单 Event、普通 Realm 引导或任意批次获得同等权限。Station 在同一串行化事务中验证两条原签、身份、初始解析、权限和所有唯一性约束。先暂存主人声明的四项投影，再由 genesis 在事务内反查本次 `ak.agent.provision`，其
   `payload.principal_control_realm_id` 逐字等于 `retype(本 create 的 event_id)`。无匹配 MUST 零写入拒绝。
   Station MUST 在同一事务核对 `genesis_event.payload.birth_anchor_assertion.requested_scope_digest`、
   `provision_event.payload.requested_scope_digest` 与初始范围承诺的 JCS SHA-256 摘要三者相等。
   范围承诺的闭合对象为 `{agent_id, controller_principal_id, kind, requested_scope}`，
   其中 `kind` 固定为 `ak.agent.requested_scope_commitment.v1`，`controller_principal_id` 来自主人完整 Account，
   `requested_scope` 使用本次请求的初始值。Station MUST 核实该承诺，
   并用出生锚公钥独立验签。任一缺失、错配或验签失败，两个 Event 均不得写入。
6. Station 接纳匹配的 genesis 后直接返回 `complete` 并发布已接受的 Agent 投影。无需另一条 DID publication。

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

第 1 项的 subject 是 **Agent DID 本身**，不是 Agent 的完整 account ActorId。这不是对 §3.6 末段「禁止退化为裸 DidCoreId 或 `composite(DidCoreId)`」的违反，而是那条禁令的适用范围问题：它约束的是 **lifecycle** subject，理由是同一 `principal_id` 在不同 `station_id` 下是不同 Account ActorId；这里该理由已被消解——本 current state 活在 **controller PCR** 里，而本节的「同 Station 承载」规则把 Agent PCR 钉在同一个 Station 上，于是 `(Realm, agent_id)` 唯一确定 Station。反过来，ActorId subject 在这个写入点**不可构造**：按 [`../models/actor.md` §3.3](../models/actor.md)，Agent 的完整 AccountId 是从 `payload.agent_id` 加本 Event 的 exact controller account / Station 派生、并在 genesis 完成后才与 `genesis.actor_id.account_id` 核对出来的，而本 Event 的 `actor_id` 是 **controller** 而不是 Agent。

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

### 3.7 MLS KeyPackage Key

MLS KeyPackage 携带 MLS leaf/init 等群组加入材料，但 Arkret 不为它新增一把账户级授权 key。endpoint signer 使用 [`../crypto-media/encryption-and-audit.md` §2.6](../crypto-media/encryption-and-audit.md) 的封闭两分支：ordinary human 使用 current accepted device key，Agent 使用 exact current agent key。

要求：

- MUST 绑定到对应分支的完整 Actor/endpoint identity；只有 ordinary human 分支携 device id
- MUST 由该分支 current accepted endpoint key 签名，不存在 principal signing key 或独立 ordinary MLS leaf signer fallback
- MUST 有发布时间与过期时间
- SHOULD 单次或短期使用
- 被撤销设备的 KeyPackage MUST NOT 用于新加密

## 4. Device Record

建议 device record 是 actor-private signed Event 或 identity sidecar 中的 signed state。

示例：

```json fragment
{
  "id": "ak:device:01964137-0000-7000-8000-000000000000",
  "actor_id": "ak:did_core:webvh:z2dmjZ7p8K3pV4cXbKqL2nMsR9tWfH",
  "display_name": "Alice MacBook Pro",
  "device_public_key_did": "did:key:z6Mks...",
  "device_key_format": "Multikey",
  "created_at": "2026-04-26T00:00:00Z",
  "authorized_by": "ak:device:01964136-8000-7000-8000-000000000000",
  "authorization_ref": "ak:event:AeIDJcHD1Li18FoX3Nti6o-PayZ07cEjUQhzn6cyY6Z_",
  "status": "active",
  "last_seen_at": "2026-04-26T08:00:00Z",
  "revocation_ref": null
}
```
### 4.1 Principal Control Event Stream

设备、recovery 和 KeyPackage 有效性属于 principal 级状态，不属于任意 Collaboration Realm。Arkret v1 使用 **Principal Control Event Stream** 承载这些 durable identity state（其归属的 Realm 即 [Principal Control Realm](../models/realm-and-space.md#28-realm-角色分类normative)，与 Collaboration Realm 在 `models/realm-and-space.md` §2.8 中正式分类）。SessionGrant 是 Account Authority 的 issuer-ledger credential，其签发与 lifecycle 不写入 Principal Control Event Stream，见 §6。

当 `ak.device.authorize` 或 `ak.device.revoke` 以 `ak.schema.event.v1` Event Envelope 传播时：

- `realm_id` MUST 是该 principal 的专用 `principal_control_realm_id`，不得使用任意 Collaboration Realm 的 `realm_id`。
- `actor_id` MUST 是签发该控制事件的 principal、已授权 device 或受信 recovery service。
- `payload.principal_id` MUST 与该 control Realm 绑定的 principal `did_core_id` 一致；不一致时 MUST reject。
- control Realm 的 `ak.realm.create` 或等价 genesis record MUST 绑定 principal `did_core_id`、`initial_resolution={did,method_history_head,version_id}`、control stream policy 和可发现的 service endpoint。Station MUST 用 method adapter 独立验证 `project(did) == principal_id`，并以 genesis 初始化 `identity_resolution`。该 Realm 使用标准 `ak.schema.realm.v1`；类别由签名 genesis `purpose` 唯一决定（human / organization PCR 为 `principal_control`，Agent PCR 为 `agent_control`），materialized `fields.purpose` 只是它的只读投影（见 [`../models/realm-and-space.md` §2.3.A](../models/realm-and-space.md#23a-字段-carrier-inventorynormative)）。control realm **不**使用单独的 Realm kind——所有 Realm-level 验证（schema、boundary、E2EE、federation）走标准 Realm 路径。
- 普通 Collaboration Realm 的业务事件 MAY 通过 `semantic_refs[role=authorized_by]` 引用不可变 grant record；若需引用已接受的 principal control Event，MUST 使用现有 `semantic_refs[role=attestation]` Event ref，并按被引用 Event 所属域的要求验证其原始 proof、StreamCommit 与必要的 unit／receipt closure ——该 ref 本身不授予任何 device/session authority。非 Event 的 verified snapshot reference 与 device-state authority commit 继续走各自的专用载体，MUST NOT 塞进 `semantic_ref.id`；`authorized_by` 不得使用 Event id alias，也不得把另一个 principal 的 device/session 事件直接写入该 Collaboration Realm history 来改变身份状态。

**`principal_control_realm_id` 不在公开面上（normative）**：`ak.open.principal.resolution.resource.get.v1` 的 public projection MUST NOT 携带它（见 [`./identity-did.md` §4.2](./identity-did.md)）。实际需要使用该 principal PCR 控制事实的一方，MUST 从与自身角色相符的授权来源取得并独立验证 canonical `principal_control_realm_id`：holder 与 recovery actor 用 `ak.self.identity.resolution_audit.read.list.v1`；关系对端只使用其特定 operation 已登记且获授权的 carrier（`ak.peer.contact.command.submit.v1` 逐字投递的 signed Event envelope、`ak.peer.account_status.*` 的 authority evidence）；用户管理 Agent 使用其已接受的 provision 与 Agent PCR genesis；本地账号还可用自己的 account binding。normalized principal view 只在其输入本身来自上述已验证来源时可用。外部 verifier 对敏感操作 MUST 获取最新 evidence 并独立验证；它不必长期持久化其他 principal 的 resolution，短 TTL cache 也不得代替 freshness。需要 PCR authority 的操作无法验证 control Realm 与 principal `did_core_id` / `did` projection 的绑定时，MUST fail closed。

跨账号 `ak.self.keys.read.lookup.v1` 的 device row **不承载** `principal_genesis_receipt` 或任何 PCR chain/StreamCommit；其设备投影由自己的 Station 按 [`device-lifecycle.md` §8.2/§8.3](../crypto-media/device-lifecycle.md) 验证 origin Station signed `endpoint_liveness_attestation` 后，以 closed `device_projection` 投影交付；attestation 与其 proof 只存在于 Station↔Station 的 peer row，不进入客户端 row。跨账号查询由自己的 Station 以该合同验证当前 device/generation/key，客户端消费 exact account/selector 绑定的结果，不取得或重放对方 PCR；这与内部设备投影的 §5.5 PCR authority 要求是不同角色，不能互相替代或扩大披露。

public projection 本身仍 MUST 可验证：它由 Station 的 `projection_attestation` 覆盖，用于确认 `(principal_id, station_id)` 的 current `did` 与 method history 位置。首次接触（Contact request、invite、member add）只需要该 public projection 与可验证 service route，MUST NOT 以取得对方 PCR genesis、StreamCommit 或 history 为前置条件。

Organization principal 的 control stream 遵守同一 PCR 规则，但它没有共享 human password account。组织 PCR 的 genesis / recovery / delegated write MUST 由组织 DID inception/controller proof、满足组织 governance threshold 的 proof、或组织 DID Document / governance profile 明确委派的 Account Authority / `ArkretGovernanceService` 授权。委派路径的 purpose MUST 覆盖对应动作（例如 `principal_control_realm_bootstrap`、`device_enrollment`、`session_issuer` 或 `ak.realm.organization`），且事件必须保留实际执行主体（`executed_by`、governance decision id 或等价审计 ref）。普通企业 SSO/OIDC/passkey 登录只认证某个管理员 principal；它不能单独创建、登录或控制组织 PCR，除非该 Account Authority 同时出示上述组织侧 delegation / governance proof。

组织首次 PCR 接纳的唯一有限原子单元、原 `approval_signatures[]` 根批准与显式 delegation 分支见 [identity-did.md §8](./identity-did.md#组织-pcr-的标准原子接纳normative)。组织不携 Human founding-device descriptor，不复用 Human registration-anchor unit；本节的组织治理授权不自动签发 Device/session/Consent 许可。

用户管理的 Agent 由已接受的 did:key 出生锚、原主人 PCR 的 provision 与本 Agent PCR genesis 绑定到同一完整 Account 和原账号站。外部消费者以自己已登记的授权来源验证这三项衔接，不以公开 DID service entry 代替。发行方按 §3.6.1 消费原账号站的闭合 issuer 投影。

[Contact §2](./contact-and-direct-conversation.md#2-contact-写链回执与-contact-round) 五类历史 carrier 是已登记的 exact-Event source projection 消费：源 Station 在其 command 确认路径完整履行同站完整账号、出生绑定（已接纳 `ak.agent.provision` 与同站 Agent PCR genesis）、当前控制状态、对应运行钥／主人设备密钥、授权与私有 scope 校验，并只冻结该确切 Event 实际验过的 producer（不得从 `created_at` 推定当时有权）。接收方独立确定合法源 Station，按证明时点验证源 Station 历史签名、原件绑定与各载体一致性，并核对完整同站 Account/Station、Agent `did:key` 出生身份投影（`runtime` 用 `direct` 核方法基址并以源绑定的实际运行公钥验签，禁止用出生钥替代运行钥；`controller-device` 用 `delegated` 以 `delegated_actor_did` 核 Agent 身份、`executed_by` 核同站完整主人账号并以源绑定的主人设备密钥验签）：控制关系由受信源站对该原 Event 的签名确认担保，不要求公开 Agent DID 历史，也不读取私有 PCR 或私有 `requested_scope`。该接收方不执行新的 Agent 控制命令；不得把此窄投影复用于 generic Control admission、其它 Event、runtime session、DID 更新或治理 Station handoff。其它 Agent signer-evidence 与 scope disclosure 消费继续按原适用操作验证。


该边界的 conformance vector 为 `ak.vector.agent.pcr_separation.v1`。

Agent PCR genesis MUST 使用 `purpose="agent_control"`，MUST NOT 携带 human-only `founding_device_descriptor`（`genesis_salt` 与其它 Realm 一样必填），并遵守共享 PCR profile 与 `history_access=since_join`；Agent PCR 不启用 MLS；`created_by` 绑定完整 Agent account ActorId，`governance_station_id` 绑定 generation-0 治理 Station。Controller 受托创建或写入自有 Agent PCR 时，Event `actor_id` 是控制事实所属 Agent 的完整 account ActorId（含 `principal_id` 与 `station_id`），`executed_by` 是 controller 的完整 account ActorId；按 §3.6 的双阶段规则，创世 `ak.realm.create(purpose="agent_control")` 的 `authorization_ref` MUST 固定为 `"ak.authority.owned_agent_birth_anchor.v1"` 并反查 controller PCR 内已接纳的 `ak.agent.provision`，后继受托控制与状态事件（`ak.agent.key.authorize/revoke`、`ak.agent.pause/resume/deactivate`、`ak.actor_profile.create/update`）的 `authorization_ref` MUST 固定为该已接纳创世 `pcr_genesis_event.event_id`（与组织 PCR `purpose="principal_control"` 的组织 DID/治理委托分支严格区分，禁止混用 DID delegation URL）；proof verification method 必须属于 controller，不得由服务端伪造 Agent 签名。Agent actor 使用 `service` variant、`executed_by` 或配对 `authorization_ref` 缺失，或缺少 exact Station binding 时，receiver MUST fail closed；对 agent-control genesis 与 `ak.agent.pause/resume/deactivate`，该 executor pair 的存在由 event-kind admission 规则（`event-kind-registry.json` 的 admission_variants 及其 Event Envelope schema 锁）强制，不依赖通用 envelope 的可选 `executed_by`。Agent 与 controller 的 principal 分量只从 `actor_id` / `executed_by` 取得，payload 不再携 `agent_id` / `controller_principal_id` 镜像。同一 `principal_id` 在不同 `station_id` 下是不同 Account ActorId，MUST 派生不同 lifecycle current state subject，禁止退化为裸 DidCoreId 或 `composite(DidCoreId)`。Agent profile、`ak.agent.key.authorize/revoke`与 `ak.agent.pause/resume/deactivate` 写入 Agent PCR。Controller-owned `ak.agent.provision` 保持在 controller PCR，并原子投影 Agent provisioning、accountability、selector 与 `principal_control_realm_id` claim 事实；后续独立变更仍可使用通用 accountability/selector Event。该 provision MUST 先于 Agent PCR genesis 成型并在另一次提交中被接受，genesis 的准入由 §3.6.3 的反查绑定，二者 MUST 由同一 Station 承载。Realm-specific capability grant 仍写入所治理 action 所属 Realm。运行端 Claim 属于首次准入材料。

Agent PCR 的共享写入和其它 Realm 一样，使用 `POST /_arkret/self/events`提交 exact producer-signed Event。
Controller device 必须按 accepted delegation 签署 Agent PCR create/control Event；治理 Station 验证 exact
`(Agent account ActorId, controller account ActorId, realm_id, authorization_ref)` 和 current authority，成功后签发
Realm stream 的 `StreamCommit(position=0)` 或后续 Commit。Station、Account Authority 或其它 service 的
signature 只能证明接纳顺序，不得替代 Agent/controller producer proof。

Agent 不建立独立的面向用户 Recovery Key，也不得要求用户为每个 Agent 保存另一套 24 词。Agent DID／PCR 管理连续性来自当前 controller delegation；真实 runtime 经主人原签运行端授权后在获准业务 scope 经 Add／Welcome 加入。对于个人 Sidecar scope，Agent 运行端允许通过 `sidecar_agent_runtime_deposit` 路径提交严格限定为 `scope=sidecar` 的单根 `content_epoch_root` 寄存包，不可访问人类控制链或覆盖核心 `KeyBackup`。历史可解密不授 DID 控制、control authoring 或业务 capability；任何新写仍验证当前 delegation、controller／runtime 状态和目标 Event authorization，不创建新 Account／PCR 或切换逻辑 Station。

实现 MAY 用 identity sidecar、device registry 或 DID/key-log operation 存储同一状态，但它们必须提供等价的签名、digest、auth dependency 和撤销语义；桥接到 Event Envelope 时仍必须遵守上述 `realm_id` 规则。

## 5. 设备授权流程

### 5.0 PCR Genesis 与首设备

首次设备授权不是账号服务签发的临时 credential，也不是在 PCR 创建后的第二个审批流程。客户端在任何外部副作用前必须 durable 保存 recovery material、method control material（若有）、device identity、HPKE、DPoP keys 与完整 registration draft，然后一次构造：

- method-specific registration artifact：did:webvh inception/current entry、did:web HTTPS Document，或 did:key local expansion；active adapter 从 canonical `did` 投影稳定 `principal_id=did_core_id`，并冻结 bootstrap trust 与 control evidence；
- `identity_creation_control_proof`，由注册时 current control key 签名并承诺 principal/PCR id、`did`、`registration_anchor_digest`、create/authorize payload digest、首个 Standard session request digest、lease fence、DPoP/audience/origin/trust-domain 与 expiry；
- ordered `pcr_genesis_unit=[ak.realm.create, ak.device.authorize, ak.policy.set]`。create 由 registration control key 签名；authorize 由 founding device 自签，`authorization_binding_kind="registration_anchor"`。

create 的 `initial_resolution` MUST 携带 `{did,method_history_head,version_id}`。Station 验证通过后把它作为 PCR current resolution 持久化；不得只存在 Account Authority 的 registration saga 中。

Account Authority 将 exact draft 持久化为单调 saga：

```text
reserved -> did_published -> pcr_accepted -> account_bound -> completed
```


#### 5.0.1 Root commitment 与无环约束（normative）

`FoundingDeviceDescriptor` 位于 principal-control realm genesis fields，承诺 device/HPKE keys、算法及 founding authorize **payload** digest。identity creation transcript 也只承诺两条 payload digest。任何 Event id 或 envelope digest 都不得进入 root commitment：第二条 authorize 的 `envelope.realm_id` 逐字等于 `retype(第一条 create 的 event_id)`，因此它的 event id 已经**单向**依赖 create 的 event id，而 create 的 event id 又覆盖承载该 descriptor 的 genesis fields；root 若再承诺 authorize 的 event id 就形成双向原像循环。第二条 authorize 本身不携带任何指向 create 的信封字段，次序由 unit 的 wire 顺序与同一事务内 position 连续的三笔 StreamCommit 落定。

第二条 authorize 的 `proof.verification_method` 必须是 method adapter 基于已验证 `initial_resolution.did` 构造的 device DID URL，其 fragment 绑定 `device_id`。验签方 MUST 解析该 DID URL、确认其 base `did` 投影为 `principal_id`，再用 unit-local candidate overlay 把 fragment 映射到 descriptor/payload key；不得把 fragment 直接拼到 `did_core_id`，不得使用 `did:key` 作为 Event method，也不得假定设备目录已经落地。两条 Event、receipt、resolution/device projection 必须在同一原子提交中成功或全部不可见。

#### 5.0.2 注册中设备丢失（normative）

PCR accepted 前，账号只有 provisional reservation。新设备通过同一账号强认证并持有同一 registration control 时，可以取得递增 lease fence，继承 principal/DID reservation，以新 device descriptor 重签 fresh transcript 并 exact resume。两个 unit 并发时**账号维度**的 PCR create-once 只允许一个 winner；若旧设备 unit 已先 accepted，新设备必须按 §5.0.3 走已接受 recovery policy，不能再次 genesis。

PCR 尚未 accepted 且 identity root 也丢失时，可以显式放弃 provisional identity，以全新 root/DID/PCR 开始。本段 provisional orphan-anchor 后果仅适用于 `binding_kind=identity_creation`；已有 DID 的 `published_did` reservation 取消按 `account-lifecycle.md` §2.1.2a 仅终止本站尝试，不注销或使外部 DID 永久不可用。放弃 provisional identity MUST 是显式用户动作，MUST NOT 由普通账号登录、session 恢复、lease fence 递增或任何自动流程触发；MUST 在执行前向用户明示后果——旧 entry 0 将永久不可用且**无法注销**，其上不存在可延续的业务状态。重认证强度、风险检查项与冷却期时长属**部署治理**，实现 SHOULD 施加与账号敏感操作同级的重认证与冷却，具体由部署自定，本规范不规定也不强制。放弃后：已发布 entry 0 作为 orphan anchor，不得复用或声称连续性，registry 必须保留 tombstone/audit reservation。显式放弃处置的是同一账号/audience 下已冻结、可能已发布的那一份 reservation；它不承担清理由并发实现错误额外制造的第二份 DID 的职责——registry 唯一性由 [`account-lifecycle.md` §2.1.2](./account-lifecycle.md) 的 frozen-reservation barrier 保证。

**执行放弃（normative）**：仅调用 `ak.gate.account.identity_creation.command.abandon.v1`，携带稳定 request_id、principal_id、did_version_id、lease id/fence 和为此次显式确认新取得的 holder-bound handoff。字段顺序、固定后果、当前 checkpoint 重验、PCR 竞态、单 tombstone 与 exact replay 由 [account-lifecycle §2.1.2](./account-lifecycle.md) 唯一规定。不存在前置 abandonment challenge；该删除不降低 fresh handoff、明确用户动作或零写入原子边界。身份已经 accepted 必须拒绝放弃并走其既有生命周期，不能通过 lease expiry、fence takeover 或垃圾回收模拟显式放弃。

#### 5.0.3 PCR-Policy Re-anchor Unit（normative）

全设备丢失时，基础恢复直接使用丢失前已进入 accepted StreamCommit/control state 的 PCR recovery policy。客户端
建立 recovery session，提交满足 policy 的 recovery secret、device quorum、trusted recovery service 或
threshold proof；验证通过后原子提交：

1. 由 session 冻结的 replacement device identity key 签署的、policy-authorized `ak.device.reanchor`，携带 `recovery_authority_kind="pcr_policy"`、policy/session ref、
   `previous_device_generation`、严格递增的 `new_device_generation` 与 replacement authorize payload digest；
2. 同一 replacement device identity key 自签 `ak.device.authorize`，`authorization_binding_kind="pcr_recovery"`。在完整有序恢复单元内，该条候选设备外层 `producer_proof`（锚定于已验证 session 冻结的候选公钥 `requesting_device_public_key_did`）即证明候选持钥，不再要求内嵌第二份同钥 `device_signature`；仍须逐字段验证完整 `account_id`、HPKE 密钥、算法集合、policy/session/generation 与上游 `replacement_authorize_payload_digest` 单向承诺，并保留 create-time PoP、两条 producer proof、完整恢复 `R` 与独立根控制证明。它不携带任何指向 re-anchor 的信封字段：绑定是 re-anchor payload 中 `replacement_authorize_payload_digest` 对本条 authorize payload 的单向承诺，次序由 unit 的 wire 顺序与同一事务内 position 连续的三笔 StreamCommit 落定。

这两个预授权槽位的签名方在该 unit 被接纳前没有 accepted device projection，因此不适用 [`device-lifecycle.md` §8.2.2](../crypto-media/device-lifecycle.md) 的普通 producer 解析，也不携带任何设备证据；否则实现会要求 replacement device 在被该 unit 授权前已经拥有 accepted device 授权，形成循环。专用 recovery unit verifier 只能使用 session 冻结的 candidate identity key、create-time possession proof、accepted recovery policy/session 与 unit-local overlay 验两条签名，并在完整验证后原子建立新 generation。任一 Event 脱离完整 recovery unit/receipt closure 都不可进入普通 submit、federation、backfill 或 shared read。

`new_device_generation` 是 PCR-local monotonic generation ref，MUST NOT 等于或派生自 DID `versionId`。
generation revision/CAS 在唯一合法 PCR StreamCommit 序列的 unit 执行位置校验，只有完整 unit 的 committed 结果才 fence 全部旧 generation device；pending/rejected 候选不推进或冲突化 generation，resolution current state 不变。RecoveryTransaction create直接接纳唯一完整原签receipt，内联两条replacement-device-signed EventAdmissionSubmission及当前PCR predecessor，不另prepare/plan或terminal外签。当前治理Station在同一原子接纳点按Event顺序签发连续两笔StreamCommit（[security-transactions.md §2](./security-transactions.md)）。两条 Event 共享 session 冻结的
`requesting_device_public_key_did` 与 unit-local candidate overlay；create-time PoP、factor transcript、
设备 method 和原子消费规则全部按 `crypto-media/device-lifecycle.md` §14，不能以 root Event proof 替代。唯一确认与 rival 无执行效力由 `ak.vector.identity.device_reanchor.v1` 验证。

DID-root recovery 是 accepted policy 可显式启用、可撤销的一种 proof factor。只有 adapter 同时满足
`verifiable_control_history` 与 `pre_rotation_commitment` 时，re-anchor 才可携带
`recovery_authority_kind="did_root"` 与 recovery-session 已冻结的 current-root evidence。未启用、已撤销或
method 不支持时 MUST `unsupported_feature`/`recovery_policy_mismatch`。它不在 RecoveryTransaction 中发布
DID operation，也不推进 resolution；用户另行执行 method successor 时走独立 DID operation 发布流程。

#### 5.0.4 Recovery-material gate（normative）

Human PCR 注册的第三槽必须是创始设备原签的 `ak.policy.set`。以同单元候选设备键校验 Event 和 §8.1 策略 P 的签名，核对完整账号、PCR、信任域、policy_id、`policy_revision=1`、`supersedes_id=null`、非空可执行 methods 及接纳时有效期。不携更新证书。按设备生命周期 §8.2.0 从 P 重建完整投影（含 `SHA-256(JCS(P))`），须逐项等于第二槽根签证书的 `initial_recovery_policy`。任一不符整组三槽零写入。注册授权覆盖首版，三笔提交与策略生效同事务完成。re-anchor 沿用其独立恢复授权与策略连续性规则。

**客户端续接边界（normative）**：注册返回有效 Standard grant 且 current-principal 已核对完整 Account、Station、holder/device 与唯一 PCR 后，客户端 MAY 建立该已接纳账号的本地存储上下文。需要缓存 checkpoint 或 recovery evidence 的客户端 MUST 在对应写入前建立该上下文并耐久保存续接 checkpoint；不得要求先完成 recovery 才能建立其自身所需的账号存储。存储上下文存在不构成 recovery ready、普通 E2EE 授权或 setup complete；客户端 MUST 保留未完成备份 和 exact replay 状态，完成后才发布相应产品就绪状态。协议不规定客户端内部类型名或要求新增临时账号／SessionGrant。

首次备份成功以首包和活动指针均落库为准。上传失败仅续传原件，不重复注册。

### 5.1 新设备加入（首台设备已存在）

推荐流程：

1. 新设备本地生成 device key。
2. 新设备经 Bound AccountHandoff 和匹配的 DPoP 调用 `ak.gate.account.device_pairing.command.create.v1`。按 [设备生命周期 §2.1](../crypto-media/device-lifecycle.md) 完成批准和 PCR 原件核验，接纳前不签发 SessionGrant 或取回密钥。
3. 已授权设备扫描或打开带外 pairing payload 调用匿名 body-only resolve，或只输入 8 位短码调用认证的 `ak.gate.account.device_pairing.command.claim_code.v1`，两条入口按 [`device-lifecycle.md` §2.1.1](../crypto-media/device-lifecycle.md) 解析到同一份请求与 byte-equivalent 的唯一 `device_pairing_target_proof`，独立重算并验签后显示 requesting-device metadata、完整 pairing code 与所属账号；key fingerprint、`device_id` 与 `gate_audience` 继续参与机器校验但 MAY 收进高级信息。用户必须确认这是自己正在添加的设备；经输入短码进入时，输入动作本身已完成短码比对。新设备在本步骤不得发送任何 to-device 消息；已授权设备的选择由带外交付动作完成，不存在 fresh-device sibling target discovery。
4. push 或 to-device 通知不是本 bootstrap 的一部分，也不得承载 token、pairing code、target proof 或 sibling device 列表。部署若在已认证账号边界内提供额外的脱敏唤醒，只能作为可选 UI 提示，不能替代步骤 3 的带外交付、验签和人工确认，也不能给予新设备任何账号能力。
5. 用户在已授权设备上逐位核对 pairing code 并批准后，该设备先验签 `device_pairing_target_proof`、从中取出 `hpke_key` 与 `algorithms`（MUST NOT 从服务端响应或 UI 输入取），据此对完整 `ak.device.authorize` payload 签署 Event Initial Submission，再调用 `POST /_arkret/gate/account/device-pairings/approve`，提交 transcript 绑定的 `pairing_code`、`new_device_public_key`、payload 内 exact `hpke_key`、exact `device_signature`、完整 `authorize_event` 与当前设备 fresh proof；challenge digest 的重建规则见 [`device-lifecycle.md` §2.1.2](../crypto-media/device-lifecycle.md)，target `device_signature` 的 `accepted_device` possession domain 与签名对象见 [`device-lifecycle.md` §5.2](../crypto-media/device-lifecycle.md) §5.2.2。服务端必须按普通 Event admission 接受该 exact submission，不得自行 mint Event 或直接写 device projection。`/_arkret/self/devices/pairing-requests*` 不是 v1 core approval surface。 <!-- lint-ignore: CW001 - forbidden historical path named only as a negative example. -->
6. Events API / identity registry durable 接受并传播 `ak.device.authorize`；gate 返回 `authorized_event_id` 或等价引用。新设备可通过 [`device-lifecycle.md` §2.1.1](../crypto-media/device-lifecycle.md) 的匿名 status、重新签发/升级后的 session grant、或后续 account subscribe/device list baseline 观察结果，但 MUST 以 durable device list 为准；只有观察到该 exact authorize Event 已进入 current durable device list 后，才可开始同步 Event history、Realm membership，发布自己的 KeyPackage 并接收必要的 MLS Welcome；账户级 material 按 §12 加密备份恢复，不发送 `ak.secret.request`。

如果用户没有任何可用的已授权设备，UI SHOULD 明确优先提示"在已有设备确认"；确认不可用后，才进入恢复密钥 / social recovery 路径。新设备仅凭登录 session grant MUST NOT 获得 MLS private state 或既有密文的解密材料。

`ak.device.authorize.payload` 示例：

```json fragment
{
  "principal_id": "ak:did_core:webvh:zQ3shExampleScid",
  "device_id": "ak:device:01964137-0000-7000-8000-000000000000",
  "device_public_key_did": "did:key:z6Mks...",
  "hpke_key": "z6LS...",
  "algorithms": ["ak.mls.v1"],
  "device_key_algorithm": "Ed25519",
  "authorized_by": "ak:device:01964136-8000-7000-8000-000000000000",
  "authorization_binding_kind": "accepted_device",
  "not_before": "2026-04-26T00:00:00.000Z",
  "device_signature": "base64url..."
}
```
`authorization_binding_kind="accepted_device"` 下 `authorized_by` 是**批准设备自己的 `device_id`**，不是它所属 principal 的 `did_core_id`；`registration_anchor` 与 `pcr_recovery` 才使用目标 account authority pair 的 principal `did_core_id`。批准方 accepted device 以 authorize Event proof 对完整 payload 签名；`verification_method` 必须由该 Event accepted-at 的 `did` 与 method evidence 验证，解析后的 base 必须投影为 `principal_id`，不得要求 current DID resolution。该 proof 也是 `principal_id` / `authorized_by` / `not_before` / `expires_at` / `scopes` 的唯一签名承载；新设备的 `device_signature` 只在 `accepted_device` possession transcript 上证明持有 candidate key 与自己的 `hpke_key` / `algorithms`。candidate overlay 只用于 registration genesis 与 PCR recovery unit，普通 pairing 不允许目标设备自我授权。

### 5.2 设备吊销

设备丢失、出售、被恶意控制或员工离职时，MUST 发布 `ak.device.revoke`。

吊销后：

- Events API MUST 拒绝该设备的新签名写入
- authz MUST 视相关 session grant 失效
- 加密 Realm 由具备当前私有 MLS 状态且获权的端以 MLS Remove 移除该设备的 leaf 并推进 epoch，治理站收到本群可信排除依据后按加密发送门限制受影响的密文；设备撤销本身不推进 `key_access_revision`（只有 membership 变化推进，见 [`../crypto-media/encryption-and-audit.md` §2.4.1](../crypto-media/encryption-and-audit.md)），该设备的新加密写入由治理 Station send gate 同 cut 以 `device_revoked` 拒绝
- 客户端和受托 projection executor SHOULD 标记已撤销设备产生的未确认 Operation 为高风险

## 6. Session Grant

Account Authority 的 issuer ledger 是 SessionGrant 身份、immutable metadata、生命周期及精确重放的唯一权威；它不写入 PCR Event/current。客户端凭据为独立随机的 `session_grant`，不是 JWT、Event proof 或业务授权事实。资源 Station MUST 经已绑定 issuer 的认证通道消费 exact-token 内省，或既有 freshness 合同允许的绑定同一 token 的投影；不得复制第二份可写 issuer ledger。

### 6.1 凭据、记录身份与 metadata（normative）

`session_grant` MUST 为独立 32-octet CSPRNG 的无 padding Base64URL，恰 43 个 ASCII 字符，匹配 `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`。接收者 MUST 解码为 32 octets 并重编码逐字相同；没有前缀、点分段、claims 或内嵌 issuer。秘密不得进入日志、公开 ID、Event 或恢复 transcript。

`SessionGrantId` 唯一为 `ak:session_grant:<lowercase UUIDv7>`，由 issuer 在响应前原子保证唯一，不是内容地址。portable 的完整身份 MUST 使用 closed `SessionGrantRef={issuer_id:DidCoreId,id:SessionGrantId}`；RecoverySession、设备 PoP、恢复 factor transcript、持久签名证据均携 `session_grant_ref`。只有同一已认证且已固定 issuer 的响应或同一已签对象内，才能使用其局部 `session_grant_id/previous_session_grant_id/successor_session_grant_id`；耐久读取时不得从可变路由猜 issuer。

秘密与记录 ID 独立。issuer MAY 用 `sha256:lowercase_hex(SHA-256(ASCII(session_grant)))` 索引，再核 exact secret；不得凭 ID、公开摘要或合法外形授权。`session_id` 是独立 refresh-chain 身份，refresh 继承，不能替代某一 grant ref。

唯一 closed metadata 为 `service-operation-dtos.schema.json#/$defs/SessionGrantMetadata`：`id,issuer_id,account_id,audience_id,scopes,not_before,expires_at,session_id,session_public_key,cnf_jkt,credential_class,holder_binding` required；原 `device_id/device_binding/proof_kind/scope_details` 按分支约束。metadata 由 issuer 从真实来源物化且不得原地改 binding，变更 MUST 创建独立 ID/secret。scopes MUST 在授权求交后按协议 bytewise 排序去重。时间使用 canonical UTC millisecond，optional 缺席省略而非 null。

排序比较原字符串的 UTF-8 字节序，升序且无重复。首次签发以及刷新成功时，
`SessionGrantResponseBody.granted_scope` MUST 逐项复制本次返回凭据在 issuer ledger 中的
`SessionGrantMetadata.scopes`，长度、字符串和索引完全相同。刷新使用 successor 的记录。
客户端按该顺序校验收到的数组。对 Recovery SessionGrant，客户端按同一规则构造登记的完整恢复操作清单，
逐项与原样响应比较，拒绝逆序、重复、缺项和多项。 完整集合由 operation-registry.json 的 recovery_session_operations 唯一登记。策略、会话和事务仅限本人此次 Recovery，禁止轮换续作或转交 Registry。scan 和 lookup 仅可在既有读取门允许时核本人恢复必要的 PCR 与设备证据，不授普通历史或目录读取权。

`session_public_key` 仍是受支持且不含私有成员的 public JWK 的 exact RFC 8785 JCS 字符串；接收方 MUST 解析、重编码并逐字比较，并核 `cnf_jkt=RFC7638-thumbprint(key)`。该 key 为 DPoP/RFC9421 会话 holder，必须独立于长期 Device/Event/MLS key。Agent 的 `scope_details` 独立为 closed `SessionGrantScope`，不是客户端可解析或自报的 claims，也不替代当前内容权。

class/holder 是闭合组合：

| credential_class | holder_binding.kind | 完整资格 |
| --- | --- | --- |
| `standard` | `human_device` | origin current-device gate 的 accepted device_binding、完整 AccountId 与 generation；不得接受 candidate 冒充 |
| `standard` | `agent_runtime` | 完整 Agent Account、真实 verification_method、当前 active agent_key_authorization_event_id；禁止伪 Device 字段，保留主人/current/selection/管理门 |
| `recovery_session` | `recovery_candidate_device` | fresh Bound AccountHandoff 与 candidate 持钥，最长 15 分钟、不可 refresh/upgrade、无 accepted device_binding，仅限已登记恢复操作 |

恢复完成只能经独立 Standard 签发，旧 record 不得原地升级。issuer 与资源服务 MUST 拒绝已到 expires_at 或 class/holder/scope 不一致的请求。
仅已确认即签即用且所有父授权已生效的 SessionGrant 跨服务起点采用 `ak.time_tolerance.session_grant.v1`。
显式排期或无法辨别时严格要求 `not_before <= now`。尚未生效使用既有 failed_precondition，不新增生命周期状态。
受限会话另按 [约束规则](../authz/constraint-schema.md) 核对签发方预算；资源服务只能依据认证的 exact-token 内省响应取其 `evaluated_at` 采样。

### 6.2 签发与 durable exact replay（normative）

Owned Agent 的在线权威和控制者门分别按 `ak.time_tolerance.agent_authority.v1` 和
`ak.time_tolerance.controller_gate.v1` 核签发上界及严格截止。发行视图和签名者证据按
`ak.time_tolerance.agent_resolved.v1`、`ak.time_tolerance.agent_signed.v1`、`ak.time_tolerance.agent_committed.v1`
分别核签名者解析证据的 resolved_at、当前授权 Commit 的 signature.created_at 与 committed_at。三者仅核未来上界，不凭空增加截止字段或淘汰长期有效的已提交授权。内嵌的即签授权、接纳事实与端点活性按 `ak.time_tolerance.agent_authorization.v1`、
`ak.time_tolerance.agent_accepted.v1`、`ak.time_tolerance.agent_liveness.v1` 核业务截点，不得延长原截止。
跨站转发未绑定接收方请求时不能推断原始年龄，不得建立治理站授权缓存。

issuer MUST 在同一自身事务中固定 `(issuer_id,operation_or_proof_kind,request_identity)`、完整 canonical intent、独立 ID、随机 secret、全部 immutable metadata、生命周期与首次 outcome，再对外响应。secret 和可精确重放的 outcome MUST 按现有静态加密/secret-store 规则保护；只存不可恢复 hash 而重试再生 secret 不合规。

同 identity 同 intent MUST 返回 byte-identical 原 ID、secret 与 outcome；同 identity 异 intent 为 duplicate_conflict 且零新记录。每次重试仍验证当前 holder/DPoP、method/target、issuer/audience 和请求摘要。GC 后无法确认首次结果时 MUST session_grant_replay_indeterminate，不得当第一次签发。

签发与刷新 MUST 将包含规范顺序 `granted_scope` 的首次响应固定在原 outcome；精确重放只交付已固定的响应，保持原数组和原字节。

Human issue MUST 核完整 AccountHandoff、AcceptedDevicePossessionProof、origin current-device allow 与真实 device_binding；Agent issue MUST 保留 §3.6 的原签 key/provision/主人、当前 action/resource、管理与 scope_details 上界，不得因 token 不透明而增加或省略权限。绑定变化总是独立签发，不修改已发 metadata。

恢复完成的专用 issuer 业务身份为 `(issuer_id,operation_id,完整AccountId,receipt.transaction_id)`，不是 caller 可更换的 request_id。首次成功同时固定 full signed receipt 摘要、请求 bytes、账号合法 reactivation（若需）与 Standard outcome。候选签名无效或资格未验不得占位；临时依赖不可用不形成永久失败。当前恢复 completion 及 response-loss 路径见 [security-transactions §2](./security-transactions.md)。

### 6.3 Lifecycle、refresh、revoke 与 introspection（normative）

durable state 只有 active/revoked/superseded，expired 由 immutable expires_at 派生。refresh MUST 在同一 issuer 事务创建独立 active successor、继承 session_id、把 predecessor 标为 superseded 并记录 successor ID。Human 和 Agent 刷新在进入证明消费及轮换事务前 MUST 要求 Authorization 和 DPoP 各恰有一个非空字段值。缺失、同值或异值重复、逗号折叠或有歧义的值均按对应字段现有认证错误拒绝，零轮换。部署入口必须保留基数供验证或直接拒绝，禁止选取首末项或从 body 回退。前驱凭据唯一来自 `Authorization: DPoP <session_grant>`，请求体不得携带 `session_grant`，且 canonical intent 不得回注原明文秘密；新 metadata 不能扩出旧 ceiling。Agent 新动作必须 fresh issue。

exact refresh replay 可用 superseded predecessor 的 exact secret 定位原操作，但 MUST 重验原请求/holder/current Account、Device/Agent、DPoP；只返回原 successor，不复活 predecessor。successor 已 expired/terminal 时沿 `session_grant_replay_expired/terminal` 原错误返回，不补发。revoke/logout/当前资格级联只修改同一 issuer ledger。replay保留窗口不得短于对应 proof 的最大 retry window。

内省 request 是 closed XOR：`{session_grant,audience_id,proof?}` 用于 exact 授权，`{id,audience_id?,proof?}` 只用于已有管理状态资格。ID 分支的 active 不得授权另一份 token。issuer 选择来自已接纳 Account/Station 配置与认证通道，不能从 secret、caller issuer、redirect 或 ID 猜测。

默认资源服务用本请求同一份 metadata 验 HTTP DPoP，不要求第二个客户端 S2S proof。现有可选 JWS proof 保留 `ak.session_grant.introspection_proof.v1`，closed claims 为 `context,session_grant_ref,session_grant_digest,audience_id,challenge,issued_at,expires_at`；digest 对 ASCII token 求 SHA-256，完整 issuer ref 与 exact credential 同时绑定。

资源服务 MUST 对请求所有 gate 先取最严格 freshness，再只消费一份权威结果；允许的缓存与撤销观察按 [api-conventions §3.3](../sync/api-conventions.md) 保持 self≤120秒、管理状态≤30秒、敏感强制fresh。not_before/expiry截断缓存，已观察terminal不得被旧active覆盖。合法未过期缓存的分区可用性保持，不增加每请求必须实时联网。权威依赖不可达且无合格缓存时 fail closed，不信任caller metadata兜底。

### 6.4 客户端 Event signer 边界（normative）

SessionGrant request/DPoP 由当前客户端的 grant-binding key 签，credential 由 issuer key 签；两者都不
替代 principal Event proof。若其它 Account Authority operation 确实需要 principal Event，服务只能返回
closed canonical draft/basis/material，由持有当前有效 principal/device key 的客户端签 exact Event；治理 Station 只签 StreamCommit
并提交，receiver 必须独立验签。relay 或 S2S HTTP Message Signature 只认证 transport，MUST NOT 代签或
替代内层 Event actor proof。首次 onboarding 的 Recovery root 继续只承担登记的冷根职责，MUST NOT 因
SessionGrant 签发而扩张为日常 Event signer。

规则：

- session grant MUST 由可信 issuer 签名，且 session key MUST NOT 超过 grant 的有效期；
- session grant MUST 绑定 `audience_id`；
- 在条件允许时，session grant SHOULD 在 WebCrypto / 平台 keystore 中以不可导出方式存储；
- canonical 撤销真相只能来自 issuer ledger、immutable `expires_at` 或触发 ledger cascade 的 current
  account/device/Agent lifecycle；不得另建 Event current state、未注册 revocation-list ID 或第二套状态源。

## 7. 密钥备份

Account 沿原账号与 PCR 合同。轻量 Ghost 无独立密钥、备份或恢复入口。Bot 与受管网关仅使用本章§7.5.6／§7.6.2／§7.8.3
及 [content-history §3.2](../crypto-media/content-history.md#32-realm-bot-或桥接网关的原生根备份normative) 的独立
原生分支；不得伪造账号、Human Device、24词恢复凭证、PCR 或 recovery session。

### 7.1 备份内容

`backup_kind=secret_storage` 承载账户秘密及独立的 Realm Actor 与 Agent 代存合同。Human Account Device 的单根寄存按 content-history §3 派生为 `content_epoch_root_deposit`；禁止原始MLS group state、epoch/exporter secret、sender counter、pending Welcome及leaf signer。专用应用根不是底层exporter_secret，必须遵守content-history.md的scope／policy／耐久边界。

MLS authoring state只能由已验证本地状态、新Add／Welcome或content-history.md的恢复专用External Commit建立。备份restore不得授membership／活跃signer；允许将获权专用内容根／DEK送入历史读取lane。

### 7.2 Backup Envelope

`ak.schema.key_backup.v1` 是 encrypted, signed, append-only series envelope。Human上传必须用当前accepted device key签署完整metadata与ciphertext digest，并携device_authorize_event_id；Agent runtime 仅按 content-history §3.3 给主人寄存个人 Sidecar 的单个聊天根或单段捕获密钥，不能伪造Device。Account Device 的 `source_commit_ref` 整体可选；出现时 MUST 同时携带 `stream_commit_id` 与 `device_generation`，MUST NOT 携带其它成员。`device_generation` 是最小值为 1 的 PCR-local monotonic integer，绝不是 DID `versionId` 或其字符串编码。两个成员 MUST 指向创建时可验证的 PCR checkpoint：`stream_commit_id` MUST 解析为该 PCR control stream 上一条 accepted StreamCommit，`device_generation` MUST 等于该 checkpoint 处 accepted 的 `current_device_generation`。首次 PUT 接纳 MUST 从该 Account 的 accepted authorization 解析实际签名 key，拒绝当前 revoked/fenced device、错误 authorize ref、stale checkpoint、破损 supersedes chain 或 digest mismatch。历史 envelope 的原签名与当前读取资格分别按 §7.4.1 与 §7.6／§7.8 核验；[content-history §8.1](../crypto-media/content-history.md#81-原创建资格与当前领取资格分离) 的窄历史根领取例外保持。

Account Device envelope genesis／successor 的公开来源锚类型 MUST 等价于 `KeyBackupSourceCommitRef{stream_commit_id: StreamCommitId, device_generation: u64}`；builder 只接受该 typed value 或整体缺省，不得接受 `source_ref`、内嵌／完整 `CommittedEventRef`、字符串 generation、Seal、frontier digest 或调用方自定义对象。字段出现时 MUST 在签名之前以 `source_commit_ref` 原名进入 envelope，随后由 `UTF8("ak.key_backup_signature.v1") || 0x0A || RFC8785_JCS(envelope 删除 signature_proof.signature)` 认证；验签后改名、兼容别名或双读均被禁止。successor 仍 MUST 独立从直接 predecessor 生成并校验 `series_sequence + supersedes_id + supersedes_digest`；来源锚不能替代、推导或合并这组 predecessor/CAS 字段。

Account 设备签署且含 content_epoch_root 的 KeyBackup 只允许一个根、当前 recovery_policy_ref 与 recovery_public_key，派生 backup_kind 为 content_epoch_root_deposit。其余合同派生为 secret_storage。寄存包在共用 HPKE 转录与分页坐标中以 backup_id 的同 UUID 重标为 series_id，series_sequence 恒为 0，禁止 supersedes_id、supersedes_digest 与 active_series，绝不执行链前驱读写。每个包独立，不可续写。启用 recovery_unlock 的有效策略须始终至少有一把有效收件人钥。同一 Account 策略历史中的 key_agreement_ref 永远不得重绑不同公钥。允许对当前策略内未撤销、尚未生效的排期 backup_hpke 提前 PUT 重封包，提前寄存不授予提前领取权。按 content-history §3、§8 对全部当前有效收件人分别核验。子域固定为 `key_backup`。外层不得传 `backup_kind`、`domain_separation` 或 `ciphertext_digest`。明文包、AAD、HPKE info 和独立选择器所需的类型值均取派生的 backup_kind。`hkdf_info` 固定为 `arkret-key-backup/secret_storage/key_backup/v1`。独立元数据、挑战与回执所需的 `ciphertext_digest` 由接收方对严格解码的 `ciphertext`（含认证标签）做 SHA-256，编码为 `sha256:` 加小写十六进制。解锁时必须重算比对。AEAD/HPKE AAD 按以下步骤构造。

`PUT /_arkret/self/keys/backups/{backup_id}` 使用 `key-backup.schema.json#/$defs/upload`。请求体严禁携带 `backup_id`，即使相等也拒绝。先验证受保护路径、原始请求体和会话绑定，再将唯一规范路径值注入顶层，按完整 KeyBackup 校验并验签。HTTP 摘要和请求幂等绑定使用实际传输体与目标路径，存储、转交和前驱摘要使用还原后的完整签名对象。路径或密文被替换均须验签失败，不得写入或推进序列。

**Sidecar 捕获段。** 沿用现有单层 KeyBackup HPKE 和前驱序列。每包仅一个 `call_capture_segment_key`，`secret_storage_mixed` 不得为 true。外层签名的 `contents[0]` 精确为 `{item_kind,realm_id,call_id,recording_id,capture_kind,start_event_id,call_group_state_ref}`。按原 Start 逐字保留组状态引用，段定位由这些成员完成，不附 secret_id、root_context、root_ref 或 key_ref。密文内 `secret_entries[0]` 在相同索引上仅增加 `sealed_dek_base64url`，取本段录音或转写的 32 字节 DEK 的规范无填充 base64url。该值只存在于 HPKE 保护的明文中，禁止将它复制到公开索引。禁止混装、跨用途重用或包含 MLS 私态。仅用 `recovery_public_key` 和实际选定的 X25519 接收公钥。原签覆盖整个包和接收公钥引用，明密索引必须一一相等。准备、原签公钥冻结、替代、解锁与作用域见[内容历史 §3.3](../crypto-media/content-history.md)。

envelope `contents` 是必填、非空、闭合的明文 item 索引：普通核心条目携带 `item_kind` 与 `secret_id`（其中 `item_kind == "mls_account_secret"` 时 MUST 额外携带 `sha256:` 加 64 位小写 hex `key_ref`，其余 5 种核心条目及 `content_epoch_root` 均禁止携带 `key_ref`）；`content_epoch_root` 必带 `root_context` 与 `root_ref`。严禁在同一个 `KeyBackup`（含 `contents[]` 及明文 `secret_entries[]`）中混装 `content_epoch_root` 与核心条目；核心秘钥信封严禁携带 `expires_at`（即使为 `null` 也拒绝），且单包核心条目数量限制为 `1..=64`（稳态上限 `steady_state_max_core_items=32`），`mls_account_secret` 明文固定为 32 字节（43 字符 base64url），其余 5 种核心条目解码后不超过 4096 字节。写操作须满足 Gate A（`account_data_key_not_backed_up`）、Gate B（`backup_omits_in_use_secret`、`secret_id_reused_for_different_key`、`backup_superseded_by_replacement`）与 Gate C（`backup_delete_breaks_live_key_coverage`）。解密后必须逐项核对对应完整索引投影；任何缺项、额外字段或不一致均拒绝。`secret_generation` 只属于 plaintext，不是公开索引或 AAD 的输入。既有缺少 `contents` 的 envelope 不能作为 v1 正例迁移或静默补默认值，须由持有明文及授权签名 key 的客户端重新加密、重签并按 series 规则发布后继 envelope。

1. 从 `contents[].item_kind` 取 UTF-8 字节串，按 unsigned UTF-8 bytewise lexicographic order 排序，并按逐字 byte equality 去重，得到唯一的 `item_kinds` 数组；content 原始顺序和重复 item 不得改变 AAD。
2. 构造固定 base object：`{schema:"ak.schema.key_backup.v1",actor_id,device_id,backup_kind,backup_version,created_at,item_kinds,recipient_kind}`。`device_id` 缺失时 base 中该 key 的值固定为 JSON `null`；`recipient_kind` 从 `encryption.recipient_kind` 派生。仅当 `encryption.recipient_key_ref` 实际存在时，向 base 加入 `recipient_key_ref`。
3. 仅 `realm_actor_recovery` 原生分支将完整 `authorization_binding` 以同名成员加入 base；其它分支禁止该成员。仅当唯一条目为 `call_capture_segment_key` 时，另以 `capture_segment` 将完整原签 `contents[0]` 加入 base，连同完整主人身份及实际 `recipient_key_ref` 一起认证。其它条目的 AAD 不变。
4. `aead_aad_bytes = RFC8785_JCS(base)`。该字节串同时用于对称 AEAD AAD 与 §7.5.2 HPKE `aad`，不得合并自选扩展。

Envelope 的签名输入固定为 `UTF8("ak.key_backup_signature.v1") || 0x0A || RFC8785_JCS(envelope 删除 signature_proof.signature)`。因此顶层所有实际存在的 required、optional 与 `x_*` 成员，以及 `signature_proof` 中除 `signature` 外的成员，都自动进入同一转录；缺席的 optional 成员不进入对象，producer 不得改写为 `null`。wire 上不携字段名清单，receiver 也不得按调用方提供的清单选择投影。

核心密钥袋 `mls_account_secret` MUST 以原始 32 字节 CSPRNG 秘密的规范无填充 Base64URL 编码（43 字符）存储，携带递增 `secret_generation`；新代次使用新 `secret_id`。组包和解封后均 MUST 重算 [Account Data §3](../models/account-data.md#3-value-encryptionnormative) 的稳定承诺并与已验签 `contents[].key_ref` 逐项核对。整包条目数为 1..64，稳态活跃条目不超过 32；`(item_kind, secret_id)`、各 `mls_account_secret` 的 `key_ref` 及其 `secret_generation` 分别在单包内唯一。核心整包禁止 `expires_at`。

**恢复覆盖三向接纳门禁。** 按完整 AccountId 使用共同 `account_core_keys:{account_id}` 事务锁。`LiveReferencedCoreKeys` 为该账号全部当前非墓碑 encrypted account-data 值的核心 `key_ref` 集合，排除 plaintext、可选口令包、历史同步缓存和专用历史根。`InitializedMandatoryRecoverySlots` 为当前已接纳恢复策略中有效未撤销且在 active series 有有效未删除核心整包的恢复公钥槽。通过当前调用者认证及原对象归属核验后，已接受的精确重试优先重放首次持久结果。

- 门禁 A：启用 `recovery_unlock` 后，非墓碑加密资料写入的核心 ref MUST 在全部已初始化必选槽最新有效核心整包内；没有任何已初始化必选槽时暂停此类写入。未启用恢复策略和合法物理删除豁免此门禁。违反以 `409 failed_precondition / account_data_key_not_backed_up` 零写入拒绝。
- 门禁 B：新核心整包 MUST 覆盖事务切点全部在用核心引用；同一账号、同一 `secret_id` 跨包改变 `key_ref` 禁止。分别以 `409 failed_precondition / backup_omits_in_use_secret` 与 `secret_id_reused_for_different_key` 拒绝。换钥先提交新旧钥整包，再 CAS 迁移数据，旧引用从在用集合消失后方可裁剪。
- 门禁 C：删除当前必选槽的最新有效核心整包时，若在用核心引用非空，删除后该槽最新有效前驱须仍完整覆盖它们，否则以 `409 failed_precondition / backup_delete_breaks_live_key_coverage` 零删除拒绝。可选口令包和已撤销或移出当前策略的槽不作为必选覆盖。在途 RecoverySession 仍按原清单实际可读性及合法尾删后的 404 重试合同执行。

服务端校验原签公开覆盖声明；持有者仍需实际解包、重算引用和成功认证解密，才能确认资料可恢复。

server 只存 ciphertext、索引和 signed metadata，不能解密、重签或选择 primary recovery series。closed plaintext keybag 的 item kind 由 schema allowlist 决定，不包含 identity-root 或 device private key。

### 7.3 恢复流程

备份解锁、删除、Realm Actor 解锁、Agent 作用域披露、恢复交接和组织注册的服务端随机挑战，
客户端按 `ak.time_tolerance.server_challenge.v1` 验签发时刻，服务端按 `ak.time_tolerance.challenge_proof.v1` 验回传证明。
签发方以自身时钟在原子消费时检查挑战未到期，核对主体、用途、请求摘要与挑战原件。独立证明有截止时也必须未到期。
不以挑战和异机证明的墙钟先后关系替代签名绑定及单次消费。

Account 的恢复流程：

1. 新设备生成 device key。
2. 用户输入 Recovery Key（24 词助记词，§3.3），或按 recovery policy 完成 `device_quorum` / `trusted_recovery_service` / `did_root` 授权；仅当目标是 `passphrase_kdf` envelope 时才输入对应口令（§7.5.1）。
3. 客户端解密 backup envelope。
4. 客户端验证 backup commitment。
5. 客户端用 recovery policy 发布 `recover` 或 `ak.device.authorize`。
6. 若涉及 E2EE Realm，客户端拉取 MLS state 并处理 epoch 缺口。

恢复 device key 时 MUST 生成新的 device key，不得把备份中的旧设备身份克隆到新设备。fresh device的active MLS资格必须有自己的accepted authorization，并经新KeyPackage／Welcome或content-history.md的恢复专用External Commit建立；portable history material 只能进入 history-only decrypt lane，不能提供 Commit/application signer。恢复出的账户级非身份 secret 只能恢复其声明用途；不得用于克隆旧设备身份或绕过 pairing/re-anchor。

same-endpoint crash resume MAY 使用**设备本地 MLS 检查点**（device-bound、不可移植的 active MLS state；类型词根 `mls_local_checkpoint`），但 record principal/device 必须与当前 endpoint 完全相同、PCR device 仍 current、scope/group/epoch/ref 不回滚。该检查点不得上传，也不构成任何可被他方验证的证明——它与 Realm 状态快照、Agent 权威状态证明是三个不同对象，MUST NOT 因共用「快照」一词而互相代入。foreign-device 的 active install/send MUST 拒绝。

### 7.3.1 Account MLS root 与 durable recovery unit（normative）

只有经验证的账号首次 enrollment 显式 API MAY create account MLS root。root 必须先 durable commit，或与首个依赖 snapshot 原子提交，之后才能生成任何依赖密文。其它 account-data、saved content、file transfer、MLS bootstrap/join 与普通 feature API 只能 load existing root；缺失时返回 `recovery_required` 并走既有 recovery/pairing，MUST NOT 隐式 mint replacement。

wrapping root、加密 snapshot、`group_state_refs` 与 genesis/commit emitted marker 构成一个 durable recovery unit：必须同一事务提交，或使用 durable-first + 启动交叉验证达到等价原子性。marker 声称材料存在而 root/snapshot/ref 缺失、epoch/ref 回滚或材料解不开时必须进入 `recovery_required`；不得在相同 derived group id 下重铸另一棵 tree。account-data、设备本地 MLS 检查点与 history backup 继续使用独立 HKDF subdomain。

设备授权、账户 root 恢复、该设备的 MLS 入群与旧历史恢复是不同阶段。配对授权成功或签发 SessionGrant MUST NOT 被解释为账户 root 已转移；客户端不得以重复配对代替缺失的密钥恢复。已有合法 session 可以继续使用不依赖缺失 root 的功能；若允许用户推迟恢复，UI MUST 明确指出缺失 root 也会阻止依赖它的新加密写入与本地 MLS 状态持久化，不能仅宣称旧历史不可读。账户 root 恢复成功也不授予 MLS 成员资格，仍须验证该设备自己的 accepted Welcome/Commit 后才能发送。

### 7.4 所有权证明与解密证明

DID 控制权证明 SHOULD 优先使用签名挑战，而不是“能解开某段历史密文”：

- 当前控制密钥、已授权 device key 或 recovery key 对服务端 fresh challenge 签名。
- 新设备生成 device key 后，由当前有效设备或 recovery policy 签发 `ak.device.authorize`。
- recovery service 在 DID Document、organization policy 或 recovery policy 中被明确声明，并签发可验证 recovery event。

“能解密用某个公钥加密的数据”MAY 作为恢复流程中的一个密码学因子，但不得单独等同于账号所有权。允许的形式是：服务端生成短期随机 challenge，按当前 key-log / recovery policy 指定的 recovery public key 加密，客户端在本地解密后对 challenge transcript 签名或返回 proof。该流程 MUST 绑定：

- `challenge`
- `audience` / `origin`
- `service_id`
- `account_id`（完整 AccountId；method adapter 仅把 verification method 投影到其 `principal_id` 分量，Station 分量由已接受授权独立绑定）
- `key_id`
- 过期时间
- 防重放 nonce

实现 MUST NOT 把以下情况当作独立恢复依据：

- 用户能解密某条历史消息、历史 Blob、先前 MLS epoch 或先前备份。
- 用户能提供某段历史明文。
- 用户知道 service account 密码或邮箱验证码，但没有 DID / recovery proof。
- 用户持有已经撤销、过期或不在当前 recovery policy 中的设备密钥。

安全风险：

- **密钥用途混淆**：内容解密密钥、MLS epoch key、backup key 和 DID 控制密钥不是同一种权力。
- **失效密钥复活**：被移除成员或已撤销设备可能仍能解密既有内容，但不应重新获得账号控制权。
- **弱口令备份被盗**：攻击者获得云端备份密文后可以离线爆破 passphrase。
- **解密 oracle**：服务端若允许任意密文挑战，可能被滥用为私钥 oracle；challenge 必须是固定格式、短期、限速且只针对声明的 recovery key。
- **钓鱼与中继**：攻击者可能诱导用户解密 challenge；proof 必须绑定 domain / service DID / audience，并在 UI 中展示高风险恢复意图。
- **隐私泄露**：用历史内容证明所有权会向恢复服务暴露用户拥有或可读哪些私有内容。

因此，解密能力最多是 recovery factor；真正改变 DID 控制状态必须落成 DID method history、key log、`recover`、`rotate`、`ak.device.authorize` 或等价 signed event。

#### 7.4.1 备份签名的设备信任根锚定（normative）

本节适用于 Human Account 为自身备份的 Device 签名分支。Agent 运行端只可按 [content-history §3.3](../crypto-media/content-history.md) 签署主人名下的 Sidecar 单根包或单段捕获包；
Bot 与受管网关按 §7.8.3，不得套用 Human Device 或 PCR 身份。

`signature_proof.verification_method` 必须是 DID URL：其 bare `did` 经已登记 method adapter 投影必须等于
`actor_id.signing_principal_id()`，fragment 必须等于 `device_id`；不得把完整 `actor_id` 或其 principal
分量直接拼接 fragment。完整 Account/Station 身份 MUST 独立取自已接受 authorization 并与 envelope
`actor_id` 逐字绑定；仅凭 DidUrl 不得定位账号。`signature_proof.device_authorize_event_id` MUST 解析为该
Account 的 PCR 中已 accepted 的 exact `ak.device.authorize` 原件，MUST NOT 用当前设备目录、裸公钥或
账号 session 替代原授权实例。普通客户端按 [server-trusted-results §2.1](../sync/server-trusted-results.md#21-普通客户端消费既有治理结果normative)
消费 holder 合法可读的原件及其接纳结果，独立验证原 Event 的实际 producer 原签与历史 key；不得为读取一条
备份下载或重放完整 PCR/control stream，也不得因此扩大原件披露权限。registration-anchor genesis 与
后继原件分别沿其既有原生接纳来源核验，不要求它们带普通业务 Event 的 public producer signer fact。

Verifier MUST 核对原件的 Account／PCR、Event ID、DeviceId 与 envelope 的完整绑定，验证原 authorize
payload 对目标 Device 的 possession proof，再取该 payload 的 `device_public_key_did` 验证 §7.2 的完整
envelope 签名；envelope 的 `created_at` MUST 在该原授权窗口内。授权 Event 的实际 producer 与被授权
Device 可以不同，原 Event 的 producer key 不得冒充备份作者 key。`source_commit_ref` 存在时还 MUST
按 §7.2 核对原创建 checkpoint／generation；缺省时不得补造来源锚，也不省略原授权、签名或 series 链校验。
创建／首次 PUT 接纳时的授权 MUST 有效、未撤销且未被 generation fence；这些原时点事实由既有合法接纳来源确认，
不能仅凭自报 `created_at` 或一份可验的旧设备签名绕过首次 PUT 的 current 门，普通客户端不为此重放历史撤销链。
缺失、冲突、错误 Account／Device／授权实例、无效原签或摘要不一致均 MUST fail closed，不以 current key 补历史。

历史验签只确认该 envelope 的原作者及原授权，不授当前 PUT、读取或 active MLS 资格。当前 writer、reader、
generation、policy 与 active-series 门仍按各自操作执行；content-history §8.1 的原创建资格与当前领取资格分离不把旧设备
恢复为 current。恢复出的内容根只进入其获准的 history-only lane，不安装旧 signer 或设备身份。

### 7.5 Recipient Method Profiles

`ak.schema.key_backup.v1.encryption.recipient_kind` 为 Account 保留以下三种 envelope 解锁方式；Realm Actor 另有§7.5.6的严格原生分支。每种方式 MUST 按下列 normative 约束实现；服务端遇到本节未定义的 `recipient_kind` MUST fail closed。

#### 7.5.0 `backup_kind` 与 recipient method（normative）

单根寄存只能使用 recovery_public_key。`secret_storage` 可使用 `passphrase_kdf`、`recovery_public_key` 或 `secret_storage_key`；各 method 的强度与限制由下列小节定义。任何 MLS state、epoch/exporter secret、sender counter、leaf key 或 pending Welcome 都不是合法备份 plaintext。

#### 7.5.1 `passphrase_kdf`

参考 §7.2：Argon2id（或显式 degraded PBKDF2）派生 root key，HKDF 派生 `commitment_key` 与 `nonce_key`，AEAD AAD 使用 §7.2 唯一构造。`passphrase_kdf` 仅用于 `secret_storage` envelope。它不得解锁或封装 MLS state、epoch/exporter secret、sender counter、leaf key或 pending Welcome。

`passphrase_kdf` 的逐字节合同固定如下，sealer/opener MUST 从 envelope 的实际 `kdf` 参数执行，MUST NOT 使用本地默认参数代替 wire 参数：

1. passphrase 输入是用户提交字符串的 UTF-8 bytes，不做 Unicode normalization、trim、大小写折叠或隐式编码转换。`kdf.salt` 是无 padding 的 canonical base64url，解码后恰好 16 bytes。Argon2id 使用 RFC 9106 的 version `0x13`、wire `memory_kib`/`iterations`/`parallelism`、32-byte raw output；PBKDF2 使用 wire `digest_algorithm` 指定的 HMAC-SHA256/SHA384/SHA512、wire `iterations`、32-byte raw output。参数 floor 仍由 schema 约束；Argon2id 不得携 PBKDF2 专属字段，PBKDF2 不得携 Argon2id 专属字段。Argon2id `params.digest_algorithm` MUST 缺席，显式 `null` 仍是成员出现并非法；PBKDF2 的该成员 MUST 为 schema 规定的三个字符串之一。所有不适用的 optional KDF 参数 MUST 省略，不能输出 `null`。先校验完整 envelope schema，再用实际存在成员构建 §7.2 签名原像；不得在验签前删除非法成员或把 `null` 规范化为缺席。
2. 上述 32 bytes 是 `root_key`。所有下游 subkey 使用 HKDF-SHA256，`salt` 缺省（等价于 32 个零 byte 的 Extract salt），`IKM=root_key`，Expand 输出恰好 32 bytes。AEAD key 的 UTF-8 `info` 是 §7.2 的 `arkret-key-backup/secret_storage/<subdomain>/v1`；`commitment_key` 的 `info` 是 `arkret-key-backup/secret_storage/commitment/v1`；`nonce_key` 的 `info` 是 `arkret-key-backup-aead-nonce-v1`。
3. `key_commitment` 的 digest 是 `SHA-256(commitment_key 的原始 32 bytes)`，wire 表示为 `sha256:` 加 64 个小写十六进制字符；不得 hash UTF-8 hex 或 base64url 表示，也不得选 `blake3`。先核对 commitment 再解密，错误必须拒绝。
4. `passphrase_kdf` 对称加密只用 XChaCha20-Poly1305，32-byte key、24-byte nonce、16-byte tag；ciphertext 字段是 `plaintext` 经 §7.2 AAD 加密后的 `ciphertext || tag` 的无 padding canonical base64url。`nonce_salt` 解码后至少 16 bytes，producer 每条新 envelope 随机生成；nonce 转录固定为 `RFC8785_JCS({backup_id,actor_id,device_id,backup_kind,backup_version,created_at,aead:"xchacha20_poly1305",aead_profile:"ak.aead.xchacha20_poly1305.v1",nonce_salt})`，其中 `device_id` 缺席时仍为 JSON `null`，`created_at` 采用 canonical timestamp，`aead_profile` 缺席时仍取该 effective 默认值。`nonce=HMAC-SHA256(nonce_key,转录)[0:24]`，receiver 必须逐字节重算并比较。AEAD AAD 仅由 §7.2 构造，不额外加入 nonce 转录成员。

**与 recovery secret 的关系（normative）**：内容恢复的标准用户凭证是 §3.3 recovery secret；它经固定域派生 backup-HPKE key。实现 SHOULD NOT 引入独立 vault 口令作为标准凭证。

- 新写入的 `secret_storage` envelope SHOULD 使用 `recipient_kind="recovery_public_key"`（加密给 §3.3 backup-HPKE public key）；`passphrase_kdf` envelope MAY 用于实现自选的口令派生场景。
- `passphrase_kdf` 是合法 wire `recipient_kind`：服务端 key-backup 端点（§7.8、[`../crypto-media/device-lifecycle.md` §12.1](../crypto-media/device-lifecycle.md)）不区分凭证来源，`passphrase_kdf` envelope MUST 可被列出、读取与删除，本节与 §7.2 的 KDF / nonce / commitment 约束对其适用。

#### 7.5.2 `recovery_public_key`

DEK 通过 HPKE（base mode）加密给 `recovery_public_key`：

- `recipient_key_ref` MUST 是 envelope 的 `recovery_policy_ref` 所指 accepted recovery policy（§8）中 `methods[kind=recovery_unlock].keys[].backup_hpke.key_agreement_ref`。DID Document-only `recoveryKeyAgreement` 不是授权源，MUST reject。该 ref MUST NOT 指向 method signing entry 的 `verification_method`：后者只标识 recovery-proof 签名 key。receiver 必须从同一 policy entry 取得 X25519 `public_key_multibase`，并确认实际选用的套件在该 entry 的 `hpke_suites` 中。
- `encryption.hpke_suite` 只允许恢复策略的两项 X25519 套件：`ak.hpke_x25519_aead_chacha20poly1305.v1`（缺省）和 `ak.hpke_x25519_aead_aes256gcm.v1`。省略字段也须由该收件项授权缺省套件。其他套件或收件项未授权的套件 MUST 返回 `unsupported_hpke_suite`。双方声明通用 P-256 HPKE 能力也不能改变恢复密钥的类型。所选套件的 AEAD 由 [HPKE 注册表](../../artifacts/registry/hpke-suite-registry.json) 定义，`aead.name` MUST 与之相同。HPKE 单发 base mode 内部派生 nonce，信封不携带 wire `nonce`。
- HPKE `info` MUST 包含 `canonical_json({backup_id, series_id, series_sequence, actor_id, backup_kind, backup_version, created_at})`；HPKE `aad` MUST 等于 envelope 的 AEAD AAD。
- 普通 DID root generation 轮换不改变 backup-HPKE key。只有 recovery secret handoff 才改变 recipient key；handoff 后所有 active backup class MUST 按 §3.3 建新 series/重封装并推进 signed active-series pointer。
- 任何 `recipient_kind="recovery_public_key"` envelope 都 MUST 携带 `recovery_policy_ref{policy_id, policy_revision}`；它作为实际存在的顶层成员自动进入 §7.2 的完整 envelope 签名转录。`recipient_key_ref` 只在该 accepted policy 的 method 内联 `backup_hpke` 中解析。各 backup class 在读取/恢复时 MUST 验证 referenced policy 仍属于该 principal 的 accepted policy history，并按 active-series 与轮换规则拒绝回滚。不匹配 MUST `recovery_policy_mismatch`。这项 policy 绑定不替代 MLS 历史或 secret-storage 的独立授权判断。
- **备份接收 key 的角色隔离（normative）**：wire 名称 `recovery_public_key` 指 §3.3 派生的 X25519 backup-HPKE public key。它与 Ed25519 recovery-proof key、任一代 identity root 是不同 key，但三者来自同一用户 recovery secret。实现 MUST NOT 在 `secret_storage` 中再制造第四把长期 backup keypair，也不得把 Ed25519 key 转换成 X25519 key。

recovery policy 的 signing entry MUST 内联独立 `backup_hpke` entry：`recovery_unlock.keys[]` 是 v1 唯一携带 backup-HPKE recipient 的 method entry，recipient ref 唯一解析到其中的 `backup_hpke.key_agreement_ref`，不得跨 method 猜选。HPKE entry 的 use 固定为 `backup_hpke`，只能接收备份，不能验 recovery proof 或授权 DID/Event。向量 `ak.vector.identity.recovery_key_role_separation.v1` 验证这些独立角色。所有内联材料进入完整 policy 签名；悬空/重复 ref、同一 signing/HPKE material、suite 不匹配、已撤销/过期或 DID Document-only 旁路均 fail closed。

#### 7.5.3 `secret_storage_key`

仅用于已经持有 `secret_storage` root key 的现有设备本地缓存/同步（不是 bootstrap）。

- `recipient_key_ref` MUST 命名一个已经在该设备 device-local secret storage（参见 `crypto-media/device-lifecycle.md` §11 `ak.secret_storage.v1`）中存在的 key id（例如 `mls_group_secrets_backup_key`）。
- 新设备 MUST NOT 通过 `secret_storage_key` envelope 直接 bootstrap：它必须先经 recovery policy 接受 recovery proof，再由用户 recovery secret 派生 backup-HPKE private key以打开 `recovery_public_key` envelope，之后才能拉取 `secret_storage_key` envelope。
- 这是为了消除"新设备能解 wire envelope"的循环依赖。
- **AEAD nonce 唯一性（normative）**：`secret_storage_key` 是长期复用的对称 wrap key，因此 `aead.nonce` MUST 在该 `recipient_key_ref` key 的整个生命周期内对每条 envelope 唯一——producer MUST 为每条新 envelope 生成至少 96-bit 的随机 nonce（或在该 key 下严格单调不回绕的 counter），且 MUST NOT 用同一 (`recipient_key_ref` key, `aead.nonce`) 对写第二条 envelope；需要更新内容时 MUST 生成新 `backup_id` 与新 `nonce`，并 SHOULD 轮换底层 wrap key。`nonce` 作为 `encryption.aead` 成员自动进入 §7.2 的完整 envelope 签名转录，并进入 AEAD AAD。该约束与 `passphrase_kdf` 的 `nonce_salt` deterministic derivation（§7.5.1）、`recovery_public_key` 的 HPKE 内部 nonce 派生共同关闭 Account 三种 `recipient_kind` 的 nonce-reuse 面；原生 HPKE 分支同样必须 fresh ephemeral 且禁止复用上下文。

#### 7.5.4 恢复授权因子不是 recipient method

`ak.schema.key_backup.v1.encryption.recipient_kind` 的封闭枚举由 §7.5.1–§7.5.3 的 Account 三项与§7.5.6的 Realm Actor 原生项组成，各分支不得混用。recovery policy 的 `methods[]`（`did_root` / `recovery_unlock` / `device_quorum` / `trusted_recovery_service`）是 policy 层的解锁因子，MUST NOT 出现在 `recipient_kind` 位置；`threshold_recovery`、`hardware_wrapped_key`、`device_snapshot_secret` 既不是 v1 recovery method 也不是 v1 recipient method，receiver / validator MUST fail closed。

- 恢复授权在 policy 层完成后才释放 recovery private key 或 secret-storage root，客户端随后用 `recovery_public_key` 或 `secret_storage_key` 解开 envelope；授权本身不解密任何 envelope。
- 释放出的 recovery secret、PRK 或任一派生 private key MUST NOT 写入在线持久化存储；上下文在用途结束后立即清除。
- v1 不定义份额、持有者释放、可验证秘密共享或再分享编排。产品若在自己内部使用多方审批或份额保护，最终 MUST 以 §8.2 的单一恢复授权进入协议；协议不接收也不校验这些内部材料。

#### 7.5.5 硬件本地保护层

v1 core 不把 `hardware_wrapped_key` 作为 `ak.schema.key_backup.v1.encryption.recipient_kind`，也没有独立 hardware recovery method。HSM、TPM 或 Secure Enclave MAY 在本地保护既有方法使用的 recovery secret、backup-HPKE key 或 secret-storage root；该本地保护不产生新的 policy authority，也不改变 `methods[]`、门限或签名验证规则。

- closed recovery policy 不接受自定义 hardware profile、wrap key id、hardware holder 或 attestation 字段；不得以这些字段、任意 `did:key` 或“硬件已解锁”的本地标记满足恢复授权。v1 没有 `attestation_required` 之类的可配置外观，实现 MUST NOT 复活它。
- `recipient_kind=hardware_wrapped_key` MUST 被 schema/receiver 拒绝为未知枚举值。未来若引入可互操作的硬件证明，必须先定义签名原像、session/challenge 绑定、受信 profile、key identity、验证与失败合同，再登记对应能力；v1 不承诺可配置该能力。

#### 7.5.6 `realm_actor_recovery`

仅 `actor_id.kind=realm` 的原生 content_epoch_root 包可使用此 recipient method；两项必须同现。
反向禁止 Account 使用本 method 或 authorization_binding。完整 envelope／Device signature 仍按本章 JCS 签署，
原生 AAD 依§7.2加入完整 authorization_binding，其余原有 HPKE info／suite／AEAD 及完整 plaintext-index 检查继续生效。

recipient 公钥只从当前受验 material 的 next_prepare_input.content_backup_recipient 取得，不能来自本地配置、
Device Welcome key、今日 DID 方法或 envelope 自报公钥。该 descriptor 只携 key_agreement_ref、hpke_suite、
public_key_base64url，其来源为 [Realm actors §10.9](../extensions/realm-actors.md#109-原生内容根-recipient-与归档保管normative)
的原签 create／reset／manager.change。Station 在供给前必须核声明时的真实 DID keyAgreement 与 raw key；
reset 分支必须由 Station 从原 accepted begin 的精确 recovery_begin_ref 追溯，不要求日常 Device 回放私有控制历史。
Device 的 event 读取只保留自身 exact DeviceAuthorize 原件；本次不授 recipient／series／create／reset／manager.change／
begin 原件读取。它只 echo 已认证 bound next_prepare_input，不能从 current metadata／嵌套值外推 Event 坐标，
亦不能为声明 signer 另行发现 Actor DID／governance 网络。Station 的完整原始验真与 Manager 私密库存原件义务不变。

原生 authorization_binding 精确为 kind=realm_device、manager_ref、recovery_ref、recipient_ref、device_generation；
四项来源由同一 accepted current cut 提供，Device 逐字 echo。device_generation 是正整数 Realm-native 代次，
不借用 Human PCR device_generation。原生 body 必带自己的 DeviceId，signature_proof 必带实际
DeviceId／device_authorize_event_id／verification_method／Ed25519 signature。只允许一个真实 root item，
并把 exact effective_scope 与元数据、scoped series、完整 Actor 绑定。
原生 envelope MUST NOT 携 expires_at，含 null 亦拒；原生 metadata 不含 expiry。已首次 PUT 的持久 custody
不得被通用 expiry 过滤或清理隐藏／移除，原包、来源和最后充分根义务依 content-history §3.2 保留。
这不改变 Account 的原 expires_at／expiry 合同。
本原生 Device PUT／head-list／unlock-challenge／unlock 恰四个操作是 subject-only non-Event：原 Principal control
签署 DeviceAuthorize 的 exact scope/action 上界与真实 Device proof 是其有限授权，不要求或铸造 parent／terminal
child 业务 grant；各当前 Device／manager／registration／install／consent／status／membership／MLS／Policy／quota
门仍按 [device-lifecycle §16.2](../crypto-media/device-lifecycle.md#162-已登记-operation-的配对消费normative) 执行，
真正业务 Event 的 grant／审批权独立，不因 root 已存而放宽。

原生分支禁止 recovery_policy_ref、source_commit_ref、custodian_actor_id、custody_authorization_ref、
Agent signature、passphrase_kdf、recovery_public_key 及 secret_storage_mixed=true。manager-only vault
独立持有 recipient 私钥，日常 Device 不持该 key 或 vault 解锁能力。服务端原生 PUT、历史密文与当前权威
分工、首次归档和 last-root 保管义务以 content-history §3.2 为准；所有未知／混合／null／额外分支字段必须拒绝。
原生 admission.envelope_digest 认证完整原 signed envelope，包含 signature；既有 supersedes_digest 仍使用其
原删签名投影，不因本分支改动。已 accepted exact PUT retry 先在原 requester 当前认证仍有效后恢复原回执，
不重跑新 epoch／recipient／业务 gate 或递增库存 revision；真正原 Credential／Device generation 失效仍拒。

### 7.6 Backup Series & Freshness

设备首次 PUT 可附 `initial_active_series_event`，独立于签名备份原件，不计入其摘要或持久化 envelope。仅允许同一账号设备原签的 PCR `ak.key_backup.active_series`，绑定所传系列及来源，`series_pointer_revision=1`。同锁核验上传资格、签名、`series_sequence=0` 及该指针为 `never_written`，原子保存首包并提交指针，任一失败均回滚。幂等键覆盖路径和完整请求，精确重试先核原结果，不重新推进指针。

Account 每个 `(actor_id, backup_kind)` 的 series 使用严格递增 `series_sequence` 与 digest-bound `supersedes_id` 链。Active-series record由Human主体当前accepted device签名，不接受 Agent 指针或委托代签。签名输入固定为 `UTF8("ak.key_backup_active_series_signature.v1") || 0x0A || RFC8785_JCS(record 删除 signature_proof.signature)`；闭合 record 的全部实际存在成员自动受认证，不携字段名清单。record 携带其 `device_authorize_event_id`，并以整数 `source_commit_ref.device_generation` 绑定 current generation。服务器在 accepted PCR 状态中验证 pointer 的单调性、签名、generation 与分支，拒绝回滚、fork 和链缺口；**陈旧判据（normative）**：envelope、active-series record 与已冻结的 backup 清单只在 `source_commit_ref.device_generation` 不再等于当前活动 `current_device_generation` 时陈旧（`backup_revision_stale`），或在所绑 series pointer / 清单内容本身改变时失效；**同一 stream 上此后出现更晚的 StreamCommit 本身不使其陈旧**，因此不得以流头前进作废一份已冻结清单。普通客户端使用下述自己Station的当前指针结果，不验证PCR历史或要求列表携completeness/witness evidence。content-history §8.1的current-device、原件保护绑定history-only领取例外不受该创建时generation陈旧判据阻断；普通active读取及所有新写入继续本规则。

Account active-series signed payload 的来源锚只有一个 canonical wire 形状：顶层成员必须逐字为
`source_commit_ref`，其闭合值必须逐字为 `{stream_commit_id, device_generation}`。
`stream_commit_id` 直接采用强类型 `StreamCommitId`；payload 不携 `source_ref`、内层 `commit_ref`，也不携
`CommittedEventRef` 的 Event、stream 或 position 成员。producer、verifier 与签名转录不得接受别名、双读或
从完整 committed Event reference 猜测／压缩该值。不符合该结构的输入即 schema-invalid，并在验签或状态变异前
fail closed。

#### 7.6.1 自己 Station 的 active series 与有界列表

本小节描述 Account 的普通 metadata 页。Realm Actor 的独立 active state／exact-scope head 回复与
manager-only 完整库存分支依§7.6.2及 content-history §3.2.5，不能套用本小节的 Account／PCR 成员。

`ak.self.keys.backup.read.list.v1` 的 `KeysBackupsPage` 按 `backups, active_series, next_cursor?, has_more` 排列。
`active_series` 是必填 `BackupActiveSeriesState`，按 `account_id, control_realm_id, authority_commit_id, secret_storage`
排列，绑定本次已认证完整 AccountId、其 PCR 和完成当前指针判断的已确认 basis（每 Realm 恰一个 head）。当前 schema 唯一登记的 `secret_storage` backup class 始终返回，
不受 series_id/backup_kind 过滤、当前页有无 envelope 或 envelope 的过期/删除影响。
`backups[]` 的 metadata 仅用于不下载 ciphertext 时分类；它不携带 `source_commit_ref` 或 `recovery_policy_ref`。
需要这些引用的消费者 MUST 读取完整签名 KeyBackup envelope，并按其闭合 schema 验证；不得从列表副本推断
active series 或接受未登记的 ref 形状。

这里 response DTO 的 `authority_commit_id` 是 Station 对本次 current projection 给出的 confirmed-basis
provenance；它不是 signed active-series payload 内的 `source_commit_ref`，也不得改名为后者或承载完整
`CommittedEventRef`。两者分别由 response schema 与 Event payload schema 封闭，名称相近不建立 wire alias。

每个 class 的 `BackupActiveSeriesPointer` 为 closed 分支：`{state:"absent"}` 或
`{state:"active", active_series_id, series_pointer_revision, series_tail_mutation_revision}`。active 来自该 basis 已接受的
exact `ak.key_backup.active_series` current state（人类账号由当前 accepted 人类设备签署），`series_pointer_revision` 为 `positive_uint64_decimal`（首次为 `"1"`，每次切换系列单调加 1），`series_tail_mutation_revision` 为存储端持久维护的 `nonnegative_int64_decimal`（同系列每次成功追加、替换或尾删单调加 1，绝不改写原签 active-series record）；basis 和 class 足以定位结果，不额外携带历史证明或 Event 清单。absent 只表示服务器已完成该 basis 的求值且没有指针；
未验证、缺依赖、安全确认故障、PCR 不可用必须使请求返回 revision_unavailable，不得以 absent、空列表、字段省略或 null 掩盖。

普通客户端 MUST 信任本次自己 Station 的结果，检查账号、PCR 与结果形状；不得下载 PCR 闭包、历史 DID、签名清单或独立
witness 来重建 active 指针。不得把唯一可见 series 猜成 active，也不得由列表到达次序、最大 seq 或 created_at 选出 active。
首次初始化仅在对应 class 为 absent 时准备 `series_pointer_revision="1"` 的已签 CAS；并发指针出现后必须重新读取，不能改写已签 intent。
active series 不在当前页不表示它不存在。旧设备上传的“验证标记”不是本结果的来源。

list 默认 limit=50，允许 1..200；完整响应 canonical bytes 上限 1 MiB。服务端按 backup_kind、series_id 的 canonical
UTF-8 字节序，随后 series_sequence 数值、backup_id canonical 字节序升序分页。范围、排序和 limit 必须下推到有界存储读取，
不能先读取全部 envelope 再截断。has_more=true 必须给 next_cursor，false 禁止给 next_cursor；超过单项字节上限返回
limit_exceeded，不返回不完整 metadata。客户端只在分页完成后声明目标范围完整，不以部分页缺项删除本地状态。

cursor 是自己 Station 签发的 opaque 列表位置，绑定 operation、完整账号、过滤条件、排序和服务端列表修订及 active 指针
状态。Cursor 校验及错误顺序统一见 [`../sync/client-sync.md` §12.2](../sync/client-sync.md)：词法／wire／purpose 失败为 param_invalid／cursor_invalid，合法 wire 到期为 cursor_expired，跨账号/跨会话/跨 operation/过滤条件不符、篡改、已失效修订为 cursor_integrity_invalid；不能退化成从头页并报告 continuation 成功。
列表内容或 active 指针改变可使旧 cursor 失效；客户端重新读取目标过滤范围。每页仍执行当前设备/账号读取授权，缓存命中
不豁免撤销。分页不要求持有所有历史治理状态，也不使账号导航等待所有备份页。

恢复只读取所需 active series 的 metadata 页与确切 envelope；备份链、signed envelope 用户/recipient 绑定、HPKE/AEAD
和密文 digest 认证仍在端到端客户端完成。服务器确认治理可用性不表示它读取或认证了加密明文。

#### 7.6.2 Realm Actor 的 scoped pointer 与列表（normative）

Realm Actor 的 active pointer 必须按完整 Actor、exact effective_scope 和 secret_storage 独立；不能以全 Actor
单一 series 泄漏另一个 Realm actor 的 predecessor。当前 manager Service 在 realm_control 以既有
ak.key_backup.active_series 原生分支签选；其独立 current family 为 realm_actor_key_backup_active_series，
按完整 Actor、ScopeRef、backup_kind 的新登记派生合同定位，不改变旧 Account current-key helper 的 arity。record／原生 Service 签名及 CAS 依 Realm actors §10.9；
Service 维护必须按 Realm actors §10.9／Applet integration §7.3.1 的 standing-manager 分支，不依赖业务 grant／
active install；仍核 current registration／manager、exact known scope、recipient／refs／CAS、pending=null，拒任一
retired／Realm terminal，允许 owner／governance paused 或 identity recovery disabled。此分支不放宽 Device PUT 的
current install／consent／业务状态／scope／MLS epoch。Device 的公共 native current value 仅为 active_series_id、series_pointer_revision、manager_ref、recovery_ref、
recipient_ref；selector 绑定完整 Actor／exact scope／class，原 source／revision 仍保留，不下发完整 record／
previous_series_ids／inner proof。Device 不得签选 pointer，亦不使用 PCR source_commit_ref。首次选定可为空 series，`series_pointer_revision="1"`；
该 scope 的首个真实 PUT 使用 sequence=0，之后只认同 scope 直接 predecessor 的 sequence 和 supersedes digest。

GET /_arkret/self/keys/backups 的原生 query 必须同时提供完整 realm_actor_id 的两个标量参数
`realm_actor_realm_id`、`realm_actor_principal_id`，由完整 Realm actor 标识确定所属 Realm。
按标准 percent encoding 编码参数值，禁止用任意 JSON query string 替代。
agent_id 在所有备份查询中均禁止；partial、重复、未知参数或混用必须拒绝，不能悄悄忽略。原生只允许 secret_storage。
Device 使用 query_kind=series_predecessor，query 必须与签名 metadata 的 Actor／scope 逐字匹配，仅返回当前
selected series 当前 head 的 metadata；空 series 返回空。禁止 cursor、series_id、previous series、任意旧包或
跨 scope 枚举；Device 同样禁止 limit／backup_kind 过滤。Manager list 只使用 query_kind=archive_inventory，
依 content-history §3.2.5 列出该完整 Actor 全部 first-PUT、scope series 与历史 recipient 来源；此独立分页分支
只允许适用的 limit／cursor，禁止 Device／Account、series_id／backup_kind／agent_id 子集过滤，
不能将库存当业务 scope 授权。manager 的 archive_recovery challenge／unlock 仍逐对象绑定一个 exact scope。

原生 Device 的 realm_actor_backup_series_head_response_body 按 purpose、realm_actor_id、effective_scope、active_series、items 排列，items 最多一项
closed `{metadata,admission}`，metadata 是 realm_actor_backup_metadata 投影，不含 ciphertext，也没有
has_more／next_cursor；空 series 必须是已确认的空。
完整包仅沿 exact current-head unlock 的 `{backup,admission}` 取得，Device PUT ACK 也只回最小 admission；
metadata／receipt 不替代完整 envelope 的 Ed／AAD／digest 验证。Device 不得获得 sibling 原 DeviceAuthorize／
完整 native_source、producer fact 或治理历史；Station 必须独立验并保管这些原始闭包，
Device 核本次 own-Station bound response 后以 admission 的原公钥验真实包 Ed，不自行查 signer／DID／governance。
原生 active_series closed shape 携完整 Actor、effective_scope、manager_ref、recovery_ref、
recipient_ref、authority_commit_id 和 secret_storage pointer，不得携 account_id／control_realm_id 或假 Account。
原生 manager cursor 还必须绑定真实 manager role、完整 subject／scope、manager 与 recipient cut，
每页重查当前资格；Device 不接受 cursor。不能因另一 scope 的 pointer、旧包签名或缓存结果扩大范围。缺确认 basis 返回既有不可用，
不能用 absent／空页／null 伪装。

manager.change 保持 owner paused，直至实际完整旧 archive 已导入、fresh recipient 已接受且必要 scopes 的
fresh series 与覆盖就绪，再显式 resume。旧 recipient 仅历史解封，不授权新 PUT；Device 换代或日常 control
轮换不能自行换 recipient、重置 pointer 或复活旧设备。

### 7.7 Recovery UI Requirements（normative）

以下 Account 恢复 UI 是用户唯一能识别"我在恢复一个真实的自己 vs 我在被钓鱼"的界面。实现 MUST：

- 密钥备份解密凭证 MUST 是 Recovery Key（24 词 BIP-39 助记词，§3.3）：由其派生 / 解锁 recovery private key 后按 §7.5.2 HPKE-open `recovery_public_key` envelope；硬件只能作为 §7.5.5 的本地保护层。恢复 UI MUST NOT 要求用户设置独立 vault passphrase 作为标准凭证；仅当目标 envelope 是 `passphrase_kdf`（§7.5.1）时，MAY 提示输入对应口令完成解密，并 SHOULD 在恢复成功后引导写入加密给 recovery key 的新 envelope（§7.5.2，按 §7.6 series 规则开新链或追加）。
- 在尝试解密任何备份 envelope 之前，向用户展示：`backup_kind`、`series_id`、`series_sequence`、`backup_version`、`encryption.recipient_kind`、`encryption.aead.aead_profile?`（缺省时显示 `aead.name`）、`principal_id`、`device_id`（当前请求恢复的新设备）与 `source_commit_ref.device_generation`。
- 在使用 `passphrase_kdf` 时，明确展示 KDF（Argon2id / PBKDF2）与参数；用 PBKDF2 的 envelope MUST 在 UI 中显示 `degraded_profile_reason`，且不得自动选用 PBKDF2 envelope 当 Argon2id envelope 同时存在。
- 在 envelope 携带 `secret_storage_mixed=true` 时 MUST 显著警告"该备份同时保护身份签名与 E2EE 历史，单一口令被攻破将同时丢失两者"；非 `personal_node` profile 下 MUST 直接拒绝展示此类 envelope 作为 primary recovery source。
- envelope 携带 `recovery_policy_ref` 时 MUST 展示当前 envelope 的 `policy_id` / `policy_revision` 与当前 accepted recovery policy 的一致性并验证。不一致时 MUST `recovery_policy_mismatch`，并指向"更新 recovery policy"流程而不是默默继续。
- 不得从本地缓存读取用户先前确认的 fingerprint / passphrase / OOB token 跳过当次显式确认。本地缓存 MAY 用于自动补全，但用户 MUST 显式提交本次输入。
- 在 §7.4 列出的禁用证明类型（历史明文、邮箱验证码、撤销设备等）被用户尝试时 MUST 给出可读的拒绝原因。
- **无恢复路径（SPOF）账号的 fresh-device 登录警示**：`active_policy=null` 时 fresh-device recovery MUST fail closed，并提示只能由旧设备确认。存在 policy 时，UI 只展示其已接受 proof kinds；`did_root` 未启用时不得因用户持有当前 DID control 就提供重锚，启用时必须显著披露其接管风险。

### 7.7.1 Backup Unlock Proof 与 Plaintext Keybag（normative）

Account 每次读取并尝试解密 key backup 都 MUST 产出一条对应 unlock proof；Realm Actor 使用§7.8.3的独立分支。明文 keybag 也 MUST 有固定 schema，避免“能下载密文”被误当作“有权使用解密结果”：

- unlock proof MUST validate as `ak.schema.key_backup_unlock_proof.v1`；签名输入为 `UTF8("ak.key_backup_unlock_proof_signature.v1") || 0x0A || RFC8785_JCS(proof 删除 signature_proof.signature)`，闭合分支全部实际存在字段均被认证。公共字段为 `kind/account_id/requesting_device_id/backup_id/backup_kind/series_id/ciphertext_digest/challenge/audience/service_id/issued_at/expires_at/signature_proof`。`kind="current_device"` 仅另携 `challenge_token`，MUST NOT 携独立 nonce，MUST NOT 携 session id，由 exact AccountId 当前 accepted、active、未撤销且 generation 匹配的设备 identity key 签署。`kind="recovery_session"` 仅另携 `recovery_session_id`，由 session 创建时冻结的 `requesting_device_public_key_did` 对应 replacement identity key 签署，MUST NOT 使用恢复因子 key。恢复分支的 challenge、audience/service、有效期与完整 AccountId/device 必须精确匹配该 verified、未过期、未完成、未撤销 session；实际恢复方法只读取其 durable proof_summary，不由 object proof 重报。grant/JKT 必须与冻结 session 相同，不能降级为 bearer 或任意 DID resolver fallback。Completed 后的新设备读取必须走 current_device。
- 取回完整 ciphertext 的协议操作是 `ak.self.keys.backup.command.unlock.v1`（`POST /_arkret/self/keys/backups/{backup_id}/unlock`）：unlock proof MUST 作为 request body 的 `proof` 字段提交（`keys-operations.schema.json#/$defs/keys_backups_unlock_request_body`），path `backup_id` 与 `proof.backup_id` MUST 一致；实现 MUST NOT 用 header、query string 或私有载体承载该 proof。服务端在返回完整 ciphertext 之前，MUST 校验该 unlock proof 与请求 session、caller、新设备 key、active-series record 和目标 envelope 一致；任一不符 MUST fail closed（`recovery_evidence_unbound` / `backup_revision_stale` / `series_chain_broken` / `signature_invalid`）。
- AEAD/HPKE open 后得到的明文 MUST validate as `ak.schema.key_backup_plaintext.v1`，且其中 `backup_id`、`backup_kind`、`series_id`、`series_sequence` MUST byte-for-byte 等于外层 envelope。适用的 `secret_entries[].secret_id` / `item_kind` 是 keybag 内部路由字段，不得替代外层 envelope 的授权判断。
- 实现 MUST 把 plaintext keybag 限定为本地瞬时处理材料；除非它被重新加密进本地 secret storage，否则不得持久化明文。日志、crash dump、telemetry MUST NOT 记录 `secret_base64url`。

### 7.8 Server-Side Hardening for Backup Access

加密备份的密文虽然不暴露明文，但下载即"投喂 KDF 爆破弹药"。Station device/key surface MUST 对 `ak.keys.backups.*` 接口实施：

- **普通每 principal 每 24h 下载上限**：默认 `64`，deployment 只可在闭合区间 `[16,64]` 内选择或进一步收紧。该普通桶只覆盖不在 verified RecoverySession 下的下载，不能把一个多 scope 恢复拆成跨日或跨 session 的同一次恢复。
- **普通每 IP 限速**：`per_ip_unlock_burst=8`、`per_ip_unlock_sustained_per_minute=4`；deployment MAY 收紧。逾限响应 MUST 是 `429 Too Many Requests`，并 SHOULD 在 `Retry-After` 中给出建议。
- **RecoverySession frozen unlock manifest**：session 原子转为 `verified` 时，Station MUST 以该时点全部 active 且可恢复的 backup object 建立 server-side immutable manifest；每个 exact `backup_id` 与其 series_id/ciphertext_digest 与 canonical response-byte charge 各冻结一次，形成一次独立 allowance，完整 manifest 的 checked-u64 byte budget 等于这些 charge 之和。manifest entry 不计普通 24h 个数桶；manifest 外对象、verified 后才 active 的对象 MUST 拒绝该恢复授权。消费 allowance、扣减 byte budget、保存 canonical request digest/holder 与 immutable result ref MUST 在同一 shared-durable 事务提交，提交后发送 ciphertext。同一仍合法 holder 的 exact replay 返回原对象且不重复扣费；异请求不能复用已消费 entry。失败 proof 不消费 allowance，但计入 session rate/异常审计。双实例、重启和提交后断连不得改变这一规则；历史成功不授予设备或 session 撤销后的读取权。 只在 verified 冻结一次。恢复凭据经既有 backups.read.list 分页读取该清单内获准元数据，游标绑定原 grant、holder、会话及快照。每页重验披露权，不用实时 active_series 指针改写清单，失效项不得替换。
- **900 秒内可完成性**：RecoverySession 默认和最长 TTL 为 900 秒。在 verified 事务中按会话落实容量。冻结的请求数、计费字节在实际可保障并发、请求额度与吞吐下的保守交付耗时上界加正的完成预留必须严格小于剩余有效时间。部署必须能复现核算，不能重复承诺相同容量。按端点及时正常接收计算，无法保证则不得进入 verified。空清单仍需预留。独立会话预算不放宽逐对象证明、计费、并发、失败限速与审计，不因断连延长。
- **认证降级阻断**：current_device 用本人会话及 DPoP 加当前设备对象签名。recovery_session 用冻结 holder 凭据及 DPoP 加替换设备对象签名，沿用会话挑战。realm_actor_device 用受管设备 HTTP 签名及该设备对象签名，限 series_predecessor。realm_actor_manager 用当前管理服务 HTTP 签名及管理者对象签名，限 archive_recovery。禁止交叉混用。在同一切面可复用已核授权和公钥，实际释放时仍验当前资格、对象绑定、消费和历史原签。
- **审计记录**：超出阈值或在异常时间窗内的下载 MUST 写入 `ak.audit.accessed`，`access_kind="key_backup_read"`。
- **跨actor门**：默认envelope.actor_id必须等于caller，不相等不得泄露存在性。个人 Sidecar 寄存的主体仍为主人，按 content-history §3.3、§8.2 核当前主人设备与精确范围；未知／异主统一not_found，不承认managed_principal_binding或管理角色的隐式授权。禁止 Agent 私态备份。
- **删除验证**：active series 内的非尾部 envelope MUST NOT 被单独删除。删除尾部 envelope（`ak.self.keys.backup.command.erase.v1`，成功返回 `204 No Content`）始终由已认证的在线活跃人类设备发起，零 `RecoverySession`／零 `recovery_session_id` 依赖，并 MUST 携带 [`high-risk-authority-proof.schema.json`](../../artifacts/schemas/high-risk-authority-proof.schema.json) 的闭合四分支之一（`recovery_unlock` / `device_quorum` / `did_root` / `trusted_recovery_service`），按 §7.8.1 绑定服务端签发的单次 challenge 并签署 canonical delete-intent transcript，然后写入 `access_kind="key_backup_delete"` 审计。普通单设备 `current_device` proof **不是**该高风险 family 的分支：仅持普通单设备 proof 的 caller 只能删除 `expired_at < now` 且不属于 active series 的旧 envelope，或对已被 active-series record 移出 primary source 的旧 series 发起整组 erasure/retention 删除。设备 revoke 轮换的整组删除必须使用 [`security-transactions.md` §3](./security-transactions.md) 登记的 transaction-bound operation；普通删除 outcome 不得作为 `erase_confirmation_digest` 来源。

本轮维持单对象授权边界：有限 exact manifest 的一次身份签名方案尚未闭合 holder、expiry、总预算、逐对象 replay 与客户端意图验证，不能作为部署私有扩权。v1 **不定义 batch unlock**：唯一操作仍是逐 object 的 `ak.self.keys.backup.command.unlock.v1`，每个请求只接受 path 中一个 `backup_id` 及其完整独立 proof。不得发明 collection-level `unlock_batch`、跨对象 proof、partial outcome 或私有批量载体；未来若需要批量协议，必须单独走 AKP。实现 MAY 在 deployment policy 中收紧 registry 允许收紧的阈值；MUST NOT 放宽普通下载上限超过 `64`，也 MUST NOT 把收紧配置用于破坏已进入 verified 的 manifest 在 session 过期前的可完成性。

#### 7.8.1 高风险删除的 challenge 与 canonical delete-intent transcript

freshness MUST 由服务端发放，不得接受 caller 自造 nonce：

1. **challenge 签发与签发切面冻结**。`ak.self.keys.backup.delete_challenge.command.issue.v1`
   （`POST /_arkret/self/keys/backups/{backup_id}/delete-challenges`，request body 为闭合
   `{request_id}`）仅接受已认证在线活跃人类设备调用，要求目标 `backup_id` 在签发切面确实等于当前活跃系列的尾对象 `tail_backup_id`，并在同一事务内原子冻结并返回 durable、单次使用、TTL 不超过 300 秒的 challenge
   （[`keys-operations.schema.json#/$defs/keys_backups_delete_challenge`](../../artifacts/schemas/keys-operations.schema.json)）：
   `{challenge_token, challenge, operation, account_id, backup_id, tail_backup_id, policy_authority_commit_ref, root_authority_commit_ref, active_series_id, series_pointer_revision, series_tail_mutation_revision, audience, service_id, request_id, issued_at, expires_at}`。
   其中 `policy_authority_commit_ref` 冻结当前生效 recovery policy 的 PCR `StreamCommitId`（仅从未发布独立 policy commit 时为 `null`；已显式撤销为 `methods: []` 的 policy 保留其撤销 commit 锚点，绝不退化为未配置回退），`root_authority_commit_ref` 冻结当前 PCR root/generation 权威 `StreamCommitId`，`series_pointer_revision` 取原签 active-series record 的指针修订（不回写原签记录），`series_tail_mutation_revision` 为存储端按账号与系列持久维护的单调尾变更修订（每次成功追加、替换或尾删推进 1，清空系列亦不重置；将 B 后追加的 C 删除后，即使 B 再次成为尾部，旧挑战也因 `series_tail_mutation_revision` 已推进而失效；其他系列的追加不改变本系列的尾修订）。同一 `(account_id, backup_id, request_id)` 当前仍有权且 challenge 未消费、未过期时 MUST 返回同一 challenge；已消费或过期后同号签发请求 MUST 返回 `conflict`，重新申请 MUST 使用新 `request_id`。
2. **唯一 canonical delete-intent transcript（零 `recovery_session_id`）**。所有高风险分支（含 `device_quorum` 中的每一份成员签名与 `trusted_recovery_service` 的设备＋服务双签）MUST 覆盖同一 canonical bytes，并按闭合 `proof.kind` 承诺实际授权分支与适用门槛或恢复服务身份（不把任何待生成的签名写回自身原像）：

   ```text
   {
     "context": "ak.key_backup_delete_proof.v1",
     "operation": "ak.self.keys.backup.command.erase.v1",
     "authority_branch": <proof.kind: "recovery_unlock" | "device_quorum" | "did_root" | "trusted_recovery_service">,
     "min_device_count": <仅 device_quorum 分支必填（integer >= 2），其余三支整体省略>,
     "recovery_service_id": <仅 trusted_recovery_service 分支必填（DidCoreId），其余三支整体省略>,
     "request_id": <delete command body request_id>,
     "account_id": <authenticated AccountId>,
     "backup_id": <path value, byte-identical>,
     "tail_backup_id": <challenge frozen tail_backup_id>,
     "policy_authority_commit_ref": <challenge frozen StreamCommitId or JSON null>,
     "root_authority_commit_ref": <challenge frozen StreamCommitId>,
     "active_series_id": <challenge frozen BackupSeriesId>,
     "series_pointer_revision": <challenge frozen positive_uint64_decimal>,
     "series_tail_mutation_revision": <challenge frozen nonnegative_int64_decimal>,
     "reason": <request value or JSON null>,
     "challenge_token": <server-issued id>,
     "challenge": <server-issued bytes>,
     "audience": <server-issued audience>,
     "service_id": <server DID>,
     "issued_at": <server-issued timestamp>,
     "expires_at": <server-issued timestamp>
   }
   ```

   `payload_digest = "sha256:" + lowercase_hex(SHA-256(RFC8785_JCS(transcript)))`。每份 `detached_proof`（`event-envelope.schema.json#/$defs/proof`）的绑定对象为 `binding_object = { ...transcript, payload_digest, verification_method, created_at }`，Ed25519 原签输入为 `RFC8785_JCS(binding_object)`（线上仅携 64 字节无填充 Base64URL `signature`）。`reason` 缺省 MUST 固定编码为 JSON `null`，不得省略该键；`min_device_count` 与 `recovery_service_id` 按 `authority_branch` 条件出现（不适用分支整体省略该键，不得写 `null`），且任何分支均不得携带已废除的 `recovery_session_id`；每个 proof 的 `created_at` MUST 落在 challenge window（`issued_at`..`expires_at`）内。跨分支重放、篡改双修订／锚点／尾 ID 或切换 `min_device_count`／`recovery_service_id` 均 MUST 因 transcript 字节不匹配而验签失败。

   `context` 是本 consumer 在 [`proof-context-registry.json`](../../artifacts/registry/proof-context-registry.json)
   登记的唯一对象族 context `ak.key_backup_delete_proof.v1`，其 registry row 以
   `consumer_operation = "ak.self.keys.backup.command.erase.v1"` 声明归属。
   [`high-risk-authority-proof.schema.json`](../../artifacts/schemas/high-risk-authority-proof.schema.json)
   是**一套 wire leaf、多 consumer context**：leaf 自身不拥有 context，schema 根的
   `x-arkret-proof-contexts` 逐字枚举全部已登记 consumer context。后续把该 family 复用到别的
   高风险 operation 时，MUST 先登记该 operation 自己的 context row（带自己的
   `consumer_operation`）并同步该注解，MUST NOT 复用本 context；用另一 consumer 的 context
   生成的签名即使密码学验签通过也 MUST 拒绝。
3. **幂等优先于双修订校验、四分支在线验真与原子消费**。删除命令 body 为闭合 `{request_id, challenge_token, reason?, proof}`。服务端完成当前在线活跃人类设备认证与披露资格校验后，**MUST 先执行第 4 项 `(account_id, backup_id, request_id)` 幂等查重**，只有未命中历史结果时才进入首次执行流程。首次执行流程中，服务端 MUST 先按当前 caller / path / audience / service / TTL 校验未消费 challenge（重放、过期、path 不同、`backup_id != tail_backup_id`、audience / service 不同一律 fail closed），再按 challenge 冻结的 `policy_authority_commit_ref` 与 `root_authority_commit_ref` 验证四分支之一（若生效 policy 显式为 `methods: []`，说明全部高风险因子已被撤销，四支均 MUST 以 `failed_precondition` 拒绝，绝不作未配置回退）：
   - `recovery_unlock`：无需任何 `RecoverySession`，`proof.verification_method` MUST 命中 `policy_authority_commit_ref` 所锚定 active recovery policy 中未撤销、未过期的 `recovery_unlock.keys[]` 签名公钥（拒绝普通设备 key、DID 文档回退 key、服务 key 或 `backup_hpke` key）；
   - `device_quorum`：`signatures[]` 中每个 `device_id` MUST 同时是该 Account 当前活跃、未撤销、当前 generation 的人类设备，**且 MUST 属于 active recovery policy 的 `device_quorum.member_ids[]` 名单**（任何不在 `member_ids[]` 内的活跃设备签名均以 `failed_precondition` 拒绝）；按 `device_id` 去重后的有效签名数 MUST `>= min_device_count`，且 `min_device_count` MUST 精确等于 policy 的 `device_quorum.min_device_count`；
   - `did_root`：active recovery policy MUST 显式启用 `did_root` 方法，且 `proof` MUST 通过 `root_authority_commit_ref` 锚定的当前 `did_root` 控制权威验证；**消费该证明仅授权本次指定备份尾对象删除，零设备重锚、零 `device_generation` 推进、零账号擦除副作用**（注册或尾删时的 root 签名绝不隐含重锚授权）；
   - `trusted_recovery_service`：在线双签结构，`recovery_service_id` MUST 命中 active recovery policy `trusted_recovery_service.services[]` 的受托恢复服务，且 `initiating_device_proof`（由发起本次请求的在线活跃当前代次人类设备签署）与 `recovery_service_proof`（由该服务条目登记的 `authorization_verification_method` 签署）**两者缺一不可**，并覆盖同一份 delete-intent transcript（仅凭恢复服务单签或未授权设备／服务组合一律拒绝）。

   授权通过后，服务端在与同系列追加操作共享的系列锁内重读当前活跃系列指针、`(series_pointer_revision, series_tail_mutation_revision)` 双修订及实时尾对象：任一与 challenge 冻结值不符 MUST 以 `conflict`／`failed_precondition` 零效果拒绝且不消费 challenge；全部相符才在同一事务内原子删除该尾对象、将 `series_tail_mutation_revision` 加 1、消费单次 challenge 并持久化 `(account_id, backup_id, request_id)` 的 `204` 幂等结果。
4. **幂等（置于双修订检查之前）**。服务端以 `(account_id, backup_id, request_id)` 持久保存 canonical request digest 与 terminal `204` outcome：当首次删除 B 已经在服务端提交而 HTTP `204` 响应在网络丢失，即便此后同系列又追加了新尾对象 C（使当前尾变为 C、`series_tail_mutation_revision` 继续推进），只要调用方重发完全相同的 `(account_id, backup_id=B, request_id)` 与相同 canonical request digest，服务端在双修订比较前命中该幂等记录，MUST 直接重放 `204`，既不重新验收已消费 challenge，也绝不误删新尾 C 或再次推进 `series_tail_mutation_revision`；同 `(account_id, backup_id, request_id)` 但 canonical request digest 不同 MUST 返回 `409 duplicate_conflict`。
5. **conformance**。`ak.vector.key_backup.delete_authority.v1`（[`key-backup-hardening-fixture.json`](../../artifacts/fixtures/key-backup-hardening-fixture.json)）MUST 以真实 Ed25519 密码学正负例覆盖：`recovery_unlock`、`device_quorum`、`did_root`、`trusted_recovery_service` 四个在线分支的正例（零 `recovery_session_id`）、`device_quorum` 混入非 `member_ids[]` 活跃设备或重复 `device_id` 低于 `min_device_count` 被拒、`trusted_recovery_service` 仅服务单签缺失 `initiating_device_proof` 被拒、携带未声明的 `recovery_session_id` 被拒、显式 `methods: []` 撤销策略下 `did_root` 被拒、跨 consumer `context` 验签失败、`A -> B -> erase(B)` 仅推进 `series_tail_mutation_revision` 而不改写原签 `series_pointer_revision`、追加新尾 `C` 后重放丢失响应的 `erase(B)` 幂等返回 `204` 且不误删 `C`，以及 `did_root` 尾删零重锚／零代次推进／零账号擦除副作用。

#### 7.8.2 普通设备 unlock challenge 与耐久重试

备份删除与解锁 challenge 的 `request_id` MUST 使用通用 `ak:request:<UUIDv7>`（包括 Realm actor 备份请求），签发响应保持同值。高风险删除仍须签入该值。解锁通过签入的 challenge_token 与 challenge 绑定原子冻结的唯一请求号、角色、意图、对象及窗口，记录缺失或不符即拒绝，不向前像注入隐藏字段。服务签发的 `challenge_token` 保持其独立的不透明 base64url 格式。

`ak.self.keys.backup.unlock_challenge.command.issue.v1`（`POST /_arkret/self/keys/backups/{backup_id}/unlock-challenges`）使用`keys-operations.schema.json`登记的closed请求：必带`request_id`，仅可选`content_history`严格按content-history §8绑定；返回`keys_backups_unlock_challenge`。服务端从当前caller与immutable备份记录填入完整AccountId、requesting device、backup/series/ciphertext、audience/service、challenge_token、challenge、operation、issued_at/expires_at；TTL ≤ 300秒，challenge为32-byte CSPRNG。不得接受caller自造challenge。相同`(AccountId,device_id,backup_id,request_id)`且完整canonical请求相同的有效未消费issuance返回同一对象；更改subject、custody或history选择必须幂等冲突，原challenge过期或消费不允许重绑请求。过期或已消费后重新申请必须用新 request_id 和新挑战。已接纳结果仅按当前披露权重取。challenge存储、限额、消费与exact result ledger MUST跨实例耐久。

current_device proof 的 challenge_token、challenge、audience、service、account/device、backup/series/digest 逐字匹配服务端记录，`issued_at` 位于签发窗口，`expires_at` 等于签发截止时间；首次消费必须仍在窗口内。恢复分支复用 session.challenge 与 session.expires_at，不额外调用本接口。两分支均只授权一个 exact object，首次消费与结果引用原子提交；exact replay 仍校验当前 holder authority、对象未被撤销/删除、session 未完成且未过期。服务端不能以只发送 HTTP 成功作为耐久边界。

#### 7.8.3 Realm Actor 原生密文读取（normative）

沿用逐对象 unlock-challenge／unlock，不新增 backup resource GET、batch unlock 或 raw-R RPC。
原生 proof.kind 为 realm_actor_device 或 realm_actor_manager，两者与 current_device／recovery_session 的
Account 分支、Sidecar 寄存领取 严格互斥。各自绑定完整 Actor、exact effective_scope、manager_ref／recovery_ref／
recipient_ref、backup／series／ciphertext digest、服务端 challenge_token／challenge、audience／service、有效期和真实
角色签名；Device 的 challenge 必须逐字绑定本次 current requester 原 Device／generation、完整 Actor、exact scope、
current head 与 packet digest，发放及消费均核 current head，不能以旧 challenge 取并发替换后的旧包。
缺失、null、额外、混合身份或过期均拒绝。TTL≤300秒、fresh challenge、单次消费、同请求 exact
结果恢复与实际交付 CAS 仍同事务；合法性不能由调用者自报角色或 decrypted 标记决定。

Device 分支只用于 query_kind=series_predecessor，另带真实 requesting_device_id、device_authorize_event_id、
device_generation，以 current native Device 身份只取得本 Actor／exact scope 当前 selected series 的当前 head
签名密文；空 series 不发旧包 challenge。只能用于严格续链和 current root 识别，不得选 previous series、任意旧包
或以 cursor 枚举。head 的原作者可为同 Actor 的 sibling Device，Station 必须以原 first-PUT 原授权／key／cut
独立验并保管完整源，Device 只取最小 admission 并在 authenticated bound response 后以原公钥验包 Ed，
不与今日 Device key 比较，也不自行网络发现历史 signer。此维护来源不返回 archive 私钥、明文根、旧 Event 读取资格、任意旧控制材料或其它
scope。manager 分支只用于 query_kind=archive_recovery，由当前
真实 manager Service 认证和签名，禁止 Device／Account／session 字段；只提供该主体该 scope 的原始加密包。
原包历史 Device 已过期／撤销不否定原签真实性，当前调用者仍须通过自己的资格及披露门，旧 manager 无权读取。
proof 的 manager_ref／recovery_ref 与当前 requester Device／generation 按本次 current cut 验资格；recipient_ref
必须等于目标原包的历史 accepted recipient 声明，独立历史验真并与完整 signed envelope_digest 绑定，不要求等于
当前 recipient。目标原包 authorization_binding／admission 的所有历史 refs 逐字冻结，不能改写为当前 refs，也不能以原作者
历史权威代替当前 requester 权限。
native Device unlock 的 closed response 为 `{backup,admission}`，Manager archive unlock 则为 `{backup,native_source}`；
二者严格按已验角色／purpose 选定，不接受混用或 Device 的 fullSource 参数。原 Account 单独 KeyBackup
形态也不可满足任一 native 请求。Manager 的完整原源只供本 Actor 私密 custody，不授业务历史或明文权。

管理 vault 在本地独立验证原声明、原 first-admission 来源、历史签名、密文 digest、HPKE 与完整索引，再按当前
目标 Device／scope／membership／history cut 通过受限 local capability 恢复 history-only 根。下载密文不表示
拥有解密能力，解封根不表示活跃 MLS 或业务权。identity recovery.enabled 不替代本节 current 权威或归档保管。
Native Device 不取得 DELETE／delete-challenge 权限；普通删除、retention 与 series 轮换仍必须保护从首次 PUT
起的最后充分包，不能以没有成功业务 Event／失败 first-use／丢响应解除义务。


挑战的唯一随机值 MUST 是 exact 32-byte CSPRNG、canonical 无 padding Base64URL（43字符，解码/重编码逐字相同）。三种 backup unlock/delete challenge 不携独立 nonce；实例索引、完整角色/对象/operation/context、TTL≤300秒和同事务耐久单次消费均保留。重发沿原幂等保留窗口，不新增永久 request-id 墓碑。DPoP、AEAD 与不同 authority 的 handover nonce 不受本规则影响。

### 7.9 Algorithm Agility & Forward Compatibility

v1 的备份枚举数量有限，但 envelope 结构需要支持未来 PQ / hybrid 迁移：

- method signing entry 的 `signature_algorithm` MUST 取自 active [`signature-alg-registry.json`](../../artifacts/registry/signature-alg-registry.json) row 的非空 `raw_signature_algorithm`；current-v1 机读集合只有 `Ed25519`。`ML-DSA-65` 与 `ak.profile.signature.pqc.v1` 保留为 future activation 输入，但在生产 signer/verifier、RFC 9964 key lifecycle、current governance Station authority-key 路径、capability discovery、全部 carrier/consumer 与 byte-level KAT 同一 release 原子闭合前为 reserved，MUST NOT 出现在 current wire 或 capability advertisement。`ES256` 只有 JOSE mapping，没有 Arkret raw-signature mapping，因此也不得出现在该字段。receiver 收到未知或 reserved algorithm 时 MUST fail closed `unsupported_signature_algorithm`，不得回退为 Ed25519、忽略该 recovery key或先进入 test-material matcher。

- Receiver MUST 对未知 `encryption.kdf.name`、`encryption.aead.name`、`encryption.aead.aead_profile`、`encryption.recipient_kind` fail closed（不得回退到默认）。未知或未激活 `aead_profile`（含 reserved 但未发布的 `ak.aead.hybrid_kem.*`）的 reason code 为 `unsupported_aead_profile`；禁止仅凭 `aead.name` 推断参数。
- PQ / hybrid KEM agility MUST 通过 `encryption.hpke_suite` 选择子 + [`hpke-suite-registry.json`](../../artifacts/registry/hpke-suite-registry.json) 声明，不得塞进 AEAD profile。PQ hybrid（X25519+ML-KEM-768）已在该 registry 预留 `ak.hpke_xwing_aead_chacha20poly1305.v1`（status=reserved，profile `ak.profile.kem.hybrid_xwing.v1`），与 `ak.aead.hybrid_kem.*` 预留 namespace 对齐；只有该 registry row 的 activation requirements 全部满足并翻为 active 后才可出现在 wire 上。`ak.aead.*` 只描述 AEAD 算法、nonce/tag/key 长度和 AAD 构造；receiver 收到把 KEM 语义编码进 `encryption.aead.aead_profile` 的 envelope MUST fail closed。
- 当 `source_commit_ref` 出现时，client 可以用其 `stream_commit_id` 所指的 signed StreamCommit 证明 envelope 创建时刻不晚于该 Commit；receiver MAY 在 sovereign / high_security_organization profile 中要求该证明。该 Commit 本身即承诺，MUST NOT 要求附加的聚合摘要、leaf digest/index/count 或 Merkle inclusion proof。
- 实现 MUST 在 envelope metadata 中保留 `additionalProperties` 与 `x_*` 前缀作为 forward-compat 扩展槽；MUST NOT 在 wire 上接受未知顶层字段（已由 schema `additionalProperties: false` 强制）。

### 7.10 自动持续备份

账户级非身份 secret、允许恢复的 MLS history 与 encrypted private account-data cache 新增或轮换时，客户端 SHOULD 自动上传相应 envelope并推进 active series。identity root/recovery secret 与 device private key始终禁止自动备份。PCR genesis/re-anchor 后必须立即生成由新 accepted device 签名、绑定 current device generation 的新 series tail。

### 7.11 加密 Realm 创建 / 加入前的 Recovery 前置门（normative）

已激活 MLS 的业务 Realm（不含禁止 MLS 的 PCR）的创建或加入会产生该用户独有的 MLS group secret；若此时账号尚无可用恢复路径，丢失唯一设备即永久丢失这些内容。因此：

- 客户端在 `recovery_state` 未配置（`active_policy=null`）时，发起任何 post-bootstrap E2EE Realm 创建/加入前 MUST 完成 recovery-material gate；PCR bootstrap 是唯一豁免。
- `ak.profile.personal_node.v1` MAY 允许用户在明确告知"丢失本设备将永久丢失该 Realm 内容"后**显式跳过**，并维持 / 标记 `single_point_of_failure=true`、持续提醒；`small_team` 及以上 deployment profile SHOULD 阻断创建 / 加入，直至 recovery policy 配置完成。
- `ak.profile.agent_provisioning.v1` 对 Agent 收紧上一条例外：即使部署同时声明 `ak.profile.personal_node.v1`，controller 没有 accepted **account recovery policy** 时 `ak.self.agent.command.provision.v1` MUST 在产生 Agent DID / PCR / grant 副作用前 fail closed。该门只确认 controller 账户恢复材料已配置，不要求 Agent PCR 的设备本地 MLS 检查点或任何 MLS 备份状态；运行密钥授权按 current controller/Agent authority 与 proof-of-possession 判定。不得以服务端托管 MLS secret 或为 Agent 生成另一套助记词绕过。
- **加入路径的判定输入（normative）**：invitee 在加入前读不到 membership 门控的 Realm policy 投影，因此加入侧 gate 判定 MUST 只以“该 scope 是否已有 accepted `ak.mls.genesis`”为输入：已激活时 gate MUST 生效。未激活的 Realm，join 本身不产生 Realm MLS group secret。
- 该前置门是客户端编排义务，不替代服务端的 floor ratchet 与 PCR 校验；它针对的是"加密材料先于恢复路径产生"的时间窗，而非加密本身是否启用。

## 8. Recovery Policy

Recovery policy 是 PCR control state。Genesis policy 只能由 founding accepted device 签发；后续 policy 的发布、轮换与撤销只由 current generation accepted device 签发，并必须受 `policy_revision` ratchet、accepted StreamCommit 与 generation fence 约束；v1 不定义以旧 policy 的 `device_quorum` 多签授权 policy 更新的路径。DID Document 中任意 verification method、账号登录或服务端 transport identity都不能单独授权 policy 更新。

### 8.1 Policy 生命周期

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
- **rotate**：用于更换 `methods[]` 中的 key、成员设备或恢复授权方；出现的成员自动进入上述完整 policy 投影。轮换期内的 in-flight recovery session（参见 `crypto-media/device-lifecycle.md` §14）MUST 使用其 `issued_at` 时点的 policy；服务端 MUST 拒绝跨 policy 版本拼接材料。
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
首发必须在批准有效期内，Station 在接纳事务中按 issuer 与 approval_id 单次消费并保留私有证据。失败不消费
批准或推进 PCR。仅签发响应丢失且 Event 尚未发出时，原持有者可用同一 grant 与新 DPoP 为同一签名目标重取新批准，重新核验新鲜度及全部期限。已提交结果不明只按原批准及原 Event 恢复。更换批准不得产生第二次接纳。

发布（publish / rotate）时接收方 MUST 拒绝自身不可执行的 policy，而不是接受后在真正恢复时才暴露：`device_quorum.min_device_count` 大于去重后的有效成员数、`recovery_unlock` entry 的有效期或 `backup_hpke` ref 自相矛盾、`trusted_recovery_service` entry 的 `authorization_verification_method` 的 controller 投影不等于同 entry 的 `service_id`，都 MUST reject，且这一类**发布期**拒绝 MUST 使用 `failed_precondition`——它判定的是这份 policy 自身不可执行，不是某次恢复证明与 policy 不匹配，MUST NOT 复用下文的 `recovery_policy_mismatch`。**恢复执行期**的四类失败必须稳定可分且只使用 [`error-code-registry.json`](../../artifacts/registry/error-code-registry.json) 已登记的 code：不支持用 `recovery_proof_kind_unimplemented`（501），policy 不允许该 kind 用 `recovery_proof_kind_not_allowed`（409），授权条件未满足（冷却未到、门限不足、逐字匹配失败、设备未授权）用 `recovery_policy_mismatch` / `recovery_policy_device_unauthorized`（409），签名不验证用 `signature_invalid`（401），失效或撤销用 `recovery_policy_revoked`（409）与 `auth_expired`（401）。已签的约束 MUST NOT 被静默忽略：无法执行时 fail closed，不得把多因素授权降级成单因素。部署能力仍复用既有 ServiceDescribe 能力声明与协商，MUST NOT 另建第二套恢复策略来源或方法支持矩阵。

恢复权限只授权受限 reanchor/unlock，MUST NOT 自动授予历史内容解密、active backup 删除或任意内容发布；高风险删除仍执行 §7.8.1 的独立 intent 与权限条件，历史内容解密仍以 MLS 与 backup envelope 自身的授权与密钥要求为准。恢复通过不等于备份或历史消息已恢复。

任何允许的恢复方式（did_root / recovery_unlock / device_quorum / trusted_recovery_service）的 create request、session state 与 proof transcript MUST 绑定 exact closed `account_id: AccountId {principal_id, station_id}`，以及 `(policy_id, policy_revision, recovery_session_id)`；create wire 不接受旧顶层 `principal_id`。接收方 MUST 要求 `account_id.station_id` 等于自身 authenticated service DID，并以完整 pair 选择唯一 lifetime PCR lineage，unknown/wrong-service/mismatch fail closed。不绑定的 proof MUST `recovery_evidence_unbound`。Device recovery 场景还 MUST 使用 `crypto-media/device-lifecycle.md` §14 定义的 canonical transcript，其字段集同时绑定 create `request_id`、认证该 create 的 `recovery_session` SessionGrantRef、该grant 的 `cnf.jkt`、`requesting_device_id`、`requesting_device_public_key_did`、`trust_domain`、`identity_model="pcr_policy"`、`device_generation`、session `challenge`、session `created_at` 与 `expires_at`；`device_generation` 必须等于 PCR current device generation，且不得由 DID `versionId` 推导。RecoverySession get、proof submit、backup unlock与RecoveryTransaction首次create MUST出示同一原issuer grant ref/JKT；transport grant、session state 或 proof transcript 任一 binding 不同都必须 `recovery_evidence_unbound`。`did_root` 仅在冻结 policy 显式启用时成立。

`recovery-session.schema.json#/$defs/publication_authority_context` 的 schema identity 固定
`pcr_policy` authority model，因此该内嵌 context 不携 `identity_model`；session state 与 proof transcript
中进入签名/绑定原像的 `identity_model` 仍保留，consumer 不得用前者的省略删除后者。

### 8.2 恢复授权方与精确授权（normative）

`RecoveryKeyAgreementEntry.not_before` 等于所属已验策略 `issued_at` 且策略已按
`ak.time_tolerance.policy_republication.v1` 原子生效时，按 `ak.time_tolerance.recovery_key.v1` 与策略同时启用。
排期密钥必须到达自身起点，过期和撤销立即生效。

产品自行完成人脸、身份证明、人工审核、企业审批、通知等待等身份核验；这些流程、材料与证据 MUST NOT 进入协议，接收方也 MUST NOT 接收或校验它们。协议只回答三件事：账号是否**事先**授权了这位恢复授权方，该授权方是否为**本次**账号控制权变更签发了有效且精确绑定的授权，以及这次执行**现在**是否仍被允许。

**事先授权**：恢复授权方只能由账号自己经既有合法授权路径写入 accepted recovery policy 的 `methods[kind=trusted_recovery_service].services[]`。产品、部署管理员或 Station MUST NOT 因完成了身份审核而对任意账号取得恢复权；不在该账号 accepted policy 中逐字登记的签发方一律 fail closed。产品内的登录找回与整个账号控制权恢复是两件事，产品授权界面 MUST 明确区分；多个产品共享同一账号时，MUST NOT 默认每个产品都持有整账号恢复权。

**精确授权**：授权 MUST 由 `services[]` 中某一条 entry 的 `authorization_verification_method` 签名，且该 entry 的 `service_id` 与 `audience` MUST 与提交值逐字相等。授权进入签名的 transcript MUST 同时绑定完整 `account_id: AccountId {principal_id, station_id}`、目标新控制密钥（`requesting_device_id` 与冻结的 `requesting_device_public_key_did`）、具体动作（`ak.device.reanchor`）、接收方（`trust_domain` 与 `account_id.station_id`）、本次会话与 challenge（`recovery_session_id`、`policy_id`、`policy_revision`、`challenge`、`session_grant_ref`、`session_grant_cnf_jkt`）以及明确有效期（`created_at` / `expires_at`）。字段集与字节序按 §8.1 与 [`../crypto-media/device-lifecycle.md` §14](../crypto-media/device-lifecycle.md) 的 canonical transcript。任一绑定不同都 MUST `recovery_evidence_unbound`；该授权 MUST NOT 被挪用到另一账号、另一目标密钥、另一动作、另一部署或另一会话。

**请求方设备绑定**：`recovery_session_id` MUST 来自接收方为本次会话签发的 challenge，MUST NOT 接受调用方自造的 session id。

- `device_quorum`：每个签名设备 MUST 是该 accepted basis 上未撤销的 accepted device，并按不同设备去重后满足 `min_device_count`。 四种因子通过时原子保存并返回同一 proof_summary，后续状态和 RecoveryReceipt 原样复用其 kind 与 proof_digest。方法、人数与资格只从已验证原证明及策略计算。摘要不能替代原签或完整请求重放比较。
- `recovery_unlock` / `trusted_recovery_service` / `did_root`：请求方设备 MAY 是尚未授权的新设备。接收方 MUST 验证 `recovery_session_id`、当前 `policy_id` / `policy_revision`、identity model 与 model generation、请求方设备 key 的 proof-of-possession、session challenge、`requesting_device_id` 与冻结的 `requesting_device_public_key_did` 全部一致，MUST NOT 要求该新设备预先存在于 control stream。
- 没有 accepted device 时，恢复完成出口 MUST 按 [`../crypto-media/device-lifecycle.md` §14](../crypto-media/device-lifecycle.md) 提交由同一 replacement device identity key 签署两条 Event 的原子 unit；不得追加 DID-root Event 签名条件。

**执行仍被允许**：签名验证通过不足以放行。接收方 MUST 在同一共享耐久事务边界内按 §8.1 重查 bound policy 是否自然到期、后续任一 accepted 版本是否显式撤销、本次所用 key 是否 `revoked_at`，并原子消费该授权以防重放。冻结 session MUST NOT 绕过自然到期与显式撤销；撤销后重新启用 policy MUST NOT 复活旧 session；已完成动作的精确只读回执不构成重新授权。

## 9. 泄露响应

当怀疑密钥泄露时，客户端 SHOULD：

1. 立即发布 device revocation 或 key rotation。
2. 停止接受已撤销设备/session 的新写入。
3. 对 E2EE Realm 触发 MLS Remove / Update。
4. 标记泄露窗口内的高风险 Operation。
5. 提醒用户检查未知设备、session 和 agent grant。

单代 identity root 瞬态泄露但 recovery secret 安全时，必须用已预承诺下一 root 推进 DID，并处理可能的同高度 sibling；不得把 pre-rotation 宣称为无 witness 的唯一性保证。
recovery secret 疑似泄露时 MUST 按 §3.3 分流：有独立权威才允许两-entry handoff；没有独立权威则原 DID 不可逆 compromised，必须重铸并重新建立外部信任。

### 9.1 备份子系统泄露的组合恢复流程（normative）

设备/身份泄露的步骤(上)与备份子系统的轮换/删除/PCS 之前是分散定义的。当怀疑**备份接收密钥（recovery key / `mls_group_secrets_backup_key`）或某个 backup envelope 的解锁材料泄露**时，实现 MUST 把以下三件事作为**一个组合流程**执行，而不是各自孤立：

1. **轮换 backup series**：按 §7.6 为受影响 `backup_kind` 开启**新 `series_id`**（不是在旧 series 上追加），用轮换后的接收密钥重新加密当前需要保留的内容并上传新 series。新设备发现 canonical series 的方式见下方“active series 指针”。
2. **推进受影响 MLS 群组 epoch（PCS）**：轮换备份密钥本身**不**提供 post-compromise security——它只更换“备份包装”。要使后续消息密钥与被泄状态解耦，MUST 对受影响 Realm 触发 MLS Remove / Update 推进 epoch（与 §9 step 3 同一动作），并按 `crypto-media/encryption-and-audit.md` 绑定 governance checkpoint。
3. **删除旧 series**：在新 series 确认可恢复**之后**，按 `crypto-media/device-lifecycle.md` §12.2 retention 流程删除旧 `series` 的服务端密文。删除 MUST 在确认新备份可用之后进行，且 MUST 整组迁移而非删除链中间节点。若触发源是设备revoke，`secret_storage`必须由同一`SecurityRotationTransaction`预留并由同一 SecurityRotation durable worker 内部擦除旧 series，记录逐 series durable progress；只有complete typed confirmation的canonical digest可推进事务。

**不可挽回边界（MUST 在 UI 明示）**：上述流程只缩小**后续**暴露面；攻击者在泄露窗口内**已经下载**的旧密文用旧密钥永远可解，轮换/删除无法撤销。

**Active series 指针**：当一个 `(actor_id, backup_kind)` 存在多个 `series_id`（轮换后新旧并存的过渡期）时，恢复方 MUST 通过 §7.6 的 signed active-series record 确定当前 canonical series。`source_commit_ref` 是 envelope / record 的 control-stream 锚，不是 series 选择器；服务端返回顺序、最大 `series_sequence`、最新 `created_at` 或单个 envelope 的 `source_commit_ref` 都不能单独决定 active series。旧 series 仅在 retention 删除前用于读取既有内容，MUST NOT 作为 primary recovery source。

## 10. 实现要求

实现 MUST：

- 使用系统安全存储保存私钥
- 对可导出密钥做用户确认
- 对恢复操作做高风险 UI，且 §7.7 的 UI 字段展示要求 MUST 被遵守
- 对设备列表显示最近活动和授权来源
- 对吊销操作做不可抵赖记录
- 在发布 entry 0 前执行 custody-confirmation gate，并在 PCR bootstrap 后按 §5.0.4 的范围阻塞 E2EE Realm 创建/加入直至 recovery-material gate 完成

实现 SHOULD：

- 支持硬件安全模块或平台 keystore
- 支持 biometric unlock 但不把 biometric 当作 cryptographic secret
- 支持 passkey / WebAuthn 作为本地解锁与网关认证材料
- 支持企业设备管理和远程吊销

## 11. 一致性要求

Arkret v1 对设备、会话和恢复要求如下：

- Device record JSON Schema 由 `../models/common-fields.md`（`id:device` 类型与 typed-id 规则）与 `../crypto-media/device-lifecycle.md` 共同固定。设备记录 MUST 绑定 principal `did_core_id`、device id、verification method、算法、创建时间、撤销状态和签名链；verification method 的 base `did` 必须经 adapter 投影回该 `did_core_id`。
- `ak.device.authorize` 与 `ak.device.revoke` MUST 进入 schema registry，并按 event auth 规则验证。`ak.device.revoke` 的控制面位置由其 state-changing Event 信封 `expected_commit_id`（授权基准，签名覆盖）、首次原子持久化的 Ack + `ak.schema.device_revocation_state.v1` pending record，以及覆盖它的 accepted StreamCommit（永久生效切点）表达，payload 不携带 checkpoint / generation 字段；已知 pending 起接收方不得为该设备提供新的 session grant、KeyPackage claim、to-device / Event write 或 可携带 producer signer evidence，只有 exact 已确认 rejected command result 可清该 proposal 的 pending；committed command result 才永久撤销。
- Session grant MUST 绑定 principal `did_core_id`、device id、service `did_core_id` / audience、scope、过期时间、proof 和 revocation reference；服务账户登录不得替代 DID 控制权。
- Backup envelope test vector MUST 覆盖：加密备份、错误 recovery key 拒绝、weak passphrase policy、domain / audience 绑定、服务端不可解密要求、`series_sequence` 严格单调、`supersedes_id` / `supersedes_digest` 链完整、可选 canonical `source_commit_ref{stream_commit_id,device_generation}` 的完整 envelope 正例，以及 `source_ref`、完整 `CommittedEventRef`、字符串 generation、缺成员与用来源锚替代 predecessor chain 的负例、`secret_storage_mixed=true` 在 non-personal_node profile 下被拒绝、MLS private material 作为 plaintext 被拒绝、§7.8 服务端限速与跨 actor 拒绝。
- MLS KeyPackage 上传按 device-lifecycle §9 一次验证批次签署者的原生设备、Agent 或受管授权，逐包独立核完整 ActorId、BasicCredential、LeafNode 实际钥、签名、摘要、能力及有效期。
- Recovery policy grammar 由 `ak.schema.recovery_policy.v1`（`artifacts/schemas/recovery-policy.schema.json`）规范化；publish / rotate 与 `recovery_unlock` key revoke 的 wire 形态由 §8.1 描述。grammar MUST 表达封闭的 `methods`（`did_root`、`recovery_unlock`、`device_quorum`、`trusted_recovery_service` 四项）、每个 `recovery_unlock` key 的 `not_before` / `expires_at` / `revoked_at`、顶层 `cooldown_ms` 与恢复 receipt。v1 不存在 threshold、share holder、`n` 镜像或 signed approval requirement，grammar MUST NOT 恢复它们。恢复只改变控制链，不自动授予内容读取、历史内容解密或业务 capability。
- Recovery policy publication 的 `ak.vector.identity.recovery_policy_publication.v1` MUST 由至少两个独立 runner 覆盖 canonical `EventAdmissionSubmission`、PCR allowlist/reducer/StreamCommit admission、threshold recovery signing/HPKE key 闭包、issuer projection、跨字段不一致、未 StreamCommit retry 与特殊写路径绕过拒绝。
- Recovery receipt 由 `ak.schema.recovery_receipt.v1`（`artifacts/schemas/recovery-receipt.schema.json`）规范化；签名输入固定为 `UTF8("ak.identity.recovery_receipt.signature.v1\n") || RFC8785_JCS(receipt 的全部实际存在顶层成员，排除 signature_proof)`，不携字段名清单。`crypto-media/device-lifecycle.md` §14单次create接受的receipt MUST 通过该 schema 校验，并绑定 `recovery_session_id` / `policy_id` / `policy_revision` / `new_device_id` / `identity_model` / `previous_device_generation` / `new_device_generation` / authorization path refs / `proof_summary` / `unlocked_backups` / `welcome_count` / `outcome`。
- Backup series MUST 满足 §7.6：客户端检查自己 Station 列表结果的 exact AccountId、PCR 与当前 active pointer，按 immutable envelope 的 `supersedes_id` 链选择对应尾部并解密；不得以下载或重放 PCR/control stream 历史作为普通备份读取的前置条件。本次自签提交及原 bound accepted outcome 可按
  [server-trusted-results §2.1](../sync/server-trusted-results.md#21-普通客户端消费既有治理结果normative) 构造 exact target，
  独立历史验签公钥按该文 §5.6 的原 self-admission/fullAccount/immutable fact 规则取得；不得因此开放 PCR 历史、
  推进 scan floor/head 或以 current key 补历史授权。Agent PCR genesis 的 controller Human 自签同样要求原
  accepted provision、完整 controllerAccount 与原 delegation 同事务冻结，缺事实必须失败关闭。


PCR 治理事实的非投票消费按 [authority_commit-profiles §9](../sync/authority-commit-log.md)：
key authorization/lifecycle/generation 的确认性可由合法 PCR 治理结果证明证明，不重放整条 PCR 控制流。
本章原始 genesis/controller delegation、实际 producer 历史公钥与签名、method-native 身份根、独立 Account gate
和 Agent authority attestation 仍各自验证；目标 Realm governance Station 或普通 Station service key 不因此取得 PCR producer Event 签名资格。
稳定材料耐久共享，只验证新增事实；已知撤销立即失效相应当前资格，历史签名事实不由 current resolver 重建。

## Foreign business signer metadata boundary (Normative)

Foreign Human Device 合法 Full 普通业务验签仅可取得 server-trusted-results 的最小account_device_historical_signer_fact（key、原授权四坐标/revision/PCRgeneration/源时点）；此窄metadata例外不许可下载/重放PCR/controlstream、PCR Event/Commit正文、predecessors、完整授权链、恢复材料或其它device目录，也不得成为普通backup读取前置。现exact current holder NativeAudit职责/访问门保持独立；目录/current-query不得携forward event_authorization，普通客户端只消费own-Station合法结果并独立真Ed验签，不持Service/PCRnative verifier或新browserkey。

Bot 和受管网关的业务历史验签使用 realm_device 最小事实；Ghost 代发按原签 Event 核对完整 Ghost 与实际网关的代表关系；不披露 realm_control 原件或位置，获准私有审计例外见 [Realm Bot／Ghost](../extensions/realm-actors.md)。

## 12. 强制完整PCR内容恢复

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
