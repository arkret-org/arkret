---
title: Key Management
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

Agent 运行端密钥生命周期与会话控制见 [`agent-key-lifecycle.md`](./agent-key-lifecycle.md)；端到端加密密钥备份与服务端加固见 [`key-backup.md`](./key-backup.md)；恢复策略、泄露响应与强制完整 PCR 内容恢复见 [`recovery-policy.md`](./recovery-policy.md)。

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
- root 还可签合规 DID log controller proof，或在 accepted PCR recovery policy 显式启用 `did_root` factor 时签该 factor 的 recovery-session transcript。后者只满足 policy 条件，不成为 Event signer；恢复 unit 的两条 Event 均由 session 冻结的 replacement device identity key 签署（[`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery)）；
- 每个后继 root 公钥 MUST 不同于全部已激活 root；一代 root 被后继 entry 取代后即 spent，MUST NOT 再出现在任何后继 `updateKeys` 或 `nextKeyHashes` 中。

### 3.2 Principal High-Privilege Signing

Arkret v1 不定义独立的账户级设备签名层级。高权限 PCR Event 由当前 generation 的 accepted device 签署；全设备丢失时只允许 [`device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 的 replacement-device-signed recovery unit 特例。recovery policy 的 quorum/signer 验证 session factor，不能代签该 unit。identity root 仅承担 §3.1 的封闭用途。任何实现都不得从 DID Document 的普通 verification method 推导设备授权。

v1 的密钥类型与 proof kind 是闭集。需要当前设备持有证明的普通操作使用明确的 current-device 分支；需要恢复权威的操作使用 `did_root`、`recovery_unlock`、`device_quorum` 或 `trusted_recovery_service` 中实际被 recovery policy 接受的分支。实现不得以未登记名称扩展该闭集，也不得让一把日常 device key 因名称含混而取得恢复或高风险销毁权限。

### 3.3 Recovery Secret 与域分隔子键

recovery secret 是派生源，不是可跨用途复用的一把 recovery private key。Arkret v1 的派生合同隔离代际 DID update root、稳定 recovery-session proof key 与稳定 backup HPKE key。客户端 MAY 在首次配置时由同一 secret 派生这些角色，但 accepted PCR recovery policy MAY 独立登记由另一 secret 派生的 recovery-session proof key；后者不得被要求等于或控制注册 DID 的 root。客户端恢复 UI MAY 把 secret 呈现为 24 词 BIP-39 助记词，但 MUST NOT 上传助记词、BIP-39 seed、PRK 或任何派生 private key；本地 MAY 仅保留不可逆指纹用于输入校验。恢复 policy key 不授予 DID update authority；备份解锁仍须满足该备份自身的 key binding。

24 词助记词与“至少 32-byte 均匀随机 secret”是两条互斥的**本地输入表示路径**，不是两种 wire recovery key。若产品把 raw secret 显示为 Crockford/Base32 等可抄录文本，其 codec MUST 无损往返全部 secret bits，KDF 输入 MUST 是解码后的原始 bytes，MUST NOT 是编码文本的 UTF-8 bytes。`ak.schema.key_backup.v1` 的 `recipient_kind="passphrase_kdf"` 所用产品自选 backup passphrase 是另一类本地凭证；实现 MUST NOT 把它命名或解释为本节 identity recovery secret，也 MUST NOT 将其送入本节 identity recovery KDF。标准内容恢复凭证与 backup-HPKE 关系仍以 [`key-backup.md` §1.5.2](./key-backup.md#152-recovery_public_key) 为准。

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


Agent key 的授权、runtime session 控制、直签接纳与 Agent PCR genesis 构造顺序由 [`agent-key-lifecycle.md`](./agent-key-lifecycle.md) 定义。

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

跨账号 `ak.self.keys.read.lookup.v1` 的 device row **不承载** `principal_genesis_receipt` 或任何 PCR chain/StreamCommit；其设备投影由自己的 Station 按 [`device-key-directory.md` §1.2/§1.3](../crypto-media/device-key-directory.md#12-设备验签公钥目录normative) 验证 origin Station signed `endpoint_liveness_attestation` 后，以 closed `device_projection` 投影交付；attestation 与其 proof 只存在于 Station↔Station 的 peer row，不进入客户端 row。跨账号查询由自己的 Station 以该合同验证当前 device/generation/key，客户端消费 exact account/selector 绑定的结果，不取得或重放对方 PCR；这与内部设备投影的 [`device-lifecycle.md` §5.5](../crypto-media/device-lifecycle.md#55-device-trust-projectionnormative) PCR authority 要求是不同角色，不能互相替代或扩大披露。

public projection 本身仍 MUST 可验证：它由 Station 的 `projection_attestation` 覆盖，用于确认 `(principal_id, station_id)` 的 current `did` 与 method history 位置。首次接触（Contact request、invite、member add）只需要该 public projection 与可验证 service route，MUST NOT 以取得对方 PCR genesis、StreamCommit 或 history 为前置条件。

Organization principal 的 control stream 遵守同一 PCR 规则，但它没有共享 human password account。组织 PCR 的 genesis / recovery / delegated write MUST 由组织 DID inception/controller proof、满足组织 governance threshold 的 proof、或组织 DID Document / governance profile 明确委派的 Account Authority / `ArkretGovernanceService` 授权。委派路径的 purpose MUST 覆盖对应动作（例如 `principal_control_realm_bootstrap`、`device_enrollment`、`session_issuer` 或 `ak.realm.organization`），且事件必须保留实际执行主体（`executed_by`、governance decision id 或等价审计 ref）。普通企业 SSO/OIDC/passkey 登录只认证某个管理员 principal；它不能单独创建、登录或控制组织 PCR，除非该 Account Authority 同时出示上述组织侧 delegation / governance proof。

组织首次 PCR 接纳的唯一有限原子单元、原 `approval_signatures[]` 根批准与显式 delegation 分支见 [identity-did.md §8](./identity-did.md#组织-pcr-的标准原子接纳normative)。组织不携 Human founding-device descriptor，不复用 Human registration-anchor unit；本节的组织治理授权不自动签发 Device/session/Consent 许可。

用户管理的 Agent 由已接受的 did:key 出生锚、原主人 PCR 的 provision 与本 Agent PCR genesis 绑定到同一完整 Account 和原账号站。外部消费者以自己已登记的授权来源验证这三项衔接，不以公开 DID service entry 代替。发行方按 [`agent-key-lifecycle.md` §1.1](./agent-key-lifecycle.md#11-agent-runtime-授权与-sessionnormative) 消费原账号站的闭合 issuer 投影。

[Contact §2](./contact-and-direct-conversation.md#2-contact-写链回执与-contact-round) 五类历史 carrier 是已登记的 exact-Event source projection 消费：源 Station 在其 command 确认路径完整履行同站完整账号、出生绑定（已接纳 `ak.agent.provision` 与同站 Agent PCR genesis）、当前控制状态、对应运行钥／主人设备密钥、授权与私有 scope 校验，并只冻结该确切 Event 实际验过的 producer（不得从 `created_at` 推定当时有权）。接收方独立确定合法源 Station，按证明时点验证源 Station 历史签名、原件绑定与各载体一致性，并核对完整同站 Account/Station、Agent `did:key` 出生身份投影（`runtime` 用 `direct` 核方法基址并以源绑定的实际运行公钥验签，禁止用出生钥替代运行钥；`controller-device` 用 `delegated` 以 `delegated_actor_did` 核 Agent 身份、`executed_by` 核同站完整主人账号并以源绑定的主人设备密钥验签）：控制关系由受信源站对该原 Event 的签名确认担保，不要求公开 Agent DID 历史，也不读取私有 PCR 或私有 `requested_scope`。该接收方不执行新的 Agent 控制命令；不得把此窄投影复用于 generic Control admission、其它 Event、runtime session、DID 更新或治理 Station handoff。其它 Agent signer-evidence 与 scope disclosure 消费继续按原适用操作验证。


该边界的 conformance vector 为 `ak.vector.agent.pcr_separation.v1`。

Agent PCR genesis MUST 使用 `purpose="agent_control"`，MUST NOT 携带 human-only `founding_device_descriptor`（`genesis_salt` 与其它 Realm 一样必填），并遵守共享 PCR profile 与 `history_access=since_join`；Agent PCR 不启用 MLS；`created_by` 绑定完整 Agent account ActorId，`governance_station_id` 绑定 generation-0 治理 Station。Controller 受托创建或写入自有 Agent PCR 时，Event `actor_id` 是控制事实所属 Agent 的完整 account ActorId（含 `principal_id` 与 `station_id`），`executed_by` 是 controller 的完整 account ActorId；按 [`agent-key-lifecycle.md` §1](./agent-key-lifecycle.md#1-agent-key) 的双阶段规则，创世 `ak.realm.create(purpose="agent_control")` 的 `authorization_ref` MUST 固定为 `"ak.authority.owned_agent_birth_anchor.v1"` 并反查 controller PCR 内已接纳的 `ak.agent.provision`，后继受托控制与状态事件（`ak.agent.key.authorize/revoke`、`ak.agent.pause/resume/deactivate`、`ak.actor_profile.create/update`）的 `authorization_ref` MUST 固定为该已接纳创世 `pcr_genesis_event.event_id`（与组织 PCR `purpose="principal_control"` 的组织 DID/治理委托分支严格区分，禁止混用 DID delegation URL）；proof verification method 必须属于 controller，不得由服务端伪造 Agent 签名。Agent actor 使用 `service` variant、`executed_by` 或配对 `authorization_ref` 缺失，或缺少 exact Station binding 时，receiver MUST fail closed；对 agent-control genesis 与 `ak.agent.pause/resume/deactivate`，该 executor pair 的存在由 event-kind admission 规则（`event-kind-registry.json` 的 admission_variants 及其 Event Envelope schema 锁）强制，不依赖通用 envelope 的可选 `executed_by`。Agent 与 controller 的 principal 分量只从 `actor_id` / `executed_by` 取得，payload 不再携 `agent_id` / `controller_principal_id` 镜像。同一 `principal_id` 在不同 `station_id` 下是不同 Account ActorId，MUST 派生不同 lifecycle current state subject，禁止退化为裸 DidCoreId 或 `composite(DidCoreId)`。Agent profile、`ak.agent.key.authorize/revoke`与 `ak.agent.pause/resume/deactivate` 写入 Agent PCR。Controller-owned `ak.agent.provision` 保持在 controller PCR，并原子投影 Agent provisioning、accountability、selector 与 `principal_control_realm_id` claim 事实；后续独立变更仍可使用通用 accountability/selector Event。该 provision MUST 先于 Agent PCR genesis 成型并在另一次提交中被接受，genesis 的准入由 [`agent-key-lifecycle.md` §1.3](./agent-key-lifecycle.md#13-agent-pcr-genesis-的构造顺序normative) 的反查绑定，二者 MUST 由同一 Station 承载。Realm-specific capability grant 仍写入所治理 action 所属 Realm。运行端 Claim 属于首次准入材料。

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

Human PCR 注册创世只接受完整的 `pcr_genesis_unit.events`，依次为 `ak.realm.create`、`ak.device.authorize`、`ak.policy.set`。三个槽位均使用同一完整 Human 账号 Actor，省略 `executed_by` 与 `authorization_ref`。按[账号生命周期 §2.1.2、§2.1.2a](./account-lifecycle.md)固定同一创作时点并依下列顺序构造、复验。

1. 先固定第二槽 payload 与第三槽初版恢复策略。第二槽的第 1 代 `account_generation_certificate.initial_recovery_policy` 须由有效根控制钥签认，完整投影必须与第三槽一致（§5.0.4）。以 SHA-256 对第二槽完整 `events[1].payload` 的 RFC 8785 JCS 字节求 `founding_authorize_payload_digest`。
2. 仅 Human `principal_control` 注册分支可在 `events[0].payload.object.founding_device_descriptor` 放置 `FoundingDeviceDescriptor`。它只含 `descriptor_version`、`device_id`、`device_public_key_did`、`device_key_algorithm`、`device_key_purpose`、`hpke_key`、`hpke_key_algorithm`、`algorithms` 与上述摘要。组织委托、Agent PCR 和业务 Realm 禁带。该描述符、首槽 payload 及第二槽锚点证书持钥证明原像均不得引入 `pcr_realm_id`、任一槽的 `event_id` 或 `envelope_digest`。
3. 首槽以 `scope_ref={"kind":"realm_genesis"}` 和含描述符、`initial_resolution` 的 payload 生成 `realm_create_payload_digest` 及内容绑定的 `events[0].event_id`，由所钉 WebVH 条目的活跃根更新钥签署，`producer_proof.verification_method` 为该钥的 `did:key:<multikey>#<multikey>`。仅由 `retype(events[0].event_id, "realm")` 得出 `pcr_realm_id`。
4. 第二、三槽均用 `scope_ref={"kind":"realm","realm_id":pcr_realm_id}`。除该作用域外，禁止以 `semantic_refs` 或其它信封字段回指前槽 Event、Commit 或前驱摘要。两槽 `producer_proof.verification_method` 及第三槽 `payload.value.signature_proof.verification_method` 均为已验 `initial_resolution.did` 加 `#` 和完整 `device_id`。适配器必须将裸 DID 投影为该 `principal_id`，仅用本单元候选映射解析描述符及第二槽 payload 一致的设备公钥，验证两份 Event 原签和初版策略签名。禁止拼接 `did_core_id`、改用 `did:key` 或根钥代签。三槽全部校验通过前不得读取或修改持久设备目录。
5. 最后在单元外以所钉 WebVH 条目 `parameters.updateKeys[0]` 对 `identity_creation_control_proof` 或 `account_registration_control_proof` 签名。各分支按闭合 Schema 覆盖除 `signature` 外的全部字段，包括派生的 `pcr_realm_id`、`realm_create_payload_digest`、`founding_authorize_payload_digest`、`initial_session_request_digest` 与有序三项 `genesis_unit_kinds`。已发布 DID 分支另含 `request_canonical_digest`。不得另增后继 Event ID 或信封摘要字段。

H 在同一 `(principal_id, station_id)` 唯一创世事务内原子持久化全部三条 CommittedEvent、同流按数组顺序签发的三笔 StreamCommit（位置 0、1、2）、`initial_resolution`、首设备 `device_authorization`、`current_device_generation=1`、生效的 `policy_revision=1` 恢复策略投影与创世回执。任一槽失败整组零写入。三笔全部落盘且 Account Authority 逐笔验签确认 `pcr_accepted` 前，禁止对外暴露 PCR、设备、策略、绑定回执或签发 Standard SessionGrant。仅完整单元及其私有创世档案和签名 Commit 闭包可重放，不得拆作独立共享历史事件。§5.0.3 既有 PCR 的两笔恢复单元独立执行。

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
2. 同一 replacement device identity key 自签 `ak.device.authorize`，`authorization_binding_kind="pcr_recovery"`。在完整有序恢复单元内，该条候选设备外层 `producer_proof`（锚定于已验证 session 冻结的候选公钥 `requesting_device_public_key_did`）即证明候选持钥，禁止顶层 `payload.device_signature`，仍必须验证证书内 `anchor_device_pop_signature`；仍须逐字段验证完整 `account_id`、HPKE 密钥、算法集合、policy/session/generation 与上游 `replacement_authorize_payload_digest` 单向承诺，并保留 create-time PoP、两条 producer proof、完整恢复 `R` 与独立根控制证明。它不携带任何指向 re-anchor 的信封字段：绑定是 re-anchor payload 中 `replacement_authorize_payload_digest` 对本条 authorize payload 的单向承诺，次序由 unit 的 wire 顺序与同一事务内 position 连续的两笔 StreamCommit 落定。

这两个预授权槽位的签名方在该 unit 被接纳前没有 accepted device projection，因此不适用 [`device-key-directory.md` §1.2.2](../crypto-media/device-key-directory.md#122-真实-account-device-producer-解析normative) 的普通 producer 解析，也不携带任何设备证据；否则实现会要求 replacement device 在被该 unit 授权前已经拥有 accepted device 授权，形成循环。专用 recovery unit verifier 只能使用 session 冻结的 candidate identity key、create-time possession proof、accepted recovery policy/session 与 unit-local overlay 验两条签名，并在完整验证后原子建立新 generation。任一 Event 脱离完整 recovery unit/receipt closure 都不可进入普通 submit、federation、backfill 或 shared read。

`new_device_generation` 是 PCR-local monotonic generation ref，MUST NOT 等于或派生自 DID `versionId`。
generation revision/CAS 在唯一合法 PCR StreamCommit 序列的 unit 执行位置校验，只有完整 unit 的 committed 结果才 fence 全部旧 generation device；pending/rejected 候选不推进或冲突化 generation，resolution current state 不变。RecoveryTransaction create直接接纳唯一完整原签receipt，内联两条replacement-device-signed EventAdmissionSubmission及当前PCR predecessor，不另prepare/plan或terminal外签。当前治理Station在同一原子接纳点按Event顺序签发连续两笔StreamCommit（[security-transactions.md §2](./security-transactions.md)）。两条 Event 共享 session 冻结的
`requesting_device_public_key_did` 与 unit-local candidate overlay；create-time PoP、factor transcript、
设备 method 和原子消费规则全部按 [`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery)，不能以 root Event proof 替代。唯一确认与 rival 无执行效力由 `ak.vector.identity.device_reanchor.v1` 验证。

DID-root recovery 是 accepted policy 可显式启用、可撤销的一种 proof factor。只有 adapter 同时满足
`verifiable_control_history` 与 `pre_rotation_commitment` 时，re-anchor 才可携带
`recovery_authority_kind="did_root"` 与 recovery-session 已冻结的 current-root evidence。未启用、已撤销或
method 不支持时 MUST `unsupported_feature`/`recovery_policy_mismatch`。它不在 RecoveryTransaction 中发布
DID operation，也不推进 resolution；用户另行执行 method successor 时走独立 DID operation 发布流程。

#### 5.0.4 Recovery-material gate（normative）

Human PCR 注册的第三槽必须是创始设备原签的 `ak.policy.set`。以同单元候选设备键校验 Event 和 [`recovery-policy.md` §1.1](./recovery-policy.md#11-policy-生命周期) 策略 P 的签名，核对完整账号、PCR、信任域、policy_id、`policy_revision=1`、`supersedes_id=null`、非空可执行 methods 及接纳时有效期。不携更新证书。按 [`device-key-directory.md` §1.2.0](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative) 从 P 重建完整投影（含 `SHA-256(JCS(P))`），须逐项等于第二槽根签证书的 `initial_recovery_policy`。任一不符整组三槽零写入。注册授权覆盖首版，三笔提交与策略生效同事务完成。re-anchor 沿用其独立恢复授权与策略连续性规则。

**客户端续接边界（normative）**：注册返回有效 Standard grant 且 current-principal 已核对完整 Account、Station、holder/device 与唯一 PCR 后，客户端 MAY 建立该已接纳账号的本地存储上下文。需要缓存 checkpoint 或 recovery evidence 的客户端 MUST 在对应写入前建立该上下文并耐久保存续接 checkpoint；不得要求先完成 recovery 才能建立其自身所需的账号存储。存储上下文存在不构成 recovery ready、普通 E2EE 授权或 setup complete；客户端 MUST 保留未完成备份 和 exact replay 状态，完成后才发布相应产品就绪状态。协议不规定客户端内部类型名或要求新增临时账号／SessionGrant。

首次备份成功以首包和活动指针均落库为准。上传失败仅续传原件，不重复注册。

### 5.1 新设备加入（首台设备已存在）

推荐流程：

1. 新设备本地生成 device key。
2. 新设备经 Bound AccountHandoff 和匹配的 DPoP 调用 `ak.gate.account.device_pairing.command.create.v1`。提交原签 `target_proof`、`candidate_pop` 和可选顶层显示名及元数据。AA 从两份相互核验的证明派生唯一四字段配对公钥与 nonce。批准设备必须从冻结挑战核验公钥和元数据，批准体不回传这些字段。按 [设备生命周期 §2.1](../crypto-media/device-lifecycle.md) 完成批准和 PCR 原件核验，接纳前不签发 SessionGrant 或取回密钥。
3. 已授权设备扫描或打开带外 pairing payload 调用匿名 body-only resolve，或只输入 8 位短码调用认证的 `ak.gate.account.device_pairing.command.claim_code.v1`，两条入口按 [`device-lifecycle.md` §2.1.1](../crypto-media/device-lifecycle.md) 解析到同一份请求与 byte-equivalent 的唯一 `device_pairing_target_proof`，独立重算并验签后显示 requesting-device metadata、完整 pairing code 与所属账号；key fingerprint、`device_id` 与 `gate_audience` 继续参与机器校验但 MAY 收进高级信息。用户必须确认这是自己正在添加的设备；经输入短码进入时，输入动作本身已完成短码比对。新设备在本步骤不得发送任何 to-device 消息；已授权设备的选择由带外交付动作完成，不存在 fresh-device sibling target discovery。
4. push 或 to-device 通知不是本 bootstrap 的一部分，也不得承载 token、pairing code、target proof 或 sibling device 列表。部署若在已认证账号边界内提供额外的脱敏唤醒，只能作为可选 UI 提示，不能替代步骤 3 的带外交付、验签和人工确认，也不能给予新设备任何账号能力。
5. 用户在已授权设备上逐位核对 pairing code 并批准后，该设备先验签 `device_pairing_target_proof`、从中取出 `hpke_key` 与 `algorithms`（MUST NOT 从服务端响应或 UI 输入取），据此对完整 `ak.device.authorize` payload 签署 Event Initial Submission，再调用 `POST /_arkret/gate/account/device-pairings/approve`，仅提交 `pairing_code`、`authorize_event`、`device_pairing_request_id` 与仅短码路径必填的 `claim_request_id`。请求顶层禁止重复公钥、HPKE、签名或 fresh proof，认证按 HTTP 绑定执行。成功仅返回 `device_id` 与 `authorized_event_id`。challenge digest 的重建规则见 [`device-lifecycle.md` §2.1.2](../crypto-media/device-lifecycle.md)，target `device_signature` 的 `accepted_device` possession domain 与签名对象见 [`device-lifecycle.md` §5.2](../crypto-media/device-lifecycle.md) §5.2.2。服务端必须按普通 Event admission 接受该 exact submission，不得自行 mint Event 或直接写 device projection。
6. Events API / identity registry durable 接受并传播 `ak.device.authorize`；gate 返回 `authorized_event_id` 或等价引用。新设备可通过 [`device-lifecycle.md` §2.1.1](../crypto-media/device-lifecycle.md) 的匿名 status、重新签发/升级后的 session grant、或后续 account subscribe/device list baseline 观察结果，但 MUST 以 durable device list 为准；只有观察到该 exact authorize Event 已进入 current durable device list 后，才可开始同步 Event history、Realm membership，发布自己的 KeyPackage 并接收必要的 MLS Welcome；账户级 material 按 [`device-trust-and-recovery.md` §4](../crypto-media/device-trust-and-recovery.md#4-key-backup) 加密备份恢复，不发送 `ak.secret.request`。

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

秘密与记录 ID 独立。issuer MAY 用 `sha256:lowercase_hex(SHA-256(ASCII(session_grant)))` 索引，再核 exact secret；不得凭 ID、公开摘要或合法外形授权。`session_chain_handle` 是独立 refresh-chain 身份，refresh 继承，不能替代某一 grant ref。

唯一 closed metadata 为 `service-operation-dtos.schema.json#/$defs/SessionGrantMetadata`：`id,issuer_id,account_id,audience_id,scopes,not_before,expires_at,session_chain_handle,session_public_key,cnf_jkt,credential_class,holder_binding` required；原 `device_id/device_binding/proof_kind/scope_details` 按分支约束。metadata 由 issuer 从真实来源物化且不得原地改 binding，变更 MUST 创建独立 ID/secret。scopes MUST 在授权求交后按协议 bytewise 排序去重。时间使用 canonical UTC millisecond，optional 缺席省略而非 null。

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

读取或披露账本前须重验当前 holder、DPoP 或对应分支证明、方法、目标 URI、issuer、audience 和请求规范摘要，失败返回 401／403，不披露历史标识与状态。仅同身份同意图且原结果仍有效时逐字节返回原 ID、secret 与 outcome。错误均用闭合 Problem，必含 `type`、`title`、`detail`、`status`、`recovery_class`，可含 `instance`，禁止返回 `session_grant`。以下失败不自动重提、不补发或改写账本。

- 签发、刷新与撤销同身份异意图返回裸 `409 duplicate_conflict`，保留期外无法证明结果则加 `reason_code=session_grant_replay_indeterminate`。撤销的 409 仅此两种。
- 签发与刷新原结果过期返回 `410 duplicate_conflict` 与 `session_grant_replay_expired`，`state=expired`。已撤销或被替代返回 `409 duplicate_conflict` 与 `session_grant_replay_terminal`，`state` 为 `revoked` 或 `superseded`。仅这两种必须同时携带该结果的非秘密 `session_grant_id` 与 `state`，其它冲突禁止这两项。
- 签发与刷新另允许 `409 failed_precondition`，可省略原因或指定 `agent_key_scope_reauthorization_required`、`agent_session_scope_refresh_required`、`agent_requested_scope_commitment_invalid` 之一。以上均为 `fail_terminal_no_retry`。设备围栏使用 `409 endpoint_revoked_or_fenced`、必填 `device_revoked` 或 `device_generation_fenced`，恢复类别为 `reauthenticate_or_recover`。

签发与刷新 MUST 将包含规范顺序 `granted_scope` 的首次响应固定在原 outcome；精确重放只交付已固定的响应，保持原数组和原字节。

Human issue MUST 核完整 AccountHandoff、AcceptedDevicePossessionProof、origin current-device allow 与真实 device_binding；Agent issue MUST 保留 [`agent-key-lifecycle.md` §1](./agent-key-lifecycle.md#1-agent-key) 的原签 key/provision/主人、当前 action/resource、管理与 scope_details 上界，不得因 token 不透明而增加或省略权限。绑定变化总是独立签发，不修改已发 metadata。

恢复完成的专用 issuer 业务身份为 `(issuer_id,operation,完整AccountId,receipt.transaction_id)`，不是 caller 可更换的 request_id。首次成功同时固定 full signed receipt 摘要、请求 bytes、账号合法 reactivation（若需）与 Standard outcome。候选签名无效或资格未验不得占位；临时依赖不可用不形成永久失败。当前恢复 completion 及 response-loss 路径见 [security-transactions §2](./security-transactions.md)。

### 6.3 Lifecycle、refresh、revoke 与 introspection（normative）

#### refresh-digests

**刷新摘要与重试顺序**。两项摘要均输出 `sha256:` 加小写十六进制 SHA-256。输入为域标签的 UTF-8、单一 LF 和下述 RFC 8785 JCS 字节。域不是对象成员。

- Agent 内层 `request_canonical_digest` 使用域 `ak.agent_session_refresh.intent.v1`。闭合 `AgentSessionRefreshIntent` 恰含请求顶层完整 `agent_account_id` 与 `agent_key_authorization_event_id`、证明中的 `audience_id` 与 `verification_method`、注入的 `session_grant_digest`。最后一项对剥离 DPoP 方案与两端 OWS 后的精确 token ASCII 字节取带前缀的 SHA-256 小写十六进制。禁止纳入时间、证明包装、签名、DPoP JWT 或凭据明文。
- 运行钥以 Ed25519 签署 `UTF8("ak.agent_session_refresh_proof.v1\n") || JCS(unsigned_proof)`，无签名对象含 context、上述摘要、受众、issued_at、expires_at 和方法。Human 与 Agent 的账本 `refresh_request_digest` 均用域 `ak.session_grant_refresh.request.v1`，覆盖完整已签 SessionGrantRefreshRequestBody，含内层时间与签名，排除 HTTP 头。槽键为 `(issuer_id, predecessor_grant_id, refresh_request_digest)`。
- 先核单值头和闭合请求、定位前驱（未知返回 404 session_grant_not_found），重验当次 DPoP、完整账号、原授权事件、方法投影、受众、内层摘要与签名。按[运行钥实例门](./agent-key-lifecycle.md)核验当前资格，授权到期须先于重放及前驱到期返回 403 endpoint_revoked_or_fenced 与 agent_key_authorization_expired。受众错配为 400 audience_mismatch，其余证明错配为 401 proof_invalid，均不得查重放结果、消费或撤链。非标准凭据返回裸 409 failed_precondition。
- 命中已提交槽按 §6.2 返回原后继或其终态，首次已验内层证明不再按当前墙钟否决。未命中时前驱已替代则返回 400 grant_already_consumed 并撤销本发行方整条链，已撤销返回 401 unauthenticated，已到期返回裸 401 auth_expired 与 reauthenticate_or_recover，均不签发。仅在 `not_before <= now < expires_at` 且仍 active 时检查首次证明窗口并原子签发。凭据秘密不得进入意图、错误或日志。

durable state 只有 active/revoked/superseded，expired 由 immutable expires_at 派生。refresh MUST 在同一 issuer 事务创建独立 active successor、继承 session_chain_handle、把 predecessor 标为 superseded 并记录 successor ID。Human 和 Agent 刷新在进入证明消费及轮换事务前 MUST 要求 Authorization 和 DPoP 各恰有一个非空字段值。缺失、同值或异值重复、逗号折叠或有歧义的值均按对应字段现有认证错误拒绝，零轮换。部署入口必须保留基数供验证或直接拒绝，禁止选取首末项或从 body 回退。前驱凭据唯一来自 `Authorization: DPoP <session_grant>`，请求体不得携带 `session_grant`，且 canonical intent 不得回注原明文秘密；新 metadata 不能扩出旧 ceiling。Agent 新动作必须 fresh issue。

exact refresh replay 可用 superseded predecessor 的 exact secret 定位原操作，但 MUST 重验原请求/holder/current Account、Device/Agent、DPoP；只返回原 successor，不复活 predecessor。successor 已 expired/terminal 时沿 `session_grant_replay_expired/terminal` 原错误返回，不补发。revoke/logout/当前资格级联只修改同一 issuer ledger。replay保留窗口不得短于对应 proof 的最大 retry window。 刷新还须核验唯一前驱凭据头。前驱已消费的独立错误为 `400 duplicate_conflict` 与 `grant_already_consumed`，不进入 409 联合。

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


## 7. 实现要求

实现 MUST：

- 使用系统安全存储保存私钥
- 对可导出密钥做用户确认
- 对恢复操作做高风险 UI，且 [`key-backup.md` §1.7](./key-backup.md#17-recovery-ui-requirementsnormative) 的 UI 字段展示要求 MUST 被遵守
- 对设备列表显示最近活动和授权来源
- 对吊销操作做不可抵赖记录
- 在发布 entry 0 前执行 custody-confirmation gate，并在 PCR bootstrap 后按 §5.0.4 的范围阻塞 E2EE Realm 创建/加入直至 recovery-material gate 完成

实现 SHOULD：

- 支持硬件安全模块或平台 keystore
- 支持 biometric unlock 但不把 biometric 当作 cryptographic secret
- 支持 passkey / WebAuthn 作为本地解锁与网关认证材料
- 支持企业设备管理和远程吊销

## 8. 一致性要求

Arkret v1 对设备、会话和恢复要求如下：

- Device record JSON Schema 由 `../models/common-fields.md`（`id:device` 类型与 typed-id 规则）与 `../crypto-media/device-lifecycle.md` 共同固定。设备记录 MUST 绑定 principal `did_core_id`、device id、verification method、算法、创建时间、撤销状态和签名链；verification method 的 base `did` 必须经 adapter 投影回该 `did_core_id`。
- `ak.device.authorize` 与 `ak.device.revoke` MUST 进入 schema registry，并按 event auth 规则验证。`ak.device.revoke` 的控制面位置由其 state-changing Event 信封 `expected_commit_id`（授权基准，签名覆盖）、首次原子持久化的 Ack + `ak.schema.device_revocation_state.v1` pending record，以及覆盖它的 accepted StreamCommit（永久生效切点）表达，payload 不携带 checkpoint / generation 字段；已知 pending 起接收方不得为该设备提供新的 session grant、KeyPackage claim、to-device / Event write 或 可携带 producer signer evidence，只有 exact 已确认 rejected command result 可清该 proposal 的 pending；committed command result 才永久撤销。
- Session grant MUST 绑定 principal `did_core_id`、device id、service `did_core_id` / audience、scope、过期时间、proof 和 revocation reference；服务账户登录不得替代 DID 控制权。
- Backup envelope test vector MUST 覆盖：加密备份、错误 recovery key 拒绝、weak passphrase policy、domain / audience 绑定、服务端不可解密要求、`series_sequence` 严格单调、`supersedes_id` / `supersedes_digest` 链完整、可选 canonical `source_commit_ref{stream_commit_id,device_generation}` 的完整 envelope 正例，以及 `source_ref`、完整 `CommittedEventRef`、字符串 generation、缺成员与用来源锚替代 predecessor chain 的负例、`secret_storage_mixed=true` 在 non-personal_node profile 下被拒绝、MLS private material 作为 plaintext 被拒绝、[`key-backup.md` §1.8](./key-backup.md#18-server-side-hardening-for-backup-access) 服务端限速与跨 actor 拒绝。
- MLS KeyPackage 上传按 [`mls-keypackage-claim.md` §1](../crypto-media/mls-keypackage-claim.md#1-mls-keypackage-claim-api) 一次验证批次签署者的原生设备、Agent 或受管授权，逐包独立核完整 ActorId、BasicCredential、LeafNode 实际钥、签名、摘要、能力及有效期。
- Recovery policy grammar 由 `ak.schema.recovery_policy.v1`（`artifacts/schemas/recovery-policy.schema.json`）规范化；publish / rotate 与 `recovery_unlock` key revoke 的 wire 形态由 [`recovery-policy.md` §1.1](./recovery-policy.md#11-policy-生命周期) 描述。grammar MUST 表达封闭的 `methods`（`did_root`、`recovery_unlock`、`device_quorum`、`trusted_recovery_service` 四项）、每个 `recovery_unlock` key 的 `not_before` / `expires_at` / `revoked_at`、顶层 `cooldown_ms` 与恢复 receipt。v1 不存在 threshold、share holder、`n` 镜像或 signed approval requirement，grammar MUST NOT 恢复它们。恢复只改变控制链，不自动授予内容读取、历史内容解密或业务 capability。
- Recovery policy publication 的 `ak.vector.identity.recovery_policy_publication.v1` MUST 由至少两个独立 runner 覆盖 canonical `EventAdmissionSubmission`、PCR allowlist/reducer/StreamCommit admission、threshold recovery signing/HPKE key 闭包、issuer projection、跨字段不一致、未 StreamCommit retry 与特殊写路径绕过拒绝。
- Recovery receipt 由 `ak.schema.recovery_receipt.v1`（`artifacts/schemas/recovery-receipt.schema.json`）规范化；签名输入固定为 `UTF8("ak.identity.recovery_receipt.signature.v1\n") || RFC8785_JCS(receipt 的全部实际存在顶层成员，排除 signature_proof)`，不携字段名清单。[`../crypto-media/device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery) 单次create接受的receipt MUST 通过该 schema 校验，并绑定 `recovery_session_id` / `policy_id` / `policy_revision` / `new_device_id` / `identity_model` / `previous_device_generation` / `new_device_generation` / authorization path refs / `proof_summary` / `unlocked_backups` / `welcome_count` / `outcome`。
- Backup series MUST 满足 [`key-backup.md` §1.6](./key-backup.md#16-backup-series--freshness)：客户端检查自己 Station 列表结果的 exact AccountId、PCR 与当前 active pointer，按 immutable envelope 的 `supersedes_id` 链选择对应尾部并解密；不得以下载或重放 PCR/control stream 历史作为普通备份读取的前置条件。本次自签提交及原 bound accepted outcome 可按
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
