---
title: Encrypted Key Backup & Hardening
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 密钥备份

本章仅适用于 Account 与 PCR。受管 Bot、网关与轻量 Ghost 无独立备份入口。

### 1.1 备份内容

`backup_kind=secret_storage` 承载账户秘密及独立的 Agent 代存合同。Human Account Device 的单根寄存按 content-history §3 派生为 `content_epoch_root_deposit`；禁止原始MLS group state、epoch/exporter secret、sender counter、pending Welcome及leaf signer。专用应用根不是底层exporter_secret，必须遵守content-history.md的scope／policy／耐久边界。

MLS authoring state只能由已验证本地状态、新Add／Welcome或content-history.md的恢复专用External Commit建立。备份restore不得授membership／活跃signer；允许将获权专用内容根／DEK送入历史读取lane。

### 1.2 Backup Envelope

`ak.schema.key_backup.v1` 是 encrypted, signed, append-only series envelope。Human上传必须用当前accepted device key签署完整metadata与ciphertext digest，并携device_authorize_event_id；Agent runtime 仅按 content-history §3.3 给主人寄存个人 Sidecar 的单个聊天根或单段捕获密钥，不能伪造Device。Account Device 的 `source_commit_ref` 整体可选；出现时 MUST 同时携带 `stream_commit_id` 与 `device_generation`，MUST NOT 携带其它成员。`device_generation` 是最小值为 1 的 PCR-local monotonic integer，绝不是 DID `versionId` 或其字符串编码。两个成员 MUST 指向创建时可验证的 PCR checkpoint：`stream_commit_id` MUST 解析为该 PCR control stream 上一条 accepted StreamCommit，`device_generation` MUST 等于该 checkpoint 处 accepted 的 `current_device_generation`。首次 PUT 接纳 MUST 从该 Account 的 accepted authorization 解析实际签名 key，拒绝当前 revoked/fenced device、错误 authorize ref、stale checkpoint、破损 supersedes chain 或 digest mismatch。历史 envelope 的原签名与当前读取资格分别按 §1.4.1 与 §1.6／§1.8 核验；[content-history §8.1](../crypto-media/content-history.md#81-原创建资格与当前领取资格分离) 的窄历史根领取例外保持。

Account Device envelope genesis／successor 的公开来源锚类型 MUST 等价于 `KeyBackupSourceCommitRef{stream_commit_id: StreamCommitId, device_generation: u64}`；builder 只接受该 typed value 或整体缺省，不得接受 `source_ref`、内嵌／完整 `CommittedEventRef`、字符串 generation、Seal、frontier digest 或调用方自定义对象。字段出现时 MUST 在签名之前以 `source_commit_ref` 原名进入 envelope，随后由 `UTF8("ak.key_backup_signature.v1") || 0x0A || RFC8785_JCS(envelope 删除 signature_proof.signature)` 认证；验签后改名、兼容别名或双读均被禁止。successor 仍 MUST 独立从直接 predecessor 生成并校验 `series_sequence + supersedes_id + supersedes_digest`；来源锚不能替代、推导或合并这组 predecessor/CAS 字段。

Account 设备签署且含 content_epoch_root 的 KeyBackup 只允许一个根、当前 recovery_policy_ref 与 recovery_public_key，派生 backup_kind 为 content_epoch_root_deposit。其余合同派生为 secret_storage。寄存包在共用 HPKE 转录与分页坐标中以 backup_id 的同 UUID 重标为 series_id，series_sequence 恒为 0，禁止 supersedes_id、supersedes_digest 与 active_series，绝不执行链前驱读写。每个包独立，不可续写。启用 recovery_unlock 的有效策略须始终至少有一把有效收件人钥。同一 Account 策略历史中的 key_agreement_ref 永远不得重绑不同公钥。允许对当前策略内未撤销、尚未生效的排期 backup_hpke 提前 PUT 重封包，提前寄存不授予提前领取权。按 content-history §3、§8 对全部当前有效收件人分别核验。子域固定为 `key_backup`。外层不得传 `backup_kind`、`domain_separation` 或 `ciphertext_digest`。明文包、AAD、HPKE info 和独立选择器所需的类型值均取派生的 backup_kind。`hkdf_info` 固定为 `arkret-key-backup/secret_storage/key_backup/v1`。独立元数据、挑战与回执所需的 `ciphertext_digest` 由接收方对严格解码的 `ciphertext`（含认证标签）做 SHA-256，编码为 `sha256:` 加小写十六进制。解锁时必须重算比对。AEAD/HPKE AAD 按以下步骤构造。

`PUT /_arkret/self/keys/backups/{backup_id}` 使用 `key-backup.schema.json#/$defs/upload`。请求体严禁携带 `backup_id`，即使相等也拒绝。先验证受保护路径、原始请求体和会话绑定，再将唯一规范路径值注入顶层，按完整 KeyBackup 校验并验签。HTTP 摘要和请求幂等绑定使用实际传输体与目标路径，存储、转交和前驱摘要使用还原后的完整签名对象。路径或密文被替换均须验签失败，不得写入或推进序列。

**Sidecar 捕获段。** 沿用现有单层 KeyBackup HPKE 和前驱序列。每包仅一个 `call_capture_segment_key`，`secret_storage_mixed` 不得为 true。外层签名的 `contents[0]` 精确为 `{item_kind,realm_id,call_id,recording_id,capture_kind,start_event_id,call_group_state_ref}`。按原 Start 逐字保留组状态引用，段定位由这些成员完成，不附 secret_key、root_context、root_ref 或 key_ref。密文内 `secret_entries[0]` 在相同索引上仅增加 `sealed_dek_base64url`，取本段录音或转写的 32 字节 DEK 的规范无填充 base64url。该值只存在于 HPKE 保护的明文中，禁止将它复制到公开索引。禁止混装、跨用途重用或包含 MLS 私态。仅用 `recovery_public_key` 和实际选定的 X25519 接收公钥。原签覆盖整个包和接收公钥引用，明密索引必须一一相等。准备、原签公钥冻结、替代、解锁与作用域见[内容历史 §3.3](../crypto-media/content-history.md)。

envelope `contents` 是必填、非空、闭合的明文 item 索引：普通核心条目携带 `item_kind` 与 `secret_key`（其中 `item_kind == "mls_account_secret"` 时 MUST 额外携带 `sha256:` 加 64 位小写 hex `key_ref`，其余 5 种核心条目及 `content_epoch_root` 均禁止携带 `key_ref`）；`content_epoch_root` 必带 `root_context` 与 `root_ref`。严禁在同一个 `KeyBackup`（含 `contents[]` 及明文 `secret_entries[]`）中混装 `content_epoch_root` 与核心条目；核心秘钥信封严禁携带 `expires_at`（即使为 `null` 也拒绝），且单包核心条目数量限制为 `1..=64`（稳态上限 `steady_state_max_core_items=32`），`mls_account_secret` 明文固定为 32 字节（43 字符 base64url），其余 5 种核心条目解码后不超过 4096 字节。写操作须满足 Gate A（`account_data_key_not_backed_up`）、Gate B（`backup_omits_in_use_secret`、`secret_id_reused_for_different_key`、`backup_superseded_by_replacement`）与 Gate C（`backup_delete_breaks_live_key_coverage`）。解密后必须逐项核对对应完整索引投影；任何缺项、额外字段或不一致均拒绝。`secret_generation` 只属于 plaintext，不是公开索引或 AAD 的输入。既有缺少 `contents` 的 envelope 不能作为 v1 正例迁移或静默补默认值，须由持有明文及授权签名 key 的客户端重新加密、重签并按 series 规则发布后继 envelope。

1. 从 `contents[].item_kind` 取 UTF-8 字节串，按 unsigned UTF-8 bytewise lexicographic order 排序，并按逐字 byte equality 去重，得到唯一的 `item_kinds` 数组；content 原始顺序和重复 item 不得改变 AAD。
2. 构造固定 base object：`{schema:"ak.schema.key_backup.v1",actor_id,device_id,backup_kind,backup_version,created_at,item_kinds,recipient_kind}`。`device_id` 缺失时 base 中该 key 的值固定为 JSON `null`；`recipient_kind` 从 `encryption.recipient_kind` 派生。仅当 `encryption.recipient_key_ref` 实际存在时，向 base 加入 `recipient_key_ref`。
3. 仅当唯一条目为 `call_capture_segment_key` 时，另以 `capture_segment` 将完整原签 `contents[0]` 加入 base，连同完整主人身份及实际 `recipient_key_ref` 一起认证。其它条目的 AAD 不变。
4. `aead_aad_bytes = RFC8785_JCS(base)`。该字节串同时用于对称 AEAD AAD 与 §1.5.2 HPKE `aad`，不得合并自选扩展。

Envelope 的签名输入固定为 `UTF8("ak.key_backup_signature.v1") || 0x0A || RFC8785_JCS(envelope 删除 signature_proof.signature)`。因此顶层所有实际存在的 required、optional 与 `x_*` 成员，以及 `signature_proof` 中除 `signature` 外的成员，都自动进入同一转录；缺席的 optional 成员不进入对象，producer 不得改写为 `null`。wire 上不携字段名清单，receiver 也不得按调用方提供的清单选择投影。

核心密钥袋 `mls_account_secret` MUST 以原始 32 字节 CSPRNG 秘密的规范无填充 Base64URL 编码（43 字符）存储，携带递增 `secret_generation`；新代次使用新 `secret_key`。组包和解封后均 MUST 重算 [Account Data §3](../models/account-data.md#3-value-encryptionnormative) 的稳定承诺并与已验签 `contents[].key_ref` 逐项核对。整包条目数为 1..64，稳态活跃条目不超过 32；`(item_kind, secret_key)`、各 `mls_account_secret` 的 `key_ref` 及其 `secret_generation` 分别在单包内唯一。核心整包禁止 `expires_at`。

**恢复覆盖三向接纳门禁。** 按完整 AccountId 使用共同 `account_core_keys:{account_id}` 事务锁。`LiveReferencedCoreKeys` 为该账号全部当前非墓碑 encrypted account-data 值的核心 `key_ref` 集合，排除 plaintext、可选口令包、历史同步缓存和专用历史根。`InitializedMandatoryRecoverySlots` 为当前已接纳恢复策略中有效未撤销且在 active series 有有效未删除核心整包的恢复公钥槽。通过当前调用者认证及原对象归属核验后，已接受的精确重试优先重放首次持久结果。

- 门禁 A：启用 `recovery_unlock` 后，非墓碑加密资料写入的核心 ref MUST 在全部已初始化必选槽最新有效核心整包内；没有任何已初始化必选槽时暂停此类写入。未启用恢复策略和合法物理删除豁免此门禁。违反以 `409 failed_precondition / account_data_key_not_backed_up` 零写入拒绝。
- 门禁 B：新核心整包 MUST 覆盖事务切点全部在用核心引用；同一账号、同一 `secret_key` 跨包改变 `key_ref` 禁止。分别以 `409 failed_precondition / backup_omits_in_use_secret` 与 `secret_id_reused_for_different_key` 拒绝。换钥先提交新旧钥整包，再 CAS 迁移数据，旧引用从在用集合消失后方可裁剪。
- 门禁 C：删除当前必选槽的最新有效核心整包时，若在用核心引用非空，删除后该槽最新有效前驱须仍完整覆盖它们，否则以 `409 failed_precondition / backup_delete_breaks_live_key_coverage` 零删除拒绝。可选口令包和已撤销或移出当前策略的槽不作为必选覆盖。在途 RecoverySession 仍按原清单实际可读性及合法尾删后的 404 重试合同执行。

服务端校验原签公开覆盖声明；持有者仍需实际解包、重算引用和成功认证解密，才能确认资料可恢复。

server 只存 ciphertext、索引和 signed metadata，不能解密、重签或选择 primary recovery series。closed plaintext keybag 的 item kind 由 schema allowlist 决定，不包含 identity-root 或 device private key。

### 1.3 恢复流程

备份解锁、删除、Agent 作用域披露、恢复交接和组织注册的服务端随机挑战，
客户端按 `ak.time_tolerance.server_challenge.v1` 验签发时刻，服务端按 `ak.time_tolerance.challenge_proof.v1` 验回传证明。
签发方以自身时钟在原子消费时检查挑战未到期，核对主体、用途、请求摘要与挑战原件。独立证明有截止时也必须未到期。
不以挑战和异机证明的墙钟先后关系替代签名绑定及单次消费。

Account 的恢复流程：

1. 新设备生成 device key。
2. 用户输入 Recovery Key（24 词助记词，[`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键)），或按 recovery policy 完成 `device_quorum` / `trusted_recovery_service` / `did_root` 授权；仅当目标是 `passphrase_kdf` envelope 时才输入对应口令（§1.5.1）。
3. 客户端解密 backup envelope。
4. 客户端验证 backup commitment。
5. 客户端用 recovery policy 发布 `recover` 或 `ak.device.authorize`。
6. 若涉及 E2EE Realm，客户端拉取 MLS state 并处理 epoch 缺口。

恢复 device key 时 MUST 生成新的 device key，不得把备份中的旧设备身份克隆到新设备。fresh device的active MLS资格必须有自己的accepted authorization，并经新KeyPackage／Welcome或content-history.md的恢复专用External Commit建立；portable history material 只能进入 history-only decrypt lane，不能提供 Commit/application signer。恢复出的账户级非身份 secret 只能恢复其声明用途；不得用于克隆旧设备身份或绕过 pairing/re-anchor。

same-endpoint crash resume MAY 使用**设备本地 MLS 检查点**（device-bound、不可移植的 active MLS state；类型词根 `mls_local_checkpoint`），但 record principal/device 必须与当前 endpoint 完全相同、PCR device 仍 current、scope/group/epoch/ref 不回滚。该检查点不得上传，也不构成任何可被他方验证的证明——它与 Realm 状态快照、Agent 权威状态证明是三个不同对象，MUST NOT 因共用「快照」一词而互相代入。foreign-device 的 active install/send MUST 拒绝。

### 1.3.1 Account MLS root 与 durable recovery unit（normative）

只有经验证的账号首次 enrollment 显式 API MAY create account MLS root。root 必须先 durable commit，或与首个依赖 snapshot 原子提交，之后才能生成任何依赖密文。其它 account-data、saved content、file transfer、MLS bootstrap/join 与普通 feature API 只能 load existing root；缺失时返回 `recovery_required` 并走既有 recovery/pairing，MUST NOT 隐式 mint replacement。

wrapping root、加密 snapshot、`group_state_refs` 与 genesis/commit emitted marker 构成一个 durable recovery unit：必须同一事务提交，或使用 durable-first + 启动交叉验证达到等价原子性。marker 声称材料存在而 root/snapshot/ref 缺失、epoch/ref 回滚或材料解不开时必须进入 `recovery_required`；不得在相同 derived group id 下重铸另一棵 tree。account-data、设备本地 MLS 检查点与 history backup 继续使用独立 HKDF subdomain。

设备授权、账户 root 恢复、该设备的 MLS 入群与旧历史恢复是不同阶段。配对授权成功或签发 SessionGrant MUST NOT 被解释为账户 root 已转移；客户端不得以重复配对代替缺失的密钥恢复。已有合法 session 可以继续使用不依赖缺失 root 的功能；若允许用户推迟恢复，UI MUST 明确指出缺失 root 也会阻止依赖它的新加密写入与本地 MLS 状态持久化，不能仅宣称旧历史不可读。账户 root 恢复成功也不授予 MLS 成员资格，仍须验证该设备自己的 accepted Welcome/Commit 后才能发送。

### 1.4 所有权证明与解密证明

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

#### 1.4.1 备份签名的设备信任根锚定（normative）

本节适用于 Human Account 为自身备份的 Device 签名分支。Agent 运行端只可按 [content-history §3.3](../crypto-media/content-history.md) 签署主人名下的 Sidecar 单根包或单段捕获包；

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
payload 对目标 Device 的 possession proof，再取该 payload 的 `device_public_key_did` 验证 §1.2 的完整
envelope 签名；envelope 的 `created_at` MUST 在该原授权窗口内。授权 Event 的实际 producer 与被授权
Device 可以不同，原 Event 的 producer key 不得冒充备份作者 key。`source_commit_ref` 存在时还 MUST
按 §1.2 核对原创建 checkpoint／generation；缺省时不得补造来源锚，也不省略原授权、签名或 series 链校验。
创建／首次 PUT 接纳时的授权 MUST 有效、未撤销且未被 generation fence；这些原时点事实由既有合法接纳来源确认，
不能仅凭自报 `created_at` 或一份可验的旧设备签名绕过首次 PUT 的 current 门，普通客户端不为此重放历史撤销链。
缺失、冲突、错误 Account／Device／授权实例、无效原签或摘要不一致均 MUST fail closed，不以 current key 补历史。

历史验签只确认该 envelope 的原作者及原授权，不授当前 PUT、读取或 active MLS 资格。当前 writer、reader、
generation、policy 与 active-series 门仍按各自操作执行；content-history §8.1 的原创建资格与当前领取资格分离不把旧设备
恢复为 current。恢复出的内容根只进入其获准的 history-only lane，不安装旧 signer 或设备身份。

### 1.5 Recipient Method Profiles

`ak.schema.key_backup.v1.encryption.recipient_kind` 为 Account 保留以下三种 envelope 解锁方式。每种方式 MUST 按下列 normative 约束实现；服务端遇到本节未定义的 `recipient_kind` MUST fail closed。

#### 1.5.0 `backup_kind` 与 recipient method（normative）

单根寄存只能使用 recovery_public_key。`secret_storage` 可使用 `passphrase_kdf`、`recovery_public_key` 或 `secret_storage_key`；各 method 的强度与限制由下列小节定义。任何 MLS state、epoch/exporter secret、sender counter、leaf key 或 pending Welcome 都不是合法备份 plaintext。

#### 1.5.1 `passphrase_kdf`

参考 §1.2：Argon2id（或显式 degraded PBKDF2）派生 root key，HKDF 派生 `commitment_key` 与 `nonce_key`，AEAD AAD 使用 §1.2 唯一构造。`passphrase_kdf` 仅用于 `secret_storage` envelope。它不得解锁或封装 MLS state、epoch/exporter secret、sender counter、leaf key或 pending Welcome。

`passphrase_kdf` 的逐字节合同固定如下，sealer/opener MUST 从 envelope 的实际 `kdf` 参数执行，MUST NOT 使用本地默认参数代替 wire 参数：

1. passphrase 输入是用户提交字符串的 UTF-8 bytes，不做 Unicode normalization、trim、大小写折叠或隐式编码转换。`kdf.salt` 是无 padding 的 canonical base64url，解码后恰好 16 bytes。Argon2id 使用 RFC 9106 的 version `0x13`、wire `memory_kib`/`iterations`/`parallelism`、32-byte raw output；PBKDF2 使用 wire `digest_algorithm` 指定的 HMAC-SHA256/SHA384/SHA512、wire `iterations`、32-byte raw output。参数 floor 仍由 schema 约束；Argon2id 不得携 PBKDF2 专属字段，PBKDF2 不得携 Argon2id 专属字段。Argon2id `params.digest_algorithm` MUST 缺席，显式 `null` 仍是成员出现并非法；PBKDF2 的该成员 MUST 为 schema 规定的三个字符串之一。所有不适用的 optional KDF 参数 MUST 省略，不能输出 `null`。先校验完整 envelope schema，再用实际存在成员构建 §1.2 签名原像；不得在验签前删除非法成员或把 `null` 规范化为缺席。
2. 上述 32 bytes 是 `root_key`。所有下游 subkey 使用 HKDF-SHA256，`salt` 缺省（等价于 32 个零 byte 的 Extract salt），`IKM=root_key`，Expand 输出恰好 32 bytes。AEAD key 的 UTF-8 `info` 是 §1.2 的 `arkret-key-backup/secret_storage/<subdomain>/v1`；`commitment_key` 的 `info` 是 `arkret-key-backup/secret_storage/commitment/v1`；`nonce_key` 的 `info` 是 `arkret-key-backup-aead-nonce-v1`。
3. `key_commitment` 的 digest 是 `SHA-256(commitment_key 的原始 32 bytes)`，wire 表示为 `sha256:` 加 64 个小写十六进制字符；不得 hash UTF-8 hex 或 base64url 表示，也不得选 `blake3`。先核对 commitment 再解密，错误必须拒绝。
4. `passphrase_kdf` 对称加密只用 XChaCha20-Poly1305，32-byte key、24-byte nonce、16-byte tag；ciphertext 字段是 `plaintext` 经 §1.2 AAD 加密后的 `ciphertext || tag` 的无 padding canonical base64url。`nonce_salt` 解码后至少 16 bytes，producer 每条新 envelope 随机生成；nonce 转录固定为 `RFC8785_JCS({backup_id,actor_id,device_id,backup_kind,backup_version,created_at,aead:"xchacha20_poly1305",aead_profile:"ak.aead.xchacha20_poly1305.v1",nonce_salt})`，其中 `device_id` 缺席时仍为 JSON `null`，`created_at` 采用 canonical timestamp，`aead_profile` 缺席时仍取该 effective 默认值。`nonce=HMAC-SHA256(nonce_key,转录)[0:24]`，receiver 必须逐字节重算并比较。AEAD AAD 仅由 §1.2 构造，不额外加入 nonce 转录成员。

**与 recovery secret 的关系（normative）**：内容恢复的标准用户凭证是 [`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键) recovery secret；它经固定域派生 backup-HPKE key。实现 SHOULD NOT 引入独立 vault 口令作为标准凭证。

- 新写入的 `secret_storage` envelope SHOULD 使用 `recipient_kind="recovery_public_key"`（加密给 [`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键) backup-HPKE public key）；`passphrase_kdf` envelope MAY 用于实现自选的口令派生场景。
- `passphrase_kdf` 是合法 wire `recipient_kind`：服务端 key-backup 端点（§1.8、[`../crypto-media/device-trust-and-recovery.md` §4.1](../crypto-media/device-trust-and-recovery.md#41-backup-api)）不区分凭证来源，`passphrase_kdf` envelope MUST 可被列出、读取与删除，本节与 §1.2 的 KDF / nonce / commitment 约束对其适用。

#### 1.5.2 `recovery_public_key`

DEK 通过 HPKE（base mode）加密给 `recovery_public_key`：

- `recipient_key_ref` MUST 是 envelope 的 `recovery_policy_ref` 所指 accepted recovery policy（[`recovery-policy.md` §1](./recovery-policy.md#1-recovery-policy)）中 `methods[kind=recovery_unlock].keys[].backup_hpke.key_agreement_ref`。DID Document-only `recoveryKeyAgreement` 不是授权源，MUST reject。该 ref MUST NOT 指向 method signing entry 的 `verification_method`：后者只标识 recovery-proof 签名 key。receiver 必须从同一 policy entry 取得 X25519 `public_key_multibase`，并确认实际选用的套件在该 entry 的 `hpke_suites` 中。
- `encryption.hpke_suite` 只允许恢复策略的两项 X25519 套件：`ak.hpke_x25519_aead_chacha20poly1305.v1`（缺省）和 `ak.hpke_x25519_aead_aes256gcm.v1`。省略字段也须由该收件项授权缺省套件。其他套件或收件项未授权的套件 MUST 返回 `unsupported_hpke_suite`。双方声明通用 P-256 HPKE 能力也不能改变恢复密钥的类型。所选套件的 AEAD 由 [HPKE 注册表](../../artifacts/registry/hpke-suite-registry.json) 定义，`aead.name` MUST 与之相同。HPKE 单发 base mode 内部派生 nonce，信封不携带 wire `nonce`。
- HPKE `info` MUST 包含 `canonical_json({backup_id, series_id, series_sequence, actor_id, backup_kind, backup_version, created_at})`；HPKE `aad` MUST 等于 envelope 的 AEAD AAD。
- 普通 DID root generation 轮换不改变 backup-HPKE key。只有 recovery secret handoff 才改变 recipient key；handoff 后所有 active backup class MUST 按 [`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键) 建新 series/重封装并推进 signed active-series pointer。
- 任何 `recipient_kind="recovery_public_key"` envelope 都 MUST 携带 `recovery_policy_ref{policy_id, policy_revision}`；它作为实际存在的顶层成员自动进入 §1.2 的完整 envelope 签名转录。`recipient_key_ref` 只在该 accepted policy 的 method 内联 `backup_hpke` 中解析。各 backup class 在读取/恢复时 MUST 验证 referenced policy 仍属于该 principal 的 accepted policy history，并按 active-series 与轮换规则拒绝回滚。不匹配 MUST `recovery_policy_mismatch`。这项 policy 绑定不替代 MLS 历史或 secret-storage 的独立授权判断。
- **备份接收 key 的角色隔离（normative）**：wire 名称 `recovery_public_key` 指 [`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键) 派生的 X25519 backup-HPKE public key。它与 Ed25519 recovery-proof key、任一代 identity root 是不同 key，但三者来自同一用户 recovery secret。实现 MUST NOT 在 `secret_storage` 中再制造第四把长期 backup keypair，也不得把 Ed25519 key 转换成 X25519 key。

recovery policy 的 signing entry MUST 内联独立 `backup_hpke` entry：`recovery_unlock.keys[]` 是 v1 唯一携带 backup-HPKE recipient 的 method entry，recipient ref 唯一解析到其中的 `backup_hpke.key_agreement_ref`，不得跨 method 猜选。HPKE entry 的 use 固定为 `backup_hpke`，只能接收备份，不能验 recovery proof 或授权 DID/Event。向量 `ak.vector.identity.recovery_key_role_separation.v1` 验证这些独立角色。所有内联材料进入完整 policy 签名；悬空/重复 ref、同一 signing/HPKE material、suite 不匹配、已撤销/过期或 DID Document-only 旁路均 fail closed。

#### 1.5.3 `secret_storage_key`

仅用于已经持有 `secret_storage` root key 的现有设备本地缓存/同步（不是 bootstrap）。

- `recipient_key_ref` MUST 命名一个已经在该设备 device-local secret storage（参见 [`../crypto-media/device-trust-and-recovery.md` §3](../crypto-media/device-trust-and-recovery.md#3-secret-storageclient-local-cache-form) `ak.secret_storage.v1`）中存在的 key id（例如 `mls_group_secrets_backup_key`）。
- 新设备 MUST NOT 通过 `secret_storage_key` envelope 直接 bootstrap：它必须先经 recovery policy 接受 recovery proof，再由用户 recovery secret 派生 backup-HPKE private key以打开 `recovery_public_key` envelope，之后才能拉取 `secret_storage_key` envelope。
- 这是为了消除"新设备能解 wire envelope"的循环依赖。
- **AEAD nonce 唯一性（normative）**：`secret_storage_key` 是长期复用的对称 wrap key，因此 `aead.nonce` MUST 在该 `recipient_key_ref` key 的整个生命周期内对每条 envelope 唯一——producer MUST 为每条新 envelope 生成至少 96-bit 的随机 nonce（或在该 key 下严格单调不回绕的 counter），且 MUST NOT 用同一 (`recipient_key_ref` key, `aead.nonce`) 对写第二条 envelope；需要更新内容时 MUST 生成新 `backup_id` 与新 `nonce`，并 SHOULD 轮换底层 wrap key。`nonce` 作为 `encryption.aead` 成员自动进入 §1.2 的完整 envelope 签名转录，并进入 AEAD AAD。该约束与 `passphrase_kdf` 的 `nonce_salt` deterministic derivation（§1.5.1）、`recovery_public_key` 的 HPKE 内部 nonce 派生共同关闭 Account 三种 `recipient_kind` 的 nonce-reuse 面；原生 HPKE 分支同样必须 fresh ephemeral 且禁止复用上下文。

#### 1.5.4 恢复授权因子不是 recipient method

`ak.schema.key_backup.v1.encryption.recipient_kind` 的封闭枚举由 §1.5.1–§1.5.3 的 Account 三项组成，各分支不得混用。recovery policy 的 `methods[]`（`did_root` / `recovery_unlock` / `device_quorum` / `trusted_recovery_service`）是 policy 层的解锁因子，MUST NOT 出现在 `recipient_kind` 位置；`threshold_recovery`、`hardware_wrapped_key`、`device_snapshot_secret` 既不是 v1 recovery method 也不是 v1 recipient method，receiver / validator MUST fail closed。

- 恢复授权在 policy 层完成后才释放 recovery private key 或 secret-storage root，客户端随后用 `recovery_public_key` 或 `secret_storage_key` 解开 envelope；授权本身不解密任何 envelope。
- 释放出的 recovery secret、PRK 或任一派生 private key MUST NOT 写入在线持久化存储；上下文在用途结束后立即清除。
- v1 不定义份额、持有者释放、可验证秘密共享或再分享编排。产品若在自己内部使用多方审批或份额保护，最终 MUST 以 [`recovery-policy.md` §1.2](./recovery-policy.md#12-恢复授权方与精确授权normative) 的单一恢复授权进入协议；协议不接收也不校验这些内部材料。

#### 1.5.5 硬件本地保护层

v1 core 不把 `hardware_wrapped_key` 作为 `ak.schema.key_backup.v1.encryption.recipient_kind`，也没有独立 hardware recovery method。HSM、TPM 或 Secure Enclave MAY 在本地保护既有方法使用的 recovery secret、backup-HPKE key 或 secret-storage root；该本地保护不产生新的 policy authority，也不改变 `methods[]`、门限或签名验证规则。

- closed recovery policy 不接受自定义 hardware profile、wrap key id、hardware holder 或 attestation 字段；不得以这些字段、任意 `did:key` 或“硬件已解锁”的本地标记满足恢复授权。v1 没有 `attestation_required` 之类的可配置外观，实现 MUST NOT 复活它。
- `recipient_kind=hardware_wrapped_key` MUST 被 schema/receiver 拒绝为未知枚举值。未来若引入可互操作的硬件证明，必须先定义签名原像、session/challenge 绑定、受信 profile、key identity、验证与失败合同，再登记对应能力；v1 不承诺可配置该能力。

### 1.6 Backup Series & Freshness

设备首次 PUT 可附 `initial_active_series_event`，独立于签名备份原件，不计入其摘要或持久化 envelope。仅允许同一账号设备原签的 PCR `ak.key_backup.active_series`，绑定所传系列及来源，`series_pointer_revision=1`。同锁核验上传资格、签名、`series_sequence=0` 及该指针为 `never_written`，原子保存首包并提交指针，任一失败均回滚。幂等键覆盖路径和完整请求，精确重试先核原结果，不重新推进指针。

Account 每个 `(actor_id, backup_kind)` 的 series 使用严格递增 `series_sequence` 与 digest-bound `supersedes_id` 链。Active-series record由Human主体当前accepted device签名，不接受 Agent 指针或委托代签。签名输入固定为 `UTF8("ak.key_backup_active_series_signature.v1") || 0x0A || RFC8785_JCS(record 删除 signature_proof.signature)`；闭合 record 的全部实际存在成员自动受认证，不携字段名清单。record 携带其 `device_authorize_event_id`，并以整数 `source_commit_ref.device_generation` 绑定 current generation。服务器在 accepted PCR 状态中验证 pointer 的单调性、签名、generation 与分支，拒绝回滚、fork 和链缺口；**陈旧判据（normative）**：envelope、active-series record 与已冻结的 backup 清单只在 `source_commit_ref.device_generation` 不再等于当前活动 `current_device_generation` 时陈旧（`backup_revision_stale`），或在所绑 series pointer / 清单内容本身改变时失效；**同一 stream 上此后出现更晚的 StreamCommit 本身不使其陈旧**，因此不得以流头前进作废一份已冻结清单。普通客户端使用下述自己Station的当前指针结果，不验证PCR历史或要求列表携completeness/witness evidence。content-history §8.1的current-device、原件保护绑定history-only领取例外不受该创建时generation陈旧判据阻断；普通active读取及所有新写入继续本规则。

Account active-series signed payload 的来源锚只有一个 canonical wire 形状：顶层成员必须逐字为
`source_commit_ref`，其闭合值必须逐字为 `{stream_commit_id, device_generation}`。
`stream_commit_id` 直接采用强类型 `StreamCommitId`；payload 不携 `source_ref`、内层 `commit_ref`，也不携
`CommittedEventRef` 的 Event、stream 或 position 成员。producer、verifier 与签名转录不得接受别名、双读或
从完整 committed Event reference 猜测／压缩该值。不符合该结构的输入即 schema-invalid，并在验签或状态变异前
fail closed。

#### 1.6.1 自己 Station 的 active series 与有界列表

本小节描述 Account 的普通 metadata 页。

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
`{state:"active", active_series_id, current_commit_id, series_pointer_revision, series_tail_mutation_revision, retained_superseded_series_ids, superseded_retention_revision}`。active 来自该 basis 已接受的
exact `ak.key_backup.active_series` current state（人类账号由当前 accepted 人类设备签署），`series_pointer_revision` 为 `positive_uint64_decimal`（首次为 `"1"`，每次切换系列单调加 1），`series_tail_mutation_revision` 为存储端持久维护的 `nonnegative_int64_decimal`（同系列每次成功追加、替换或尾删单调加 1，绝不改写原签 active-series record）；basis 和 class 足以定位结果，不额外携带历史证明或 Event 清单。absent 只表示服务器已完成该 basis 的求值且没有指针；
未验证、缺依赖、安全确认故障、PCR 不可用必须使请求返回 revision_unavailable，不得以 absent、空列表、字段省略或 null 掩盖。

同账号获授权人类会话或已核验恢复会话直接从该指针发现旧系列。`retained_superseded_series_ids` 是同一读取切面全部未整系擦除的已取代 secret_storage 系列，按 UTF-8 字节严格升序，最多 64 项，无则为 `[]`。`superseded_retention_revision` 是从 `"0"` 开始的 `nonnegative_int64_decimal`，每次原活跃系列被取代或未擦除系列首次完成整系擦除时在同锁下持久加一。同系重锚、尾部变更和重放均不推进；整系擦除不改写 PCR 指针或已签事件。客户端按[安全事务](security-transactions.md)逐项清理或签署完整清单。换系使未擦除旧系列达到第 65 项时，返回 HTTP 409 `failed_precondition` 和 `reason_code=superseded_series_limit_exceeded`，须先整系擦除至少一项。容量内清单不符或设备代际陈旧时，同一 409 的原因为 `backup_revision_stale`，不额外擦除。仍有权的设备重读库存并重签，复用已上传备份包。请求自身超过 64 项为 422 `schema_violation`，其他查询的 `limit_exceeded` 仍为 413。

普通客户端 MUST 信任本次自己 Station 的结果，检查账号、PCR 与结果形状；不得下载 PCR 闭包、历史 DID、签名清单或独立
witness 来重建 active 指针。不得把唯一可见 series 猜成 active，也不得由列表到达次序、最大 seq 或 created_at 选出 active。
active 分支的 `current_commit_id` MUST 是该指针行自身的 `revision.commit_id`。PCR 后续的设备撤销等独立提交只会推进外层 `authority_commit_id`，不得改写指针修订。系列尾部追加或尾删也保留该指针修订。读取方 MUST 使用同一确认截面内返回的 `current_commit_id` 构造后继更新，禁止以 PCR head、备份来源提交或系列序号代替。

每次切换必须签入必填的 `expected_commit_id`。首次为 `null`，仅匹配从未写入的指针。其后必须等于同账号同备份类别当前指针的 `revision.commit_id`。权威方在同一 PCR 写锁内核对后提交，失配返回 `failed_precondition` 且零写入。`series_pointer_revision` 只校验派生顺序。首次初始化仅在对应 class 为 absent 时准备 `series_pointer_revision="1"` 的已签 CAS；并发指针出现后必须重新读取，不能改写已签 intent。
active series 不在当前页不表示它不存在。旧设备上传的“验证标记”不是本结果的来源。

list 默认 limit=50，允许 1..200；完整响应 canonical bytes 上限 1 MiB。Account 分支可选携带 `series_id` 与 `backup_kind`（引用 [`keys-operations.schema.json#/$defs/backup_kind`](../../artifacts/schemas/keys-operations.schema.json)，允许显式过滤 `secret_storage` 或 `content_epoch_root_deposit`，省略时列出两类）。`backup_kind` 仅过滤返回的 `backups[]` 切片，绝不新增第二个活动系列指针（单根寄存包无活动指针，`active_series` 恒只返回唯一的 `secret_storage` 指针状态）。未知备份类型、重复查询键或将 Account 过滤／分页参数与 Agent 个人 Sidecar 单目标准备参数（仅 `realm_id`，或 `realm_id` 加 `start_event_id`）混传 MUST 返回 `400 invalid_request`（`reason_code=query_invalid`）；Agent 运行端会话调用无 `realm_id` 的 Account 列表分支不得披露任何备份库存。服务端按 backup_kind、series_id 的 canonical
UTF-8 字节序，随后 series_sequence 数值、backup_id canonical 字节序升序分页。范围、排序和 limit 必须下推到有界存储读取，
不能先读取全部 envelope 再截断。has_more=true 必须给 next_cursor，false 禁止给 next_cursor；超过单项字节上限返回
limit_exceeded，不返回不完整 metadata。客户端只在分页完成后声明目标范围完整，不以部分页缺项删除本地状态。

cursor 是自己 Station 签发的 opaque 列表位置，绑定 operation、完整账号、过滤条件、排序和服务端列表修订及 active 指针
状态。Cursor 校验及错误顺序统一见 [`../sync/client-sync.md` §12.2](../sync/client-sync.md)：词法／wire／cursor_kind 失败为 `400 invalid_request` 与 `reason_code=cursor_invalid`，合法 wire 到期为 `409 stream_resync_required` 与 `cursor_expired`，跨账号/跨会话/跨 operation/过滤条件不符、篡改、已失效修订为 `400 stream_resync_required` 与 `cursor_integrity_invalid`；不能退化成从头页并报告 continuation 成功。
列表内容或 active 指针改变可使旧 cursor 失效；客户端重新读取目标过滤范围。每页仍执行当前设备/账号读取授权，缓存命中
不豁免撤销。分页不要求持有所有历史治理状态，也不使账号导航等待所有备份页。

恢复只读取所需 active series 的 metadata 页与确切 envelope；备份链、signed envelope 用户/recipient 绑定、HPKE/AEAD
和密文 digest 认证仍在端到端客户端完成。服务器确认治理可用性不表示它读取或认证了加密明文。

### 1.7 Recovery UI Requirements（normative）

以下 Account 恢复 UI 是用户唯一能识别"我在恢复一个真实的自己 vs 我在被钓鱼"的界面。实现 MUST：

- 密钥备份解密凭证 MUST 是 Recovery Key（24 词 BIP-39 助记词，[`key-management.md` §3.3](./key-management.md#33-recovery-secret-与域分隔子键)）：由其派生 / 解锁 recovery private key 后按 §1.5.2 HPKE-open `recovery_public_key` envelope；硬件只能作为 §1.5.5 的本地保护层。恢复 UI MUST NOT 要求用户设置独立 vault passphrase 作为标准凭证；仅当目标 envelope 是 `passphrase_kdf`（§1.5.1）时，MAY 提示输入对应口令完成解密，并 SHOULD 在恢复成功后引导写入加密给 recovery key 的新 envelope（§1.5.2，按 §1.6 series 规则开新链或追加）。
- 在尝试解密任何备份 envelope 之前，向用户展示：`backup_kind`、`series_id`、`series_sequence`、`backup_version`、`encryption.recipient_kind`、`encryption.aead.aead_profile?`（缺省时显示 `aead.name`）、`principal_id`、`device_id`（当前请求恢复的新设备）与 `source_commit_ref.device_generation`。
- 在使用 `passphrase_kdf` 时，明确展示 KDF（Argon2id / PBKDF2）与参数；用 PBKDF2 的 envelope MUST 在 UI 中显示 `degraded_profile_reason`，且不得自动选用 PBKDF2 envelope 当 Argon2id envelope 同时存在。
- 在 envelope 携带 `secret_storage_mixed=true` 时 MUST 显著警告"该备份同时保护身份签名与 E2EE 历史，单一口令被攻破将同时丢失两者"；非 `personal_node` profile 下 MUST 直接拒绝展示此类 envelope 作为 primary recovery source。
- envelope 携带 `recovery_policy_ref` 时 MUST 展示当前 envelope 的 `policy_id` / `policy_revision` 与当前 accepted recovery policy 的一致性并验证。不一致时 MUST `recovery_policy_mismatch`，并指向"更新 recovery policy"流程而不是默默继续。
- 不得从本地缓存读取用户先前确认的 fingerprint / passphrase / OOB token 跳过当次显式确认。本地缓存 MAY 用于自动补全，但用户 MUST 显式提交本次输入。
- 在 §1.4 列出的禁用证明类型（历史明文、邮箱验证码、撤销设备等）被用户尝试时 MUST 给出可读的拒绝原因。
- **无恢复路径（SPOF）账号的 fresh-device 登录警示**：`active_policy=null` 时 fresh-device recovery MUST fail closed，并提示只能由旧设备确认。存在 policy 时，UI 只展示其已接受 proof kinds；`did_root` 未启用时不得因用户持有当前 DID control 就提供重锚，启用时必须显著披露其接管风险。

### 1.7.1 Backup Unlock Proof 与 Plaintext Keybag（normative）

Account 每次读取并尝试解密 key backup 都 MUST 产出一条对应 unlock proof。明文 keybag 也 MUST 有固定 schema，避免“能下载密文”被误当作“有权使用解密结果”：

- unlock proof MUST validate as `ak.schema.key_backup_unlock_proof.v1`；签名输入为 `UTF8("ak.key_backup_unlock_proof_signature.v1") || 0x0A || RFC8785_JCS(proof 删除 signature_proof.signature)`，闭合分支全部实际存在字段均被认证。公共字段为 `kind/account_id/requesting_device_id/backup_id/backup_kind/series_id/ciphertext_digest/challenge/audience/service_id/issued_at/expires_at/signature_proof`。`kind="current_device"` 仅另携 `challenge_token`，MUST NOT 携独立 nonce，MUST NOT 携 session id，由 exact AccountId 当前 accepted、active、未撤销且 generation 匹配的设备 identity key 签署。`kind="recovery_session"` 仅另携 `recovery_session_id`，由 session 创建时冻结的 `requesting_device_public_key_did` 对应 replacement identity key 签署，MUST NOT 使用恢复因子 key。恢复分支的 challenge、audience/service、有效期与完整 AccountId/device 必须精确匹配该 verified、未过期、未完成、未撤销 session；实际恢复方法只读取其 durable proof_summary，不由 object proof 重报。grant/JKT 必须与冻结 session 相同，不能降级为 bearer 或任意 DID resolver fallback。Completed 后的新设备读取必须走 current_device。
- 取回完整 ciphertext 的协议操作是 `ak.self.keys.backup.command.unlock.v1`（`POST /_arkret/self/keys/backups/{backup_id}/unlock`）：unlock proof MUST 作为 request body 的 `proof` 字段提交（`keys-operations.schema.json#/$defs/keys_backups_unlock_request_body`），path `backup_id` 与 `proof.backup_id` MUST 一致；实现 MUST NOT 用 header、query string 或私有载体承载该 proof。服务端在返回完整 ciphertext 之前，MUST 校验该 unlock proof 与请求 session、caller、新设备 key、active-series record 和目标 envelope 一致；任一不符 MUST fail closed（`recovery_evidence_unbound` / `backup_revision_stale` / `series_chain_broken` / `signature_invalid`）。
- AEAD/HPKE open 后得到的明文 MUST validate as `ak.schema.key_backup_plaintext.v1`，且其中 `backup_id`、`backup_kind`、`series_id`、`series_sequence` MUST byte-for-byte 等于外层 envelope。适用的 `secret_entries[].secret_key` / `item_kind` 是 keybag 内部路由字段，不得替代外层 envelope 的授权判断。
- 实现 MUST 把 plaintext keybag 限定为本地瞬时处理材料；除非它被重新加密进本地 secret storage，否则不得持久化明文。日志、crash dump、telemetry MUST NOT 记录 `secret_base64url`。

### 1.8 Server-Side Hardening for Backup Access

加密备份的密文虽然不暴露明文，但下载即"投喂 KDF 爆破弹药"。Station device/key surface MUST 对 `ak.keys.backups.*` 接口实施：

- **普通每 principal 每 24h 下载上限**：默认 `64`，deployment 只可在闭合区间 `[16,64]` 内选择或进一步收紧。该普通桶只覆盖不在 verified RecoverySession 下的下载，不能把一个多 scope 恢复拆成跨日或跨 session 的同一次恢复。
- **普通每 IP 限速**：`per_ip_unlock_burst=8`、`per_ip_unlock_sustained_per_minute=4`；deployment MAY 收紧。逾限响应 MUST 是 `429 Too Many Requests`，并 SHOULD 在 `Retry-After` 中给出建议。
- **RecoverySession frozen unlock manifest**：session 原子转为 `verified` 时，Station MUST 以该时点全部 active 且可恢复的 backup object 建立 server-side immutable manifest；每个 exact `backup_id` 与其 series_id/ciphertext_digest 与 canonical response-byte charge 各冻结一次，形成一次独立 allowance，完整 manifest 的 checked-u64 byte budget 等于这些 charge 之和。manifest entry 不计普通 24h 个数桶；manifest 外对象、verified 后才 active 的对象 MUST 拒绝该恢复授权。消费 allowance、扣减 byte budget、保存 canonical request digest/holder 与 immutable result ref MUST 在同一 shared-durable 事务提交，提交后发送 ciphertext。同一仍合法 holder 的 exact replay 返回原对象且不重复扣费；异请求不能复用已消费 entry。失败 proof 不消费 allowance，但计入 session rate/异常审计。双实例、重启和提交后断连不得改变这一规则；历史成功不授予设备或 session 撤销后的读取权。 只在 verified 冻结一次。恢复凭据经既有 backups.read.list 分页读取该清单内获准元数据，游标绑定原 grant、holder、会话及快照。每页重验披露权，不用实时 active_series 指针改写清单，失效项不得替换。
- **900 秒内可完成性**：RecoverySession 默认和最长 TTL 为 900 秒。在 verified 事务中按会话落实容量。冻结的请求数、计费字节在实际可保障并发、请求额度与吞吐下的保守交付耗时上界加正的完成预留必须严格小于剩余有效时间。部署必须能复现核算，不能重复承诺相同容量。按端点及时正常接收计算，无法保证则不得进入 verified。空清单仍需预留。独立会话预算不放宽逐对象证明、计费、并发、失败限速与审计，不因断连延长。
- **认证降级阻断**：current_device 用本人会话及 DPoP 加当前设备对象签名。recovery_session 用冻结 holder 凭据及 DPoP 加替换设备对象签名，沿用会话挑战。禁止交叉混用。在同一切面可复用已核授权和公钥，实际释放时仍验当前资格、对象绑定、消费和历史原签。
- **审计记录**：超出阈值或在异常时间窗内的下载 MUST 写入 `ak.audit.accessed`，`access_kind="key_backup_read"`。
- **跨actor门**：默认envelope.actor_id必须等于caller，不相等不得泄露存在性。个人 Sidecar 寄存的主体仍为主人，按 content-history §3.3、§8.2 核当前主人设备与精确范围；未知／异主统一not_found，不承认managed_principal_binding或管理角色的隐式授权。禁止 Agent 私态备份。
- **删除验证**：active series 内的非尾部 envelope MUST NOT 被单独删除。删除尾部 envelope（`ak.self.keys.backup.command.erase.v1`，成功返回 `204 No Content`）始终由已认证的在线活跃人类设备发起，零 `RecoverySession`／零 `recovery_session_id` 依赖，并 MUST 携带 [`high-risk-authority-proof.schema.json`](../../artifacts/schemas/high-risk-authority-proof.schema.json) 的闭合四分支之一（`recovery_unlock` / `device_quorum` / `did_root` / `trusted_recovery_service`），按 §1.8.1 绑定服务端签发的单次 challenge 并签署 canonical delete-intent transcript，然后写入 `access_kind="key_backup_delete"` 审计。普通单设备 `current_device` proof **不是**该高风险 family 的分支：仅持普通单设备 proof 的 caller 只能删除 `expired_at < now` 且不属于 active series 的旧 envelope，或对已被 active-series record 移出 primary source 的旧 series 发起整组 erasure/retention 删除。设备 revoke 轮换的整组删除必须使用 [`security-transactions.md` §3](./security-transactions.md) 登记的 transaction-bound operation；普通删除 outcome 不得作为 `erase_confirmation_digest` 来源。

本轮维持单对象授权边界：有限 exact manifest 的一次身份签名方案尚未闭合 holder、expiry、总预算、逐对象 replay 与客户端意图验证，不能作为部署私有扩权。v1 **不定义 batch unlock**：唯一操作仍是逐 object 的 `ak.self.keys.backup.command.unlock.v1`，每个请求只接受 path 中一个 `backup_id` 及其完整独立 proof。不得发明 collection-level `unlock_batch`、跨对象 proof、partial outcome 或私有批量载体；未来若需要批量协议，必须单独走 AKP。实现 MAY 在 deployment policy 中收紧 registry 允许收紧的阈值；MUST NOT 放宽普通下载上限超过 `64`，也 MUST NOT 把收紧配置用于破坏已进入 verified 的 manifest 在 session 过期前的可完成性。

#### 1.8.1 高风险删除的 challenge 与 canonical delete-intent transcript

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

#### 1.8.2 普通设备 unlock challenge 与耐久重试

备份删除与解锁 challenge 的 `request_id` MUST 使用通用 `ak:request:<UUIDv7>`（包括 Realm actor 备份请求），签发响应保持同值。高风险删除仍须签入该值。解锁通过签入的 challenge_token 与 challenge 绑定原子冻结的唯一请求号、角色、意图、对象及窗口，记录缺失或不符即拒绝，不向前像注入隐藏字段。服务签发的 `challenge_token` 保持其独立的不透明 base64url 格式。

`ak.self.keys.backup.unlock_challenge.command.issue.v1`（`POST /_arkret/self/keys/backups/{backup_id}/unlock-challenges`）使用`keys-operations.schema.json`登记的closed请求：必带`request_id`，仅可选`content_history`严格按content-history §8绑定；返回`keys_backups_unlock_challenge`。服务端从当前caller与immutable备份记录填入完整AccountId、requesting device、backup/series/ciphertext、audience/service、challenge_token、challenge、operation、issued_at/expires_at；TTL ≤ 300秒，challenge为32-byte CSPRNG。不得接受caller自造challenge。相同`(AccountId,device_id,backup_id,request_id)`且完整canonical请求相同的有效未消费issuance返回同一对象；更改subject、custody或history选择必须幂等冲突，原challenge过期或消费不允许重绑请求。过期或已消费后重新申请必须用新 request_id 和新挑战。已接纳结果仅按当前披露权重取。challenge存储、限额、消费与exact result ledger MUST跨实例耐久。

current_device proof 的 challenge_token、challenge、audience、service、account/device、backup/series/digest 逐字匹配服务端记录，`issued_at` 位于签发窗口，`expires_at` 等于签发截止时间；首次消费必须仍在窗口内。恢复分支复用 session.challenge 与 session.expires_at，不额外调用本接口。两分支均只授权一个 exact object，首次消费与结果引用原子提交；exact replay 仍校验当前 holder authority、对象未被撤销/删除、session 未完成且未过期。服务端不能以只发送 HTTP 成功作为耐久边界。

### 1.9 Algorithm Agility & Forward Compatibility

v1 的备份枚举数量有限，但 envelope 结构需要支持未来 PQ / hybrid 迁移：

- method signing entry 的 `signature_algorithm` MUST 取自 active [`signature-alg-registry.json`](../../artifacts/registry/signature-alg-registry.json) row 的非空 `raw_signature_algorithm`；current-v1 机读集合只有 `Ed25519`。`ML-DSA-65` 与 `ak.profile.signature.pqc.v1` 保留为 future activation 输入，但在生产 signer/verifier、RFC 9964 key lifecycle、current governance Station authority-key 路径、capability discovery、全部 carrier/consumer 与 byte-level KAT 同一 release 原子闭合前为 reserved，MUST NOT 出现在 current wire 或 capability advertisement。`ES256` 只有 JOSE mapping，没有 Arkret raw-signature mapping，因此也不得出现在该字段。receiver 收到未知或 reserved algorithm 时 MUST fail closed `unsupported_signature_algorithm`，不得回退为 Ed25519、忽略该 recovery key或先进入 test-material matcher。

- Receiver MUST 对未知 `encryption.kdf.name`、`encryption.aead.name`、`encryption.aead.aead_profile`、`encryption.recipient_kind` fail closed（不得回退到默认）。未知或未激活 `aead_profile`（含 reserved 但未发布的 `ak.aead.hybrid_kem.*`）的 reason code 为 `unsupported_aead_profile`；禁止仅凭 `aead.name` 推断参数。
- PQ / hybrid KEM agility MUST 通过 `encryption.hpke_suite` 选择子 + [`hpke-suite-registry.json`](../../artifacts/registry/hpke-suite-registry.json) 声明，不得塞进 AEAD profile。PQ hybrid（X25519+ML-KEM-768）已在该 registry 预留 `ak.hpke_xwing_aead_chacha20poly1305.v1`（status=reserved，profile `ak.profile.kem.hybrid_xwing.v1`），与 `ak.aead.hybrid_kem.*` 预留 namespace 对齐；只有该 registry row 的 activation requirements 全部满足并翻为 active 后才可出现在 wire 上。`ak.aead.*` 只描述 AEAD 算法、nonce/tag/key 长度和 AAD 构造；receiver 收到把 KEM 语义编码进 `encryption.aead.aead_profile` 的 envelope MUST fail closed。
- 当 `source_commit_ref` 出现时，client 可以用其 `stream_commit_id` 所指的 signed StreamCommit 证明 envelope 创建时刻不晚于该 Commit；receiver MAY 在 sovereign / high_security_organization profile 中要求该证明。该 Commit 本身即承诺，MUST NOT 要求附加的聚合摘要、leaf digest/index/count 或 Merkle inclusion proof。
- 实现 MUST 在 envelope metadata 中保留 `additionalProperties` 与 `x_*` 前缀作为 forward-compat 扩展槽；MUST NOT 在 wire 上接受未知顶层字段（已由 schema `additionalProperties: false` 强制）。

### 1.10 自动持续备份

账户级非身份 secret、允许恢复的 MLS history 与 encrypted private account-data cache 新增或轮换时，客户端 SHOULD 自动上传相应 envelope并推进 active series。identity root/recovery secret 与 device private key始终禁止自动备份。PCR genesis/re-anchor 后必须立即生成由新 accepted device 签名、绑定 current device generation 的新 series tail。

### 1.11 加密 Realm 创建 / 加入前的 Recovery 前置门（normative）

已激活 MLS 的业务 Realm（不含禁止 MLS 的 PCR）的创建或加入会产生该用户独有的 MLS group secret；若此时账号尚无可用恢复路径，丢失唯一设备即永久丢失这些内容。因此：

- 客户端在 `recovery_state` 未配置（`active_policy=null`）时，发起任何 post-bootstrap E2EE Realm 创建/加入前 MUST 完成 recovery-material gate；PCR bootstrap 是唯一豁免。
- `ak.profile.personal_node.v1` MAY 允许用户在明确告知"丢失本设备将永久丢失该 Realm 内容"后**显式跳过**，并维持 / 标记 `single_point_of_failure=true`、持续提醒；`small_team` 及以上 deployment profile SHOULD 阻断创建 / 加入，直至 recovery policy 配置完成。
- `ak.profile.agent_provisioning.v1` 对 Agent 收紧上一条例外：即使部署同时声明 `ak.profile.personal_node.v1`，controller 没有 accepted **account recovery policy** 时 `ak.self.agent.command.provision.v1` MUST 在产生 Agent DID / PCR / grant 副作用前 fail closed。该门只确认 controller 账户恢复材料已配置，不要求 Agent PCR 的设备本地 MLS 检查点或任何 MLS 备份状态；运行密钥授权按 current controller/Agent authority 与 proof-of-possession 判定。不得以服务端托管 MLS secret 或为 Agent 生成另一套助记词绕过。
- **加入路径的判定输入（normative）**：invitee 在加入前读不到 membership 门控的 Realm policy 投影，因此加入侧 gate 判定 MUST 只以“该 scope 是否已有 accepted `ak.mls.genesis`”为输入：已激活时 gate MUST 生效。未激活的 Realm，join 本身不产生 Realm MLS group secret。
- 该前置门是客户端编排义务，不替代服务端的 floor ratchet 与 PCR 校验；它针对的是"加密材料先于恢复路径产生"的时间窗，而非加密本身是否启用。


## 2. 备份子系统泄露的组合恢复流程（normative）

设备/身份泄露的步骤(上)与备份子系统的轮换/删除/PCS 之前是分散定义的。当怀疑**备份接收密钥（recovery key / `mls_group_secrets_backup_key`）或某个 backup envelope 的解锁材料泄露**时，实现 MUST 把以下三件事作为**一个组合流程**执行，而不是各自孤立：

1. **轮换 backup series**：按 §1.6 为受影响 `backup_kind` 开启**新 `series_id`**（不是在旧 series 上追加），用轮换后的接收密钥重新加密当前需要保留的内容并上传新 series。新设备发现 canonical series 的方式见下方“active series 指针”。
2. **推进受影响 MLS 群组 epoch（PCS）**：轮换备份密钥本身**不**提供 post-compromise security——它只更换“备份包装”。要使后续消息密钥与被泄状态解耦，MUST 对受影响 Realm 触发 MLS Remove / Update 推进 epoch（与 [`recovery-policy.md` §2](./recovery-policy.md#2-泄露响应) step 3 同一动作），并按 `crypto-media/encryption-and-audit.md` 绑定 governance checkpoint。
3. **删除旧系列**。按[已取代系列擦除](./security-transactions.md)复核当前指针后原子清理。

**不可挽回边界（MUST 在 UI 明示）**：上述流程只缩小**后续**暴露面；攻击者在泄露窗口内**已经下载**的旧密文用旧密钥永远可解，轮换/删除无法撤销。

**Active series 指针**：当一个 `(actor_id, backup_kind)` 存在多个 `series_id`（轮换后新旧并存的过渡期）时，恢复方 MUST 通过 §1.6 的 signed active-series record 确定当前 canonical series。`source_commit_ref` 是 envelope / record 的 control-stream 锚，不是 series 选择器；服务端返回顺序、最大 `series_sequence`、最新 `created_at` 或单个 envelope 的 `source_commit_ref` 都不能单独决定 active series。旧 series 仅在 retention 删除前用于读取既有内容，MUST NOT 作为 primary recovery source。
