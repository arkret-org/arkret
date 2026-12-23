---
title: 安全事务资源
status: candidate
normative: true
stability: v1
updated: 2026-11-09
---

# 安全事务资源

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

Arkret v1 只定义两个 Station 内安全事务：`RecoveryTransaction` 与
`SecurityRotationTransaction`。它们是 Station 内的 durable orchestration，不得泛化为可执行 Saga/Plan DSL。

`authority-commit-log` §5.1 的登记式 Event 原子单元可以复用请求固定、事务内持久化、重放与恢复机制，
但本资源仍是固定 durable workflow。已完成的不可逆步骤不会因后续失败整体回滚；不得将它加入 `atomic_unit_registry` 或执行 caller 自选原子步骤。

## 1. 两类资源与共同边界

Human coordinator、PCR接纳与设备终局属于完整 AccountId 的 owning Station，不存在独立Human PCR governor。部署拆进程/拆库必须保持公开原子终局与exact replay；不得共享Coauth/Coland数据库、私钥、配置或业务crate。内部journal/outbox/恢复属于既有部署私有通道，不新增公开RPC、role或通用Saga/Plan DSL。

`SecurityTransaction` 是 closed union：Recovery仅有已完成结果 `{transaction_id,kind:"recovery",account_id,created_at,recovery_receipt,completion_attestation}`；SecurityRotation保留 durable prepared_plan/digest、accepted_steps连续前缀与terminal_outcome。Recovery没有公开prepared/pending/readiness资源，也没有accepted_steps；确定性失败沿operation Problem，临时不可用保留exact重试。

### 1.1 标准操作面

| operation | HTTP | 精确职责 |
| --- | --- | --- |
| `ak.gate.account.security_rotation_approval.command.issue.v1` | `POST /_arkret/gate/account/security-rotation-approvals` | AA gate 直接高风险认证后签发短期轮换批准（严格区分 `security_rotation_create` 与 `security_rotation_continue_irreversible_prefix`） |
| `ak.self.security_transaction.command.create.v1` | `POST /_arkret/self/security-transactions` | recovery分支只携 `{kind,recovery_receipt}`，一次完整原子提交并返回省略 `recovery_receipt` 的 `{transaction_id,kind,account_id,created_at,completion_attestation}`；rotation 分支冻结原计划，响应只省略 `prepared_plan`。客户端必须用冻结的请求重算并核对 `prepared_plan_digest` 和请求摘要，再复原完整交易并执行全部步骤约束；上下文丢失必须重新读取完整交易。该操作核销 `security_rotation_create` 批准 |
| `ak.self.security_transaction.resource.get.v1` | `GET /_arkret/self/security-transactions/{transaction_id}` | 取完整原Recovery完成结果（含 `recovery_receipt` 与 `completion_attestation`）/原Problem或Rotation进度（暂停态提供本人授权 `continuation_basis`）；不以缓存猜终局 |
| `ak.self.security_transaction.command.continue.v1` | `POST /_arkret/self/security-transactions/{transaction_id}/continue` | 仅用于 1–3 步已过期暂停的 SecurityRotation 凭新 AA 批准（`security_rotation_continue_irreversible_prefix`）续办原事务；拒绝 Recovery、0 步或 4 步终态、未暂停事务及旧 `client_attestation` 请求且零副作用 |

每个首次业务副作用前 MUST 固定 caller 分配的 transaction_id、完整 canonical请求与全部Event/object身份；同完整账号/ID同bytes精确重放，异bytes duplicate_conflict。mnemonic、seed、设备私钥、明文keybag和MLS secret不得进入资源。终态不得新增副作用。

SecurityRotation独立保留：完整typed prepared_plan、`prepared_plan_digest=SHA-256(JCS(prepared_plan))`、accepted_steps连续前缀（最多 4 步）及每步真实耐久效果。prepared_event_unit只用于Rotation，固定operation/request/route/audience的computed view；其request_digest按原已登记suite对exact JCS(request)计算。worker拥有revoke/upload/switch/erase全部四步服务端执行，客户端只观察，不能用continue驱动业务步骤；不再存在第五步 `local_commit` 上报或 `client_step_attestation`。下一步只由kind与prefix长度推导，不增加phase/state/readiness字段。create需AA gate直接高风险认证签发的 `security_rotation_create` 批准，冻结authorizing_device_id；当 1–3 步不可逆前缀因执行窗到期暂停时，Station 在本人授权 GET 中从持久记录推导 `continuation_basis`，continue 仅接受 AA 签发的 `security_rotation_continue_irreversible_prefix` 批准以授予有限新执行窗。任何不可逆步骤后expiry只能暂停新增效果并保留原前缀与对象进度，不能写入永久 `expired`/`aborted` 后复活、回滚撤销或换ID。

## 2. RecoveryTransaction 单次提交

### 2.1 唯一完整原签意图

Recovery create MUST 只接受schema定义的完整 `RecoveryReceipt`。receipt按closed shape携transaction/receipt ID、完整Account、expires_at、recovery_session_id、原session_grant_ref/JKT、policy/version、trust_domain、replacement Device、identity model、previous/new generation、原proof_summary、`recovery_unit={predecessor_commit_id,events:[reanchor,authorize]}`和原本地恢复结果。两slot MUST 使用已有完整EventAdmissionSubmission。此固定PCR unit走原生恢复授权，不存在通用capability action或已登记approval carrier，因此两slot MUST NOT 携带 `approval_signatures`；收到时必须拒绝，不能先剥离再验R，也不得借用self-submit operation或增设通用审批AND层。原policy因子、device quorum、candidate PoP及独立producer proof仍全部验证，不得注入任意步骤或把receipt proof替代它们。

receipt是唯一canonical意图，不另携recovery_intent、prepared_plan、session snapshot digest或terminal outer wrapper。EventId直接来自两slot，不重复携镜像。客户端 MUST 先本地耐久保存完整冻结receipt与candidate私钥再发网络；未知结果不得改签、重加密、换Event、换transaction或恢复旧checkpoint。

producer Event先依现有规则构造和签名，只能用其已登记payload的预分配ID；不得依赖receipt摘要/签名或后发Commit。随后replacement key签receipt：`UTF8("ak.identity.recovery_receipt.signature.v1\n") || JCS(receipt excluding signature_proof)`，所有实际存在optional字段自动签入，不能预先删除提交成员。`receipt_digest=sha256:lowercase_hex(SHA-256(JCS(full signed receipt)))`只在签后计算，不放回receipt。没有transaction_request_digest/prepared_plan_digest或未定义session摘要。

receipt的completed_at仍是设备签署意图时间，不证明实际完成；本地backup/Welcome/outcome声明不证明普通群或PCR内容history-ready。

### 2.2 资格、原子接纳与终局

verifier MUST 从原已verified RecoverySession冻结的candidate key验receipt和两producer proof，不能先要求新key已在accepted设备目录。receipt/session/本次exact内省之间的完整Account/Station/PCR lineage、SessionGrantRef/JKT、policy/proof/context、candidate key/Device、generation、challenge及时间 MUST 逐项相等。签名method按原account binding和candidate overlay核验，不能从caller自报DID URL授权，也不要求基础policy恢复发布DID。

历史proof冻结不能替代首提交时当前policy显式撤销、session/grant有效性、Account允许恢复状态、generation/head与原授权payload digest等门。new generation MUST 为当前previous的checked successor；predecessor MUST 为原session允许的当前PCR head，不得自动把旧Event移到新head。

owning Station MUST 在唯一安全接纳点以完整Account/transaction/session锁及generation/head CAS，验证完整原签、原生恢复因子与candidate proof，然后逻辑原子地保存两Event、同PCR stream位置连续且不同的两StreamCommit、generation advance、replacement active state、session consumption/transaction绑定、outbox、完成结果与CompletionAttestation。公开边界上全部同时可见，任一步失败均无部分恢复效果。两Event各一Commit，不得共享commit_id。

RecoverySession和该终局只有owning Station一个durable owner；Account Authority不得另建可写session副本。部署私有拆分不以共享数据库或跨库事务为前提，不得把未知内部状态当成功。启用内容恢复时，原authorize Commit同切点建立content-history §11.3的episode/fence意图；后续库存和客户端解密不改变该身份终态，也不借旧session续期。

同ID的exact canonical signed receipt（包括signature bytes）只接受一次，持久化同一对 Commit、原 C 与原 R。首次 create 与精确重放均从该终局投影同一短应答，省略 R，不重签。独立 GET 返回完整终局，完成签发仍提交冻结的完整 R。创建端用本地原 R 补全并核全部结构、摘要、时间、代次和连续提交绑定后仅能记录已观察。对外认定已验 C 前 MUST 从原账号站的独立受信方法历史取得 completed_at 有效的 assertionMethod 与公钥，核方法归属并对 C 原签验签，无须先取得 Standard。独立审核提交还需两份原 Commit 和对应历史。缺证不得声称已验，也不得据此开放受限 GET。可凭本地原 R 经既有路径申请完成签发，签发方须另行独立取证、验签及复核当前资格。只比较不含签名的业务字段不充分。未认证或无效签名不得替别人占ID。首次确定性领域失败可固定原请求/Problem以拒同ID换意图；临时依赖失败不制造accepted或永久失败终局。已完成原结果的读取先核当前reader资格，不重跑首次expiry/政策或改写历史；尚未accepted而原窗口过期仍拒绝。

### 2.3 Completion 原件与独立 Standard 签发

CompletionAttestation保留原service Ed25519证明，签名输入为`UTF8("ak.completion_attestation_signature.v1") || 0x0A || JCS(complete attestation excluding signature_proof)`。它绑定完整已签receipt的terminal_receipt_digest、transaction/account/session/receipt/Device/generation、真实连续CommittedEventRef和actual completed_at；删除request/plan摘要。签发方必须为原account.station_id，不能凭caller公钥或裸accepted布尔成立。

`ak.gate.account.recovery_completion_grant.command.issue.v1` 接受紧凑上行请求 `{transaction_id, receipt_digest, initial_session, accepted_device_possession_proof}`（不并行开放第二套 wire 格式），其中 `receipt_digest = SHA-256(JCS(完整已签 R))`。客户端在首发与重试时仍在本地耐久冻结完整 `R` 与首次请求字节。AA 仅依据自身本地配置与 fresh Bound `AccountHandoff` 确定 `issuer_id`、完整 `AccountId` 与唯一原 owning Station，在取材前先核主体、设备选择器、意图与当前 holder；**本操作的每次新鲜外层 holder 证明（HTTP `DPoP`）MUST 在签名 JWT 的 `canonical_request_digest` claim 中携带本次完整正文的 sha256: 小写十六进制摘要（含过期探针），在取材前拒绝仅替换正文**（该证明只证明本次 holder 选择，不把自报 `receipt_digest` 当作 `R` 原件或设备资格）。首次接纳 MUST 经同 Station 既有部署内认证通道向原 Station 一跳承运并独立核验原始 `R` 与 `C`，不要求客户端先拿到 `C`，不能借此新增公开发现/operation 或读取对方数据库。

该承运 MUST 复用已登记的 `ak.self.security_transaction.resource.get.v1` 及其既有typed响应，不新增path、请求体或响应类型。此受限服务器读取只允许已配置并认证的Account Authority通道：从可信配置绑定的issuer MUST 等于原R的 `session_grant_ref.issuer_id`，完整Account的station MUST 为原Station，且资源 MUST 是已完成Recovery。Rotation、未完成资源或不符issuer MUST 拒绝，不能信任caller自报身份。AA收到R+C后 MUST 独立逐字核对完整Account、`transaction_id`、由原 full-signed `R` 重算的 `receipt_digest`、设备原钥、原始绑定、C原签、代次与当前资格；任何失配 MUST 零签发、零占位、不泄露他人资源且不产生可重签指示。历史读取不要求旧recovery grant仍有效，也不替代下述fresh handoff、PoP和当前资格。普通self读取继续按当前reader资格执行。

首次completion需fresh Bound AccountHandoff和覆盖 `canonical_request_digest` 的新鲜 HTTP DPoP。允许新短期holder key不同于原recovery grant，但原receipt/session的历史ref/JKT不变。原replacement identity key必须在current-device判定点对本次新holder作AcceptedDevicePossessionProof，purpose=`recovery_completion_grant_issue`，保留issue分支request/account-handoff字段和≤300秒窗口。`session_intent_digest=SHA-256(JCS({transaction_id, receipt_digest, initial_session}))`；proof签完整closed对象仅省signature；最后`canonical_request_digest=SHA-256(JCS(request))`，由双方对四字段完整正文独立计算，仅用于外层证明与去重，正文携带该派生字段 MUST 拒绝。fresh handoff/HTTP DPoP/initial_session/proof holder JKT必须一致，Device/audience/current generation/revocation必须全部成立。

issuer业务主键 MUST 为`(issuer_id,operation_id,完整AccountId,receipt.transaction_id)`，原fullsigned receipt摘要、首次成功请求bytes、允许的原账号deactivated→active和独立Standard outcome在其自身事务中原子固定。request_id不能被用来重发同一completion；资格未验不能占位，临时取材失败不永久占用。PCR事务与issuer事务分别完成，不共享Coauth/Coland数据库。

exact replay重验fresh handoff同Account/同holder和当前replacement资格，返回相同U/ref；原body中的PoP窗口/旧handoff digest是已验历史，不与新handoff强行逐字匹配。原issuer链已expired/revoked/superseded沿既有session_grant_replay_*终态，不补发或重复reactivate。若原issuer成功但旧DPoP私钥丢失，AA账号已active，走普通accepted-device issue而非改写原transaction。

客户端 MUST 在首次发送前耐久冻结完整completion请求，同holder重试保留原body并使用fresh外层DPoP和当前有效handoff；网络超时、404或普通鉴权失败不证明原请求未被接纳。若尚无成功结果而冻结PoP已过期，issuer MUST 在上述同一业务主键的串行接纳点先检查已接纳结果及未决issuer operation；已有成功按exact replay处理，无法解释的未决状态不得给出可重签判定。仅当确认没有已接纳结果、没有未决operation且原PoP的expires_at不晚于服务器当前时间时，才返回HTTP 401、type=`https://arkret.org/problems/reauthentication_required`及typed `reason_code=proof_invalid`。这个组合在本operation中专指原body已不能首次接纳；所有首次请求在取得同业务键接纳权后 MUST 重验PoP窗口及当前资格并将串行权保持至原子结果提交，确保先前在途旧请求不能在该否定判定之后迟到接纳。客户端仅凭这个精确组合并在本地CAS确认仍为同一冻结body后，才可保留原R、原业务键、initial_session和holder而重签新PoP／请求摘要；其它同码、reason、HTTP状态或detail文本不得触发替换。此否定判定不创建占位或授予当前权限，重新签发仍须全部fresh认证与资格检查。

PCR成功而response丢失，即使旧recovery grant已到期、AA账号仍deactivated，仍可fresh认证并重交本地冻结receipt，让服务取原C完成原账号恢复；不得要求先Standard后GET C，不延长/升级旧recovery grant。已active且有Standard的用户可exact self GET。尚未accepted且旧session过期必须新恢复，历史C不授现在资格。

## 3. SecurityRotationTransaction

固定绑定 revoke Event、新 secret commitment、唯一 `secret_storage`
`backup_rotations[]` 与 `erase_confirmation_digest`。数组恰有一项并必须包含
`previous_series_id`、`new_series_id`、完整 `new_backups[]`、`active_series_event_id` 与完整
`old_backups[]`。该项或其任一 backup id/digest 在 create 后都不得替换。

预留 `erase_confirmation_digest` 必须使用下列非循环 JCS 投影计算；不得把
`transaction_request_digest`、`prepared_plan_digest`、digest 自身或运行时 timestamp 纳入
预留值：

- `erase_confirmation_digest = SHA-256(JCS({schema:
  "ak.backup_series_erase_confirmation_preimage.v1", transaction_id, series:
  backup_rotations}))`。

complete erase confirmation 仍必须回显最终
`transaction_request_digest`/`prepared_plan_digest`；receiver 必须分别核对这些最终引用，并按
上述投影复算预留 digest。这样 outcome 与最终 plan 逐字绑定，同时不形成 request/plan digest
的哈希不动点。

`prepared_plan.backup_rotations[]` 的内嵌 binding 是每项 reserved series/object refs 的唯一 source，并同时保存
closed `new_backup_envelopes: [KeyBackup]` 与 active-series Event prepared unit。envelope 数组必须按
`backup_id` canonical 升序排列且互异；每项的 `{backup_id,ciphertext_digest}` 必须与
`binding.new_backups[]` 逐项相等。coordinator 必须验证每份完整 envelope 的签名、归属和 ciphertext digest，
不得接受开放材料包装或只验证 binding 摘要。公开 transaction/checkpoint 只保存该 typed public plan；
staged account secret、明文keybag、MLS secret与私钥只能留在zeroizing secure-store slot，
且终态必须清除。

```text
revoke
→ upload_new_material
→ switch_authoritative_pointer
→ erase_old_material   （完整擦除确认持久化即原子完成服务端事务；客户端本地激活为纯本地步骤）
```

**人类设备首步。** 创建时按 [设备吊销](../crypto-media/device-lifecycle.md#22-设备吊销) 核对权限。worker 首次写入前在账号锁内复核冻结原件、`authorizing_device_id`、当前世代、发起设备 active 状态、委托链和深度。扣除拟待撤目标及链已无效的设备后至少保留一台可用人类设备，否则 `409 failed_precondition`。旧批准不能授权已待撤设备反向撤销。PCR 提交、`revocation_pending` 及 `accepted_steps` 首步同事务写入，失败不写入。已接纳的首步精确重试恢复原结果。

**AA 短期轮换批准与创建前校验（normative）**：创建轮换事务前，客户端 MUST 先在本地安全存储中耐久保存 staged 密钥并以实际新包与正确恢复输入验证可恢复性（见 [`key-management.md`](./key-management.md)）。创建与续办均经 `ak.gate.account.security_rotation_approval.command.issue.v1`（`POST /_arkret/gate/account/security-rotation-approvals`）在 Account Authority gate 完成直接 fresh 高风险认证后取得短期 Ed25519 签名批准（域 `ak.security_rotation_aa_approval.v1`，签名原像 `UTF8("ak.security_rotation_aa_approval.v1\n") || JCS(approval excluding signature)`）：创建分支固定 `rotation_kind="security_rotation_create"`，其 `request_intent_digest` 覆盖排除批准自身的创建意图，首次完整请求包含该批准并冻结 `request_digest`；续办分支固定 `rotation_kind="security_rotation_continue_irreversible_prefix"`，由 AA 以配置内 `issuer_id`、原 `station_id`、完整 `account_id`、`authorizing_device_id`、`device_generation`、`transaction_id`、`prepared_plan_digest`、Station 推导的 `continuation_basis` 与新执行截止 `execution_window_expires_at` 构造具名续办意图摘要并签入批准。Station 首次接纳时按 `ak.time_tolerance.security_rotation.v1` 核 `approval.issued_at`，核对真实性、严格受理截止、用途与当前资格，并将批准消费记录与事务创建或单次新执行窗原子同写；精确重试恢复首次结果、不顺延窗口，异文拒绝。不得借用 RecoveryPolicy 批文、沿用登录凭据充当批准、从内省推算 `auth_time`、跨库读取或放宽独立 Recovery 入口。

每一步必须以 reserved id、前一步已核实的耐久结果和当前 authoritative state 为 precondition（前两步核原 pointer，第三步后核本事务已切换的新 pointer；无关 PCR head 前进不算漂移，真实漂移停办并提示恢复）。新 pointer 未成为权威状态前不得 erase；erase 已接受后不得切回旧 pointer。**四步服务端终局与本地激活**：仅在 `erase_old_material` 的完整擦除确认持久化时，服务端事务原子完成（`accepted_steps` 恰为 4 步，`terminal_outcome.outcome="completed"`，只读重放，不得续办、过期、撤销或再接第五步）；客户端本地激活完全在本地执行：先验四步终局、匹配本地 staged 材料并耐久启用，再清理暂存（崩溃可重入，材料丢失显式恢复，不得因本地失败重做服务端效果）。

**不可逆前缀与过期续办（normative）**：

- **0 步（`accepted_steps` 为空）**：接纳提案不算撤销；先查清结果，未生效且合法终止时，已有 `revoke_proposal` MUST 原子记录 `revoke_command_outcome.outcome="rejected"`，无提案不得造结果；可合法结束为 `aborted` / `expired`，不得续批。
- **1–3 步（已有不可逆前缀）**：执行窗到期仅暂停新增效果，仍可核账，MUST 保留 `revoke_command_outcome.outcome="accepted"`、原前缀与逐对象擦除进度；MUST NOT 写入永久 `expired`/`aborted` 后复活，亦不得回滚撤销。原 Station 从持久记录推导并在本人授权 GET 中返回 `continuation_basis`（含原请求与计划摘要、已接纳步骤有序摘要、上一执行窗截止 `previous_window_expires_at` 及逐对象 `remaining_work_commitment`，使同停在第三步时“尚欠 A、B”与“只欠 B”可区分；不披露密钥或让客户端填内部工作表）。仅此暂停态可经 `ak.self.security_transaction.command.continue.v1` 凭新 AA 续办批准续办原事务：请求只携带 `aa_rotation_approval`，不并列复制事务 ID、前缀或剩余清单；Station 从路径取 ID，分别校验批准受理期限与新执行截止，并在锁内与权威重算值核对后一次写入批文消费与有限新执行窗（原 `expires_at`、原请求、原计划不变；并发旧依据不得覆盖新窗；同进度多次到期由上一窗截止区分）。每个新效果前重核有效窗、账号、设备资格、代次和该步应有 pointer。
- **4 步（已终局）**：完整擦除确认与 `completed` 原子保存；只读重放，拒绝任何续办或新增效果。

`revoke` 第一步的 proposal 接纳和命令终局是两个边界。治理 Station 接纳计划中的完整 `ak.device.revoke` Event 与 covering StreamCommit 时，必须在同一 durable commit 保存 `revoke_proposal{proposal_event_id,covering_commit_id}`；此时只形成不可变 pending proposal，不得据此计入 `accepted_steps` 或当成 revoked。worker 对 exact proposal 的效果作终局裁决时，必须将 closed `revoke_command_outcome` 与 `accepted_steps[0]`（accepted）或 `terminal_outcome=aborted|expired`（rejected）原子提交。已有 proposal 的 abort/expiry 不得省略 rejected 结果；尚未接纳 proposal 的 abort/expiry 不得制造结果。相同终局精确重放读取首次保存的资源，不同终局或不同 Commit 引用为冲突。该结果只在完整事务、Event、Commit、PCR current 与本地结果 ledger 的同一快照连接核对后进入 [`device-lifecycle.md` §5.5.3](../crypto-media/device-lifecycle.md) 的 `device_status` 折叠；StreamCommit 的十成员签名对象保持不变。

`erase_old_material` 只由 durable transaction worker 执行，没有公开 self HTTP operation；外部客户端
不得调用、驱动或重放 erase。worker 从已保存 plan 构造内部请求，包含 transaction/request/plan digest、
预留 `erase_confirmation_digest`、一条完整 `secret_storage` binding 与当前 `authority_commit_id`，
不携带也不接受 `AuthorizationLease`。worker 必须先验证：

1. transaction当前next step确为`erase_old_material`；
2. 唯一new series及其`ak.key_backup.active_series` Event已accepted且仍是authoritative；
3. target恰等于prepared plan的old backups，任何active、未计划、缺digest或额外backup均拒绝；
4. transaction 未过期、Account 仍 active、`authorizing_device_id` 仍是该 Account 的 current non-revoked device，且
   请求所冻结 basis 确认的 `secret_storage` pointer（new series 与 `series_pointer_revision`）仍逐字是当前 authoritative
   pointer、current `current_device_generation` 未变。任一检查失败都必须在擦除前停线；不得用 create 时的普通
   session 快照绕过执行时 current/revocation 检查。

请求中的 `authority_commit_id` 是首次判定所在 cut 的 provenance，随请求字节冻结，**不**要求等于续跑时的 PCR head：
按 [`key-management.md` §7.6](./key-management.md) 的陈旧判据，同一 PCR stream 上此后出现的无关 Commit 不使已冻结
的 old-backup 清单陈旧，worker 续跑 MUST 复用首次请求字节；只有 pointer 或 generation 改变才在擦除前停线。

worker 的内部 durable 执行结果按 backup kind 保存 `series_records[]`。storage partial failure只能把尚未擦除项标为
`pending`或`failed_retryable`；已经擦除项必须单调保持`erased`，重启或精确重试不得复活、改写
digest或重新加入remaining集合。`request_digest`是完整erase request canonical bytes的SHA-256；
相同transaction id但request digest不同必须`duplicate_conflict`。每个result的
`erased_backups ∪ remaining_backups`必须恰等于plan中该kind的`old_backups`，两集合不相交且均按
backup id canonical升序；`status=erased`当且仅当remaining为空，`reason_code`只允许
`failed_retryable`。只有该series的全部planned objects都确认擦除时，status才可为
`complete`并返回`ak.schema.backup_series_erase_confirmation.v1`。confirmation只含create时已固定
的transaction/request/plan与series bytes；receiver 必须核对最终 request/plan 引用，并按本节
非循环 projection 重算且逐字等于预留 `erase_confirmation_digest`；只有完整 durable confirmation
核对成功后才可原子追加 accepted erase step。partial outcome、单对象 DELETE 响应、日志或本地 flag
都不能推进该 step。

## 4. 故障点要求

实现 conformance 必须在每个远端副作用前后注入 crash、response lost、coordinator restart、
同 id 同/不同 bytes 重试、staged secret 丢失与 terminal replay。任一故障点都只能观察到一个
transaction 和一组 reserved ids。

上述矩阵由`ak.vector.security_transaction.resilience.v1`、
`ak.vector.security_transaction.recovery_terminal_commit.v1`与
`ak.vector_group.security_transaction.v1`固定；runner必须覆盖Recovery A/B与Rotation唯一 `secret_storage`
backup kind，并输出canonical结果digest供第二个独立实现对拍。Recovery 分支还必须证明提交前无任何权威结果可观察、
提交后全部结果同时可观察，且不存在 completed 但未 StreamCommit 或 pending 但已 verified 的中间状态。

正例：pointer switch 已成功但响应丢失；重试查询同一 transaction，继续 erase。

反例：response lost 后创建新 transaction 并生成第二个 revoke Event id；即使最终状态相同也
违反审计与幂等合同。
