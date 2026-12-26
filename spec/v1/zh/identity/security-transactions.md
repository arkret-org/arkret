---
title: 安全事务资源
status: candidate
normative: true
stability: v1
updated: 2026-11-09
---

# 安全事务资源

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

见[`device-trust-and-recovery.md` §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery)。创建 `POST /_arkret/self/recovery-sessions`、读取 `GET /_arkret/self/recovery-sessions/{recovery_session_id}` 与异步提交 `POST /_arkret/self/recovery-sessions/{recovery_session_id}/proofs` 共用以下规则。每次提交先核对未过期且未撤销的 RecoverySession SessionGrant、冻结的 grant 引用与 DPoP JKT 以及会话期限，失权或过期返回 401，禁止回放。仅异步证明提交按 `(recovery_session_id, session_grant_ref, session_grant_cnf_jkt, request_canonical_hash)` 原子保存每次完整请求正文的规范摘要与结果至会话到期。四类证明原像和 `recovery_session_challenge_mismatch` 保持不变。

| 当前条件（按顺序） | 结果 |
| --- | --- |
| 创建 | 首次创建与精确重放唯一成功状态均为 HTTP `200`。首次快照通常为 `pending`，合法内联单因子证明可直接进入 `verified` |
| 异步证明已记录的同摘要 | 原样返回该次确定性失败或 200 `{recovery_session_id, proof_summary}`，不重复计数，即使已进入 `completed` 或 `rejected` |
| `pending` 的新摘要 | 允许纠错或换因子。成功转 `verified`，失败计数加一，达限原子转 `rejected` 并设置 `rejection_reason_code=proof_failed` |
| `verified`、`completed` 或 `rejected` 的新摘要 | 返回 `409 failed_precondition` 与 `recovery_session_not_pending`，不改变状态 |
| 原子 RecoveryTransaction | 仅 `verified` 可进入 `completed`，`rejected` 与 `expired` 不得恢复 |

**创建与重放顺序（normative）**。成功只返回 HTTP `200` 与首次耐久保存的 `recovery_session_state`。读取当前状态使用同一会话的 GET。创建拒绝不占用 grant、请求标识、nonce 或备份解锁额度，不写业务状态，自动重提上限为 0。

1. 先核验当前受限 `recovery_session` grant 及 DPoP 的签名、`cnf.jkt`、方法、目标、令牌摘要和新鲜度。过期返回 `401 auth_expired`，本授权无刷新链，使用 `reauthenticate_or_recover`。缺失、错类、撤销或错绑返回 `401 unauthenticated`，签名无效返回 `401 signature_invalid`。认证失败禁止查询或披露旧结果。
2. 主体不符返回 `403 capability_denied` 与 `recovery_principal_isolation`。归属站或受限授权绑定的候选设备 ID 不符返回 `409 failed_precondition` 与 `recovery_evidence_unbound`。
3. 在串行化边界内按 `(account_id, session_grant_ref, session_grant_cnf_jkt, request_id)` 查已接纳记录。完整请求的规范摘要覆盖候选设备 PoP 和可选内联证明。同键异文先于候选 PoP 复验返回 `409 duplicate_conflict`。同文且 `now >= existing.expires_at` 返回 `401 auth_expired`，禁止复活。否则原样返回首次冻结的 ID、初始状态、挑战、证明摘要（如有）和时间戳，即使后来已验证、完成、拒绝或轮换策略。不得重算策略、重签挑战、重复消费 nonce 或重复预留解锁额度。
4. 同一账号和 grant 已绑定另一请求时，即使原会话已终结或到期，仍返回 `409 duplicate_conflict`。
5. 首次创建核验候选设备的规范 Ed25519 公钥、与 DPoP 密钥分离、完整持钥转录签名及本站已接纳 PCR。失败返回 `409 failed_precondition` 与 `recovery_evidence_unbound`。
6. 按[设备恢复 §5](../crypto-media/device-trust-and-recovery.md#5-pcr-policy-device-recovery)检查有效策略、信任域、世代和发布权限。无内联证明且无可执行发布规则时，返回 `409 failed_precondition` 与 `recovery_publication_authority_invalid`。其它策略、冷却期、方法、上下文、内联验签或时间窗不符使用同一父码与 `recovery_policy_mismatch`。未占用的有效授权可在纠正后以新请求标识和新 nonce 重签或创建 pending 会话。
7. 内联 `(account_id, verification_method, client_nonce)` 一经接纳永久不可复用，跨请求复用返回 `409 duplicate_conflict`。原子登记唯一性、初始快照及策略、发布上下文、独立挑战与适用的备份解锁清单。并发唯一性竞争按上述顺序重读，精确重放仍返回 `200`，三种冲突均使用无子原因的 `duplicate_conflict`。异步证明和恢复交易继续按各自的实时围栏执行。

## 1. 恢复资源与接纳边界

安全事务资源仅承载 RecoveryTransaction。归属站按完整 AccountId 和 transaction_id 固定原请求与终局，精确重试回放首次结果，异文拒绝。禁止向资源提交助记词、私钥、明文 keybag 或 MLS secret。账号权威与归属站不得共享数据库或私钥。

### 1.1 标准操作面

`ak.self.security_transaction.command.create.v1` 接受完整恢复原件。`ak.self.security_transaction.resource.get.v1` 按当前资格读取同一原件与完成证明。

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

issuer业务主键 MUST 为`(issuer_id,operation,完整AccountId,receipt.transaction_id)`，原fullsigned receipt摘要、首次成功请求bytes、允许的原账号deactivated→active和独立Standard outcome在其自身事务中原子固定。request_id不能被用来重发同一completion；资格未验不能占位，临时取材失败不永久占用。PCR事务与issuer事务分别完成，不共享Coauth/Coland数据库。

exact replay重验fresh handoff同Account/同holder和当前replacement资格，返回相同U/ref；原body中的PoP窗口/旧handoff digest是已验历史，不与新handoff强行逐字匹配。原issuer链已expired/revoked/superseded沿既有session_grant_replay_*终态，不补发或重复reactivate。若原issuer成功但旧DPoP私钥丢失，AA账号已active，走普通accepted-device issue而非改写原transaction。

客户端 MUST 在首次发送前耐久冻结完整completion请求，同holder重试保留原body并使用fresh外层DPoP和当前有效handoff；网络超时、404或普通鉴权失败不证明原请求未被接纳。若尚无成功结果而冻结PoP已过期，issuer MUST 在上述同一业务主键的串行接纳点先检查已接纳结果及未决issuer operation；已有成功按exact replay处理，无法解释的未决状态不得给出可重签判定。仅当确认没有已接纳结果、没有未决operation且原PoP的expires_at不晚于服务器当前时间时，才返回HTTP 401、type=`https://arkret.org/problems/unauthenticated`及typed `reason_code=proof_invalid`。这个组合在本operation中专指原body已不能首次接纳；所有首次请求在取得同业务键接纳权后 MUST 重验PoP窗口及当前资格并将串行权保持至原子结果提交，确保先前在途旧请求不能在该否定判定之后迟到接纳。客户端仅凭这个精确组合并在本地CAS确认仍为同一冻结body后，才可保留原R、原业务键、initial_session和holder而重签新PoP／请求摘要；其它同码、reason、HTTP状态或detail文本不得触发替换。此否定判定不创建占位或授予当前权限，重新签发仍须全部fresh认证与资格检查。

PCR成功而response丢失，即使旧recovery grant已到期、AA账号仍deactivated，仍可fresh认证并重交本地冻结receipt，让服务取原C完成原账号恢复；不得要求先Standard后GET C，不延长/升级旧recovery grant。已active且有Standard的用户可exact self GET。尚未accepted且旧session过期必须新恢复，历史C不授现在资格。

## 3. 设备紧急吊销

现世代有效人类设备先签署目标明确的 `ak.device.revoke`，再通过 `ak.gate.account.device_revoke_approval.command.issue.v1` 直接完成高风险认证。AA 对完整 account_id、authorizing_device_id、device_generation、revoke_event_id、issuer_id、station_id、issued_at、expires_at 与 verification_method 以域 `ak.device_revoke_approval.v1` 签名。按 `ak.time_tolerance.device_revoke.v1`，批文最长 300 秒，签发起点仅容忍 30 秒未来偏差，截止点排除。批文置于 EventAdmissionSubmission 的 `device_revoke_approval`，不得放入被签 Event 或用于擦除。

H 在同一 PCR 事务锁内先识别精确重试，再核对原签、批文、当前代次和委托深度，确认扣除目标及失效下游后至少保留一台有效人类设备。批文一次消费、Event、StreamCommit、不可逆 revoked 记录、目标全部 SessionGrant 与未消费 KeyPackage 作废、各群排除通知入队、账号 `secret_storage_rotation_needed` 置位必须同时提交。任一失败全部回滚。终局与随后备份进度相互独立。

## 4. 后续换钥与故障恢复

新签 `secret_storage` 的 `previous_series_ids` MUST 精确等于本次提交生效后仍未完成整系擦除的全部已取代系列，按 UTF-8 字节严格升序，最多 64 项。首次激活用 `[]`，同系重锚照签读取切面的 `retained_superseded_series_ids`，换系再并入原活跃系列。已取代 ID 永久保留墓碑，不得重新激活；已擦除 ID 不得重入新清单。保留原签 `expected_commit_id` 供重验，下一次 CAS 必须取外层 `revision.commit_id`。

换系和整系擦除以相同顺序持有账号备份系列锁和 PCR 权威锁。先按 `event_id` 核对规范事件逐字节相等并重放原 Commit（200 duplicate），或按账号、被擦除系列及 `request_id` 重放原 204，即使此后库存变化亦然。请求自身的 `previous_series_ids` 超过 64 项、重复、未按 UTF-8 字节严格升序或包含新活跃系列，返回 422 `schema_violation`，恢复分类为 `fail_terminal_no_retry`。库存冲突统一返回 HTTP 409，顶层 Problem 为 `failed_precondition`。两者的恢复分类均为 `resync_state_and_rebase`。锁内推导的应签集合超过 64 项时 `reason_code` 为 `superseded_series_limit_exceeded`；容量内与当前全集不符或设备代际陈旧时为 `backup_revision_stale`。指针 CAS 失配保留既有版本分叉语义。失败均零写入。客户端从[备份列表](./key-backup.md#161-自己-station-的-active-series-与有界列表)发现库存，逐项整系擦除，满 64 项须先擦除至少一项。并发擦除导致陈旧或指针 CAS 失配时，仍有权的设备只需重读指针并重签一次，无需擦除。两类恢复均复用已上传的新系列，无须重传。

存活设备生成新 secret_storage 系列，PUT 后验证覆盖和实际可恢复性，再以 `ak.key_backup.active_series` 的 `expected_commit_id` 比较并交换。并发失败者重读当前指针，未获胜的候选不构成已取代系列。

`POST /_arkret/self/keys/backups/erase` 的单包分支以 backup_id、挑战和证明绑定原包。整系列分支用 request_id 和 superseded_series_id。归属站在同一备份锁内复核当前账号和设备资格，后台清理也须绑定现世代授权。要求该系列属于同账号 secret_storage、具有已获胜的取代记录且与当前活跃指针不同。不得删除活跃系列、未被取代的候选或 content_epoch_root_deposit。一次事务擦除该系列全部残包并记录终局。仅当本次吊销对应的全部旧材料清理完毕且没有更新的吊销时清除标记。失败保留标记，重试不得恢复设备权限。

验证向量为 `ak.vector.security_transaction.resilience.v1` 和 `ak.vector.security_transaction.recovery_terminal_commit.v1`。
