---
title: MLS KeyPackage Lifecycle & Cross-Station Claim
status: candidate
normative: true
stability: v1
updated: 2026-12-28
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. MLS KeyPackage Claim API

MLS KeyPackage 使用专用的 single-use claim API 承载异步单次入群握手。

本节 self 与 peer HTTP operation 的闭合 DTO schema 见 [`schemas/keypackage-operations.schema.json`](../../artifacts/schemas/keypackage-operations.schema.json)。OpenAPI 与 `sync/service-http-binding.md` 的字段表 MUST 引用同一 schema fragment；不得再以开放 `OperationRequest` / `OperationResponseBody` 作为这些安全敏感路径的 generated-SDK 契约。

推荐操作：

```http
POST /_arkret/self/keys/keypackages/upload
POST /_arkret/self/keys/keypackages/claim
POST /_arkret/self/keys/keypackages/consume
POST /_arkret/self/keys/keypackages/revoke
POST /_arkret/self/keys/keypackage-claims/resolve
POST /_arkret/peer/keys/keypackages/claim
POST /_arkret/peer/keys/keypackage-claims/resolve
```

补货发网前原子保存整批候选、受保护私钥、规范正文及端点授权实例。丢答在 24 小时内以新鲜传输证明重放原正文，不另造第二批。H 先核当前身份、同一活跃授权实例及披露资格，再按主体、实例、操作与完整正文摘要串行查账。首次整批校验并永久排重，任一失败全部零写；库存与 accepted_count 及可选原序引用同交。至少保留 24 小时。命中只回原回执，即使已领、消费、撤销或过期也不重新入库或暴露余量。换代拒绝，窗外停止自动重放，排重不失效。

`upload` 请求字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `actor_id` | ActorId | required | 完整主体唯一来源。账号从 account_id 取 principal 和 Station，Realm 设备另核安装和实际作用域。禁止顶层 principal_id 和 intended_scope。 |
| `endpoint` | EndpointId | required | 已授权设备或 Agent 运行端点。Realm actor 仅允许设备。 |
| `agent_key_authorize_event_id` | Event id | conditional | 仅当 endpoint.kind 为 agent_runtime 时必填，与方法共同绑定当前授权。设备禁止携带。 |
| `keypackages` | `object[]` | required | MLS KeyPackage 与 metadata；每项 MUST 带 unique `keypackage_id=ak:mls:kp:<uuidv7>` 和 `keypackage_ref`。前者是 registry 已注册的 Arkret MLS profile typed identity，后者绑定完整 KeyPackage bytes；不得把 `keypackage_id` 降格为 non-typed opaque string。 |
| `endpoint_auth_bundles` | array | conditional | 端点授权引用未缓存时提供完整证明字典。 |

### 1.0 KeyPackage 写路径签名 transcript（normative）

普通与 last_resort 包生成时一律按 `ak.time_tolerance.mls_key_package.v1` 从生成时刻回溯 RFC 9420
`LeafNode.lifetime.not_before`，不得截断至证书起点、顺延 `not_after` 或从跨度中扣除回溯时间。
验证方不再添加偏差，端点真实授权仍独立按 EndpointAuthBundle 检查。

**Last-Resort 寿命。** 高安全组织和隔离主权网络 MUST 禁用兜底包。标准部署协商启用后，上传与领取均须检查 `last_resort_only=true` 的 RFC 9420 LeafNode Lifetime（Unix 秒）满足 `0 < not_after - not_before <= 2592000`，并换算为同一时间单位核对 `not_after` 不晚于端点能力证书截止。任一包违规，整批上传返回 `422 schema_violation` 且不写入。仅在 `[not_before, not_after)` 发放，证书失效即停发。在线客户端剩余不足七天时用新 HPKE 密钥替换，到期后上线立即更换。

上传请求通过认证和结构检查后，逐包核 [原生证明公钥资格](../conformance/encoding.md)。叶签名钥不合格导致必要证明无效时，MUST 返回通用 `401 signature_invalid`，不披露细因，整批零写入，库存和投影均不变。套件不支持仍报 `unsupported_ciphersuite`。

上传和撤销均依赖操作登记的已认证传输与当前端点授权，不接受额外的批次签名。上传站 MUST 在同一原子提交前逐包解析完整 RFC 9420 TLS 编码，分别校验 LeafNode 与 KeyPackage 原签、完整 Credential、有效期、唯一性、初始化公钥、套件和扩展。必须由登记的当前设备钥或精确 Agent runtime 授权钥签署，设备请求的 `endpoint.device_id` 必须等于当前已认证设备，禁止以会话持钥证明替代 MLS 原签。逐包验证 `keypackage_ref` 等于完整原始字节的 SHA-256。声明的能力、期限与可复用属性不得扩大签名原件的语义，只有原件证明可复用时才允许 `last_resort_only`。拒绝旧包重入、引用改绑与重复条目。任一条目无效时整批拒绝，库存和投影均不改变。

撤销只允许当前已认证设备或具备当前授权的 Owned Agent Runtime 操作本端点的库存，具体范围按下文撤销规则执行。会话失陷可能影响这些包的可用性，不赋予伪造包、撤销他人包、回滚既有领取或代签核销的资格。

核销仍需接收端耐久回执。Ed25519 签署 `UTF8("ak.mls.recipient_durable_receipt.v1\n") || JCS(receipt 删除 signature)`，使用原接收端在该授权实例下的登记钥。Station 的核销结果使用独立签名，不能互换。实际缺席的可选项不得补 null。`ak.vector.crypto.keypackage_write_transcripts.v1` 分别覆盖上传、撤销的封闭请求和核销的逐字节签名。

### 1.0.1 统一 claim requester authorization 与重放闭包（normative）

`ak.self.keys.keypackages.command.claim.v1` 与 `ak.peer.keys.keypackages.command.claim.v1` MUST 消费同一个
`keypackages_claim_request_body`。requester 必须携带 本章领取授权定义的 closed
`device | agent | realm_device` `requester_authorization`，并签名 exact unsigned request 与
`service_binding`；普通 Human 入群的合法提交站仅凭已核验的 J（target_membership_commit_id）及精确目标申请，无需本人私件。

**通话领包（normative）**。`claim_kind=call_participation` 与 `{kind:"call",parent_scope,call_id}` 双向绑定。`target_membership_commit_id` 指向当前活跃腿获胜的 roster join 提交。请求只指定该腿的一台设备或一项 Agent 授权，禁止复用聊天组的直接会话、入会许可、叶分配和兜底包。治理站与领包站在实际放行时均须核对父流、通话名册、请求者和目标端点当前资格及持钥修订。已离开后重入必须以新加入提交领取。通话 Welcome、持久回执、名册和组材料的读取与验证均绑定同一完整通话作用域，失权后不能凭历史领取资格继续读取。通话组不进入聊天备份与历史恢复。

**完整领包目标（normative）**。self、peer 和 MIMI 共用的请求、原签领取回执及逐包证明仅以 `intended_scope` 定位。普通协作、Direct 和 Realm Actor 使用所属 Realm，个人 Sidecar 仅在 H 本地 `self` 接口领取，使用 `{kind:"realm",realm_id}`（跨站 `peer` 入口一律按反枚举合同拒绝）。H 在同一切面核验完整主人、已确认 Agent 名单与本次准入世代（或同主设备显式 `sidecar_device_allocation` 绑定的准确设备、PCR `device_generation`、当前组状态与最新 `permission_commit_id`）、端点授权与已激活的聊天组。未就绪者可为本次 Add 领包，但领取不构成读取或实时发言资格。

原请求签名、request_digest 和回执都绑定该目标。按 [Realm §2.2](../models/realm-and-space.md#22-realm-与-mls-group) 从精确作用域派生 `mls_group_id`，保存意图和分配前分别核验。不能从 opaque ID 反推或补填范围。重试与只读结果必须沿用原签；改变范围即为新意图。每条 Welcome 与清单的 `effective_scope` 必须等于原意图及 Commit 的实际作用域。

此字段仅补完整定位，不创建activation、membership、Add、内容读取或历史披露权。
它只沿既有认证私密claim／原签结果交付；不得增加公开group-ID→scope查询或公开私有库存，
Agent恢复库存不得由此混入controller其它私有scope。既有原件、Welcome、consume与winning结果仍须独立核验；
claimed／expired／revoked或unknown都不能单独证明不存在已接受的Add或旧leaf。

`service_binding` 必须显式绑定稳定的 source/destination Station DID。trust domain 属于部署态 transport
坐标，不进入 participant transcript；source Station 必须从已验证的 ServiceResolution + ServiceDescribe
取得双方 trust domain，并由外层 RFC 9421 signature/header 绑定。self Station
先按当前 session/controller、device generation 或 Agent runtime authorization 验证 participant signature，再从
`intended_scope` 的 current accepted membership ActorId routing projection 重建并逐字核对 destination。local claim 的
source/destination 相等，但仍走同一 authorization、receipt 与 destination-authority CAS；remote claim 必须把原
canonical body byte-identical durable relay 给 destination，不得由服务代签或改写 participant authorization。

authority 以 `(source_id, claim_request_token)` 建唯一 ledger，并在同一线性化点写入 exact request digest、
KeyPackage CAS 与 byte-identical terminal outcome。同 id+digest 只返回第一次结果；同 id 不同 digest 在 inventory
lookup 前拒绝。不确定结果按 §1.2.3 使用相同请求号与完整原命令字节重放；仅持请求号及原摘要或观察 pending 时用
`ak.peer.keys.keypackage_claim.read.resolve.v1` 查询。unknown 后仍需找回原命令并通过有效期与当前准入门才能首次执行。local/remote 成功均返回同一个
`peer_keypackage_claim_receipt`；local receipt 的 source/destination 相等。self 申请者持久化完整原签请求，以 `claim_request_token` 与相等的 `Idempotency-Key` 在 `ak.self.keys.keypackages.command.claim.v1` 精确重试。原站先重验当前会话／受管设备认证、调用者本地授权与作用域成员路由：凡原站已耐久受理该精确 `(claim_request_token, request_digest)` 而尚未取得终局结果（含跨站中继待发／在途／回包丢失、目标站 peer 账本处于未决等待，或同站等待远端治理复制追平），`ak.self.keys.keypackages.command.claim.v1` MUST 统一返回 HTTP 503 `temporarily_unavailable`（恢复类别 `retry_exact_backoff`，可选 `Retry-After`／`retry_after_ms` 仅按来源站本地退避计划给出）；该等待响应只表达来源站已受理且未获终局，正文形状、头部与时序 MUST NOT 回显或区分目标站内部子状态，pending 期间绝不分配第二份 KeyPackage。调用方收到 503 `temporarily_unavailable` 时，仅可在原 `expires_at` 与本地重试预算上限内重放逐字节相同的原签请求、原 `claim_request_token` 与原 `Idempotency-Key`；复用同一 `claim_request_token` 提交不同请求摘要在读取任何目标状态前返回 HTTP 409 `duplicate_conflict`；原未决请求到期仍未获分配或目标权威确认不可分配时，精确重放收敛为终局 HTTP 400 `invalid_request`（`reason_code=claim_failed`，恢复类别 `fail_terminal_no_retry`）。调用方收到终局 `claim_failed` 时 MUST NOT 在同一领取意图下自动换发新 `claim_request_token` 重签重试，也 MUST NOT 通过解析 Problem `detail` 文本猜测等待或失败原因；仅在核实新的合法业务前提成立后才可发起全新请求。self 的领取查询仅供确切收件端。

`claim` 请求字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `claim_request_token` | `base64url` | required | 至少 128-bit CSPRNG 随机 object identity；它同时是 `Idempotency-Key`、durable ledger key 与 claim-envelope challenge 的唯一随机值，uncertain outcome query 必须复用。 |
| `target_account_id + target_device_ids` | `AccountId + array<id:device>` | conditional | Human-device target branch；完整账号与至少一台设备共同出现，并与 Agent selector 互斥。携 `target_keypackage_ref` 时恰一项。 |
| `target_agent_account_id + target_agent_verification_method + target_agent_key_authorize_event_id` | typed tuple | conditional | Agent target branch；三项同时出现，`target_agent_account_id` 必须满足 station_id == service_binding.destination_id == Destination-Service-ID，限速与账本均用完整账号，Event/method 为 current accepted authorization。 |
| `intended_scope` | `MlsEffectiveScope` | required | 获准的 Realm、独立私人流或通话专属组。 |
| `requester_account_id` 或 `requester_actor_id` | AccountId 或 realm_actor | required | 请求原文和未签名投影均二选一。device、agent 使用完整账号且 station_id == service_binding.source_id == Source-Service-ID。realm_device 只用完整 Realm 主体。 |
| `required_capabilities` | `string[]` | required | 需要的 content / MLS / policy profile。 |
| `mls_group_id` / `claim_kind` | typed | required | exact MLS group 与 closed purpose。 |
| `target_membership_commit_id` | `id:stream_commit` | optional | 收件人在目标 Realm 当前有效 join 的已接纳 `StreamCommitId`；进入 `requester_authorization` 签名、`request_digest` 与每条 `keypackage_claim_attestation`。凡成员在目标 scope 存在前序离群记录后的重新入群 Add 必带，出现时 G 在接纳事务核当前有效 join Commit，H 按 §1.2.2 的副本条件核验。 |
| `expires_at` | `datetime` | required | claim 有效期。 |
| `requester_authorization` | closed XOR | required | 本章的 device 或 agent participant signature。 |
| `service_binding` | object | required | exact source/destination service DID；participant 不签部署态 trust domain。 |
| `leaf_allocation` | `mls_leaf_allocation` | optional | 普通协作群已入群 Human 设备的首叶与同端点换叶许可原件；与 `target_membership_commit_id` 共现，禁止用于 Sidecar、Direct 或通话。 |
| `sidecar_device_allocation` | `sidecar_device_allocation` | optional | 个人 Sidecar 同主另一台已授权人类设备的显式入树分配绑定；仅限 H 本地 `self`、`claim_kind=realm_membership`、单设备 `target_device_ids` 且禁 `last_resort_allowed=true`，随完整未签名请求进入 `requester_authorization` 原签与 `request_digest`。 |

`claim` 响应字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `claims` | `object[]` | required | 每个 claimed KeyPackage 的 `claim_id`、`keypackage_ref`、完整 `keypackage` bytes、closed endpoint binding、expiry、capabilities 与单条可移植 `claim_attestation`（`keypackage_claim_attestation`，由目标服务在 `claimed_at` 按 `UTF8("ak.keypackage_claim_attestation.v1\n") + JCS(去掉 signature)` 签署，独立绑定该条 KeyPackage 的 `leaf_signature_key_base64url`、端点授权、`requester_actor_id`、`target_membership_commit_id`（若有）及目标群坐标，不泄露同批次其它 KeyPackage）。`claim_id` 是 claim 服务在首次原子接纳时分配的 `KeypackageClaimId`（`ak:keypackage_claim:<uuidv7>`），与 Welcome 的 `keypackage_claim_id` 逐字节相同；同一原始 claim 幂等重放返回同一个 ID，不能重新分配。upload endpoint signature 只在发布准入时验证；claim record 不复制无法从该 record 重建前像的签名。 |
| `claim_receipt` | `peer_keypackage_claim_receipt` | required | destination authority 签名；local source/destination 相等。 |
| `endpoint_auth_bundles` | array | conditional | 用户端点引用未缓存时必须提供的证明字典。 |

每条 `keypackage_claim_record` 的 `actor_id`、`endpoint` 和 `authorization_event_id` 必填且与内嵌 `claim_attestation` 逐字相等。设备仅绑定完整 Account 或 Realm actor，Agent 仅绑定完整 Account，核对账号、运行方法与当前授权事件。

成功体的批次令牌仅取自已验签 `claim_receipt`。申请者 MUST 对照冻结原请求验证令牌、源站、目标站及请求摘要。接收者按 Welcome 的 `keypackage_claim_id` 读取首次接纳原件，验证目标站身份与历史签署方法、批签和完整 `claims_digest`，按 claim_id 唯一定位后验单包签名。双方均须逐项确保 `claim_attestation` 的 `claim_request_token`、`request_digest` 与批签一致，并核对端点授权实例、KeyPackage 引用和作用域。接收者核验获胜 Add 与 Welcome、原子持久化安装结果及核销意图后才可使用已验令牌签署 consume。

回执必填 `recipient_actor_id` 与 `recipient_endpoint`，逐字等于 Welcome 对应成员及领取记录的主体与端点。`authorization_event_id` 必须等于领取记录授权事件。Realm 主体只能使用设备。仅从 `signature.verification_method` 取签名方法并与已授权端点核对。

`consume` request MUST validate `schemas/keypackage-operations.schema.json#/$defs/recipient_mls_durable_receipt`。请求体就是接收端签署的 recipient_mls_durable_receipt，域固定为 ak.mls.recipient_durable_receipt.v1，唯一含义为已持久安装并请求核销指定领取。安装事务原子保存可重放意图，提交后才可发送。授权传输方仅可按已登记路径原样转交，不得代签。回执内 claim_request_token 标识批次，逐包 `claim_id` MUST 与 accepted Welcome 的 `keypackage_claim_id`、claim outcome、durable ledger 记录和 consume receipt 完全相同，不能用自由字符串或私有映射代替。owner principal、KeyPackage、Welcome、完整 effective scope、MLS group、epoch、recipient service 与 closed device/Agent signer branch 全部从签名覆盖的 durable receipt 读取，有 Strand 时从已接受的 Welcome 与所属流治理事实派生，不得在 command 另设 selector 或坐标镜像。`user_session` 只承担 endpoint 访问控制与限流：human device 与 Agent branch 的 session actor 必须匹配完整 recipient_actor_id。consume admission MUST 逐字绑定 consume signer、durable receipt、Welcome recipient、exact claim record、KeyPackage signer 与 endpoint authority。`recipient_durable_receipt.welcome_digest` 是接收方从自己 recipient queue 取得的完整 closed `MlsWelcomeDelivery`（含 `producer_proof` 在内的全部实际存在成员）的 RFC 8785 JCS bytes 的 SHA-256，以带 `sha256:` 前缀的小写十六进制表示，v1 没有其它 digest suite。Station 复核 consume 时只与 §1.2.3 写在该 claim ledger 记录上的 Welcome 绑定和 claim record 逐字比较：`welcome_delivery_id`、`welcome_digest` 等于绑定的 `welcome_id` 与 delivery digest，`mls_epoch` 等于绑定的 `commit_event_id` 所指 accepted `ak.mls.commit` 的 `next_epoch`；`claim_request_token`、`keypackage_ref`、signer 分支的 recipient endpoint 与 `mls_group_id` 等于 claim record 及其原 request。签名回执的 `effective_scope` MUST 与 Welcome 的 `effective_scope` 及原 claim 的 `intended_scope` 逐字段一致。Sidecar 只取自身 `realm_id`，不引入来源项目或 PCR 坐标；Account／Agent 的 `recipient_id` 等于本 Station；Realm actor 的该字段等于原 claim receipt.destination_id，
由当前治理站按§11的完整移交证据验证。Station 不读取 recipient queue 行，因此 consume 与该 Welcome 的 ACK 之间没有先后约束。绑定与重放按下述顺序判定。`keypackage_consume_receipt`（用于 durable ledger、peer `consumed` 结果与 handoff 私有状态）顶层只携 service 新生成的 `request_digest + consumed_at`、完整 `recipient_durable_receipt` 与 service signature；普通包只有在single-use claim转入consumed后签发，last-resort包则只终结该exact claim audit并保持KeyPackage published。仅对 `ak.self.keys.keypackages.command.consume.v1` 成功响应，`keypackages_consume_response_body` 返回闭合两成员 `{consume_receipt, consume_signing_key}`：其中 `consume_receipt` 为省略 `recipient_durable_receipt` 的 4 字段投影（`{domain, request_digest, consumed_at, signature}`，仍对完整 5 字段 `keypackage_consume_receipt` 验签，不是新签名域），`consume_signing_key` 复用 `{verification_method, public_key_base64url}`（仅对该认证响应内本回执有效，普通端点不在 consume 路径调用 `open_service_resolution`）。客户端 MUST 以本地已冻结的完整 `recipient_durable_receipt` 补回完整 5 字段回执，校验 `request_digest == sha256(JCS(D))`、`signature.verification_method == consume_signing_key.verification_method`、签发站身份匹配（Account/Agent 匹配自身 Station/`D.recipient_id`；Realm Device 匹配接纳本次核销的治理站任期）并以 `consume_signing_key.public_key_base64url` 验签完整 5 字段回执通过后，才可删除本地 pending consume 记录。若持久化失败，runtime MUST NOT 调用 consume；若 consume 响应丢失，必须以同一 signed typed request 幂等重试。服务端 MUST 从 durable terminal ledger 返回首次签发的同一 receipt，不得重新签名；request_digest 取完整含原签请求的 JCS SHA-256，按回执内 claim_id 唯一核销，异摘要冲突。对于 Direct Conversation，服务端还必须从 accepted Welcome 与 immutable binding 重新派生 Realm、Strand、MLS group 与 epoch；任何不一致均 fail closed。`revoke` request MUST validate `#/$defs/keypackages_revoke_request_body`；以认证主体的当前 endpoint 撤销所属未领取单包、批次或 last_resort_only 兜底包，已发领取记录仍按各自账本核销。与 upload 一样，当且仅当 endpoint.kind 为 agent_runtime 时携带 agent_key_authorize_event_id，逐字核实当前授权与方法。禁止控制者或策略服务代发。按 (authenticated actor_id, endpoint, current authorization_event_id, canonical_hash) 幂等，按原持有者与授权实例原子保存变更和首次结果。两者精确重试用新传输证明，重验当前认证和披露权。禁止由 disposal 或 read.claim 推断成功，丢失证据不得重做不可逆效果。运行钥替换、撤销或终止立即阻断原授权新领取，暂停阻断新使用；不得等清库存或提前推断销钥。

**核销顺序**。以 D 表示原签接收回执。服务端依次执行以下步骤，首次命中即返回。所有失败均不得改变领取、绑定或核销状态，不签发回执，不提前处置密钥。

1. 在读取领取之前检查传输与请求。Human Device 与 Owned Agent 使用 SessionGrant 和 DPoP，受管 Realm Bot 或网关 Device 直连当前治理站，按 `ak.http_signature.scenario.applet_managed_device.v1` 验签。认证缺失、失效、时窗或传输签名错误为 401，账号受限或无操作权限为 403。超限为 413，非法或非规范 JSON 为 400，D 不闭合、方法静态投影不符或 Realm 搭配运行端为 422。
2. 认证的完整 Actor、端点和绑定的运行钥授权事件与 D 不符，返回 403 capability_denied。加锁复核 Human 当前 PCR 设备，Agent 当前授权事件、控制人及活跃门，或 Realm 的当前安装代际、无 runtime 围栏、owner 与 governance 双 active、当前 control_generation 的 active_endpoint_keys。旧实例撤销或替代为 403 endpoint_revoked_or_fenced 与 device_unauthorized。Agent 暂停或停用分别为 agent_paused、agent_deactivated。当前未撤销实例在 `now >= effective_expires_at` 时按[运行钥授权门](../identity/agent-key-lifecycle.md)返回 403 endpoint_revoked_or_fenced 与 agent_key_authorization_expired，恢复类别 reauthenticate_or_recover，不自动重试，禁止查领取。同钥续权后，新会话携旧回执仍返回 403 capability_denied，换新事件重签却指向旧领取时在第 3 步返回同形 404 keypackage_unknown，旧领取永久不可消费。用当前方法验 D，Ed25519 失败为 401 signature_invalid。
3. 按[治理交接](../extensions/realm-actors.md)只读唯一已激活写者的账本。交接未激活或暂不可读为 503 revision_unavailable。未知、已过保留期且无记录、领取主体或端点或授权事件不符，同形返回 404 keypackage_unknown。
4. 已核销时先比较 `sha256(JCS(D))`。相同返回 200 和原冻结签名及签时公钥，不因随后绑定变化重算。不同返回 409 keypackage_already_consumed。若 G1 签发领取、G2 接纳核销、G3 接管，D 保留 G1，G3 交付 G2 原件。
5. 首次核销逐项核对上述静态坐标（含原站、批次、包、完整作用域和重新派生的 MLS group）。静态错配、已有确定否定终态 `unaccepted_expired` 或 `closed_invalidated`、已证实无获胜提交，均为 409 failed_precondition，原因 `keypackage_welcome_binding_mismatch`。
6. 其余仅缺 Welcome 绑定时返回 409 failed_precondition，原因 `keypackage_welcome_binding_pending`。绑定已建立但投递 ID、摘要、next_epoch 不等或 `committed_at >= claim_attestation.expires_at` 时返回上述 mismatch。全部通过才原子核销并冻结完整五字段回执与签时依据，返回 200 投影。

接收端持久安装后按 claim_id 在首次发网前持久冻结 D。超时、429、5xx 或 pending 均保留原签和 durable_at，退避后仅更新传输证明，禁止内联重试。mismatch、异摘要已核销、404、422 或永久失权必须隔离待核销记录，禁止自动重签、推断成功或据此销钥。仅重建和验证原签成功方可清除。

核销签发依据 MUST 与首次账本原子冻结，含签发 Station、可核对的接纳任期和截点、签时 assertionMethod 解析依据、有效区间及原公钥。当前披露门通过后，受信站按原记录复核任期、用途、有效期与完整 F 原签，再投影原签及对应公钥。领取方、现任站、verification_method 字符串和墙钟均不能单独确定原方法。交接边界同刻以已接纳的冻结截点和唯一写者归属为准。缺证或冲突不得成功、重签或再次核销。普通端从已认证路由同包取得签时方法，核完整请求、签发方约束和原签，不为此增加回查。独立审核仍须验证历史。

`claims/query`（`ak.self.keys.keypackage_claim.read.resolve.v1`）是 KeyPackage 持有者读取自己被领用记录的唯一只读面。request MUST validate `#/$defs/keypackages_claim_query_request_body`，response MUST validate `#/$defs/keypackages_claim_response_body`：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `claim_id` | `KeypackageClaimId` | required | 待读取 claim 的 `ak:keypackage_claim:<uuidv7>`，与 Welcome 的 `keypackage_claim_id` 逐字节相同。 |

响应是该 claim 所属 claim request 首次原子接纳时序列化的**同一份** `keypackages_claim_response_body` bytes（全部 `claims[]` 与 destination 签名 `claim_receipt`），不重新签名、不裁剪 `claims[]`；一次 claim request 只指向一个完整 Account、Agent 或 Realm actor，因此其余 claim 同属该精确主体；披露仍限获准 endpoint。Human、Agent 或 Realm 设备均须核对完整 actor_id、endpoint 与 authorization_event_id。Agent 必须同时匹配 principal_id 和 station_id。未知 `claim_id`、不属于调用方 endpoint、Agent authorization 已被替换、或 ledger 已按 §1.2.3 过了可查询保留期的 claim，统一以 `keypackage_unknown` 拒绝，不区分原因。接收端从返回的 outcome 按 `claim_id` 取出 claim record，重算 `claims_digest`，以 Station 自身 service key 验 `claim_receipt` 签名，再按下文对照 Welcome、winning Add Commit 与 current endpoint authority；本操作只读，不改变 claim 或 KeyPackage 状态。

规则：

- 对普通 single-use KeyPackage，`claim` MUST 原子地把 KeyPackage 从 `published` 转为 `claimed`。协商启用的 `last_resort_only=true` 包是唯一例外：包本身保持 `published`，每次领取只追加独立 `keypackage_claim_record`（见 [`encryption-and-audit.md` §2.6.2](./encryption-and-audit.md)）。
- 普通单次包的同一 `keypackage_ref` 不得被多个 active claim 使用；可复用包遵守前款的独立 claim 规则。
- 过期、撤销、设备被移除或 principal control state 失效时，服务 MUST NOT 向新领取返回该 KeyPackage。已获胜原领取的私有读取另按 §1.2.5。
- **registered `required_capabilities` ⊆ signed LeafNode `capabilities`（normative subset rule）**：claim request 中每个 `required_capabilities` 值 MUST 是 [`keypackage-capability-registry.json`](../../artifacts/registry/keypackage-capability-registry.json) 的 active 行，且集合 MUST 是被领取 KeyPackage 的 signed LeafNode `keypackage_capabilities` (`0xF1C1`) 的子集；外层 upload / claim record `capabilities` 必须与该 LeafNode 列表逐项、逐序相等。形状合法但未登记的发布值保留为 unsupported，永远不得满足 required 集合。任何未登记 required 值、`required_capabilities ∖ signed_leaf_capabilities ≠ ∅` 或 outer / LeafNode 不一致的 claim MUST 被服务端拒绝（与其它 claim 失败一致使用统一不透明错误码 `claim_failed`，服务端内部审计统一归入既有 `keypackage_capability_overreach` 类别并记录具体 predicate）。该 claim 检查只是领取前置；committer 还 MUST 按 [`encryption-and-audit.md` §2.6](./encryption-and-audit.md) 把群实际要求写入 `required_keypackage_capabilities` GroupContext extension，并在 Add / Update / Join 时复核。
- Station device/key surface 在 claim 成功响应中返回完整 `keypackage` bytes、`capabilities` 与 claimed endpoint 的 trust binding，不返回同体 digest 回声。普通 device 携带该设备 accepted `ak.device.authorize` 的 `device_authorize_event_id`；Agent 携带当前 accepted `ak.agent.key.authorize` 的 `agent_key_authorize_event_id`。两者 MUST 精确 XOR。Consumer MUST 从 exact claim record 的完整 bytes 重算 KeyPackage digest、从 signed LeafNode 重算并核对 capabilities，再将这些值与 claimed endpoint、current authority、group requirement 逐字绑定。独立的 `MlsWelcomeDelivery.keypackage_claim_id` 只指向同一 claim ledger 项；Welcome 不复制 digest、`claim_ref`、`claim_envelope` 或 `claim_receipt`。接收端 MUST 在解密前以 `ak.self.keys.keypackage_claim.read.resolve.v1` 从自己 Account Station 读取该 claim 的 exact outcome，确认该 claim、destination receipt、签名投递对象、accepted winning Add Commit 与 device/Agent current authority 一致，防止替换 KeyPackage、扩大能力集合或复用旧 authority；读取失败时 MUST NOT 解密该 Welcome。
- `MlsWelcomeDelivery.producer_proof` 使用专用 `ak.mls_welcome_delivery_signature.v1` 上下文，签署除 proof 自身以外的 exact delivery object。producer 的 requester 身份、closed endpoint 与 authority 由 Commit Event、claim ledger 与已接受的 current projection 校验；不得把 recipient KeyPackage 的 authority 当作 requester 的签名身份，也不得在 Welcome 上增加旧 `claim_envelope` 分支。
- 每次成功 claim 的目标服务 MUST 在同一原子事务内为每条 `keypackage_claim_record` 签发 `claim_attestation`（`keypackage_claim_attestation`，签名输入为 `UTF8("ak.keypackage_claim_attestation.v1\n") + JCS(attestation 去掉 signature)`，`claimed_at` 与 `claim_receipt.claimed_at` 逐字相等，`expires_at` 等于 `min(request.expires_at, claim_receipt.expires_at, record.expires_at)`，原请求携 `target_membership_commit_id` 时逐字复制，否则省略）并签发批次级 `peer_keypackage_claim_receipt`，在 durable ledger 保存；same-service claim 也使用同一类型，且 `source_id=destination_id=current authority`。`claim_request_token`、`request_digest`、`claims_digest`、exact unsigned request 与 source/destination service 均进入 receipt 签名 transcript。Welcome delivery 仅以 `keypackage_claim_id` 引用同一 claim，不在 delivery 内复制 receipt 或 `claim_attestation`；转发站提交跨站 Add 时按 [`encryption-and-audit.md` §2.2.2](./encryption-and-audit.md) 在 `authority_forward` 的 `mls_add_claim_sources[]` 携带单条 `claim_attestation` 与 `claim_issuer_resolution` 供治理 Station 在接纳事务内离线核验并冻结名册；收件站（claim destination）仍在 replica 事务内从本地 claim ledger 复核 receipt、实际 claim、`target_membership_commit_id`（存在时）与端点授权，接收端经 `ak.self.keys.keypackage_claim.read.resolve.v1` 独立复核。
- Self 和 peer 仅可在读取目标前，对请求自身不支持的套件报告 `unsupported_ciphersuite`，或在请求显式允许最后手段而服务未声明支持时报告 `last_resort_not_supported`。目标停用、库存套件、池亲和性、轮换要求和领取限速均须折叠为 `claim_failed`，不得输出内部原因。
- `claim` 失败响应 MUST 对不存在、不可见、无可用设备、policy denied、subset-rule 违反（§上条 `keypackage_capability_overreach`）、过期与已撤销状态做反枚举处理。所有 deployment profile 的对外错误码 MUST 合并为单一不透明 `claim_failed`；HTTP status、body shape/size class、target-sensitive headers 与量化后的 delay distribution 也必须按 `ak.outward_disclosure.target_private_claim.v1` 同形。不得返回逐 target `failures[]`、`available_count` 或可区分 error message。精确 reason 只进入受限 audit，普通日志与 metrics label 只记录 outward bucket。
- 设备 SHOULD 维持 `keypackage_min_available` 低水位，v1 默认目标 `N=8`。`N` 是端点补货的操作目标，不是“设备离线期间任意领取突发均可成功”的协议可用性保证；任何有限 `N` 都不能提供该保证。v1 不提供 owner inventory、补货计数查询或包级终态推送；§1.2.5 只按原端点的确切包查询销钥依据，upload、self/peer claim 与 peer outcome-query 均不得返回 `available_count`。客户端维护 endpoint-scoped 本地 inventory ledger，只在本地 usable 数量低于当前目标 `N` 时于一个 single-flight maintenance cycle 上传一个至多包含 `N - local_usable_count` 个 fresh 包的 deficit batch；默认配置下即为 `8 - local_usable_count`。健康 inventory 重载必须零上传。并发 runtime MAY 短暂 overfill，但每个 cycle 不得超过其启动时 deficit。
- 本地 `usable` 是端点根据自己已经持久观察的 publish、Welcome/consume/revoke 与 KeyPackage 自身 `expires_at` 求出的保守补货输入，不是 Station 当前可领取库存的镜像。另一个 requester 已 claim、但 owner 尚未观察到 Welcome/consume 的普通包，MAY 暂时仍被本地账本计为 usable；这只会造成服务器侧可领取库存低于本地估计，不授权复用该包，也不允许从不透明 `claim_failed` 推测库存。v1 明确不保证该观察窗口内及时补回未观察的 claim；若产品需要更强的离线领取 SLO，部署只能提高本地目标并自行量测，不能改变 wire、枚举库存或恢复已领取包。
- 普通 claim 的 `expires_at` MUST 不晚于所领取 KeyPackage 自身的 `expires_at`。到达 claim 期限须禁止新 Add；已领取的包按 §1.2.5 判获胜及首次消费，在终局未知期间保留原件。无论 owner 是否观察过该 claim，客户端在 KeyPackage 自身 `expires_at` 到达后 MUST 把本地条目排除出 usable 集合，并在下一个在线 maintenance cycle 按同一 deficit 规则发布 fresh KeyPackage。因而 v1 的闭合恢复点是包自身到期后的本地确定性收敛，而不是未登记的 owner 终态推送。
- Station device/key surface MUST 维护过期扫描或等价触发：KeyPackage `expires_at`、claim `expires_at`、device revoke、principal control state 失效、capability revoke 或 Realm policy 变更任一发生时，禁止新发放。仅期限届满不阻断及时获胜后的迟到安装；原端点仍获权时必须返回获胜原签整批；后台清理不得是唯一防线。扫描周期 SHOULD ≤ 60s，且每次 `claim` 路径必须先做同步 freshness 判定。
- KeyPackage claim MUST 对 closed requester identity 与 closed target identity 做限速；human 分支使用完整 `AccountId`，Agent 分支使用其唯一 branch identity。默认窗口为 60s 内最多 5 次 claim 尝试。超过限额时对外仍使用反枚举响应（`400 invalid_request` 与 `claim_failed`）；服务端内部审计 reason 记录为 `keypackage_claim_rate_limited`。
- claim record MUST 由 Station / Device Key Server 按 §1.2.5 的具体履行与终态义务保留，用于重试、诊断和滥用审计；不得长期保留可关联 private Realm / MLS group 的明文目标信息。

**Realm actor 领取和交接分支（normative）**：Realm Bot 或桥接网关的 target_actor_id／requester_actor_id、
realm_device 请求者签名、领取时受签 claim_authority_ref、两份历史 Station closure 与完整移交 ledger，
按 [Realm actors §11](../extensions/realm-actors.md#11-mls-领取与跨治理交接续跑) 执行。
下列固定 Account Station／recipient_id 等于本站规则只适用其 Account／Agent 分支；Realm durable receipt
的 recipient_id 固定绑定原 claim receipt.destination_id，实际 HTTP 则直达当前治理站。已接受结果原件
不得因交接重签，未接受 consume 仍核当前授权及原 Add 是否在期限内获胜；未知结果不是未执行。

### 1.1 KeyPackage 状态机（normative）

上述分散规则共同定义下列受控状态机，单段 KeyPackage（由 `keypackage_ref` 标识）的合法状态与转换为：

| 状态 | 语义 | 合法后继 | 终态? |
| --- | --- | --- | --- |
| `published` | 已 upload，可被 claim | `claimed`（原子 claim）、`revoked`（device revoke / principal 失效 / KeyPackage `expires_at` 到期 / account deactivation） | 否 |
| `claimed` | 已被某次 claim 原子占用 | `consumed`（Welcome 成功处理后 consume）、`revoked`（§1.2.5 已证未获胜或永久失效 / device revoke / capability revoke） | 否 |
| `consumed` | 已被 Welcome 消费 | —（终态） | **是** |
| `revoked` | 因过期 / 吊销 / policy 失效不可用 | —（终态） | **是** |

转换约束：

- **`published → claimed` 原子**：普通 single-use 包的 `claim` MUST 原子转换；同一 `keypackage_ref` 不得被多个 active claim 占用。`last_resort_only=true` 包不执行该状态边，始终保持 `published`，其多个 active claim 由互相独立的 append-only claim record 表达。
- **`claimed` 不回 `published`**：领取到期后关闭新用途，仍处于未决或已获胜待履行的条目按 §1.2.5 保留 claimed；原绑定可迟到首次 consume。
- **终态集合**：`{ consumed, revoked }` 均为 terminal，任何转出 MUST 被拒绝。未领取包过期或已证永久失效的条目收敛到 `revoked`（claim 路径同步 freshness 判定，扫描周期 SHOULD ≤ 60s，见上）。
- account deactivation fanout（[`../identity/account-lifecycle.md` §7.1](../identity/account-lifecycle.md)）把 unused（`published`）KeyPackage 标 `revoked` 并记录 reason=`principal_deactivated`；已 `consumed` 的不改写。新邀请 MUST NOT 从 `revoked` / `consumed` 的 KeyPackage 选取。

### 1.2 跨 Station 原子 claim（normative）

客户端、归属站及治理站须分别按 `ak.time_tolerance.mls_claim.v1` 与 `ak.time_tolerance.peer_claim.v1`
核对单条证明与批次回执的 `claimed_at`、正寿命和严格截止。新操作须在当前有效期内。
提交和名册回放按 [MLS 原接纳时间](./encryption-and-audit.md) 分别核对，不得用领取时间推进治理站的流时钟。

当 requester 与 target 由不同 Station 托管时，来源服务不得调用目标服务的 `/_arkret/self/*`，也不得把 KeyPackage 领取伪装成 durable Event。v1 唯一 wire surface 为：

| operation | HTTP | request / response schema |
| --- | --- | --- |
| `ak.self.keys.keypackages.command.claim.v1` | `POST /_arkret/self/keys/keypackages/claim` | `keypackages_claim_request_body` / `keypackages_claim_response_body` |
| `ak.peer.keys.keypackages.command.claim.v1` | `POST /_arkret/peer/keys/keypackages/claim` | `keypackages_claim_request_body` / `peer_keypackages_claim_command_response_body` |
| `ak.peer.keys.keypackage_claim.read.resolve.v1` | `POST /_arkret/peer/keys/keypackage-claims/resolve` | `peer_keypackages_claim_query_request_body` / `peer_keypackages_claim_query_response_body` |

目标 KeyPackage authority 是 `published → claimed` 的**唯一 CAS 权威**。来源服务只能请求领取并验证目标服务签发的 receipt；不得在本地镜像池上先行标记、推测成功，或用 `ak.peer.events.command.submit.v1` 替代该原子操作。claim 成功只是生成 MLS Welcome 的必要前置条件，不创建 Realm、membership、Strand 或 binding；这些 durable facts 仍必须由其规范 Event 与原签名 proof 创建并经 peer Event / principal-fact 通道投递。

#### 1.2.1 双重授权与签名 transcript

peer claim MUST 同时满足两层授权，任一层缺失或失效都 MUST fail closed：

1. **participant authorization**：requester 对 `requester_authorization` 作 detached signature。签名输入精确为 UTF-8 domain separator `` `ak.keypackage.peer_claim_authorization.v1\n` `` 后接下列对象的 JCS bytes：

   ```json fragment
   {
     "authorization": {
       "device_authorize_event_id": "<accepted authorization for requester_device_id>",
       "requester_device_id": "<requester device>",
       "signed_at": "<RFC3339>",
       "verification_method": "<verification_method>"
     },
     "request": "<the exact unsigned claim request object>",
     "service_binding": {
       "destination_id": "<Destination-Service-ID>",
       "source_id": "<Source-Service-ID>"
     }
   }
   ```

   上例是 `kind=device` 分支。`service_binding` 是闭合的 `{source_id, destination_id}`；客户端从业务已钉的 target ActorId routing projection 取得 destination DID，不得从 endpoint URL 或 DID 字符串猜测。部署态 trust domain 只由 source Station 验证 ServiceResolution + ServiceDescribe 后写入外层已签 HTTP headers，peer receiver 逐字复核。`signature.verification_method` MUST 等于 `verification_method`。`requester_authorization` 是 closed XOR：human principal 必须且只能携带 `kind=device + requester_device_id + device_authorize_event_id`，并由该 accepted、未撤销设备的 `device_public_key_did` 签名；Agent 必须且只能携带 `kind=agent + agent_key_authorize_event_id`，并由 accepted current Agent runtime method 签名。Realm 设备携带 kind=realm_device、requester_device_id 与 device_authorize_event_id，验所属 Realm 主体和设备原签。Agent 完整账号、verification method 与 authorization Event 必须逐字绑定 current AgentSignerEvidence、claim requester、repair author actor 与随后生成的 MLS Event/KeyPackage signer，且不得借用 `ak:device` 身份。来源 Station MUST 独立解析本地 exact requester Account 的对应 authority chain；目标服务 MUST 验证下述来源 Station 的完整 service attestation，不得把未认证的 participant key 裸断言作为授权。

   客户端/Agent runtime 签名后，来源 Station MUST 在本地验证 account pair、当前 device/runtime authorization、generation 与 revoke/pending 状态，再签发 peer command。body 不携带 PCR/device/Agent signer history sidecar；目标服务验证 authenticated source service、request transcript 与来源服务签名。该 service attestation 提供可验证归责，不声称在密码学上阻止恶意 Station 作恶。目标服务 MUST NOT 以本机同 principal 的 Account、设备目录或 Agent signer 状态替代来源 Station 的 requester authority；也不得从 DID 或 endpoint 猜测其 Station。来源服务的 authority 必须由 §1.2.2 的当前 Realm membership routing、精确 Contact/account pair 或该节登记的其它独立授权独立约束；仅有有效服务签名而没有该业务范围授权仍 MUST 拒绝。
2. **service authorization**：外层请求 MUST 使用 RFC 9421 HTTP Message Signature。跨部署 KeyPackage
   claim 是 [`../sync/service-http-binding.md` §8.1](../sync/service-http-binding.md) 一般 service-to-service
   场景的一个实例，且其三个条件项同时成立（带 body、跨 trust domain、参与幂等），因此本次适用的
   必需覆盖项为：

   <!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- 仅发行方读取 Agent 并指定授权事件时还须覆盖 `@query`。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

   `Idempotency-Key` MUST 逐字等于 body `claim_request_token`。

成功响应的反方向也必须闭合。每条 `keypackage_claim_record` MUST 携带与分支一致的 principal/device 或 Agent endpoint、authorization Event id、完整 KeyPackage bytes 与 capabilities；目标 Station 的签名 `claim_receipt` 覆盖 exact claim bytes，可验证归责。requester MUST 从完整 bytes 重算 digest，核对 claim receipt、KeyPackage 签名、signed LeafNode capabilities 与所有 selector，并核对签名方授权：普通入群及其它 device 分支下，requester Station MUST 按 [`device-key-directory.md` §1.2.1](./device-key-directory.md#121-跨站-peer-设备目录查询normative) 以既有 `purpose=mls_group_admission` 经 `ak.peer.keys.read.lookup.v1` 取得目标设备的已签 `peer_device_key_view`，按 [`device-key-directory.md` §1.2](./device-key-directory.md#12-设备验签公钥目录normative) 的四条规则验证，并要求 attestation 的 `device_authorize_event_id` 逐字等于 claim record 的 `device_authorize_event_id`、`device_signing_key_did` 正是验过 KeyPackage／LeafNode 签名的 key；Agent 分支维持现行 Agent signer evidence 规则不变。任一不匹配或取材失败都不得安装 KeyPackage 或 author Welcome。wire 不得携 PCR/control-history/device/Agent signer-evidence sidecar，外部 verifier 不重放 PCR genesis、StreamCommit 或完整控制历史。

H 在领取事务内从被选中的目标 Device 或 Agent 当前授权实例取得授权事件，同时写入 claim record 与单条证明的 `authorization_event_id`。C 从 peer 状态响应的 `claim_outcome` 核验原请求、批次回执与每条原签证明，逐项比对目标端点、原授权事件、KeyPackage 与 leaf key。C 在允许生成 Welcome 前耐久保存适用的单条证明和 H 在 `claimed_at` 的已验证签名方法材料，精确重放或结果查询恢复的是同一原件。单条证明签名正确但引用请求者而非收件端点授权时，C 拒绝采用该包。

本段的requester是实际author Welcome的合法主体，不能默认等于G。lookup继续受 [`device-key-directory.md` §1.2.1](./device-key-directory.md#121-跨站-peer-设备目录查询normative) 的真实Account/RealmActor角色与披露门约束，
不能因governor或scope fence身份查询任意Human/Agent native资料。G自己的本地recipient核验与外站recipient H复制/投递核验
按encryption-and-audit §2.2分工；不追加G预取全部远端授权的普遍门。个人Sidecar的参与者全在同own H，按sidecar §5–§6本地处理，
不由这个普通分站流程制造多H参与者或新来源接口。当前观察不是分布式租约，不能宣称撤回所有在途消息或已取得的secret。

`claim_request_token` MUST 由 CSPRNG 生成并含至少 128 bits 不可预测熵。它是同一 claim transaction 的唯一随机值：HTTP `Idempotency-Key` 与 durable ledger key MUST 是同一值；`MlsWelcomeDelivery.keypackage_claim_id` 必须解析到该 exact ledger 项及其 destination-signed `claim_receipt.claim_request_token`，不在 Welcome wire 中重复该随机值。byte-identical replay 必须复用同一值；新尝试必须生成新值；同一 `(source_id, claim_request_token)` 下任何其它 request bytes 均为 `duplicate_conflict`。`requester_authorization.signed_at` 不得在接收方当前时间未来 60 秒以上；`expires_at` MUST 晚于 `signed_at` 且 `expires_at - signed_at <= 300s`。外层 HTTP signature 的 `created` / `expires` 判据是 [`../sync/service-http-binding.md` §8.3](../sync/service-http-binding.md) 的共享窗口，本节不另定数值。participant signature 绑定 source / destination service DID；外层 service signature 另绑定双方 trust domain，合并阻断转发到另一目标或另一部署的重放。

#### 1.2.2 目标 authority 的独立准入

个人 Sidecar 的已生效 owner Device（`current_controller_device_ready=true`）通过 H 的 self 接口为本组已启用且经主人确认的 Agent 领取 KeyPackage。此处 `realm_membership` 的成员依据是该组的私有创建与当前启用，来源及目标均为 H，签名绑定的 Realm 为主人 Human PCR。H 在分配和消费时按各自的授权切点核验原件、组与端点。该领取仅在 H 本地执行。见[个人 Sidecar 首次握手](../models/sidecar.md#61-私有握手历史与排队投递normative)。

**个人 Sidecar 同主设备显式入树准入与四阶段复验（normative）**。账号设备配对与历史备份恢复均不授予个人 Sidecar 的新叶分配权。当已在本组生效的主人设备 `D_req` 经主人单独确认后为同账号另一台已授权人类设备 `D_target` 申请入树时，MUST 遵守以下闭合规则：

1. **专用载体与入口隔离**：请求只能经 H 本地 `POST /_arkret/self/keys/keypackages/claim` 提交，`claim_kind="realm_membership"`、`intended_scope={kind:"realm",realm_id:S}`、`requester_account_id == target_account_id == controller_account_id`、`target_device_ids=[D_target]`（恰 1 台且 `D_target != D_req`）、`last_resort_allowed` 缺省或为 `false`、`requester_authorization.kind="device"`，并携带闭合 `sidecar_device_allocation={device_generation,device_authorize_event_id,genesis_event_id,base_group_state_event_id,epoch,permission_commit_id?}`（由 `D_req` 的 `requester_authorization` 完整覆盖签名，并进入 `request_digest`）。凡目标 `intended_scope` 为个人 Sidecar 而人类设备分支省略 `sidecar_device_allocation`、携带 `target_membership_commit_id`／`leaf_allocation`／`mls_join_keypackage_grant`／`target_keypackage_ref`、请求 `last_resort_allowed=true`、经跨站 `POST /_arkret/peer/keys/keypackages/claim` 或经 `POST /_arkret/self/mls/first-leaves/reconcile` 发起，均不得消耗包并按 `ak.outward_disclosure.target_private_claim.v1` 统一返回 HTTP `400 invalid_request`（`reason_code=claim_failed`）；混入 `POST /_arkret/self/sidecars/ensure` 的 `confirmed_agent_claim_requests[]` 返回 HTTP `422 schema_violation` 且零写入。
2. **分配（claim）同切面核验、单槽限额与精确重放**：H 先按 `(H, claim_request_token)` 查幂等账本：同令牌异 `request_digest` 返回 `409 duplicate_conflict`；丢回执后以同一 `claim_request_token` 与逐字节相同原签请求重放时，在重验调用方当前会话、披露门与原请求/目标设备仍未失权后，原样返回首次冻结的 `KeyPackagesClaimResponseBody`，绝不分配第二份包。首次分配在同一锁定事务切面同时锁并核对主人 Human PCR、适用项目切面与 S：`S.purpose == "sidecar"`、`S.state == "active"`、`S.controller_account_id == controller_account_id` 且 `controller_account_id.station_id == H == service_binding.source_id == service_binding.destination_id`；主人 PCR `current_device_generation == sidecar_device_allocation.device_generation`；`D_req` 与 `D_target` 均在该代次下处于 `active` 且各自接受的 `ak.device.authorize` 事件分别逐字等于 `requester_authorization.device_authorize_event_id` 与 `sidecar_device_allocation.device_authorize_event_id`；`D_req` 当前在 S 已满足 `current_controller_device_ready=true`，且 `(Account(controller_account_id), Device(D_target))` 尚未占有 S 当前获胜组树的活跃叶；S 当前获胜 MLS 组状态满足 `genesis_event_id`、`current_mls_commit_event_id == base_group_state_event_id`、`epoch`、`current_key_access_revision == covered_key_access_revision` 且树内既有各叶授权全部有效；S 流上最新已接纳 `ak.sidecar.permission.set` 的覆盖 `StreamCommitId` 与 `sidecar_device_allocation.permission_commit_id` 完全一致（S 从未接纳 `ak.sidecar.permission.set` 时该字段必须缺席）。同一 `(S, base_group_state_event_id, D_target, device_authorize_event_id)` 槽位在已有未过 `expires_at` 且未证实永久失效的已分配领取时，换用新 `claim_request_token` 的并发或重复请求返回 `400 claim_failed` 且零扣包；仅当原领取已过 `expires_at` 且 H 本地核实无获胜 `Add` 后，方可在最新切面重新确认并发起新请求。
3. **Add、Welcome 与 consume 四阶段复验及变更中止**：H 接纳引用该 `claim_id` 的 `ak.mls.commit`（`Add` + `MlsWelcomeDelivery`）时，在同一数据库事务内从本地领取账本读取与 `claim_attestation.request_digest` 匹配的原签请求，复核 `sidecar_device_allocation` 的全部坐标在提交前态仍逐项成立：若领包后发生 `D_req` 或 `D_target` 被撤销、PCR `current_device_generation` 推进、S 组状态（`base_group_state_event_id` 或 `epoch`）已推进、新增 `ak.sidecar.permission.set` 改变了最新 `permission_commit_id`、S 非 `active` 或组树出现待排除失权叶，整笔提交立即中止并零写入回滚（设备撤销／失权返 `403`，组状态或读者切面变化返 `409 failed_precondition`）。`Welcome` 每次从接收队列实际下发字节前重核 `D_target` 当前会话、精确授权事件与 `current_device_generation == device_generation`，撤权或换代后立即停止投递并使该叶失权。`D_target` 上线经 `ak.self.keys.keypackage_claim.read.resolve.v1` 验过原签领取记录、获胜 `Add`、`Welcome` 与 S 创世，耐久安装并按 §1 核销顺序完成 `consume` 后，`current_controller_device_ready` 方转为 `true`；在 `D_target` 完成 `consume` 前，不阻断 `D_req` 或已生效 Agent 在新 Epoch 正常收发。

在触碰 KeyPackage 状态前，目标服务 MUST 独立验证：

- `Source-Service-ID` 是 requester closed 分支当前已验证的 Station locator / home authority；human target 时 `Destination-Service-ID` MUST 逐字等于 `target_account_id.station_id`，Agent target 时则等于已接受 Realm routing evidence 为该 target actor 选择的当前 KeyPackage authority。两端与请求中的 trust domain 均属于允许此次 Realm 建立的同一 trust domain；不得用同一 principal 分量下另一 Account 的 Station 替代；
- participant authorization 的 requester、verification method、generation / device authorization、freshness 与 exact request/service binding 全部有效：目标服务独立验证 closed 分支、requester/endpoint 一致性、freshness 与完整 request/service binding；当前 participant key、generation 和撤销状态由来源 Station 按 §1.2.1 验证并以绑定完整 body 的 service attestation 负责。不得在目标端重放远端 PCR 或借用本地同 principal 目录；
- target 当前 active device、KeyPackage expiry / revocation / capability 均有效，并满足 `required_capabilities ⊆ capabilities`；除下文普通 Human 成员 `J` 后的单次领取及已入群设备首叶／换叶领取外，请求携带 `target_membership_commit_id` 且目标服务本地已持有该 Realm 已锚定副本时，还 MUST 核对其逐字等于目标成员在本地副本中的当前有效 join `StreamCommitId`（此类非普通 Human 首叶／换叶路径下，副本尚未覆盖请求的 join、世代不同或已离群均返回不透明 `claim_failed`，不消耗包；原失败终态保持幂等，追平后使用新请求号）；
- 除下文普通 Human 入群及首叶／换叶领取外，H 全无已锚定副本时，仅在其余独立领取授权均成立时原样签入请求所带的 join 引用；证明只确认领取时收到该值。G 在获胜 Add 的锁内逐字核当前有效 join。跨站时钟只用于各自的有效期判定。
- `claim_kind=direct_conversation` 时，request MUST 携带 `pair_key` 与 main
  `strand_id`；目标服务按 [`../identity/contact-and-direct-conversation.md` §7](../identity/contact-and-direct-conversation.md)
  重算 pair key，并验证双方 current directional Contact heads 都包含 `direct_message`、预留 Realm / Strand /
  MLS group 的一致性；该路径不得查询 Consent；
- accepted member rejoin 后的普通同组 Add/Welcome 可以在 `claim_kind=direct_conversation` 请求中携带 `target_keypackage_ref`，此时还必须携带 closed target XOR：human
  branch 必须且只能携带恰一个 `target_device_ids`；Agent branch 必须且只能携带
  `target_agent_account_id + target_agent_verification_method + target_agent_key_authorize_event_id`，禁止
  `target_account_id` 与 `target_device_ids`。owner authority 必须从当前分支唯一 identity carrier 解析 target actor，并验证该 exact ref 属于
  对应 target 与 signer：按 [`device-key-directory.md` §1.2.2](./device-key-directory.md#122-真实-account-device-producer-解析normative) 的同站规则，在本次领取事务的同一耐久 cut 读取本地 PCR 的
  `device_authorization`／`device_generation`（Agent 分支读取本地 Agent current 授权），核对 KeyPackage 的
  device 或 Agent、签名 key、authorize Event 与 current generation／状态，并与 selector、claim record 及
  KeyPackage signature 逐字一致，状态为 current
  `published`、未消费、未撤销且 `last_resort_only=false`；不得忽略 exact ref 后按 device、capability 或库存顺序
  另选。成功 outcome 必须恰有一条 claim 且其 `keypackage_ref` 逐字等于 `target_keypackage_ref`；任一不匹配
  以不透明 `claim_failed` 零写入；
- human target 以 `(Source-Service-ID,target_account_id)`、Agent target 以 `(Source-Service-ID,target_agent_account_id)` 为精确输入的限速与 abuse policy 通过；这些 key 不得降维为 principal 分量。

`claim_kind=direct_conversation` 时 `last_resort_allowed` MUST 缺省或为 `false`，
目标服务 MUST NOT 返回 last-resort KeyPackage。一般 `realm_membership` claim 只有在双方 feature negotiation
均声明 `ak.feature.mls_last_resort_keypackage.v1` 且请求显式 `last_resort_allowed=true` 时才可返回 last-resort
record；否则 single-use pool 耗尽即失败。

**普通 Human 成员 J 后的单次领取。** H 在验证 §1.3 本人许可和 G 的成员接纳复制后，按 `(effective_scope, J, target_actor_id, target_device_authorize_event_id)` 串行分配。任何当前有权提交且持有效活跃叶的成员均可使用 `target_membership_commit_id=J`、精确目标账号及单设备选择器申请。不得携带私有许可。H 须验证原件签名、目标当前有效授权、双方当前成员、提交者权限、群、套件与期限，禁止 last-resort。只要外层服务认证、闭合坐标、时窗与限速、目标设备本地有效授权及本人签署的许可依据（H 在本人入群转发时留存且未与其它已确认提交冲突的 `mls_join_keypackage_grant`、已复制的获胜 `mls_join_keypackage_grant`，或下文目标设备原签的 `leaf_allocation`）均已核实，且尚未证实失效——无论 H 当前尚无该 Realm 已锚定副本，还是本地已有较早锚定副本但已验证流头尚未覆盖 `J` 或所需的本群 MLS／成员切面——均以本段为准（优先于上文非普通 Human 副本即拒规则）：H 必须在 `(Source-Service-ID, claim_request_token)` 下保留单个绑定 `request_digest` 的未决槽（peer 状态保持 pending，不锁定、不消耗 KeyPackage），沿 §1.2.3 按原请求号恢复。一旦本地已覆盖 `J` 的已验证副本证明目标已离群、加入世代已变更为另一提交、提交者或许可／Genesis／套件不符，或请求／许可到期、目标设备失权、缺少本人签署许可依据，H 立即收敛并冻结不透明终局 `claim_failed`（签发零分配终态收据，与无此目标或无库存同形，不泄露目标状态）。

H 在同一槽锁内至多扣一个单次包，冻结包与到期上界。合法请求即使更换提交者或基准 epoch 仍共用该包。每个新 claim_request_token 必须生成独立 claim_id，持久映射至槽、包、requester_id、令牌、request_digest、claim_attestation 与原签整批。相同请求者及令牌精确重放恢复原结果，异文冲突。每目标每 60 秒至多 5 次，每槽至多 16 个未决 claim_id。

C（含 C == G）按 Welcome.keypackage_claim_id 唯一索引选择证明。G 在流锁内先排他核对业务槽（换叶另核原旧叶未被替换），再核同作用域 claim_id 与 keypackage_ref 唯一及接纳期限。H 验获胜复制与 Welcome 后同事务锁定唯一获胜记录，终结同槽兄弟，查询与消费直取胜者。未见胜者时，仅永久关闭新增领取且同槽同包全部已发证明均获 G 原签否定后才可释放已分配槽或准予销钥；单条否定或在途复制不充分。last-resort 必须结束全部关联义务。

**已入群设备的首叶与换叶（normative）。** 普通 Realm 无论先加入还是先激活 MLS，原有效成员 Commit J、历史下限和邀请使用事实继续生效。现役普通 Human 设备仅为自身签署一次私有 `mls_leaf_allocation`，授权任一当前合法提交者为该设备取得一个普通单次包。签署前按 [`../identity/key-backup.md` §1](../identity/key-backup.md#1-密钥备份) 的适用 profile 完成首次取得群密钥的恢复材料检查。G、H 分别从已验证的同一 Realm 流核对本目标当前 J 和本 scope 唯一 Genesis；H 先按 federation §4.1.1 锚定、补齐连续来源并验证成员与 MLS typed current。仅供连续性的 Withheld、墙钟、和未验证的请求字段均不能证明顺序。H 缺所需获权依据时沿已有退避与查询恢复。G 在接纳 Add 的同一切面复核 J 及分支。初始许可与后续确认共用 §1.3 的唯一分配槽。

私有对象绑定随机 32 字节 nonce、Genesis、有效 J、scope、group、目标的完整原生身份与授权实例及有效期。首次获叶使用 committer="any_current_scope_member"，换叶指定精确提交者。首次获叶须有目标设备原签且无 replaced_leaf。对同一现役端点替换既有叶，必带 replaced_leaf，逐字绑定旧叶的创建 Event；历史 Add 还须携从零起算的 consumed_proposal_ordinal，Genesis 创始叶和 External Commit 的 recovery path leaf 均禁止该 ordinal。Update 保留原创建来源。换叶已有独立维护依据时以 maintenance_authority_event_id 定位已有获准原件，各方仍须按该原生合同验全本次动作、提交者、端点与旧叶的适用依据。仅已知过去的 Add 或成员资格不足以授权新领取。缺少可验证的独立授权时，目标设备须为此次替换单独签名。设备签名输入为对象登记的签名域、一个 LF 与去除顶层 signature 后的 RFC 8785 JCS 字节；verification_method 须为 target 的精确方法。授权旧叶不得用来移除其他设备、为撤销端点续权或替代专用恢复的本人证明。

在现有 self／peer claim 上，命令和参与者签名输入携 leaf_allocation 原件，不重传摘要。独立证明中的 leaf_allocation_digest 为含签名（如有）的完整私有对象的 SHA-256 JCS 摘要，使用 sha256: 加小写十六进制。完整命令仍进入 request_digest。H 在分配锁中从原件重算摘要，核 nonce 的规范编码、原目标签名或独立维护依据、精确当前目标、提交者原生资格、签署时点、J、Genesis 和期限，核原请求只选择该目标端点、同一 scope/group 和同一提交者授权实例。按 `ak.time_tolerance.mls_leaf.v1` 在各接收端核验 issued_at，且各自当前时间严格早于 expires_at，签署时及分配时的目标设备授权均有效。H 在单条 claim_attestation 签入同一摘要，批次 claim_receipt.expires_at 须同时截断至本次授权期限；单条证明继续按 §1.0 的三项最早期限计算，C 从原批次即可复算。提交站在生成 Welcome 前核同一原件、实际单条证明与选中包。跨站提交时 C 在对应的 mls_add_claim_source 内私送 leaf_allocation 给 G，由原 forward_body_digest 覆盖。C=G 使用原来源账本，H=G 使用分配账本；获准治理交接须实际导入接纳所需的私有依据才可续办。G 核 H 原签的摘要、私有原件与实际 Event／MLS sender、目标、当前 J、分支及适用旧叶一致。此摘要的公开历史投影仅随原单条证明，nonce、授权原件及维护引用均不进入公开名册或收件站复制。其他独立目的沿用其原生合同；不得省略授权以切换目的。

**首叶确认投递。** 成员从本人已验当前视图读取 Genesis 及本人有效 J，明确同意后签署上述首叶原件，通过 POST /_arkret/self/mls/first-leaves/reconcile 携带 leaf_allocation 提交。未持有该群私态不阻止本人确认。仅授权当前群的合法提交者可用同一路径省略 leaf_allocation，按 realm_id 和 target_membership_commit_id 向 G 拉取本人原签，沿用原生 claim、Add 和 Welcome。不得要求指定提交者、导入导出文件、重写 J 或创建第二笔成员事件。已有叶的替换不进入该操作。

本人站须从当前会话精确核对 caller 的 Actor、端点与授权实例，登记前核本人设备签名、授权时点和有效期。G 不在本站时只用相同正文经认证的 POST /_arkret/peer/mls/first-leaves/reconcile 转交当前 G，来源须是 caller 的实际归属站，不得继续转发。G 复核本普通协作群有效 J 及唯一 Genesis、当前成员与开放状态，按 scope、J、目标 Actor、端点和授权实例冻结原件。同槽同文幂等，未到期异文 duplicate_conflict，换号不得放大 H 分配额度。拉取时还须核调用者现役叶与提交权限，只返回该 J 当前可用的一份原件。离群、换代、已获叶、过期或缺少授权不得披露，目标相关失败统一按 `ak.outward_disclosure.target_private_claim.v1` 返回 `claim_failed`（HTTP 400），正文形状、头部与时序均不得泄露目标状态。仅与目标无关的依赖缺失可返回 `revision_unavailable`。恢复或重试须重验同一门禁。H 仍独立验目标原签与原生历史，G 接纳仍核当前提交权限及首叶唯一槽。私有确认不得写入公开流、普通 Snapshot 或跨站广播。

H 在同一事务分别按 （scope、J、目标 Actor、端点授权实例、首叶） 或 （scope、J、目标 Actor、端点授权实例、replaced_leaf） 占用本次分配槽。换号、换提交者、重签及并发均不得绕过未决或获胜分配。精确重试按当前披露门恢复原结果，先恢复已登记结果再判新分配期限。对本段首叶或换叶，C 须先在原 journal 验得 H 的 never_claimed 或下述 unaccepted_expired 收据，H 仅在对应零分配或已核否定终局时释放同一槽。新尝试另用新请求号，重新核对有效授权、当前 J 与同一首叶或原旧叶来源，并遵守限速；旧包不得重新发布。首叶已经获胜时，后续独立换叶另立旧叶槽。H、G 均从可信已接纳历史核同一 J 和端点授权实例是否已经取得创建来源（含创始叶、历史 Add 与恢复叶），仅当前树缺叶不能证明首次。H 缺获准历史或结果未决时保持未决，不能通过删去 replaced_leaf、改报维护或重签 nonce 另行取得首包。新号不得把原结果改签为新号的成功；恢复方以原获胜请求号和原字节取回。H 依据本地已验证的原获胜历史核旧叶确属目标端点及当前 J，并核其尚未被另一获胜替换使用。G 在接纳事务中锁定并只消费一次旧创建来源，从原已验公开树确定真实 Remove 目标，或验证该来源此前已移除且未被后继替换；同一 Commit 的 Remove 按 before-state 解析。新 Add、唯一 claim 与旧来源的消费同成同败。无原叶依据须待补齐；相同账号、位置或签名 key 不足以替代来源。首次获胜及后续各笔 Welcome 继续按各自原件迟到安装和首次 consume，换叶、ACK 或授权到期都不单独终止旧履行。

#### 1.2.3 原子幂等 ledger 与不确定结果

目标 authority MUST 持久化以 `(Source-Service-ID, claim_request_token)` 唯一索引的 claim ledger，并把从已验证 exact canonical body bytes 内部计算的 Arkret digest 记为 `request_digest`。下列动作必须处于同一事务 / 等价线性化边界：

1. 核对已由唯一索引保护的 request reservation 与 digest；
2. 一般 profile 选择仍为 `published` 且通过 freshness / capability gate 的 KeyPackage；
   携带 `target_keypackage_ref` 的同组重加入请求只锁定该 exact KeyPackage，不得执行候选选择；
3. 对 single-use KeyPackage 执行 CAS `published → claimed`；
4. 在同一 current authority snapshot 上按本地 PCR（Agent 为本地 Agent current 授权）复核 target 的设备或 Agent
   授权、签名 key 与 current generation／状态，为每条 claim record 签署 `claim_attestation`（含从 KeyPackage bytes 重算的 `leaf_signature_key_base64url`、展开的 `requester_actor_id` 与原请求的 `target_membership_commit_id`（若有））并签署批次 `claim_receipt`，写入 claim record、把
   ledger 从 `pending` 变为终态，并写入已序列化的成功 outcome bytes。

实现 MAY 在最终事务前先提交只含 `(Source-Service-ID, claim_request_token, request_digest, state=pending)` 的唯一 reservation，以串行化并发 duplicate；该 reservation 不得选择、锁定或泄露 KeyPackage。上述 1–4 的**最终化**必须在同一事务完成，因而不得出现 KeyPackage 已 `claimed` 但 ledger 无 outcome、或 ledger 已成功但 CAS 未发生的可观察状态。crash 后 recovery worker 只能按原 digest 恢复 / 最终化同一 reservation，不能改用新的请求身份。

目标先验证当前 transport 的 Source-Service-ID、签名与 exact canonical request digest，再查询 durable ledger；
同一 source、claim_request_token、digest 的 duplicate MAY 直接 exact replay，MUST 返回下述当前账本结果，仍有原批次履行义务时恢复同一已存 claim outcome，不得第二次领取、激活或授予新 authority。异 digest 返回 duplicate_conflict，零写入。
peer command 使用 `peer_keypackages_claim_command_response_body`：pending、claimed、consumed、claim_failed、expired、
revoked、unaccepted_expired、closed_consumed、closed_invalidated、closed_mixed 与 read query 共享相同字段和终态语义，原签名 claim_outcome bytes 不变；失败不能降成缺少已存结果的另一协议。

响应丢失、超时或 dispatch marker 与 network send 间 crash 后，来源 MAY 直接重放原 canonical command；
transport HTTP signature 可刷新，participant intent、evidence、request identity 和 bytes 不变。read.claim MAY 用于
观察 pending、退避或调用方丢失 command bytes 时恢复，不是重发前置。query 的 unknown 只表示无该 reservation；
新执行仍需原 command 未过期且完整 current admission 通过。pending 的 query/replay 均只观察或续跑原 reservation，
按 retry_after_ms 退避，不能产生第二次 claim。claimed/consumed/expired/revoked 携原签名 claim_outcome 及该状态
要求的收据；claim_failed 携不透明 error_code=claim_failed 及规范要求的 terminal_receipt，不披露失败原因。query 仅接受原 Source-Service-ID 和 exact digest。
已存结果读取不得仅因原 command 新鲜度已过而拒绝；它不重新披露任何需新授权的敏感材料，也不恢复被撤销权限。
ledger GC 后过期 command 必须拒绝，不能成为新 claim；网络发送与远端收到 bytes 不属于数据库原子事务。


**已分配而永久未获胜的恢复。** 对普通 MLS 单次包，H 按已认证的原 C、原 claim_request_token 与完整 request_digest 定位唯一非空获分批次。H 须逐条核本地已冻结的原签证明和 §1.2.5 现任 G 的否定终局；签发者、治理连续性、期限与原件均须匹配。仅当整批每一条均已证永久未获胜时，H 才在与原批次、槽位及履行状态串行的事务中冻结唯一的最小终局收据。属于入群许可的成功分配记录永久占用该许可。pending、未追平、已获胜后消费或原绑定失效均不能签成未获胜。任何条目仍可履行或未决时继续保留整批；有权恢复者按原状态取回原签字节。即使整批已证否定，原件仍保留至最短查询期结束。

原认证查询与精确命令重放均返回 state=unaccepted_expired 及同态的 terminal_receipt。收据沿用原签名域，含原 source_id（C）、destination_id（H）、claim_request_token、完整 request_digest 与首次冻结的 terminal_at。该组合唯一指向原子获分的整批；不附包引用、原批次、G 的私有证明。H 跨重启保留可原样重放的原签收据与去重绑定。受权交接须实际导入原账本及所需证据；缺件不能签否定。已冻结的终局原样返回。Realm recipient 在终局冻结前已交接时，沿 realm-actors §11.3 的现任领取权威及历史目的站区分：实际导入完整原账本及逐条否定依据的现任 H 用自己的方法签署；destination_id 仍为原签目的站。继任签发者从导入的领取原件核旧 H 在 claimed_at 的任期及历史签名，并对这一事实负责。C 用自身留存的原请求核 Realm recipient 与原目的站，从同 Realm 的已验连续交接链核原目的站至实际签发者的承继关系及后者在 terminal_at 的资格；丢失原响应的 C 无需提供 claimed_at 或单条证明。固定站端点仅接受原 H 的方法。只向通过当前披露门的原来源返回，换号、冒用来源或同号异文均不能读出该结果，同源同号异文仍为 duplicate_conflict。Realm Device 作为请求者时，原来源的合法后继仅依 realm-actors §11.3 的连续治理、实际导入原请求与私有账本规则恢复同一结果；H 清理包与批次原件时保留此授权判断所需的请求依据。两站和原请求号均取原签值，交接不给新来源独立的查询权。C 验 H 在 terminal_at 的历史签名方法、收据签名、内外状态、原 journal 中的两站、请求号和完整摘要后，原子关闭原尝试。仅上文已有成员的首叶或换叶允许依此重新尝试；同一入群许可适用一次成功分配上限。unknown、普通 expired/revoked、无回执的错误或本地计时均不能替代该收据。

**已分配批次的履行结束回执。** 对普通 MLS 单次包，H 在最短查询期届满、整批非空、每条领取及其队列和恢复义务均已结束时，须在清理原件前与消费、交付及分配槽串行，核实并持久冻结最小签名收据。任一条尚可履行、暂缓、证据不全、已消费但仍应交付未 ACK 的 Welcome，均须保留原签整批。ACK、领取到期及一次查无结果均不能证明端点永久失效。逐条按以下顺序核实：有原签消费回执记已消费；其余有 §1.2.5 的逐条治理否定终局记永久未获胜；其余仅在 H 具有原绑定永久失效的独立终态证据时记永久不可履行。H 保留原消费回执及去重所需事实。

若全部已消费，签 closed_consumed；若全部永久不可履行，签 closed_invalidated；若全部永久未获胜，沿用 unaccepted_expired；若上述事实混合且全部义务均已结束，签 closed_mixed。混合回执只承诺整批已结束，不披露条目、组合、数量、撤销原因或治理材料。已冻结收据跨重启、迟到复制和受权交接原样恢复。普通 consumed、expired、revoked 在仍须保留并披露原件时继续携原签批次；删除 claim_outcome 或改写外层状态不能生成履行结束回执。

上述三种 closed 回执复用 unaccepted_expired 的签名域、原两站、请求号、完整请求摘要、冻结时点、签发者历史资格及披露门。现有 peer command 精确重放和 read.claim 都返回同一外层 state 和同值的已签 terminal_state，只携 terminal_receipt，不携包引用或原批次。C 逐项核原 journal 及历史服务签名后，只能结束对该请求的等待；这些回执均不能用作 换号凭据，也不能释放单次许可。重新尝试仍适用 §1.2.2 的独立依据。已获胜 Add 的成员资格不因原端点失效而改变。

成功 outcome 的 `claim_receipt.signature` 由目标服务对 `` `ak.keypackage.peer_claim_receipt.v1\n` `` + JCS(receipt 除 `signature` 外全部字段) 签名；receipt MUST 携带并签名覆盖 `source_id`、`destination_id` 及 `claim_request_token`，禁止携带 request 回显，`request_digest` 绑定完整 peer command，`claims_digest` 绑定 `claims[]` canonical bytes。`claim_request_token`、冻结命令内同名字段与 outcome 同名字段必须一致。ledger 的可查询 outcome MUST 至少保留到 claim `expires_at + 10 minutes`；此后仍须满足 §1.2.5 的全部履行与恢复义务；只有它们均已终结才 MAY 只保留所需的终态证明、消费回执与 hash replay tombstone，不得长期保留可关联 private Realm 的不必要明文。

通过统一 claim 生成的 `MlsWelcomeDelivery` MUST 只携正式 schema 规定的 `keypackage_claim_id`，不得嵌入 `claim_receipt`。recipient 由当前治理 Station 托管时，治理 Station 必须在接纳 `MlsCommitSubmission` 的同一数据库事务内通过该 ref 解析 exact durable claim ledger；recipient 由其它 Station 托管时，该 Station 就是 claim destination，由它在保存携该 Welcome 的 committed-replication item 的同一 replica 事务内执行下列同一组验证（[`encryption-and-audit.md` §2.2](./encryption-and-audit.md)）。验证方验证 stored receipt 的目标服务签名、`source_id`、`claim_request_token`、`request_digest` 与 stored outcome，并核对 requester、target principal、intended Realm、MLS group、recipient endpoint、claim id 与从 KeyPackage bytes 重算的 digest。验证通过、把 delivery 写入 recipient queue 的同一事务内，验证方还在该 claim 的 ledger 记录上写入 Welcome 绑定 `(welcome_id, welcome_digest, commit_event_id)`，`welcome_digest` 按 §1 consume 段的公式从入队的完整 delivery 计算。一条 claim 至多一条 Welcome 绑定：同一 delivery 的重放不改写它；另一条 delivery 命名已绑定的 claim 即复用同一 claim，治理 Station 侧整个 submission 零写入，成员站侧该 delivery 不入队。该绑定与 claim ledger 同寿命，是 consume 复核的唯一 Station 侧真源，recipient queue 行被 ACK 删除不影响它。治理 Station 侧 ledger 未就绪、receipt 缺失或任一绑定不一致时整个 submission fail closed，Commit、public group state 与全部 recipient delivery 均不得部分落盘；成员站侧复核失败的 delivery 不入队，Commit replica 照常保存。Direct Conversation 还必须把 按 request_digest 匹配的原命令 的 `pair_key` 与 `strand_id` 精确匹配已提交的 founding unit。Delivery 是收件人队列对象，不进入任何 Event stream，也没有独立 finality。

所有目标不存在、任一方 Contact head/scope 不满足、设备不可见、KeyPackage 耗尽、capability 不满足、policy denied、participant authorization 失效和限速失败，对**已通过外层服务认证**的 peer caller 必须收敛为同一 `claim_failed` 外观；不得返回 `available_count`、目标设备列表或逐设备 `failures[]`。外层 RFC 9421 signature / source service identity 无法通过时，接收方在读取 target 状态前返回通用 `unauthenticated` / `signature_invalid`；该响应必须只由 transport authentication 决定，对任意 closed target selector（human AccountId、Agent id 或 pairwise method）完全相同。

#### 1.2.4 Welcome、consume 与已接受的 founding unit

Direct Conversation 唯一 Realm 与 main Strand **MUST** 从已接受的 caller-authored founding unit、五笔连续 source `StreamCommit`、`founding_authority_evidence` 与 pair 唯一 slot 验证，遵循 [私聊 §5–§7](../identity/contact-and-direct-conversation.md)。resolver 只读；不得创建 coordinator、reserved/materializing operation、第二张 acceptance receipt 或第二套坐标选择机制。唯一 MLS group 从 effective scope 派生；Add 与 Welcome 必须沿同一 accepted Genesis / winning Commit lineage 推进。

Station **MUST** 在 founding self/peer admission 时验证 exact unit、五条 exact Event、五笔连续 source `StreamCommit`、peer 分支的 `founding_authority_evidence` 与本地唯一 slot；不存在 founding receipt 输入或输出。recipient runtime **MUST** 通过已登记的 accepted Event/StreamCommit/governance dependency 读取面验证 exact founding unit、pair、Realm、main Strand、current membership/endpoint gates、Welcome 对应的 accepted winning Add Commit，以及 `MlsWelcomeDelivery.keypackage_claim_id` 所指 durable claim ledger 的 requester、recipient、KeyPackage、group 和 epoch 绑定；claim 经 `ak.self.keys.keypackage_claim.read.resolve.v1` 读取。runtime 不得被要求读取 Station 私有 slot 或未提供查询入口的 founding evidence；也不得用未验证的本地缓存替代 accepted 证明。首次 Welcome 对应的首笔合法双人 Add 即绑定原件。已有 binding 时仍必须逐字匹配既有坐标与同一 group，不得另建候选 Realm 或重置 epoch。

Welcome 成功处理且 group state durable 保存后，才可生成 recipient durable receipt，并通过 own Station 的 `ak.self.keys.keypackages.command.consume.v1` 消费原 claim；peer surface 不提供 consume 代理。保存失败不得签收。consume 的 signed request 与原 outcome 按 §1.1 幂等恢复。

本节不移除 §1.2.3 的 claim ledger、可选 query 和 direct exact replay，也不移除适用的普通 committer durable journal / winning Commit 约束。网络结果不明不得换 claim identity 盲重试、并行领取替代包，或把已领取包放回 published。房间唯一性证明与 claim 的恢复账本各司其职；本地缓存不能替代 accepted facts 或签名收据。

#### 1.2.5 已获胜 Welcome 的履行、领取终局与单次私钥销毁

普通单次包的领取期限只约束首次使用。G 在最终接纳锁内以本 Realm 已耐久的时间下界与可信当前 UTC 的较大值取时；用这个同一时刻核验每条证明的有效期，并在同一获胜事务以该值推进时间下界、写入 StreamCommit 的 `committed_at`。必须严格早于每条 `claim_attestation.expires_at`，等于或晚于均整笔零写入。成员世代仍按已接纳的 J 与治理链验证。H 收到迟到的认证复制时核治理签名、连续任期、Commit/Event、实际 Add 的包与原签 Welcome、本地领取及原端点，按获胜 Commit 的上述时刻复核准入期限。H 的收包时间不改变已证实的获胜结果。合法 Commit 的复制与不合格 Welcome 的受限审计分别处理。

获胜绑定固定为原 scope、成员世代、端点授权实例、claim、Commit 及原签 Welcome。原端点离线可以入队；复制合法而当前输出证据暂缺时持久暂缓。每次实际发送才核真实会话及当前交付门。原世代、controller 绑定或端点实例已证终止时永久失效。仍有效时，原端点只要原单次解密私钥仍在，无论离线、分区或暂缓多久，恢复资格后均可读取原签整批 outcome，持久安装后首次 consume，精确重放返回原签消费回执。ACK 只结束队列义务。已消费但尚未 ACK 的原 Welcome 继续按队列规则保留。

**治理终局。** H 的后台用 `ak.peer.mls.claim_finality.read.resolve.v1` 提交自己在领取时签发的单条证明。H 与 G 同站时执行同一判定。正常队列交付不等待此查询。G 先认证当前服务、原签发站及历史方法，逐字核原 claim 的 issuer、scope、group、claim 身份及期限；仅原 H 可查。G 还须独立确认该 scope 允许向这位 H 披露本条终局，例如本地已验证的原邀请明确指向 H 托管的目标，或依法可见的 scope 及已验证的目标路由符合原请求。原 H 自签涉及隐藏群的证明不授予该群的披露权；不能确定资格时返回同一 pending 结果。若收件人为已合法交接的 Realm Device，其实际导入原私有账本的现任治理站按 realm-actors §11 证明同一 Realm 的连续权威。H 须通过现有已验证治理定位找到该 scope 的现任唯一 G。G 在与 Add、恢复及交接互斥的同一一致性切面读取完整获胜索引。匹配已获胜时，签回带原 `commit_event_id` 的 proof；原复制依既有耐久 outbox 恢复，查询不新建 Welcome。没有获胜记录且已耐久时间下界达到原期限时，才可签回省略此字段的否定 proof。首次接纳、查询、领取超时回收及 H 的销钥证明生成各自与所属权威的并发写入互斥；终局查询不以调用方身份或声明期限推进时钟。其余合法查询返回 `{"pending":true}`；隐藏、不存在、材料不全、错误来源及非现任权威不提供可用于清理的证明，受权与不可见结果遵守统一对外披露。传输认证失败沿用通用错误。G 不接受调用者提供的时钟或独立的到期时间。

时间下界按 Realm 持久化，静默期无需周期写盘。上述已授权查询在同一互斥切面确认索引完整且未获胜时，取 T_eff = max(F, G_trusted_now_utc)，F 为持久 mls_admission_floor_at。T_eff 早于原期限则零写返回 pending；否则仅在 T_eff > F 时先持久推进 F 至 T_eff，失败不得签发。以 checked_at = F 签否定，回拨时已达期限不重复写盘、不退回 pending。停机恢复若不能证明下界与获胜索引未回退，暂停该范围的首次接纳和终局签发。计划交接将签名的 `mls_admission_floor_at`（该 Realm 曾启用下界即必带）及冻结切面的完整 claim 占用索引、原签回执、未完成复制与 journal 交给后继，验证连续治理及实际导入后方可启用。每个否定针对原证明，G 无需为未使用的每笔 claim 写墓碑。H 逐字核原单条证明、scope 与签发任期，按 checked_at 验 G 的历史服务方法；否定必须满足 checked_at >= 原 expires_at，获胜指针只用于等候并核验原复制，不能单独安装或消费。G 在签发否定以前须能核对跨全部已结束任期的完整获胜占用，即使普通成员历史披露范围已经收窄。本地仅见较晚 Commit、连续但被裁剪的复制流、无可见 Welcome、一次未命中或网络失败，均只表示未决。

**私有保留。** 从领取 CAS 起，H 加密受限保留确切原件。已获胜条目至消费或原绑定永久终止；未决条目至可验证的否定终局或 H 已证实原绑定永久不可履行。只对原尝试判定，首次加入前尚无成员记录不构成离群证明。同批各条与原回执共用原件，全部条目义务与既有最短查询保留期均届满才可清理；保留终态绑定、必要验签/去重及已签消费回执。离线无限期可能延长受限保留。原件已知损坏时报告不可用，不能签未使用。包已领取或过期不得重新发布。last-resort 的多条独立领取逐条处理。

**原端点销钥。** 包到期只移出本地补货集合。单次包成功安装时将新群状态、去重和可重放的原消费意图原子持久化，随即销毁相应 `init_priv`；崩溃恢复先核已安装标记，不能为消费重试再次解密。设备自身被撤销、换代或显式清空时销毁，物理丢失沿既有恢复路径。其余情况，端点持自己持久化的 `keypackage_ref` 以当前精确身份调用 `ak.self.keys.keypackage_disposal.read.resolve.v1`。H 从原上传记录绑定 Actor、端点、授权实例和包，即使从未分配 claim 也可查询。只有已永久关闭新增领取，且该包全部已有领取均已履行终结或按 §1.2.2 完成全槽否定时，H 才在认证通道内返回 `{disposable: true, keypackage_ref, closed_at}`，不附应用层签名。跨站时 H 仍须核验 G 的 `mls_claim_finality_proof` 签名。不存在、异端点、换代、未决或缺少上传原件时统一返回 pending。H 留存最小包归属、终态与关闭时间，覆盖离线端点重连。端点须确认结果来自自身 H 的当前认证通道，核对精确请求与本地原包绑定后方可销毁。last-resort 不因一个 Welcome 成功而销毁共享私钥。长时间保留尚待解开 Welcome 的私钥会延长其暴露窗口。

治理终局 proof 按 Schema 对应的 `x-arkret-signature-domain`、一个 LF、再接删除顶层 signature 后的 RFC 8785 JCS UTF-8 字节，以签发站在 `checked_at`  的授权 Ed25519 方法签署。嵌套证明和签名均包含在签名输入中，签发方与 verification_method 的授权须独立核验。

### 1.3 普通 MLS join admission 与首叶许可接替（normative）

普通已加密协作 Realm 的 Human 设备加入与重入时，客户端必须向用户明示一次分包和无叶时等待入树，并在同一确认中签署实际成员原件与 `mls_join_keypackage_grant`，随 `EventAdmissionSubmission` 一起提交。覆盖实际产生资格的本人 join、邀请接受与链接接受；非本人签署的管理动作不能替代许可。非 Human、Direct、Sidecar、通话与已有叶维护遵循各自专用合同。

1. 目标设备以精确授权方法对 `ak.mls_join_keypackage_grant.v1`、LF 与去除顶层 signature 后的 RFC 8785 JCS 签名。绑定随机小写 UUID admission_token、join_event_id、含 producer_proof 的完整成员 Event 的 SHA-256 JCS 摘要、Realm、作用域、目标端点授权实例、issued_at、expires_at。每份许可仅授权获胜成员提交后的一次分配。按 `ak.time_tolerance.mls_join_grant.v1` 检查签发时间，各站接纳时必须早于截止。G 核本人原签、当前授权与成员准入，原子写入获胜成员 Commit J、许可和复制意图。H 作为目标设备归属与原提交站保留同次本人原签许可，仅在验证 G 复制的 J、原件及 join_grant 后激活。私有复制只在提交外层携带同一完整签名许可。其它站不得取得私有许可。重放不得延长许可、更改原件或新建槽。
2. 当前合法提交站 C 在 J 后按 §1.2.2 申请，接收端按 `ak.time_tolerance.mls_claim.v1` 验签。跨站 Add 通过 mls_add_claim_sources 传递精确证明及签发者历史解析；G 在接纳锁内核实 J、授权实例、scope、真实叶、领取与 Welcome。收件端耐久安装后才可 consume。
3. J 生效即为 joined。未持叶时仅本成员待入树，不推进 key_access_revision，不妨碍已持钥成员加密收发。所有引叶入口按同一槽串行。许可过期只封闭此次首次 Add，不改变成员资格，不续期、不代签退出。已获胜只恢复原 Welcome 交付，成员换代后旧 J 不得影响新 J。
4. 同槽初始许可和本人首叶确认共用一条持久分配记录。本人可经 §1.2.2 刷新，但 H 仅在前一许可已封闭且核实从未分配（never_claimed），或逐条向 G 查询并证实原整批永久未获胜（unaccepted_expired）后才允许新许可接替。C 仅凭原批次身份向 H 恢复签名终局并关账，不得绕过 H 直接取证。未决、失联、本地超时或单条否定均不能释放槽。H 和 G 交接时保留槽、原签及其获胜与终局索引。
