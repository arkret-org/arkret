---
title: Scalability Constraints
status: candidate
normative: true
stability: v1
updated: 2026-12-02
see_also:
  - ../sync/authority-commit-log.md
  - ../sync/service-http-binding.md
  - encoding.md
---

## 0. 规范语言

本文关键字按 [normative-language.md](./normative-language.md) 解释。具体 schema 中更小的上限优先；实现不得放宽本文硬上限。

## 1. 目标

本文件限制 parser、authority admission、逐 stream 复制、snapshot、projection 与 MLS transaction 的最坏成本。

## 2. 通用 Wire 上限

| 项 | v1 硬上限 | 规则 |
| --- | ---: | --- |
| canonical Event | 1 MiB | 超限 `payload_too_large`；大正文/附件走 Blob。 |
| canonical StreamCommit | 256 KiB | Commit 不复制 Event payload、state root或 reducer effects。 |
| 非流式 JSON request/response | 8 MiB | operation registry 标为 non-streaming JSON 时适用。 |
| 非流式 HTTP message content | 16 MiB | 完整解析/JCS 前停止读取。 |
| 单 header value / aggregate | 8 KiB / 32 KiB | 专用字段可更小。 |
| path + query | 8 KiB | 大 selector 使用注册的 POST body。 |
| Event `semantic_refs[]` | 128 | typed business refs；不存在 predecessor/actor-chain refs。 |
| 一次 authority submit | 1 Event | v1 不定义通用 Event batch原子提交。 |
| stream scan page | 1,000 Commits | 一次仅一个 `stream_ref`。 |
| authority generation | unsigned 64-bit | 严格单调；不能回滚。 |
| stream position | unsigned 64-bit | 每条 Realm/Sidecar stream各自从 0 连续递增。 |
| canonical JSON/CBOR嵌套深度 | 64 | 超限 `structure_depth_exceeded`。 |
| deterministic CBOR单 map/array项数 | 65,536 | 解码器在分配前检查。 |
| Cursor 解码体 | 4 KiB（4,096 字节，含等号） | 计入完整 canonical JSON 的 UTF-8 字节，包括服务私有字段。前缀与 base64url 编码开销另计；各 transport 仍执行自身更小的上限。 |

### 2.1 三层大小边界（normative）

Event canonical bytes、operation canonical body、HTTP wire bytes 是三个独立测量对象，三项上限同时成立。

#### 2.1.1 Event（1 MiB）

测量完整 producer-signed Event canonical JSON。

#### 2.1.2 JSON operation canonical body（8 MiB）

在 schema validation 前执行有界 parse，在需要 transcript/JCS时再测 canonical body。更小 operation上限优先。跨站 MLS 转发按完整正文计入 base64url 材料、Event 与生产者证据；超过本预算时以 `payload_too_large` 拒绝，正文在预算内才执行材料成员校验。

#### 2.1.3 HTTP wire message content（16 MiB）

去除 HTTP transfer framing 后按 message content 字节计数。非流式 JSON 的 wire 上限包含等号；Content-Length 超出上限时在读正文前拒绝，无可用长度时增量计数，发现再多一个字节即停止并返回 `payload_too_large`。未超限仍须通过独立的 canonical body 与 Event 检查。

#### 2.1.4 Content-Encoding（normative）

对于 `body_class=non_streaming_json`，request 与 response 的 `Content-Encoding` MUST 缺席。收到带此 header 的请求（包括 identity），在适用的头部校验与无需正文的认证之后、长度预检及读取或解压正文之前，MUST 返回 HTTP 415 `unsupported_content_encoding`。流式与 Blob 适用各自 binding；见 §2.1.7。

#### 2.1.5 二维 batch 与 pagination（normative）

同时限制 item count 与 bytes。加入下一项会超过任一上限时，按 operation 的合同分页或拒绝，不得截断单个原子 item。

#### 2.1.6 固定值与 Describe（normative）

协议硬上限不能由 Describe放宽；部署可以声明更小值。

#### 2.1.7 Streaming 与 binary 例外（normative）

流与 Blob使用各自 frame/chunk上限；例外不改变单 Event/Commit限制。

#### 2.1.8 实现顺序（normative）

先执行头部、编码和长度边界并有界计数。RFC 9421 签名操作按照 [服务 HTTP §8.2](../sync/service-http-binding.md) 在业务 Schema 前核验摘要、规范字节和传输签名。普通 JSON 仍按有界解析与 JCS 计数处理。随后检查业务 Schema、canonical ID、producer proof 和 authority admission。

#### 2.1.9 错误语义（normative）

确定超限返回 `payload_too_large` 或 schema定义的 `limit_exceeded`；暂时资源不足使用 retryable错误，不创建 Realm pending state。

#### 2.1.10 明确否决

不得通过截断 refs、拆分一个 StreamCommit、把多个 stream合成总 position或接受部分 MLS Commit+Welcome事务来规避上限。

### 2.2 Protocol-level time tolerances（normative）

协议级时钟容差的唯一机器真源是
[`contract-registry.json#protocol_time_tolerance_registry`](../../artifacts/registry/contract-registry.json)。
实现 MUST 按场景标识读取容差，不得从本页、某份 schema description 或 fixture 私自复制数值。
各层 MUST 同时通过。判定时固定采样 UTC 截点 T，Δ 为表中字段 S 减 T。收件用验证方当前时间，提交及重放用原提交时刻，其余按列明的业务截点。整数秒协议先分别取整。各时间量以毫秒计，计算越界拒绝。仅允许登记的场景，不按字段同名继承。无偏差的比较用 `zero_skew`，不比较墙钟的步骤用 `not_applicable`，后者不引入任何新权限。

有签发寿命上限时 MUST 满足 `0 < E − S ≤ 上限`，E 是原签名截止。strict 要求 `T < E`，grace 要求 `T ≤ E + 对应容差`，none 表示该步没有独立到期比较。未列出的上游截止、审批、撤销、冻结、换代、父级授权与显式排期仍独立生效。对可选截止仅在适用时检查。历史回放或幂等重取只复用已验证的原接纳事实，不延长有效期，外层请求仍须重新认证。

request 要求消费方在发送前以单调时钟记录起点，绑定身份、请求意图、作用域及新 nonce，验证实时求值的响应与本次请求的绑定，首次有效响应原子消费。收件时单调耗时 R，预算 W，寿命 L。剩余量取 `min(W − R, L − R, E − T, 所有上游剩余量)`，非正即拒。每次消费 MUST 同时严格早于原截止与收件单调时刻加剩余量，只有明确允许缓存的材料可复用。取消、超时、重启、休眠导致计时无法证明时 MUST 丢弃状态，以新 nonce 重查，保留原业务幂等键。challenge 以挑战槽所有者签发至原子消费的单调时长判定，服从更短的实际配置。

unknown 表示无可证明的消费方计时起点，MUST NOT 把耗时设为零、跨机传递单调时间或更换外层请求重启预算。仅核验票面寿命和消费时截止，不保证真实在途年龄。发送方按剩余量重签允许重签的材料，未绑定的推送不得在接收方缓存授权。若发送时接收方比发送方快 B，剩余寿命 U，在途及处理耗时 d，则严格截止等价于 `B + d < U`。此式用于测试，不要求运行时估计时差。

同次判断 MUST 在取得必要事务锁后由唯一时钟采样并显式传入存储层。不得将应用时钟写入的协议截止与另一台数据库的当前时刻混判。纯数据库内部任务可在同一时钟域闭合。

<!-- protocol-time-begin -->

| 场景（ak.time_tolerance.*.v1） | 字段与阶段 | 时钟 | Δ 范围 (ms) | 寿命上限 (ms) | 截止 | 计时依据与上限 (ms) | 条件与来源 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="ak.time_tolerance.approval_approved_at.v1"></a>`approval_approved_at` | `approval.approved_at` · receive | verifier | (−∞, 300000] | — | none | none — | 当前候选窗口及批准资格 [正文](../authz/constraint-schema.md) [正文](../authz/managed-governance.md) [Schema](../../artifacts/schemas/approval-signature.schema.json) |
| <a id="ak.time_tolerance.temporal_constraint.v1"></a>`temporal_constraint` | `TemporalConstraint.not_before` · evaluate | evaluation | (−∞, 300000] | — | grace | none — | 仅普通时间窗 [正文](../authz/constraint-schema.md) |
| <a id="ak.time_tolerance.blob_presign_ttl.v1"></a>`blob_presign_ttl` | `BlobPresign.issued_at` · receive | verifier | (−∞, 30000] | — | grace | none — | 不覆盖撤权 [正文](../authz/constraint-schema.md) [正文](../crypto-media/media-and-blob.md) |
| <a id="ak.time_tolerance.candidate_issue.v1"></a>`candidate_issue` | `candidate_issued_at` · pairing | verifier | (-300000, 60000] | — | none | none — | 配对请求与响应 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.certificate_signing.v1"></a>`certificate_signing` | `certificate.not_before` · sign | signer | (−∞, 60000] | — | none | none — | 签发前检查 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.reconfirmation.v1"></a>`reconfirmation` | `holder_signature.issued_at` · receive | verifier | [-60000, 60000] | — | none | none — | 原站原子绑定候选摘要 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.endpoint_attestation.v1"></a>`endpoint_attestation` | `EndpointLivenessAttestation.attested_at` · online | verifier | (−∞, 60000] | 30000 | strict | unknown — | 非空链受最早证书截止约束 [正文](../crypto-media/device-lifecycle.md) [正文](../sync/service-http-binding.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.claim_request.v1"></a>`claim_request` | `requester_authorization.signed_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 核验关系及消费状态 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.policy_republication.v1"></a>`policy_republication` | `RecoveryPolicyCert.not_before` · accepted_at | accepted_at | [-60000, 60000] | — | none | none — | 仅即签策略，排期未到拒绝 [正文](../crypto-media/device-lifecycle.md) [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/endpoint-auth-bundle.schema.json) |
| <a id="ak.time_tolerance.account_proof.v1"></a>`account_proof` | `AccountProof.issued_at` · receive | verifier | [-300000, 300000] | 300000 | strict | none — | 挑战可缩短 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.erasure_recover.v1"></a>`erasure_recover` | `erasure_recover.issued_at` · receive | verifier | (-60000, 30000] | — | none | none — | 无独立截止 [正文](../identity/account-lifecycle.md) |
| <a id="ak.time_tolerance.http_signature.v1"></a>`http_signature` | `created` · transport | verifier（整数秒） | [-30000, 30000] | 300000 | strict | none — | 整数秒 [正文](../sync/service-http-binding.md) |
| <a id="ak.time_tolerance.dpop.v1"></a>`dpop` | `iat` · transport | verifier（整数秒） | [-30000, 30000] | — | none | none — | 整数秒，重放记录覆盖完整窗口 [正文](../sync/service-http-binding.md) [正文](../sync/websocket-binding.md) [Schema](../../artifacts/schemas/websocket-dpop-proof.schema.json) |
| <a id="ak.time_tolerance.candidate_exchange.v1"></a>`candidate_exchange` | `candidate_issued_at` · initial_or_reconfirm | verifier | (-900000, 60000] | — | none | none — | 首签与重确认交换 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/endpoint-auth-bundle.schema.json) |
| <a id="ak.time_tolerance.realm_current_assertion.v1"></a>`realm_current_assertion` | `current_assertion.signature.created_at` · online | verifier | (−∞, 30000] | 60000 | strict | request 30000 | 同一Realm及本次nonce，单次消费 [正文](../sync/service-surface.md) [Schema](../../artifacts/schemas/realm-authority-bundle.schema.json) |
| <a id="ak.time_tolerance.realm_actor_material.v1"></a>`realm_actor_material` | `RealmActorMaterial.issued_at` · online | verifier | (−∞, 30000] | 60000 | strict | request 30000 | 核验request_nonce与方法截止 [正文](../extensions/realm-actors.md) [Schema](../../artifacts/schemas/realm-actor-material.schema.json) |
| <a id="ak.time_tolerance.realm_ghost_material.v1"></a>`realm_ghost_material` | `RealmGhostMaterial.issued_at` · online | verifier | (−∞, 30000] | 60000 | strict | request 30000 | 核验request_nonce与方法截止 [正文](../extensions/realm-actors.md) [Schema](../../artifacts/schemas/realm-actor-material.schema.json) |
| <a id="ak.time_tolerance.applet_authoring.v1"></a>`applet_authoring` | `authoring_request.issued_at` · receive | verifier | (−∞, 30000] | 300000 | strict | none — | 仅生成候选，proof.created_at相等 [正文](../extensions/applet-schema.md) [Schema](../../artifacts/schemas/applet-install-authoring.schema.json) |
| <a id="ak.time_tolerance.project_head_freshness.v1"></a>`project_head_freshness` | `ProjectHeadFreshness.evaluated_at` · online | verifier | (−∞, 30000] | 60000 | strict | request 30000 | 绑定request_nonce，转发不续期 [正文](../models/sidecar.md) [正文](../sync/federation.md) [正文](../sync/signal.md) [Schema](../../artifacts/schemas/authority-commit-operations.schema.json) |
| <a id="ak.time_tolerance.contact_current.v1"></a>`contact_current` | `ContactCurrentProof.issued_at` · online | verifier | (−∞, 30000] | 900000 | strict | none — | 默认600秒，轮次关闭即失效 [正文](../identity/contact-and-direct-conversation.md) [Schema](../../artifacts/schemas/contact-operations.schema.json) |
| <a id="ak.time_tolerance.contact_operation.v1"></a>`contact_operation` | `ContactOperationEvidence.accepted_at` · receive | verifier | (−∞, 30000] | — | none | none — | 历史原件不按今日淘汰 [正文](../identity/contact-and-direct-conversation.md) |
| <a id="ak.time_tolerance.contact_source_signature.v1"></a>`contact_source_signature` | `ContactOperationEvidence.source_signature.created_at` · receive | verifier | (−∞, 30000] | — | none | none — | 原件来源 [正文](../identity/contact-and-direct-conversation.md) |
| <a id="ak.time_tolerance.glare_concurrency.v1"></a>`glare_concurrency` | `GlareConcurrencyAttestation.observed_at` · receive | verifier | (−∞, 30000] | — | none | none — | 核验并发事实 [正文](../identity/contact-and-direct-conversation.md) [Schema](../../artifacts/schemas/contact-operations.schema.json) |
| <a id="ak.time_tolerance.glare_signature.v1"></a>`glare_signature` | `GlareConcurrencyAttestation.signature.created_at` · receive | verifier | (−∞, 30000] | — | none | none — | 核验签名 [正文](../identity/contact-and-direct-conversation.md) [Schema](../../artifacts/schemas/contact-operations.schema.json) |
| <a id="ak.time_tolerance.content_backup.v1"></a>`content_backup` | `ContentBackupSourceAttestation.attested_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 转发零缓存 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_recovery.v1"></a>`content_recovery` | `ContentRecoverySource.attested_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 转发零缓存 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.actor_content_backup.v1"></a>`actor_content_backup` | `admission.signature.created_at` · receive | admission.accepted_at | — | — | none | none — | 原始回执两字段必须相等，不计在线寿命 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.content_cleanup.v1"></a>`content_cleanup` | `ContentRecoveryScopeCleanupSource.attested_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 仅限当次事务 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_delivery.v1"></a>`content_delivery` | `ContentScopeRetirementDeliveryAttestation.attested_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 截止不晚于来源 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_retirement.v1"></a>`content_retirement` | `ContentScopeRetirementProof.attested_at` · historical | original_cut | (−∞, 30000] | — | none | none — | 使用原截点 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_fact.v1"></a>`content_fact` | `fact.accepted_at` · source_attestation | source_attestation | (−∞, 30000] | — | none | none — | 同源事实 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.delivery_source.v1"></a>`delivery_source` | `source.attested_at` · delivery_attestation | delivery_attestation | (−∞, 30000] | — | strict | none — | 清理回执 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.consent_signed_read.v1"></a>`consent_signed_read` | `Consent.evaluated_at` · read | verifier | (−∞, 30000] | 60000 | strict | request 15000 | 已签只读，绑定本次请求 [正文](../identity/consent-model.md) [Schema](../../artifacts/schemas/consent-operations.schema.json) [Schema](../../artifacts/schemas/consent-private-operations.schema.json) |
| <a id="ak.time_tolerance.call_invitation_admission.v1"></a>`call_invitation_admission` | `CallInvitationAdmission.evaluated_at` · receive | verifier | (−∞, 30000] | 60000 | strict | request 15000 | 邀请截止优先 [正文](../crypto-media/webrtc-signaling.md) [Schema](../../artifacts/schemas/call-invitation-operations.schema.json) |
| <a id="ak.time_tolerance.consent_human_read.v1"></a>`consent_human_read` | `HumanConsent.evaluated_at` · read | verifier | (−∞, 30000] | 30000 | strict | request 15000 | 固定原站自读，禁止转交 [正文](../identity/consent-model.md) [Schema](../../artifacts/schemas/consent-operations.schema.json) |
| <a id="ak.time_tolerance.consent_proxy_write.v1"></a>`consent_proxy_write` | `command.proxy.evaluated_at` · write | verifier | (−∞, 30000] | 30000 | strict | unknown — | 精确重取不续期，不派生新授权 [正文](../identity/consent-model.md) [Schema](../../artifacts/schemas/consent-private-operations.schema.json) |
| <a id="ak.time_tolerance.consent_publish.v1"></a>`consent_publish` | `effect.command.publish.evaluated_at` · receive | verifier | (−∞, 30000] | 30000 | strict | unknown — | 每次重签，按水位投影 [正文](../identity/consent-model.md) [Schema](../../artifacts/schemas/consent-private-operations.schema.json) |
| <a id="ak.time_tolerance.consent_admission_cut.v1"></a>`consent_admission_cut` | `ConsentAdmissionCut.evaluated_at` · redeem | verifier | (−∞, 30000] | 10000 | strict | unknown — | 单次兑换，邀请截止优先 [正文](../crypto-media/media-service-binding.md) [Schema](../../artifacts/schemas/media-operations.schema.json) |
| <a id="ak.time_tolerance.approval_commit.v1"></a>`approval_commit` | `approval.approved_at` · commit | committed_at | (−∞, 300000] | — | strict | none — | 重核方法与批准人 [正文](../authz/managed-governance.md) [Schema](../../artifacts/schemas/approval-signature.schema.json) |
| <a id="ak.time_tolerance.approval_timeout.v1"></a>`approval_timeout` | `committed_at` · approval_deadline | approval_deadline | (−∞, 0] | — | none | none — | 票面跨度含等号 [正文](../authz/constraint-schema.md) [Schema](../../artifacts/schemas/approval-signature.schema.json) [Schema](../../artifacts/schemas/grant-constraint.schema.json) |
| <a id="ak.time_tolerance.endpoint_history.v1"></a>`endpoint_history` | `EndpointLivenessAttestation.attested_at` · historical | original_cut | — | — | none | none — | 验原方法及授权，不验今日活性 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.owner_transfer.v1"></a>`owner_transfer` | `EndpointLivenessAttestation.attested_at` · commit | committed_at | (−∞, 60000] | — | strict | none — | 回放也按原提交点 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.private_current_device.v1"></a>`private_current_device` | `PrivateCurrentDeviceResponse.linearized_at` · receive | verifier | (−∞, 60000] | 60000 | strict | request 15000 | 仅肯定且非空链必须提供链截止 [正文](../crypto-media/device-lifecycle.md) [正文](../sync/service-surface.md) |
| <a id="ak.time_tolerance.agent_session_proof.v1"></a>`agent_session_proof` | `AgentProof.issued_at` · receive | verifier | (−∞, 30000] | 300000 | strict | none — | 初次与刷新 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.agent_runtime_claim.v1"></a>`agent_runtime_claim` | `RuntimeKeyClaim.created_at` · receive | verifier | (−∞, 60000] | 900000 | strict | none — | 验证持钥 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.accepted_device_possession.v1"></a>`accepted_device_possession` | `AcceptedDevicePossessionProof.issued_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 截短至上游授权 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.websocket_challenge.v1"></a>`websocket_challenge` | `challenge.elapsed` · consume | owner_monotonic | — | — | none | challenge 5000 | 单调时钟原子消费 [正文](../sync/websocket-binding.md) [Schema](../../artifacts/schemas/websocket-dpop-proof.schema.json) |
| <a id="ak.time_tolerance.server_challenge.v1"></a>`server_challenge` | `challenge.issued_at` · receive | verifier | (−∞, 60000] | — | none | none — | 服务端自验截止 [正文](../identity/identity-handles.md) [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) [Schema](../../artifacts/schemas/keys-operations.schema.json) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.challenge_proof.v1"></a>`challenge_proof` | `proof.created_at` · receive | verifier | [-60000, 60000] | — | strict | none — | 存在截止时严格核验 [正文](../identity/identity-handles.md) [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/agent-requested-scope-disclosure.schema.json) |
| <a id="ak.time_tolerance.target_proof.v1"></a>`target_proof` | `target_proof.issued_at` · pairing | verifier | (-300000, 60000] | — | none | none — | 与候选持钥证明同窗 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/device-pairing.schema.json) |
| <a id="ak.time_tolerance.inline_recovery.v1"></a>`inline_recovery` | `inline_recovery_proof.created_at` · receive | verifier | (−∞, 60000] | — | none | none — | 绑定同次恢复 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/recovery-session.schema.json) |
| <a id="ak.time_tolerance.join_gate.v1"></a>`join_gate` | `JoinGateProof.created_at` · receive | verifier | (−∞, 60000] | — | none | none — | 核对入群门禁 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/event-payload.schema.json) |
| <a id="ak.time_tolerance.join_gate_event.v1"></a>`join_gate_event` | `JoinGateProof.created_at` · event_created_at | event_created_at | (−∞, 60000] | — | none | none — | 绑定关联事件 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/event-payload.schema.json) |
| <a id="ak.time_tolerance.history_request.v1"></a>`history_request` | `HistoryRequest.Event.created_at` · receive | verifier | (−∞, 60000] | 900000 | strict | none — | 外层事件 [正文](../crypto-media/content-history.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.contact_verification.v1"></a>`contact_verification` | `ContactVerificationRequest.Event.created_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 外层事件 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/message.schema.json) |
| <a id="ak.time_tolerance.generation_cert.v1"></a>`generation_cert` | `AccountGenerationCert.issued_at` · cut | cut | (−∞, 60000] | — | strict | none — | 仅可证明的即签即用 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/endpoint-auth-bundle.schema.json) |
| <a id="ak.time_tolerance.endpoint_cert.v1"></a>`endpoint_cert` | `EndpointCapabilityCert.not_before` · cut | cut | (−∞, 60000] | — | strict | none — | 父链已生效且子窗包含于父窗 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/endpoint-auth-bundle.schema.json) |
| <a id="ak.time_tolerance.device_window.v1"></a>`device_window` | `DeviceAuthorizationWindow.not_before` · cut | cut | (−∞, 60000] | — | strict | none — | 显式排期不得提前 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/event-payload.schema.json) |
| <a id="ak.time_tolerance.user_did_genesis.v1"></a>`user_did_genesis` | `did.webvh.version_created_at` · registration | certificate_issue | (−∞, 60000] | — | none | none — | 仅同次注册首版，下一版本起点排除 [正文](../identity/identity-did.md) [Schema](../../artifacts/schemas/endpoint-auth-bundle.schema.json) |
| <a id="ak.time_tolerance.did_rotation.v1"></a>`did_rotation` | `did.webvh.version_created_at` · historical | original_cut | (−∞, 0] | — | strict | none — | 轮换严格按区间唯一命中 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.recovery_key.v1"></a>`recovery_key` | `RecoveryKeyAgreementEntry.not_before` · accepted_at | accepted_at | (−∞, 60000] | — | strict | none — | 同次即签策略 [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/recovery-policy.schema.json) |
| <a id="ak.time_tolerance.service_did_genesis.v1"></a>`service_did_genesis` | `did.webvh.version_created_at` · genesis | genesis_cut | (−∞, 30000] | — | none | none — | 仅同笔创世首版 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.method_history_head.v1"></a>`method_history_head` | `version_created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 显式锚定日志头 [正文](../extensions/realm-actors.md) [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.actor_control.v1"></a>`actor_control` | `control_signature.created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 保留过去年龄上限 [正文](../extensions/realm-actors.md) |
| <a id="ak.time_tolerance.actor_next_method.v1"></a>`actor_next_method` | `next_method_signature.created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 保留过去年龄上限 [正文](../extensions/realm-actors.md) |
| <a id="ak.time_tolerance.actor_new_service.v1"></a>`actor_new_service` | `new_service_signature.created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 保留过去年龄上限 [正文](../extensions/realm-actors.md) |
| <a id="ak.time_tolerance.actor_recovery.v1"></a>`actor_recovery` | `RealmActorRecovery.created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 保留过去年龄上限 [正文](../extensions/realm-actors.md) |
| <a id="ak.time_tolerance.genesis_absence.v1"></a>`genesis_absence` | `mls_creator_bootstrap.genesis_absence.created_at` · accepted_at | accepted_at | (−∞, 30000] | — | none | none — | 核验当前控制权 [正文](../crypto-media/encryption-and-audit.md) |
| <a id="ak.time_tolerance.mls_claim.v1"></a>`mls_claim` | `KeyPackageClaimAttestation.claimed_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 当前消费 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.peer_claim.v1"></a>`peer_claim` | `PeerKeyPackageClaimReceipt.claimed_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 跨站回执 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_leaf.v1"></a>`mls_leaf` | `MlsLeafAllocation.issued_at` · receive | verifier | (−∞, 60000] | 300000 | strict | none — | 叶分配 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_claim_commit.v1"></a>`mls_claim_commit` | `KeyPackageClaimAttestation.claimed_at` · commit | committed_at | (−∞, 60000] | 300000 | strict | none — | 不推高流时钟 [正文](../crypto-media/encryption-and-audit.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_claim_replay.v1"></a>`mls_claim_replay` | `KeyPackageClaimAttestation.claimed_at` · replay | original_commit | (−∞, 60000] | 300000 | strict | none — | 按原提交截点 [正文](../crypto-media/encryption-and-audit.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_reservation.v1"></a>`mls_reservation` | `MlsJoinReservation.issued_at` · receive | verifier | (−∞, 60000] | — | strict | none — | 预留未到期 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_join_check.v1"></a>`mls_join_check` | `MlsJoinDeviceCheck.checked_at` · receive | verifier | (−∞, 60000] | — | strict | none — | 预留未到期 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.mls_join_receipt.v1"></a>`mls_join_receipt` | `MlsJoinSignedReceipt.issued_at` · receive | verifier | (−∞, 60000] | — | strict | none — | 预留未到期 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_finality.v1"></a>`mls_finality` | `MlsClaimFinalityProof.checked_at` · compensation | verifier | (−∞, 30000] | — | none | none — | 超时补偿须在治理站到期后 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_terminal.v1"></a>`mls_terminal` | `MlsJoinClaimTerminalReceipt.created_at` · compensation | verifier | (−∞, 30000] | — | none | none — | 不重验预留未到期 [正文](../crypto-media/device-lifecycle.md) [Schema](../../artifacts/schemas/keypackage-operations.schema.json) |
| <a id="ak.time_tolerance.mls_key_package.v1"></a>`mls_key_package` | `LeafNode.lifetime.not_before` · receive | verifier | (−∞, 0] | — | strict | none — | 生成时回溯3600秒，计入跨度，独立验证端点 [正文](../crypto-media/device-lifecycle.md) |
| <a id="ak.time_tolerance.session_grant.v1"></a>`session_grant` | `SessionGrant.not_before` · receive | verifier | (−∞, 30000] | — | strict | none — | 即签即用，排期严格 [正文](../identity/key-management.md) [正文](../sync/api-conventions.md) [Schema](../../artifacts/schemas/service-operation-dtos.schema.json) |
| <a id="ak.time_tolerance.security_rotation.v1"></a>`security_rotation` | `SecurityRotation.approval.issued_at` · receive | verifier | (−∞, 30000] | — | strict | none — | 父授权已生效 [正文](../identity/security-transactions.md) |
| <a id="ak.time_tolerance.session_budget.v1"></a>`session_budget` | `session_anchor_at` · evaluate | issuer | — | — | strict | none — | 内省响应顶层evaluated_at或独立同步，双源取交，冲突或均无为unknown [正文](../authz/constraint-schema.md) [正文](../sync/api-conventions.md) [Schema](../../artifacts/schemas/grant-constraint.schema.json) [Schema](../../artifacts/schemas/service-operation-dtos.schema.json) |
| <a id="ak.time_tolerance.agent_issuance_budget.v1"></a>`agent_issuance_budget` | `AgentIssuanceBudget.checked_at` · ledger | issuer | — | — | strict | none — | 逐路径归约，锁内重新检查 [正文](../authz/constraint-schema.md) |
| <a id="ak.time_tolerance.agent_authority.v1"></a>`agent_authority` | `AgentAuthorityStateEvidence.attestation.issued_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 当次消费 [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/agent-authority-evidence.schema.json) |
| <a id="ak.time_tolerance.controller_gate.v1"></a>`controller_gate` | `ControllerAccountGateAttestation.issued_at` · receive | verifier | (−∞, 30000] | 300000 | strict | unknown — | 当次消费 [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/agent-authority-evidence.schema.json) |
| <a id="ak.time_tolerance.agent_resolved.v1"></a>`agent_resolved` | `AuthenticatedSignerResolutionEvidence.resolved_at` · receive | verifier | (−∞, 30000] | — | none | none — | 在线观察 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.agent_signed.v1"></a>`agent_signed` | `current_key_authorization.commit.signature.created_at` · receive | verifier | (−∞, 30000] | — | none | none — | 在线签名 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.agent_committed.v1"></a>`agent_committed` | `current_key_authorization.commit.committed_at` · receive | verifier | (−∞, 30000] | — | none | none — | 在线接纳 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.agent_authorization.v1"></a>`agent_authorization` | `authorization.issued_at` · cut | cut | (−∞, 60000] | — | strict | none — | 已验父授权 [正文](../identity/key-management.md) [Schema](../../artifacts/schemas/agent-authority-evidence.schema.json) |
| <a id="ak.time_tolerance.agent_accepted.v1"></a>`agent_accepted` | `authorization.accepted_at` · cut | cut | (−∞, 60000] | — | strict | none — | 已验父授权 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.agent_liveness.v1"></a>`agent_liveness` | `liveness.attested_at` · accepted_at | accepted_at | (−∞, 60000] | — | strict | none — | 接纳时核验 [正文](../identity/key-management.md) |
| <a id="ak.time_tolerance.realm_snapshot.v1"></a>`realm_snapshot` | `RealmStateSnapshot.created_at` · online | verifier | (−∞, 30000] | — | none | none — | 历史按原截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/realm-state-snapshot.schema.json) |
| <a id="ak.time_tolerance.handle_status.v1"></a>`handle_status` | `HandleClaimStatusView.evaluated_at` · online | verifier | (−∞, 30000] | — | strict | none — | 有截止时核验 [正文](../identity/identity-handles.md) |
| <a id="ak.time_tolerance.handle_claim.v1"></a>`handle_claim` | `claim.issued_at` · online | verifier | (−∞, 30000] | — | strict | none — | 有截止时核验 [正文](../identity/identity-handles.md) |
| <a id="ak.time_tolerance.principal_locator.v1"></a>`principal_locator` | `PrincipalLocator.issued_at` · online | verifier | (−∞, 30000] | — | strict | none — | 有截止时核验 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.locator_proof.v1"></a>`locator_proof` | `PrincipalLocator.proof.created_at` · online | verifier | (−∞, 30000] | — | strict | none — | 绑定定位对象 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.principal_projection.v1"></a>`principal_projection` | `projection_attestation.issued_at` · online | verifier | (−∞, 30000] | — | strict | none — | 在线观察 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.did_observed.v1"></a>`did_observed` | `DidWebvhResolution.observed_at` · resolution_as_of | resolution_as_of | (−∞, 30000] | — | strict | none — | 按解析截点 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.service_observed.v1"></a>`service_observed` | `ServiceBindingResult.observed_at` · resolution_as_of | resolution_as_of | (−∞, 30000] | — | strict | none — | 按解析截点 [正文](../identity/identity-did.md) |
| <a id="ak.time_tolerance.signal_sent.v1"></a>`signal_sent` | `Signal.sent_at` · receive | verifier | (−∞, 30000] | — | strict | none — | 原信号期限 [正文](../sync/signal.md) [Schema](../../artifacts/schemas/signal-envelope.schema.json) |
| <a id="ak.time_tolerance.signal_commit.v1"></a>`signal_commit` | `committed_at` · sent_at | sent_at | (−∞, 30000] | — | none | none — | 同时核验信号期限 [正文](../sync/signal.md) [Schema](../../artifacts/schemas/signal-envelope.schema.json) |
| <a id="ak.time_tolerance.presence_sent.v1"></a>`presence_sent` | `presence.sent_at` · receive | verifier | (−∞, 30000] | — | strict | none — | 原信号期限 [正文](../sync/signal.md) [Schema](../../artifacts/schemas/signal-presence.schema.json) |
| <a id="ak.time_tolerance.call_voluntary.v1"></a>`call_voluntary` | `context.created_at` · receive | verifier | (−∞, 30000] | 60000 | strict | none — | 自愿入会 [正文](../crypto-media/webrtc-signaling.md) [Schema](../../artifacts/schemas/call-invitation-operations.schema.json) |
| <a id="ak.time_tolerance.ice_config.v1"></a>`ice_config` | `ICE.issued_at` · receive | verifier | (−∞, 30000] | — | strict | none — | 沿用原寿命 [正文](../crypto-media/webrtc-signaling.md) [Schema](../../artifacts/schemas/media-ice-configuration-response-body.schema.json) |
| <a id="ak.time_tolerance.call_media_lease.v1"></a>`call_media_lease` | `CallMediaLease.issued_at` · receive | verifier | (−∞, 30000] | 60000 | strict | none — | 会话、密钥、上游取最早 [正文](../sync/signal.md) [Schema](../../artifacts/schemas/signal-stream-frame.schema.json) |
| <a id="ak.time_tolerance.media_token.v1"></a>`media_token` | `media_token.issued_at` · receive | verifier | (−∞, 30000] | 600000 | strict | none — | 有可信签发时间时核验 [正文](../crypto-media/media-service-binding.md) [Schema](../../artifacts/schemas/service-operation-dtos.schema.json) |
| <a id="ak.time_tolerance.media_token_remaining.v1"></a>`media_token_remaining` | `media_token.expires_at` · receive | verifier | — | — | strict | none — | 剩余量最多630秒 [正文](../crypto-media/media-service-binding.md) [Schema](../../artifacts/schemas/service-operation-dtos.schema.json) |
| <a id="ak.time_tolerance.media_interaction.v1"></a>`media_interaction` | `media.created_at` · receive | verifier | [-30000, 30000] | — | none | none — | 实时交互 [正文](../crypto-media/call-state.md) |
| <a id="ak.time_tolerance.capture_start.v1"></a>`capture_start` | `start.commit.committed_at` · receive | verifier | (−∞, 30000] | 30000 | strict | unknown — | 首次和重试均核验原截止及当前授权 [正文](../crypto-media/call-state.md) |
| <a id="ak.time_tolerance.capture_dek.v1"></a>`capture_dek` | `start.commit.committed_at` · redeem | verifier | (−∞, 30000] | 30000 | strict | unknown — | 不重置截止，核验本段交付资格 [正文](../crypto-media/call-state.md) |
| <a id="ak.time_tolerance.capture_event.v1"></a>`capture_event` | `capture_event.created_at` · commit | committed_at | (−∞, 30000] | — | none | none — | 历史不淘汰 [正文](../crypto-media/call-state.md) |
| <a id="ak.time_tolerance.scheduled_authorization.v1"></a>`scheduled_authorization` | `not_before` · cut | cut | (−∞, 0] | — | strict | none — | 排期及顶层授权 [正文](../authz/constraint-schema.md) [正文](../models/actor.md) |
| <a id="ak.time_tolerance.authority_term.v1"></a>`authority_term` | `issued_at` · frozen_at | frozen_at | (−∞, 0] | — | none | none — | 仅历史归属含冻结等号 [正文](../sync/authority-commit-log.md) |
| <a id="ak.time_tolerance.cursor_issue.v1"></a>`cursor_issue` | `cursor.issued_at` · receive | verifier | (−∞, 300000] | — | strict | none — | 保留游标原年龄限制 [正文](../conformance/query-schema.md) |
| <a id="ak.time_tolerance.mimi_proof.v1"></a>`mimi_proof` | `proof.created_at` · receive | verifier | [-300000, 300000] | — | none | none — | 仅原方向与受众 [正文](../extensions/mimi-interop.md) |
| <a id="ak.time_tolerance.hlc_warning.v1"></a>`hlc_warning` | `HLC.physical_ms` · advance | local_utc | (−∞, 30000] | — | none | none — | 超出告警 [正文](../conformance/encoding.md) |
| <a id="ak.time_tolerance.hlc_hard_limit.v1"></a>`hlc_hard_limit` | `HLC.physical_ms` · advance | local_utc | (−∞, 300000] | — | none | none — | 超出拒绝 [正文](../conformance/encoding.md) |
| <a id="ak.time_tolerance.stream_order.v1"></a>`stream_order` | `stream_position` · commit | committed_at | — | — | none | none — | 流序列决定顺序 [正文](../sync/authority-commit-log.md) |
| <a id="ak.time_tolerance.idempotent_replay.v1"></a>`idempotent_replay` | `accepted_at` · replay | original_commit | — | — | none | none — | 外层认证独立重验 [正文](../authz/constraint-schema.md) |
| <a id="ak.time_tolerance.content_backup_commit.v1"></a>`content_backup_commit` | `content_backup.attested_at` · commit | committed_at | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_backup_replay.v1"></a>`content_backup_replay` | `content_backup.attested_at` · replay | original_commit | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_recovery_commit.v1"></a>`content_recovery_commit` | `content_recovery.attested_at` · commit | committed_at | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_recovery_replay.v1"></a>`content_recovery_replay` | `content_recovery.attested_at` · replay | original_commit | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.actor_content_backup_commit.v1"></a>`actor_content_backup_commit` | `admission.signature.created_at` · commit | admission.accepted_at | — | — | none | none — | 原始回执两字段必须相等，不计在线寿命 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.actor_content_backup_replay.v1"></a>`actor_content_backup_replay` | `admission.signature.created_at` · replay | admission.accepted_at | — | — | none | none — | 原始回执两字段必须相等，不计在线寿命 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/keys-operations.schema.json) |
| <a id="ak.time_tolerance.content_cleanup_commit.v1"></a>`content_cleanup_commit` | `content_cleanup.attested_at` · commit | committed_at | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_cleanup_replay.v1"></a>`content_cleanup_replay` | `content_cleanup.attested_at` · replay | original_commit | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_delivery_commit.v1"></a>`content_delivery_commit` | `content_delivery.attested_at` · commit | committed_at | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |
| <a id="ak.time_tolerance.content_delivery_replay.v1"></a>`content_delivery_replay` | `content_delivery.attested_at` · replay | original_commit | (−∞, 30000] | 300000 | strict | none — | 原提交截点 [正文](../sync/authority-commit-log.md) [Schema](../../artifacts/schemas/content-encryption.schema.json) |

<!-- protocol-time-end -->

部署参数（例如 `revocation_index_propagation_max_ms`）不是协议时钟容差，MUST 显式声明，
不得把上述任一量值当作未声明部署参数的隐式缺省值。
Blob presign 的撤销判定按 [Blob §5.4.3.1](../crypto-media/media-and-blob.md#5431-撤销判定与交付点normative)
使用当前权威状态，部署传播窗口不得用于放行。

## 3. 授权与 Capability 上限

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| Event `semantic_refs[role=authorized_by]` | 64 | 只携带业务所需 exact refs；current authority仍在 commit位置求值。 |
| capability constraints | schema定义，默认≤64 | 未知 critical constraint fail closed。 |
| join policy gates | 16 | gate id唯一。 |
| authority handoff chain item | 每代 1 | generation严格+1；同代互斥项为安全故障。 |

授权缓存必须绑定 current authority generation与领域 revision。相关 committed state变化后立即失效。

## 4. Authority commit 上限

Authority commit 预算如下：

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| 单 stream并发 head CAS | 1 winner | 相同 predecessor并发提交只有一个成功。 |
| 单个治理任期内同一 stream、同一位置的有效 Commit | 1 | 两份不同的有效 Commit 构成治理站双签；冻结范围见[联邦故障规则](../sync/federation.md#4-完整性与故障)。 |
| 私人 Sidecar 数 | 部署配额 | 由主人 H 按完整 AccountId 原子计数，不按来源 Realm 或跨站累计。并发创建不得超额，暂停、转独用及来源失联不释放，首次不可逆终态仅释放一次并保留唯一性记录。 |
| Realm State Snapshot 单次响应 | 8 MiB | 完整响应含外层证据与游标。entries 数组另限 4 MiB。 |
| snapshot manifest streams | 可见集合基数 | 同项目的业务流及获准控制流，独立私人快照仅一条。逐流精确匹配，页数不得替代首包验算。 |
| handoff manifest streams | 可合法交接的完整集合 | 私有传输覆盖全部 stream heads，不公开隐藏 stream。 |

### 4.1 Realm Snapshot 硬容量预算

每笔候选提交在同一可串行化边界校验全部受影响行、固定槽和首包。常规行的 JCS 字节数不超过 1,048,576，call_roster 和 call_moderation 分别不超过 4,190,000。新 join 写后名册最多 1,000 腿且不超过 4,100,000 字节。新 join、新增 ban、stop_track 后治理行不得超过 350,000 字节。同一在册腿首次 kick 后到下次新 join 前不得重复增容。每腿净增上界 3,823 字节，另留 4,500 字节给行公共字段，合计 4,177,500 字节。超过行门返回 409 failed_precondition，reason_code 为 state_entry_limit_exceeded，零写入。

pin 和 message_reactions 每行最多 4,096 个活跃条目，先到行字节上限即停止新增，允许移除。每个私人 (realm_id, strand_id) 的 sidecar_exchange_controls 最多 4,096 个独立 dot，仍须满足单行上限，原件留在私有审计流。actor_profile_realm_override 仅保留六条允许路径各自最后一次赋值或移除所依赖的完整原件，按 dot 去重后至多六件，依接受顺序重放。已被逐路径覆盖的个人资料断言、同成员同段被显式替换的身份断言与已匹配解除的审核断言仅按已提交检查点折叠，保留审计原件和现行修订。已安装水位及以前的旧输入仅作幂等核验，禁止并集回灌。迟到的引用按原件核验，重放后的 CAS、继续写入结果与披露范围须一致。

令 L = 4,194,303。W 按完整存储范围计，私人 Sidecar 单流独立计，排除 message_revision。普通行权重为 JCS 字节数加一。普通协作 Realm 创世即计入三个制动槽 realm_freeze、realm_archive、realm_tombstone 各 1,048,577，不重复计实占。私人 Sidecar 不计禁止写入的三个制动槽。两类 Realm 各自的非终态通话最多 16 场，每场从创建起以 9,428,579 代替 roster、moderation、state 三槽实占。首次终态原子改计留存实重，重放不重复释放。按所有变更行汇总差额，禁止并发复用旧余额。恢复时按同一切面重算。

- W 不增加且未超过 2,048 × L 时通过容量门。制动动作和已计费三槽内的离会、首次踢人、解禁及终结按净变化判断，不豁免权限或生命周期检查。
- 正增长退群、移除成员、撤权、裁剪、归档和墓碑可使用至 2,048 × L 的空间，其余正增长只允许至 1,984 × L。超过相应上界返回 409 failed_precondition，reason_code 为 snapshot_capacity_exceeded，零写入。可在未冻结时先执行合法缩减再重试，冻结后只允许既有豁免动作，禁止自动解冻。冻结不等于逐项撤权完成。
- 相邻两页行权重和必大于 L，故 W 上界排除第 4,097 页。入群或签发非预览历史前，还要验证所有可签发清单、heads、floors、依赖引用、外层证据及最大游标和签名组成的各完整首包均不超过 8,388,608 字节。历史窗口无法满足时只允许 preview_only，禁止截断。每次响应按最终字节复验，分页规则见 [快照 §3.1](realm-state-snapshot-schema.md)。

Account baseline 分页不能替代同切面的 Realm 清单和全部页。恢复时可在原游标有效期内续读，授权收紧或校验失败即丢弃暂存页。只有清单和全部页验证完毕才能原子安装，并从各自原 head 接 tail。不得要求受限成员补取不可读前史来重建 current。

### 4.2 Progressive authority-commit Backfill Profile

渐进恢复固定为：验证 current authority bundle → 验证 typed snapshot → 对每条获准 stream 从 snapshot head 逐 position 补 tail。单条 stream 失败不允许从其它 stream 推测缺失 Commit，也不阻塞无关 stream。

## 5. Space / Relation / View 上限

| 项 | v1 默认上限 | 规则 |
| --- | ---: | --- |
| active Space / Realm | 5,000 | 超限分页或拒绝创建。 |
| active Relation / object | 10,000 | projection必须分页。 |
| View page | 1,000 | cursor绑定 selector与 current revision。 |
| Message attachments | 32 | 大内容走 Blob。 |
| inline text | 256 KiB UTF-8 | 超限使用 long-text Blob。 |
| Space nesting | 8 | typed reducer在 commit admission时拒绝成环/超深。 |

## 6. E2EE 与设备上限

| 项 | 上限 | 规则 |
| --- | ---: | --- |
| KeyPackage claim batch | 100 | 每个 claim一次消费。 |
| MLS Welcome deliveries / submission | 1,000 | 与 `ak.mls.commit`原子全成或全败。 |
| Welcome ciphertext | 1 MiB | 每 recipient独立测量。 |
| MLS public tree material | 每项解码后 4 MiB | GroupInfo 与 ratchet_tree 随提交内联；编码后的完整 canonical 请求仍限 8 MiB，不得经 Blob 旁路。 |
| epoch gap 恢复 | 32 | 更大 gap 使用 snapshot/public-state 与已持有的本地 MLS state；服务器不交付 epoch secret。 |
| active push routes / device | 16 | Account-private delivery限制。 |

### 6.1 身份、邀请与推送隐私窗口

Invite/Directory只返回有界 authority locator。Push payload不携成员表、hidden stream head、消息正文或MLS secret。Locator/notification过期后重新从 own Station解析。

## 7. Retention、Snapshot Pruning 与 Tombstone 上限

治理 Station可以按 policy裁剪 raw payload，但必须保留可验证的 Commit连续性、typed tombstone/stub、snapshot history floor和必要审计 ID。裁剪范围之前不可读取不等于 position gap。

Snapshot SHOULD 至少保留当前和一个前代有效 manifest。Planned handoff snapshot必须覆盖全部 stream heads、current typed state、Event/Commit/stub幂等索引、replication outbox和MLS public/Welcome queue；不得包含 member private keys。

### 7.1 current state 的边界

实现内部数据库表与索引不是 wire contract。Event、snapshot、query 与 proof 只暴露各领域 schema 明确定义的 typed result，不暴露通用 state model、dot、root 或 projection operation。

## 8. 错误语义

结构性超限永久拒绝；authority暂时不可用返回 retryable状态；expected revision/head竞争返回 conflict并要求调用方基于新 current重签或重试。拒绝和 retryable都不产生共享 pending Commit。

### Welcome 收件人发现窗口

Welcome 通过 recipient-scoped `MlsWelcomeDelivery` queue 读取，默认 page 20、最大 100，按 `welcome_id` 幂等并显式 ACK。

### 8.1 self operation 预算与通用错误

own Station必须在 service describe公布更小的 rate/page预算。`rate_limited`、`payload_too_large`、`conflict`、`not_found`与 retryable unavailable状态不得被客户端解释为 committed；只有返回并验证有效 StreamCommit才可推进共享状态。
