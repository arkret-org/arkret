---
title: Signal Extension
status: candidate
normative: true
stability: v1
updated: 2026-11-11
---

# Signal Extension

实时 SignalEnvelope 消费前必须按[用户锚定端点授权](../crypto-media/device-key-directory.md#120-用户锚定的端点授权uaanormative)从当前已验目录或 MLS 叶绑定的证明包导出端点钥，核对发送者、接收范围、用途、时间窗、活性、世代、已知撤权及防重放，再验证 SignalEnvelope.proof。缺少原件暂停，不得只验 Station 投影。

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

Signal 是可选 Extension，不是 durable Event 或 core to-device 的别名。它只有一个
encrypted envelope、一条 send/subscribe live rail 与一个可选单跳 peer relay。
标准 plaintext payload profile 必须在独立 closed schema 中登记（封闭登记表与通用最小集见
§1.1）；profile schema 只在接收端
解密后应用，不得把其中的 `kind`、产品 target 或 sequence 提升到外层 routing metadata。

## 1. Envelope

```text
SignalEnvelope {
  scope_ref, sender_actor_id, sender_endpoint, authority_commit_id,
  signal_class, sent_at, expires_at, encrypted_payload, proof
}
```

Signal 始终是短 TTL encrypted-only transport，不是 Event 或 durable object。Sender proof 使用
`ak.signal_proof.v1` 并覆盖移除 proof 后的完整 envelope digest。`envelope_digest` 只在验签时从该 JCS 重算，不进入 wire proof。Ed25519 对绑定对象的 JCS 原始字节签名。WebSocket 将同一信封放入 `data.payload`，同帧 `delivery_authority` 仍按原有接收端规则校验；transcript 成员 `created_at` 由外层 `sent_at` 注入
（proof-context registry 该行的 `binding_field_sources`），proof 本身不携带第二个时间戳，亦不携带常量 `kind` 字段；Ed25519 在线路上传输 86 字符无填充 Base64URL 裸 `signature`（验证端核验 UTF8(context + LF) 与规范化绑定对象的拼接字节）。
`sender_actor_id` 与 `sender_endpoint` 同时必填，完整进入 proof 与 AAD。只准以下组合，缺失、null、Service、Ghost 或 Realm 搭配 Agent 端点均以 HTTP 422 `schema_violation` 拒绝。轻量 Ghost 没有 MLS 叶，只有受管网关能作为其业务持久 Event 的实际签名端。

- Human 账号设备使用 account 与 `{kind:"device",device_id}`。proof 方法的 bare DID 经登记适配器投影必须等于完整账号的 principal_id，片段逐字等于该设备标识。
- 自有 Agent 使用 account 与 `{kind:"agent_runtime",verification_method}`。bare DID 同样投影至 Agent 的 principal_id，端点方法、proof 方法和当前已接纳的 `ak.agent.key.authorize` 运行钥方法逐字相等。
- 受管 Bot 或桥接网关使用 realm 与 device。只能进入所属业务 Realm，严禁进入 Sidecar。核实该 Realm 的 `realm_actor_state.active_endpoint_keys` 中对应设备的 `device_public_key_did` 逐字等于 proof 方法的 bare DID，片段逐字等于端点 device_id。

端点标签不证明分类或授权。source 与 recipient 独立核对当前完整 ActorId、Station 或所属 Realm、端点授权和实际 MLS 叶。不得从入口、受众、裸 principal 或控制者设备推定身份。对 Account 发送者，destination 不查询远端授权或代验生产者签名。对 Realm 发送者，须按 §3 核对当前治理站、公开名册及原签。

Signal 的 raw key MUST 按已验证端点实例派生；所有 MLS scope 都使用当前 epoch、不可交付的
`ak.signal.root.v1` exporter root。`SignalSenderDomain` 复用
[`content-encryption.schema.json#/$defs/endpoint`](../../artifacts/schemas/content-encryption.schema.json#/$defs/endpoint)
的闭合形状，按下列顺序定义四个必填成员，不允许额外成员：

```text
SignalSenderDomain = {actor_id, endpoint, authorization_event_id, signature_key_base64url}
sender_domain = UTF8(RFC8785_JCS(SignalSenderDomain))
```

`actor_id` MUST 等于 exact active leaf 的完整 ActorId 和外层 `sender_actor_id`。
`SignalSenderDomain.endpoint` 逐字等于已核实的外层 `sender_endpoint`，不得手工拼接或替换端点成员。
`authorization_event_id` 是该 leaf 已接纳 provenance 绑定的原生 Device／Agent 授权 Event；
`signature_key_base64url` 是占据该 leaf 的 32-byte raw Ed25519 公钥的 canonical unpadded base64url。
两者 MUST 由 accepted creator／Add／recovery 来源和当前端点授权独立核对；proof key 与 leaf key
各依原生合同验证，不能因使用同一端点而假定二者必然相同，也不能从 proof key 直接补造 leaf key。
发送者必须使用自己的 exact active leaf；接收者必须唯一解析该发送端点的 exact active leaf。
来源缺失、多个匹配 leaf、完整 Actor／端点／授权实例／key 不一致或 current authority 已失效均 MUST
在使用该 context 和推进接收状态前拒绝。调用者自报的四字段、未验证 proof、UI 字段和 leaf index
均不构成端点权威。

`sender_domain` MUST 直接作为 `ak.signal.key.v1` context 的字节输入，不先散列，不把它再编码为 JSON
字符串。BasicCredential.identity 仍唯一为完整 ActorId 的 JCS，不承担端点区分；Actor-only identity、
裸 DeviceId／principal、leaf index 或任意拼接串 MUST NOT 作为 Signal context。
Nonce 使用该 `(MLS group,epoch,exact sender_domain bytes)` 域的 durable `u64` counter：

```text
K_signal = ExpandWithLabel(signal_root[N], "ak.signal.key.v1", sender_domain, AEAD.Nk)
nonce = I2OSP(counter, AEAD.Nn)
```

key 派生、发送方 durable nonce allocator 和接收方 AEAD nonce replay MUST 使用同一个上述加密域。
同 Actor 的不同 Device、不同 Agent 授权实例或不同 leaf key MUST 分离；它们在同 epoch 使用相同
counter 不得复用 key／nonce 组合，也不得相互触发 nonce replay。四字段不变时 sender_domain 稳定；
目标站短期去重和收端解密后按已验证端点域及 payload_sequence 去重均须执行，均不替代鉴权。独立签署可能产生不同签名字节。

仅更改 leaf index、AAD、时间、authority stream head、session 或 payload_sequence 不创建新域。
真实新端点／授权实例／leaf key 仅在原生授权 accepted 且该 scope 的 accepted MLS transition 就绪后
才可发送，不能通过修改本地字段绕过旧端 fence。epoch 变化通过新 exporter root 分离 key。

nonce allocator MUST 在密文离开发送端之前原子耐久预留；允许 block reservation，失败、crash、
重试结果不确定和未用完的 block 尾部均可永久烧号，不能回退。多进程／多 tab MUST 共享原子
store/CAS 或单写 owner；普通重启、session refresh、pause/resume 必须续用原域已预留高水位，
不得从旧 MLS snapshot 恢复较小 counter。溢出 MUST 停止，禁止 wrap、随机 nonce／前缀 fallback
和克隆同端点的独立 allocator。丢失 allocator 或无法证明未回退时 MUST 停止发送，按既有 Human
恢复或 Agent new-key replacement 合同重新接入，取得已验证的新加密域后才可分配；不能仅改
method／授权引用或读取某个 receiver 的高水位后清零。旧授权／key 失效的消息必须在写入
nonce replay 和业务 high-water 前拒绝；新域不复活旧端授权。

对应字节与安全回归向量为 `ak.vector.signal.exporter_key_kat.v1`；该域是本地 KDF 输入，不增加
envelope、AAD header 或 plaintext 成员。未发布 candidate 不保留 Actor-only／裸 DeviceId context
的双读或降级分支；root 不得因端点域变更变成可交付秘密。

Signal encrypted payload 的 closed pre-encryption header 必须绑定 scope/sender/authority commit/class/time/encryption_profile/group/epoch/state/
counter；AAD 是该 header 的 JCS bytes。header 是下列对象，全部成员在 authority commit 前冻结，并只从 envelope 顶层、
`encrypted_payload` 的已登记成员与已验证 group state 投影，原样包含完整 `sender_endpoint`。

```text
signal_aad_header = {
  scope_ref, sender_actor_id, sender_endpoint, authority_commit_id, signal_class, sent_at, expires_at,
  encryption_profile: encrypted_payload.encryption_profile, key_ref: encrypted_payload.key_ref, purpose: encrypted_payload.purpose,
  aead_profile: encrypted_payload.aead_profile, epoch: encrypted_payload.epoch, nonce: encrypted_payload.nonce
}
AAD = RFC8785_JCS(signal_aad_header)
```

`nonce` 以 wire 上的 base64url 字符串逐字进入，`counter` 由 `nonce = I2OSP(counter, AEAD.Nn)` 反推。AAD 由 header
投影重算，不上 wire：`encrypted_payload` MUST NOT 携带 `aad_digest` 或 `key_ref.algorithm`——前者只是无密钥的本地重算值，
后者由 `aead_profile` 与 `key_ref.group_state_ref` 所指 group state 唯一决定，两者都是
[`encoding.md` §10](../conformance/encoding.md) 禁止的同 carrier 镜像。recipient 按本节重建 AAD 并在 AEAD open 时验证；
Station 只核对 header 的 basis 成员，不比对任何 AAD 摘要。
Counter 回退/复用 fail closed，不得 prefix 或 random fallback。Signal root 只能由接收端当前本地 MLS state 导出，不得通过任何网络响应交付；Signal digest 也不得注册为持久 ID。

### 1.1 Plaintext payload profile 通用最小集（normative）

每个标准 plaintext payload profile 都 MUST 在独立 closed schema（`additionalProperties:
false`）中登记，并且 MUST 至少携带下面两个通用字段——它们不是各 profile 的可选装饰，而是
Signal rail 的路由与去重前提：

| 字段 | 约束 |
| --- | --- |
| `kind` | `const`，取该 profile 的 payload kind（如 `ak.receipt.read`）。它是解密后的唯一 payload 判别式；外层不得出现同义 selector。 |
| `payload_sequence` | 非负 `u64`，按 verified sender endpoint 与 canonical scope（Account 或 Realm 设备=`(sender_actor_id,sender_endpoint.device_id,scope)`；Agent=`(sender_actor_id,agent_signing_public_key_digest,scope)`）**严格单调递增但不要求连续**；§2 receiver high-water 的候选值。profile 自己的产品序列与它相互独立。 |

Realm scope、sender endpoint 与发送时间由外层已签名 envelope 和 verified authority 承载，
plaintext MUST NOT 重复 `realm_id`、`sender_endpoint`、`device_id`、Agent key digest 与 `sent_at`（或等价的
`created_at`）；需要它们时接收方从 envelope 和已验证 authority 取值。profile 需要在密文内表达读者 / 发布者身份时使用 `actor_id`，接收方 MUST 校验
它逐字等于外层 `sender_actor_id`（`ak.receipt.read` 与 `ak.presence` 属此类）。plaintext TTL
字段（`ttl_ms`）只能收紧、不得放宽外层 `expires_at`。

v1 已登记的 plaintext payload profile 是封闭集合：

| payload `kind` | schema id | 定义正文 |
| --- | --- | --- |
| `ak.presence` | `ak.schema.signal_presence.v1` | [`../discovery/profiles-presence.md` §3.3](../discovery/profiles-presence.md) |
| `ak.typing` | `ak.schema.signal_typing.v1` | [`../discovery/profiles-presence.md` §3.5](../discovery/profiles-presence.md) |
| `ak.receipt.read` | `ak.schema.read_receipt.v1` | [`../discovery/read-receipts.md` §2.1](../discovery/read-receipts.md) |
| `ak.call.signal` | `ak.schema.call_signal_plaintext.v1` | [`../crypto-media/webrtc-signaling.md` §5](../crypto-media/webrtc-signaling.md) |
| `ak.message.stream` | `ak.schema.signal_message_stream.v1` | §7 |
| `cursor_presence` / `incremental_update` | `ak.schema.synthesis_collab_signal_plaintext.v1` | [`../models/strand-and-message.md` §4.2.1](../models/strand-and-message.md) |

recipient 客户端 MUST 先按 §3 的客户端角色执行端到端校验并解密，再按 `kind` 选中对应 closed schema 校验；
未登记的 `kind`、未通过对应 closed schema 的 plaintext MUST 以 `schema_violation` 丢弃，
MUST NOT 按字段名手工解析。新增 profile 只能新增登记行，不得新增 endpoint、
`SignalStreamFrame` kind 或 server-visible selector（§4.1）。

## 2. 时间与资源上限

对应可执行向量为 `ak.vector.signal.sequence_high_water.v1`。

- 每次在线准入和投递 MUST 按[协议时间总表](../conformance/scalability-constraints.md)的 `ak.time_tolerance.signal_sent.v1` 核对 `sent_at`，当前时间必须严格早于 `expires_at`。解密后 `ak.presence` 按 `ak.time_tolerance.presence_sent.v1` 再验相同的外层发送时间及[有效截止](../discovery/profiles-presence.md)。签发超前容差不延长 TTL，也不放宽授权、流序和重放检查；
- `expires_at` 必须晚于 `sent_at`，差值硬上限 120 seconds；
- `setup` 最大 120 seconds，`moderation` 最大 60 seconds，`session` 协议最大外层窗口为 **120 seconds**；部署若在 `ServiceDescribe.limits` 广告 `signal_session_max_ttl_ms` 收紧**本机客户端 `POST /_arkret/self/signals` 发送入口**上限，该收紧值 MUST `>= 20000`（未收紧时本账号站有效上限 `own_station_session_outer_ttl = 120000ms`）。合规客户端提交任何 `signal_class == "session"` 信封（`ak.typing` 或 `ak.presence`）时外层 `expires_at` MUST 统一对齐自身账号归属站 `H` 的 `sent_at + own_station_session_outer_ttl`（严禁要求客户端发现远端成员站或逐站分别签包），`H` 在 `self/signals` 本地准入时校验 `0 < expires_at - sent_at <= H.own_station_session_outer_ttl` 且严禁在转发时改写 `expires_at`；而跨站联邦入口 `POST /_arkret/peer/signals/relay`（`ak.peer.signal.command.relay.v1`）对 `signal_class == "session"` 的外层 TTL 准入 MUST 统一按协议标准硬上限 `0 < expires_at - sent_at <= 120s` 接纳，MUST NOT 用本机面向 `self/signals` 的收紧值去拒绝来自 `120s` 远端账号站的合法已签信封；
- canonical envelope ≤ 64 KiB（65,536 bytes），AEAD plaintext ≤ 46 KiB（47,104 bytes）。AEAD tag 计入
  `ciphertext`（v1 全部 active ciphersuite 的 tag 均为 16 字节），因此 `ciphertext` 的 unpadded base64url
  最大长度为 62,827 characters，与 envelope 上限之间留 2,709 bytes 承载其余 envelope 字段。
  **两个上限必须自洽**：plaintext 上限 MUST 使 base64url 后的 `ciphertext` 加其余字段仍不超过 envelope
  上限；把 plaintext 定成 48 KiB 会让单个 `ciphertext` 字符串（65,558 characters）就超过 envelope 上限，
  使该组合永远不可满足；
- relay 每次只允许一个 destination peer hop，不得形成 signal mesh 转发链；
- receiver 在 current authority、proof/AAD/AEAD/plaintext schema 全部通过后，按上述两分支的
  verified endpoint domain 维护 `payload_sequence` high-water；新值 MUST 严格大于旧值，但任意正向 gap
  （例如 `7 -> 1024`）MUST 接受。`N+1` 先到后，迟到的 `N` 是
  `signal_payload_sequence_stale`，不是“缺少 catch-up”。
- exact same envelope digest 的重投是 `signal_exact_envelope_replay`；使用新 nonce/ciphertext
  形成的新 envelope 若 sequence 未推进则是上一项 stale。两条诊断 MUST NOT 混同。
- sequence 位于密文内，server 只按完整 `envelope_digest` 做短期 replay suppression，不解密、
  不读取 high-water，也不把 digest 升级成业务 ID。

sender MUST 使用 durable per-verified-endpoint/scope `u64` allocator。Account 和 Realm 设备均按 `(sender_actor_id, sender_endpoint.device_id, canonical scope_ref)` 分配和检查高水位；Agent 域使用
完整 ActorId、SDK 对 current binding 32-byte raw Ed25519 key 计算的唯一
`agent_signing_public_key_digest` 与 canonical scope。允许先原子
预留 block；durable `next_unreserved` MUST 在返回 block 首值前提交。crash、reservation 尾部、
加密失败、admission 失败或 submit 结果不确定均可永久 burn sequence 并形成 gap，MUST NOT
回退或复用。多进程 / 多 tab MUST 共享原子 store/CAS 或单写 owner；process-local counter 不合规。
UUIDv7、wall clock、`sent_at`、随机 salt 或 AEAD nonce counter 均不得替代该公共 sequence。

Agent 首次 Claim 授权、runtime replacement 和丢失 allocator 后重新授权 MUST 使用新签名 key；
replacement admission MUST 至少拒绝与被替换 runtime 相同的 raw key。同 key re-authorization、session
refresh、pause/resume、MLS epoch 更新、普通重启和保留 allocator 的部署迁移都不创建新 sequence
domain。仅持私钥但无法证明 allocator 未回退时 MUST 停止发送并走 new-key replacement，不得猜测、
读取某个 recipient high-water、改 method 后清零或 wrap `u64`。新 authorization accepted 且目标
scope 的新 MLS transition 就绪后，新 key domain MAY 从 0 开始；旧 key 随 current authorization
失效，即使给出更大 sequence 也必须在推进 high-water 前拒绝。多个不同 raw key 的 authorization
并发存活时不得选“较新”key，Signal fail closed 直到 controller 收敛。

sequence domain 与 §1 的 AEAD nonce domain 独立：新 signing key 或 sequence 清零不允许在旧
`(group,epoch,sender_domain)` 下重用 nonce；必须完成 accepted MLS transition 并按实际新加密域持久预留。
Human 或 Realm 设备的授权实例／leaf key 替换或 epoch 更新本身不重置原 Device/scope 的业务 sequence；Agent
同 raw signing key 的重新授权也不重置业务 sequence。不得直接把 §1 的四字段 context 当作
payload_sequence allocator／high-water 的新 namespace。nonce 重放、业务 sequence stale 与 exact
envelope replay 是独立检查，须按各自域处理。

上述 `sender_actor_id` 使用完整 ActorId 的 JCS 值。持久 namespace 已按完整 AccountId 隔离的
account sender MAY 在该 namespace 内仅存 device/scope 子键，但 MUST 校验 namespace 与待发送
ActorId 一致。同 principal/device 在不同 Station 下的账号具有独立序列域；设备标识碰撞或复用
不得使一个已验证账号压制另一个账号的合法序列。

客户端 `POST /_arkret/self/signals` 提交闭合 `{"signals":[...]}`，发送前按信封边界拆批。以下整批检查依次执行，失败不分发任何项，不返回 outcomes。

1. SessionGrant 或 DPoP 缺失、失效、过期为 401。账号受限、端点撤权或围栏、Agent 暂停、停用或运行钥授权失效、无操作入口权限为 403。按[运行钥授权门](../identity/agent-key-lifecycle.md)，当前实例达到 effective_expires_at 返回 403 endpoint_revoked_or_fenced 与 agent_key_authorization_expired，恢复类别 reauthenticate_or_recover。撤销或同钥替代的旧实例为 403 endpoint_revoked_or_fenced 与 device_unauthorized。均先于任何 scope_ref 读取，零逐项处理、零扇出、零自动重提。WebSocket 重验使用相同基础码。仅会话凭据到期为裸 401 auth_expired。会话或连接总限流为 429 rate_limited，必带 Retry-After 响应头及 retry_after_ms。
2. 规范正文超过 1 MiB 或更低的公告值（最低 66,048 字节），或任一信封超过 65,536 字节为 413 payload_too_large。非法 UTF-8、JSON 或非规范输入为 400 invalid_request 与 json_invalid。数组非 1 至 64 项或任一信封结构不闭合一律为 422 schema_violation，包括缺 encrypted_payload、外层明文字段和 §1 禁止的主体组合。
3. 仅在逐项处理之前整站实时通道不可用且确定零分发时返回 503 temporarily_unavailable 与 signal_rail_unavailable，按 retry_exact_backoff 退避。

通过后即使全部失败也必须返回 HTTP 200，正文仅含 server_received_at 和等长保序的 outcomes。每项必含 accepted、原 scope_ref 及 `envelope_digest = "sha256:" + lowerhex(SHA-256(JCS(envelope 去掉 proof)))`。成功项无其它字段。失败项另必填 error_code 和 reason_code，按下表首个命中行决定。每项独立，站点不解密或猜测产品动作。

| 顺序与条件 | error_code | reason_code |
|---|---|---|
| 1 完整发送者或端点与当前会话不等，含 self 提交 Realm | capability_denied | signal_class_denied |
| 2 当前方法不等或 Ed25519 验签失败 | signature_invalid | proof_invalid |
| 3 跨度非正或超过 setup 120 秒、moderation 60 秒、session 本站公告上限 | invalid_request | signal_ttl_out_of_range |
| 4 sent_at 相对接收时刻不在 (-300s, +30s] 或接收时已到期 | invalid_request | param_invalid |
| 5 未知、无披露权、成员或参与者失效、Sidecar、控制人、Agent scope、类别或策略门未过 | capability_denied | signal_class_denied |
| 5 已证当前或历史关联但必要治理投影暂不可读 | temporarily_unavailable | signal_delivery_unavailable |
| 6 可见且合格但群组尚无已接纳 MLS genesis | failed_precondition | signal_plaintext_forbidden |
| 7 提交锚点超过 signal_commit 窗口 | invalid_request | param_invalid |
| 7 历史切面无成员或类别资格 | capability_denied | signal_class_denied |
| 7 冻结、归档、终止、锚点异流、获胜 MLS 状态或修订不足 | failed_precondition | mls_governance_binding_stale |
| 8 单主体、端点及作用域限流 | rate_limited | signal_scope_rate_limited |
| 8 单项本地扇出暂不可用 | temporarily_unavailable | signal_delivery_unavailable |

前四步禁止读取目标，未过可见性门禁止披露后续原因。修订过旧时须先同步治理与 MLS，仍需发送才用新密钥和新 nonce 重建。写入本地实时总线即为 accepted，远端中继失败不得回滚或暴露拓扑。Sidecar 仅 H 本地投递。

`POST /_arkret/peer/signals/relay` 外层认证、信任域、端点或请求策略失败返回 401／403，非法 JSON 返回 400，整批超过 1 MiB 返回 413，闭合结构错误、非 1..128 项或混合 Realm 返回 422，均零处理。通过后逐项静默丢弃不合格信封，未知目标、无收件人、全过期和有投递均只返回空 HTTP 204。两端均不自动重试、不持久化回执。

三类实时 Signal HTTP 入口在协议层严格两两正交，外层传输凭据绝不授予跨类代发或转交权：

| 入口操作 | 认证凭据与接收站 | 唯一合法 `sender_actor_id` + `sender_endpoint` | 越界主体处置 |
| --- | --- | --- | --- |
| `ak.self.signal.command.send.v1`（`POST /_arkret/self/signals`） | `SessionGrant + DPoP`，发送者自身账号归属站 `H = account_id.station_id` | 当前认证会话所属 `Account`（Human `device` 或 Owned Agent `agent_runtime`） | `Service`／`Ghost`／`Realm+agent_runtime` 在第 I 层返 `422 schema_violation`；`Realm+device` 或他端 `Account` 在第 II 层第 1 步返 `200` `("capability_denied", "signal_class_denied")` |
| `ak.edge.applet.transaction.command.submit.v1`（`POST /_arkret/edge/applets/transactions` 入站 `signals[]`） | RFC 9421 Applet Service 逐次签名，所属协作群 `Realm R` 当前治理站 `G` | 仅限同 `Realm R` 受管 `Realm` 主体 + `device`（`applet_inbound_signal_envelope`，`1..64` 条） | 任何 `Account`（Human 或 Owned Agent）、`Service`、`Ghost`、`agent_runtime` 端点、非 `realm` `scope_ref` 或跨群项一律在第 I 层返 `422 schema_violation`（零副作用） |
| `ak.peer.signal.command.relay.v1`（`POST /_arkret/peer/signals/relay`） | RFC 9421 Station-to-Station 签名，单跳直达远端成员归属站 | `Account`（仅当 `Source-Service-ID == account_id.station_id`）或 `Realm`（仅当 `Source-Service-ID == 当前治理站 G`） | 来源服务路由投影失配在接收站静默丢弃并返空体 `204` |

## 3. Admission 与能力广告

### 3.0 Realm 授权与历史提交

`authority_commit_id` 必须引用原签 `scope_ref` 所属 Realm stream 的已接纳提交，且关联提交时间相对 `sent_at` 的超前量必须满足 `ak.time_tolerance.signal_commit.v1`。接纳方在同一次读取中核验该提交和当前 head 的成员资格、授权和 MLS basis。任一时点 Realm 已终止、冻结或归档都须拒绝。对于 moderation，应分别核验 `ak.call.moderate`、issuer graph、ownership root、authority reset 和相应时点的时间约束。退出再加入不得恢复旧加入实例的投递资格。每次出站和逐帧投递时重验当前资格。

覆盖证明 MUST 来自当前唯一治理 Station 已签发的 accepted history 或签名 snapshot 与可验证 tail。
每个 source cut 独立证明其所属 stream、完整 Commit identity、authority generation 与当前已知 head。
handoff 后未变化的 scope head 可以继续有效，但 MUST 由连续、已验证的 handoff manifest / snapshot
绑定到当前治理任期；不得仅因 head 的 generation 较旧认定它失效，也不得缺少覆盖时推断它有效。
已知 stale、历史缺口、父 source cut 缺失、无法证明当前覆盖或读取超时均 MUST 失败关闭；本地只读
projection 不得生成第二份 membership / capability ledger。可执行向量为
`ak.vector.signal.scope_authority_cuts.v1`。

**受管 Realm 设备**。仅限本 Realm，禁止 Direct Conversation、PCR、Sidecar。`delivery_authority.key` 的 actor、verification_method 必须逐字匹配发送者和证明，方法为 `<device_public_key_did>#<device_id>`，裸 did:key 解码公钥须等于 public_key_base64url。authorization_ref 必须为当前代际授权该设备、公钥和作用域的 create 或 update 控制事件。

- 当前治理站 G 在 Applet transaction 接纳、出站和每次本地投递时同切面重核来源 Service 签名及安装三元组、无 runtime 围栏（入站批次含 `signals[]` 时缺活跃安装或已立 `runtime` 围栏直接在第 I 层返 `403 applet_registration_unauthorized`／`403 applet_revoked`）、私有 realm_control 所证 Bot 归属与当前管理者、owner_status 和 governance_status 均 active、当前 control_generation 及未过期 active_endpoint_keys。第 II 层 HTTP `200` 对每条 `signals[i]` 严格按 `1 → 8` 顺序独立判定，首个失败即产出 `{envelope_digest, reason_code, retry_after_ms?}`（整单入站队列饱和则在占幂等槽前返回 `queue_full` + 必填 `retry_after_ms`）：① `bot_id` 缺失、`applet_id`／现任管理者 `source_id` 不符或 `owner_status`/`governance_status != "active"` → `signal_class_denied`；② 当前 `control_generation` 的 `active_endpoint_keys` 不含 `device_id`、`sent_at` 或接收时刻越出 `[not_before, expires_at)`、方法非 `<device_public_key_did>#<device_id>` 或 Ed25519 原签失败 → `proof_invalid`；③ 类别 TTL 越界 → `signal_ttl_out_of_range`；④ `sent_at` 时钟偏移越界或到达已过期 → `param_invalid`；⑤ 治理投影暂不可读返 `signal_delivery_unavailable`，非 `join`、缺匹配当前 `(applet_id, source_id, registration_epoch)` 并覆盖 `signal_class` 的 `Service parent -> Realm terminal child` 授权链或被 Realm 产品／Applet 管理策略拒绝返 `signal_class_denied`；⑥ 尚无 `ak.mls.genesis` → `signal_plaintext_forbidden`；⑦ `authority_commit_id` 超窗返 `param_invalid`，历史切面失权返 `signal_class_denied`，群终态／冻结／归档、获胜 MLS 状态或 `key_access_revision` 过旧、或获胜 MLS 名册缺少精确绑定 `{sender_actor_id, sender_endpoint, authorization_event_id, leaf_signature_key_base64url}` 的唯一活跃叶返 `mls_governance_binding_stale`；⑧ 作用域限流或本地扇出暂不可用 → `signal_scope_rate_limited`／`signal_delivery_unavailable`。换新 `Idempotency-Key` 在有效期内重投同一 `envelope_digest` 时须先完整通过当前准入门，再由短期去重抑制二次扇出。
- 异站 H 仅接纳经 RFC 9421 认证的当前 G。无需私有流或新增查询。要求连续交接验签闭合、公开 realm 头满足 `ak.time_tolerance.project_head_freshness.v1`。在 authority_commit_id 与当前头两处均须 join、安装有效、无围栏、Service 父与 Realm 终端子 Grant 及 Realm 和 Applet 策略允许外层类别。获胜 MLS 提交的 `governance_binding.key_access_revision >= current_key_access_revision`，group_state_ref、epoch 和 aead_profile 均相等。由唯一活跃叶的 `roster_add_record.claim_attestation` 核对完整 Actor、端点、authorization_event_id 与叶签名公钥，验证原签。任一缺失或过期均不投递。
- 终端独立核闭合结构、时间窗、主体与方法、公钥及 Signal 原签，用本地已验当前 MLS 叶重核以上四元组及已知撤权和修订。以相同授权事件重建 SignalSenderDomain，核 AAD、AEAD、明文 Schema 与产品权限。全部通过后才按完整主体、设备和规范作用域推进序号或展示，失败无业务副作用。
- Typing 要求 `ak.typing.broadcast`，MessageStream 同时要求 `ak.message.stream.send` 和 `ak.message.create`。Realm 的 product_authority 必含 applet，排斥 agent，owner_actions 与 profile_actions 为空。历史和当前 grants 各含匹配本 Realm、applet_id、service_id、registration_epoch 的 Service 父及 Realm 终端子链。两个切面均求普通产品策略与完整 applet 管理策略的 execute 及具体动作交集。每组管理策略最多 64 项，仅 current_matches_historical 为真时可复用历史组。证据不完整或总计超过 32 KiB 必须省略整个产品投影，禁止展示。

### 3.1 三层准入职责

Signal 把来源授权、联邦准入与端到端身份分成三层，MUST NOT 因函数复用而把三个角色的
验证责任混成一个“所有 verifier 都查询 current device directory”的要求：

四个 Station 时间边界的 Realm governance 真相源始终是目标 Realm 的唯一 current governance Station。它独占 membership、capability 与 StreamCommit 的可写接纳状态；source local ingress、source 出站重检、destination peer ingress 与 recipient 投递只读已验证的 authority-committed projection，再分别执行本地 device、transport、TTL 与投递新鲜度检查。缓存只在能够证明其覆盖当前已知治理 head 且未越过该阶段要求的 freshness 边界时可复用；排队后的出站与每帧投递必须重新观察撤销/过期。projection 不可验证、已知 stale 或读取超时只可在原 Signal TTL 内有界 pending，随后丢弃；不得猜测通过、维护第二份可写 membership/capability ledger、签发 Commit 或声称第二次 accepted。对应机读阶段见 `contract-registry.json#operation_registry/direct_conversation_signal_admission_mappings`，向量 `ak.vector.direct_conversation.signal_admission.v1` 锁定四个只读 gate 与密文产品动作的分层。

| 角色 | 必须独立验证的材料与边界 |
| --- | --- |
| sender / source Station local ingress | exact AccountId 的 current accepted device 或 Agent 原生授权，或受管 Realm 设备的治理授权、端点签名 key 和 producer signature；Realm/scope、可验证 StreamCommit、current membership、class action、TTL 与外层 MLS/AAD basis。账号 session 不替代设备授权。 |
| destination Station peer ingress | 已认证 source service 对 request body 的 HTTP 签名、source 与完整 sender ActorId 的 routing projection、closed schema、proof transcript 结构/digest、Realm/scope/StreamCommit/current membership/class action/TTL 与外层 MLS/AAD basis。Account 分支不得把远端设备信任或 producer 验签作为 relay 前置。Realm 分支另核当前治理站、公开名册及设备签名。 |
| recipient 自己 Station 的 authenticated self 投递 | 发出每个 exact envelope 前完成 current signer/device/Agent、撤销、fence、expiry、成员与 action gate，输出绑定收件账号及连接代际的 delivery_authority；不可用则不投递。 |
| recipient 客户端 | 核对本连接 exact delivery_authority、producer signature、exact scope/group/epoch/winning state、active leaf 的完整 ActorId/device/key/authorization transition binding、AAD、AEAD、plaintext schema 与 replay/high-water；全部通过后才能展示或产生业务副作用。 |

信封仅按签名的 `scope_ref` 寻址。Realm 使用 `{kind:"realm", realm_id}`，Sidecar 使用 `{kind:"realm",realm_id}`。两者均逐项核对 `authority_commit_id` 属于该流，签名和 AAD 取同一份完整坐标。Sidecar 的发送和投递均由创世绑定的 H 核验本流资格，不经过项目站或 peer relay。

外层治理检查包括 sender actor 在已验签的 StreamCommit 位置具备发送资格且当前仍有成员资格、`signal_class=moderation` 的对应 action，以及
已登记加密 encryption_profile/ciphersuite、current epoch/winning state ref 和 §2 TTL；AAD 不上 wire，由 recipient 按 §1 的 header
投影重算，Station 只核对这些 basis 成员。Station 利用已有 accepted
scope、MLS genesis/winning Commit 与 governance projection 核对外层 basis；未知、不匹配或已知
stale 的 basis 不能靠猜测补全。该检查不要求 Station 取得 MLS secret、维护 RFC 9420 public tree
或 leaf-directory tracker；recipient 仍 MUST 用自己的 verified MLS state 独立完成完整绑定。
短 TTL 和允许乱序不授予旧 epoch 或另一 fork 的接收宽限。

对 Direct Conversation，Station 外层只看 closed `SignalEnvelope` 中的 `signal_class`、Realm/scope、sender、Commit、时间与 MLS basis，以及已验证的当前 participant 投影。四项密文产品动作 `ak.call.signal.send`、`ak.message.stream.send`、`ak.receipt.broadcast`、`ak.typing.broadcast` 不映射到 Event submit，也不从 ciphertext 推断为 Station 可见的 kind-specific capability。self send 的外层 participant/class 拒绝统一用 HTTP 200 逐项 `capability_denied` 与 `signal_class_denied`，不暴露失败的 participant 输入；peer ingress 对单项失败 opaque drop，recipient delivery 不发 data frame，均无 Event/StreamCommit 写入。recipient 解密并验证后按 plaintext profile 对 exact kind 与 target 执行产品策略；失败不得展示或产生业务副作用，也不能回填一个服务端 reason。`signal_class=setup|moderation|session` 是外层唯一 class discriminator，不能据此推断密文里是 typing、流式预览、receipt 还是 call。

客户端只消费自己 Account Station 的已认证 Signal stream。Station 在 self ingress / peer ingress 及投递时读取同一个 current governance Station 已签发事实的验证投影，并执行各自时间边界的只读 fresh gate；客户端 MUST NOT 为每个 Signal 下载或重放 membership、capability、StreamCommit checkpoint，也不得以本地尚未取得完整治理历史阻塞解密。客户端仍核对订阅来源、Realm/scope、可信当前签名 key 与本地 MLS 的 exact leaf/group/epoch/state binding，验证 producer signature、AAD/AEAD、TTL、plaintext schema 与 replay。服务器治理结果不替代这些端到端检查。

source 和 recipient 的设备授权使用 **current** 状态，`authority_commit_id` 只选择 Realm/scope 授权域，
不选择设备授权历史。source 使用自己托管的 exact AccountId 的 accepted device projection。
source 每次准入与出站 fresh 检查 MUST 同时满足原 accepted 设备授权的 `now >= not_before`，
以及非空 `expires_at` 的 `now < expires_at`；缓存 `active` 标记和 Signal TTL 不延长该有效期。
跨账号投递由 recipient 自己的 Station 使用 [`device-key-directory.md` §1.2/§1.3](../crypto-media/device-key-directory.md#12-设备验签公钥目录normative)
的 origin Station 已签 `endpoint_liveness_attestation` 完成公共授权验证。cold foreign human sender 由该 Station
按 [`device-key-directory.md` §1.2.1](../crypto-media/device-key-directory.md#121-跨站-peer-设备目录查询normative) 经既有 `ak.peer.keys.read.lookup.v1` 取材，
使用既有 `purpose=e2ee_message_encryption`（Signal 是 E2EE 消息场景，不另设 purpose），每批最多 16 个 exact AccountId；不得转发用户 SessionGrant、请求私有 device gate、用 KeyPackage claim 代替
current projection，或透传未验证证据。

每次发出 authenticated self data frame 前，Station MUST 对 exact sender Actor/method、目标 Realm/scope、
exact recipient Account 和当前连接会话执行完整 current gate；排队期间撤销、过期、fence、成员或 action
变化必须被本次 gate 观察。该决定与 frame 内完整 envelope 和 delivery_authority 一起输出，不产生可重用
租约。来源、peer ingress、普通 relay 成功与先前 data frame 均不能代替这项求值；未知或超时不得发帧。
可有界合并尚在途的相同求值，但完成结果不能供未来帧或重连复用；本合同不承诺免除服务器远端查询。

客户端 MUST 只消费自己 Station 的当前认证 subscribe 连接中的 `{kind:"signal", envelope, delivery_authority}`。
收件人唯一取自该连接绑定的完整 AccountId，delivery_authority 禁止重复携带收件账号。key.actor 与 verification_method MUST 与 envelope
sender/proof 逐字相等，并以 exact key 和 authorization_ref 核对本地已验证 MLS leaf transition。
连接关闭、账号/session/安装代际改变后，原连接尚在本地队列的帧 MUST 丢弃；已知撤销优先于已收到的成功
结果。客户端 MUST NOT 为该帧另发 signer self RPC，也不得持久缓存 delivery_authority 作为未来授权。
仍逐帧核对 producer signature、完整 Actor、实际 MLS leaf/group/epoch、AAD/AEAD、TTL、plaintext schema
与 replay；稳定 public-key bytes 缓存不能替代同 key 的不同授权实例。

`delivery_authority.product_authority` 是可选的封闭、单帧只读产品证据投影，固定上限为
32 KiB canonical JSON。Account Station MUST 对每一种密文 Signal 使用相同取材规则，MUST NOT
根据 ciphertext 推断 kind 或 Strand。该投影沿既有 authenticated self frame 消费，不新增 RPC、
Event、Commit、授权租约或可写 ledger；客户端 MUST NOT 为它逐帧下载或重放完整治理历史。

两种投影均逐字绑定本帧 `authority_commit_id` 与 `sent_at`。私人流的 `current_scope_head` 必须属于签名指定的流。接收端只消费与该流匹配的分支。

**私人流。** H 对每一帧密文使用相同的只读取材规则，交付 `kind:"sidecar"` 分支。H 不解密，不按明文种类或目标选择证据。分别按原依据在 `sent_at` 与当前投递切面为同一发送者提供 `historical_sender`、`current_sender`，并给出当前已关联上下文的完整去重集合 `attached_context_refs`。证据不可核实或整体超过 32 KiB 时省略整个投影，不能截短集合。客户端在完成验签和解密后执行以下检查。

- 主人两次都须处于活跃且可写状态，并与创世主人一致。Agent 两次都须 `effective`、`reply_allowed`，准入世代相同且仍有效，运行端与已验签密钥一致。H 与项目治理站 G 同站时按同一权威切面核实，不设缓存宽限。异站时 H 按[联邦批次](./federation.md)的 `ak.time_tolerance.project_head_freshness.v1` 计算剩余量。`project_expires_at` 不晚于 G 原截止、H 当次投递时间加剩余量和各上游截止。接收端不得重置预算、推定新的请求起点或延长截止。时钟回退或基准失效须立即重核，不能用投递时间续期。原切面在发送时有效，当前切面在展示时仍有效。
- `key_scope` 只投影当次授权允许的三个相关动作的子集。Agent 输入提示须两次均含 `ak.typing.broadcast`，流式预览须两次均含 `ak.message.stream.send` 与 `ak.sidecar.write`。主人按本流主人资格求值。两种明文的 `target_ref.source_context_ref` 均须命中完整集合，并与本地已知关联和当前可见性一致。缺失、失效或冲突时不展示，不从来源项目授权补全。

**Realm（含 Direct）。** 仅携带最终投递 gate 在同一只读一致性切面观察的已验证 `current_realm_head`，必须属于信封指定 Realm。原依据及发送时间直接取自信封，禁止重复携带。Station MUST 证明原 basis 及其依赖的完整覆盖，
按原 `sent_at` 输出 exact sender 的完整有效 `grants`，按投递时刻输出完整有效 `current_grants`；
两组均涵盖固定产品动作集合 `ak.message.stream.send`、`ak.message.create`、`ak.typing.broadcast`
的所有匹配 grant，包括 deny、quarantine、require_review。有效资格要求
完整 accepted issuer graph、root generation、原件绑定和对应时刻的 lifecycle；不得把 snapshot
revision 猜成 EventId，不得删去无法求值的负向约束。缺口、超时、未知依赖或超过字节/数量上限
MUST 省略整个 product_authority，MUST NOT 截断一组 grants 后声称完整。

`historical_product_policies` 与 `current_product_policies` MUST 分别包含原／当前 cut 的完整
适用 `access`／`moderation` Policy，同一组中所有限制共同生效。按 [governance-objects §3.2／§3.3](../models/governance-objects.md) 的 priority、
同优先级取严与跨 Policy 的 AND gate 求值；Policy 只收紧独立 capability／participant 权限。
规则的 action／Realm／exact Strand selector 必须精确匹配。缺少可信 condition、server、quota
或 extension profile 输入时 fail closed，不能把未知谓词当作未命中后退回 allow；已由已知
action／resource 排除的规则不适用。inactive Policy 按其 not_before／expires_at 不参与该时刻
决策。两组必填，即使为空；每组至多64项，并计入同一32 KiB上限。缺失不等于无 Policy。

`owner_actions` 只包含原 basis 与当前 cut 均由该完整 Actor 拥有的已登记 Realm owner 直接 action；
不能替代非 Event MessageStream send 授权。Direct Conversation 的 `profile_actions` 只来源于
accepted stable pair、双向当前 contact permission 与原/当前 participant gate，MUST NOT 来源于
technical root 或普通 capability grant。Direct 的本帧投影可提供 `ak.message.create`、`ak.message.stream.send` 和 `ak.typing.broadcast`。
流式预览必须同时满足 send 和 create。输入提示单独求值 broadcast。任何一项都不得绕过适用的拒绝条件。

Agent 投影 MUST 额外验证 accepted provisioning/current controller binding、controller account
active、非嵌套 controller、双方原/当前 exact join generation 与 live owned-Agent source。两组
controller grants 采用相同完整性规则；`historical_controller_owner_actions` 与
`current_controller_owner_actions` 分别证明两个 cut 的 owner 直接动作。controller 的两次权限
各须有一条完整合法来源，但不要求旧 parent grant ID 永久相等，按
[owned-agent-authority §2](../authz/owned-agent-authority.md) 接受当前等效合法来源；sender 自身
原签授权源仍须在两 cut 有效，不能以另一条新 grant 替换已撤销来源。`historical_management_policies` 和
`current_management_policies` 分别为对应 cuts 的完整适用 Agent management policies。
`key_scope` MUST 来源于本帧 exact accepted runtime key authorization，仅保留上述三个 action 与
本 Realm 的 Realm/Strand content resource 选择项，保留原约束，不得扩大资源/动作上界或曝光
其它 Realm 的 key scope。私有 controller participation selection 是 producer 的 intent gate，
recipient 不猜测、不请求、不公开该私有选择；recipient 仍独立执行公共 controller、management
与 key ceiling 的 AND gate。无法证明任一项时省略整个产品证据。

没有有效可信材料时只可在 Signal TTL 内有界等待；未验证不得展示、更新 high-water 或执行业务，过期即丢弃。

foreign evidence authority 必须在签发前同时验证 authenticated requester Station、requester exact
recipient 与 target 在指定 Realm 的 current effective joined membership，以及
target Actor 的 routing Station 等于自身。ordinary fresh gate 同时检查 exact generation、active
authorization/time/status；Agent fresh gate严格 fold 全部 current authorize dots，并把 controller
account active 与 controller exact Realm membership generation 作为两个独立 AND gate。unknown、
wrong Station、无权、不可见、撤销、冲突、过期或 membership ending 均只产生同形空 evidence，
不得借状态码、failure reason、长度或明显时序差异形成枚举 oracle。

recipient MUST 要求 directory 的 exact device key 与 current authorization Event 同时匹配
active leaf 的 accepted transition binding。已知 revoked、expired、fenced
或非 current generation 的设备，即使 leaf 尚未 Remove，也 MUST 被 source 与 recipient
拒绝。TTL 不延长授权有效期；同 epoch secret 的其他持有者可以派生公开 sender domain 的 key，
因此 AEAD 成功、leaf 存在、source service 签名均不能代替 producer signature 和设备信任。

local `POST /_arkret/self/signals` 收到 `expires_at` 已过期的 envelope MUST 逐项以 `invalid_request` 与 `param_invalid` 拒绝；peer request 内过期 item 按 §4.3 静默丢弃，recipient 也必须丢弃。不能把 local ingress
的明确错误移植为 peer per-item 结果，也不能把 peer 的 opaque 成功当作设备已认证。

不存在 plaintext branch。明文外层输入按 §2 整批拒绝，禁止将结构缺失归为逐项失败。

conformance（`ak.vector.signal.device_authorization_domain.v1`）至少覆盖：

1. 设备在 current directory 为 active、授权晚于 `authority_commit_id`：source 与 recipient self 投递的设备授权检查通过，仍须独立通过 MLS 与 scope 检查；
2. 设备在 `authority_commit_id` 时曾 active、当前已 revoked / fenced：source/recipient 拒绝，包括 leaf 尚未 Remove；
3. fragment 看似为 device id，但 `verification_method` 的 bare DID 经 adapter 投影不等于
   `sender_actor_id` 的 signing principal 分量，或 fragment 不等于 `sender_endpoint.device_id`，或
   current directory 信任锚属于同 principal 的另一 Station：source/recipient 拒绝；
4. current directory key 或 Tier-2 / service-attested 信任锚缺失：source/recipient fail closed；destination 没有远端目录但 transport checks 均通过时仍可 relay；
5. 设备 current active 但 sender 在 Realm `authority_commit_id` 下无 scope 发送资格或缺
   `signal_class` action：拒绝；
6. 恶意 source 以有效 peer 签名提交结构正确但 producer signature 伪造的 envelope：destination
   可转交，recipient MUST 验签拒绝，即使密文能解开；proof digest/transcript 或 sender routing 不匹配则在 destination 丢弃；
7. source 入队后发生撤销、退群、action 收紧或过期：出站 fresh admission 拒绝，不发送旧 item；
8. Agent current authority、active unique leaf 与 method/key/authorization binding 全部匹配时可用 Agent sender 分支；ordinary 省略 device、Agent 携 device/controller device、paused/deactivated、key revoke/supersede/expire/conflict、controller membership generation ended、旧 leaf 或 pairwise 冒入均拒绝。
9. cold foreign ordinary 与 Agent sender 均从空 cache 经真实 self 投递 gate→peer query 成功；预注入同一对象、
   重放另一 challenge/Signal/recipient/verifier 的 response、同 core 不同 Station、旧 generation、
   expired attestation、已知 revoke 或 membership ending 均拒绝，且未认证 plaintext sequence 不推进 high-water。

Service Describe 的服务级 operation 广告仅表示 transport surface 存在，不表示每个 scope
可用。实现只有在同时提供 scope-aware profile/limit descriptor，并能在目标 scope 验证
encrypted signal 时，才能为该 scope 广告 Signal；否则必须撤下 scope capability。

## 4. Rail 与 peer relay

### 4.1 Local send / subscribe

`send` 按 §2 接受闭合信封批次。canonical HTTP binding 的 `subscribe` 使用独立
`GET /_arkret/self/signals/subscribe` NDJSON response，并输出
[`SignalStreamFrame`](../../artifacts/schemas/signal-stream-frame.schema.json)：data frame
固定为 `{kind:"signal", envelope, delivery_authority}`，control frame 只允许 `call_media_lease`、`heartbeat`、`drain` 与
`unauthorized`。Signal stream 没有 cursor、catch-up、ack 或 durable delivery receipt；
control frame 不得推进任何 account/events position。

通话治理站通过认证实时连接向当前参会端点单独下发 `call_media_lease`。这是只读、仅存内存的控制帧，禁止持久化、补拉或转授。端点验证 `scope_ref, call_id, actor_id, endpoint`，用 `roster_join_commit_id` 精确绑定本次入册，用 `authorization_event_id` 绑定当前设备或运行端授权。`granted_media` 为请求与当前授权的交集。同钥续权也重算允许的音频、视频与屏幕，立即停掉被收回的轨道。已安装通话组须覆盖 `call_key_access_revision`，发现更高修订立即停用旧租约，等 Remove 与新租约到齐再恢复。

每条腿的 `issued_at` 严格递增。等时只接受完全相同的重传，不能顺延。信令流每个 `CallMediaLease` 按 `ak.time_tolerance.call_media_lease.v1` 核验 `issued_at` 和寿命。`authority_expires_at` 取本腿签发寿命上限所定截止、会话及密钥授权到期中的最早时刻。跨站 Sidecar 再受上述项目剩余量和原截止限制。接收方禁止将推送视作新请求，按本机收件时间到原截止的正剩余量与票面寿命之较小值映射到本机单调时钟，仍须严格早于原截止，宜每 25 至 30 秒刷新。基准丢失、重启、获知失权或到期时，立即停止采集、播放和 RTP 发送。治理站停止信令、ICE、SFU 和租约续期，断开可控 SFU 并销毁可控 TURN allocation。断网超时本身不合成 leave。恢复后须重验并重协商，仍有权的原端可自行签署离会。资格未明只停媒体、续租和续接。权威确认失权后按[失权离会](../crypto-media/call-state.md)由治理站逐腿原签清退，不等待租约到期。

“既有 authenticated live connection”指 binding 可以复用同一 authenticated transport
session，而不是允许把 Signal 放进其它 operation 的 payload。启用
[`ak.profile.binding.websocket.v1`](./websocket-binding.md) 时，Signal subscribe 可以与
account/events channel 复用一个物理 WebSocket；三者仍是独立 canonical operation、独立
authorization 与独立 frame schema。HTTP fallback 下它们是独立 response。

新增 Signal plaintext payload type 不得新增 endpoint、`SignalStreamFrame` kind 或
server-visible selector；精确 signal kind 和 product target 始终位于 ciphertext。

### 4.2 单跳 peer operation

实现只有声明 `ak.profile.signal_peer_relay.v1` 时才能广告：

```text
operation: ak.peer.signal.command.relay.v1
POST /_arkret/peer/signals/relay
request:  ak.schema.signal_relay.v1
response: empty
```

request 是闭合对象：

```json fragment
{
  "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
  "signals": [
    {}
  ]
}
```
固定上限：

| 维度 | 上限 |
| --- | ---: |
| `signals[]` | 128 |
| canonical request body | 1 MiB（1,048,576 bytes） |
| 单个 `SignalEnvelope` | §2 的 64 KiB |
| HTTP Message Signature 签名寿命 | `ak.http_signature.freshness.v1`（与其余场景同一份） |

这些上限合取生效；128 个接近单 envelope 上限的 item 不承诺能装入一个 request。source
加入下一项将使 count 或 canonical bytes 任一超限时 MUST 在 signal 边界拆批。destination
对 count/schema 超限拒绝整个 request，不得 partial accept；byte overflow 固定
`payload_too_large`。

本 operation 的签名场景是 [`service-http-binding.md` §8](./service-http-binding.md) 的
`ak.http_signature.scenario.service_to_service.v1`。适用的必需覆盖项：

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- 仅发行方读取 Agent 并指定授权事件时还须覆盖 `@query`。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

本 operation 的时效窗口是共享的 `ak.http_signature.freshness.v1`，与其余签名场景同一份；
数值只在合同里编辑，本页不复制。relay 曾有一条更短的寿命上限，因为没有记录过依据、
也不承担业务新鲜度职责而取消：实时面的旧包边界由 §2 的 `sent_at` / `expires_at`（差值硬上限）、
§3 两道 ingress 的 Realm／scope／StreamCommit／current membership／class action／TTL 判据，
以及 recipient 自己的 replay 与 high-water 检查共同执行，transport 签名寿命替代不了它们，
本次取消也不放宽其中任何一条。
clock skew、endpoint、canonical body 与最小披露规则与 §8.3 相同。

### 4.3 Source 与 destination admission

source 对每个 envelope MUST 先完成与 local `send` 相同的 §3 source admission，包括 exact
AccountId 的设备或 Agent 原生授权，或 §3 的 Realm 设备治理授权及相应 producer signature，再按当前 accepted joined-member ActorId 的封闭路由投影
计算 destination service 集。source 只向至少托管一个 scope 内 active member
的 service 发一份 request；request 不携带 member、principal、device 或精确产品 target 列表。
一个 Realm 的多个 destination 由 source 分别直发，不能串成 relay chain。若 envelope 经短期排队，
source MUST 在实际出站前重新验证端点当前资格、撤权、producer proof、current
membership/scope/class action、TTL 与 MLS basis，并重算 destination 集；不得只复用 local ingress
时的成功结果，或把已经失效的 item 交给 destination/recipient 才过滤。 仅同站完整性受保护的短期队列可复用不可变原件的密码验签结果，须绑定含签名完整 envelope、签名输入、主体、端点、授权实例、方法、公钥与验证规则。任一不符或来源不可证须完整重验。去重命中不证明已验，新入站与收件端不得继承此结果。

destination 在任何 local fanout 前 MUST：

1. 验证 peer HTTP Message Signature、source/destination service DID、trust domain、endpoint、
   canonical body digest，以及 [`service-http-binding.md` §8.3](./service-http-binding.md) 中
   `ak.http_signature.freshness.v1` 的时效窗口；
2. 要求每个 `signals[].scope_ref.kind == "realm"` 且
   `signals[].scope_ref.realm_id == request.realm_id`；
3. 验证 `Source-Service-ID` 等于每个 sender ActorId 的 routing-service projection；不成立的 item
   进入下述静默丢弃路径。这同时阻止
   destination 把收到的 signal 再转发第三 peer；
4. 验证完整 `SignalEnvelope` closed schema、proof method 的 §1 identity projection、
   重算移除 proof 的 envelope digest、以外层 `sent_at` 注入 `created_at` 重建的闭合签名绑定对象
   transcript 与 header 结构，再验证 `authority_commit_id`、sender 在 signed scope/basis 的资格与
   current membership、三值 `signal_class` action gate、TTL、外层 accepted epoch/state/ciphersuite basis。
   Realm 发送者另须按 §3 核对当前 G、公开名册和原签。以下仅对 Account 发送者的 peer ingress 适用。
   destination MUST NOT 查询远端 current device directory、重放远端 PCR 或维护 MLS public-tree /
   leaf tracker 来决定 relay；也不得借用本地同 principal/device、另一 Station 的账号目录验签；
5. 只按外层 `scope_ref` 计算本地 eligible devices，并执行 成员资格、
   本地 rate/backpressure policy；个人加密屏蔽名单仅由持钥端验签、解密并核真实作用域后过滤展示与自动响应，中继不得读取、探测或按名单改变路由、回执、错误及排队时机。端侧屏蔽展示不得跳过撤权、换钥或到期停流；
6. 把原 envelope 原样交给 recipient self 投递 gate；该 gate 与 peer ingress 是独立阶段，未通过不得输出 live data frame。精确 payload type、Strand/Message/Call/receipt
   target 与 sequence 只由 recipient 解密后校验。

source 与 destination MUST NOT 改写 `sent_at` / `expires_at`、ciphertext、`nonce` 等 AAD 输入、routing header
或 producer proof，MUST NOT 重签 producer envelope，MUST NOT 解密后重加密。HTTP JSON 的
空白/成员顺序无需保留，但重新 canonicalize 后的完整 envelope digest identity MUST 不变。

schema-valid request 内的单个 signal 因 Realm/scope/sender 未知、proof transcript/digest 或 current
joined-member ActorId routing projection 不成立、过期、重复、sender 已离开、`signal_class` action gate
不通过、scope 不可见、本地无 eligible recipient 或本地 rail/policy 不接管而失败时，
destination 静默丢弃并 MAY 写 audit-only reason；不得向 source 返回 per-item 结果。只有外层
peer HTTP Message Signature / trust-domain / destination-endpoint 认证失败、跨 Realm batch 或
request schema/count/byte 超限才是 request-level reject，并复用 federation 的统一最小披露
错误/timing bucket。closed schema 中 proof 缺字段、字段类型/shape 非法属于 request schema 失败；
结构正确但 proof digest、transcript 或 source/sender binding 不匹配属于 item failure。
结构正确的无效 producer signature 不属于 destination 的判定项，MUST 留给独立 recipient
认证拒绝；有效 source HTTP 签名不把该 producer signature 变为可信。

### 4.4 Opaque outcome、重复与不确定结果

成功使用 HTTP 204 empty response；operation registry 必须登记 `success_shape_kind=empty_response`，不得
返回 `{}` 或 `accepted=true`。2xx 只表示已认证、结构合法的 peer request 被接管处理，不表示
Realm/scope/sender/recipient/binding 存在，也不表示任何设备收到 signal。响应 MUST NOT 含 accepted/rejected count、
per-item outcome、recipient count、supported kind、envelope digest 或远端拓扑。无 local
eligible recipient 与存在 recipient 必须得到相同 HTTP status 与空响应体。

operation registry 固定：

```text
idempotency_mechanism = none
retry_safe = false
uncertain_outcome.strategy = drop_unconfirmed
```

request MUST NOT 携带 `Idempotency-Key`。response 丢失、timeout 或连接中断后 source MUST NOT
自动重放 request；Signal 的恢复依靠下一个自足 frame或产品级 timeout/renegotiation。destination
可用完整 envelope digest 做有界短期 replay suppression；recipient 解密后仍按
verified sender endpoint domain 与 `payload_sequence` 去重。任何 dedupe 命中都不得绕过 peer
签名窗口与该角色的 §3 admission；source/recipient 不得借 dedupe 跳过 producer 验签，
destination 不得借 dedupe 跳过 peer authentication 和 proof transcript/digest 检查。

### 4.5 顺序、资源隔离与能力发现

peer relay 与 local/live rail 都允许丢失、重复和乱序，不保证 array、batch、source、destination
或 rail 之间的顺序。consumer MUST 在任意到达顺序下保持正确；依赖跨 signal 顺序才能正确的
payload 不得使用本 rail。

source/destination MUST 为 Signal relay 使用与 durable federation control/data 分离的有界
concurrency、pending-count、pending-bytes 与 per-peer/Realm byte-rate budget；typing/candidate
burst 不得饿死 Event、StreamCommit、membership、MLS 或 dependency fetch。部署可在 128/1 MiB 固定
interop ceiling 内进一步用 rate limit/backpressure 拒绝当前负载，但不得把私有限值广告成新的
wire profile。

能力发现只使用：

- `supported_profiles` 包含 `ak.profile.signal_peer_relay.v1`；
- `supported_operation_bundles` 包含 `ak.peer.signal.command.relay.v1` 的精确 carrier/schema 行；
- operation registry 的固定 count/body/retry contract。

不得广告 `supported_signal_kinds` 或 per-member relay support；精确 payload kind 位于 ciphertext。
不支持 relay 时 local Signal 与 durable federation 仍可用，presence/typing 静默降级，call 可在
service-level profile preflight 后报告 peer relay unavailable，但不得暴露具体 remote member。

## 5. 与 to-device 的硬边界

设备专属控制消息使用 `DeviceMessageEnvelope` 和可靠队列，不得进入 broadcast Signal，也不得使用 signal TTL/单跳 fanout 语义。新设备的密钥恢复与 MLS 加入分别遵循备份和 `MlsWelcomeDelivery` 合同；`ak.secret.request` / `ak.secret.send` 在 v1 不可接纳。

## 6. 最小正反例

正例：typing payload 和 `target_ref` 加密，外层只暴露 Realm `scope_ref` 与 `session`。

反例：外层携带 `signal_kind=typing` 或 `call_id`，即使内容仍加密也违反元数据最小化。

反例：服务端因 operation 存在而对所有 Realm 全局广告 Signal，却不能验证所选 Realm 的 MLS
basis。该广告不合规，必须按 scope 撤下。

## 7. Message 正文流式预览 payload profile

`ak.profile.signal_message_stream.v1` 定义 Signal plaintext payload kind
`ak.message.stream`。其 schema 是
[`signal-message-stream.schema.json`](../../artifacts/schemas/signal-message-stream.schema.json)。
它只提供尚未成为 durable Message 的、发送者设备认证过的正文预览；它不是 Content Block、
Event 分片、Blob upload progress、revision 或最终提交。外层 MUST 是 §1 的
`SignalEnvelope`，`signal_class` MUST 为 `session`，不得新增 plaintext envelope、endpoint、
stream frame kind、cursor 或 replay rail。

### 7.1 身份、作用域与授权

producer 在首帧前 MUST：

1. 预生成最终 `ak.message.create` 的 `event_id`；
2. 把该 EventId 的完整 33-octet token 重类型为 `ak:message:<44-char-event-token>`，作为每帧 `message_id`；
3. 持久化 `{event_id, attempt, stream_id}`；`message_id` 只能从 `event_id` 派生，不是第二份
   producer-chosen identity。

`stream_id` 为每个 attempt 新生成的 `ak:message_stream:<uuidv7>`。producer 丢失上述状态时
MUST 生成新的 Event/Message identity，不得猜测或复用旧 identity。

`ak.typing` 与 `ak.message.stream` 的每种明文帧均携带闭合 `target_ref`，仅在端侧解密后解析。按外层签名的 `scope_ref` 选择且仅选择以下一个分支。

- Realm（含 Direct）使用 `{kind:"strand", strand_id}`，该 Strand 必须属于本 Realm。
- Sidecar 原生预览使用私人 Strand 目标，项目侧写只落在主讨论 M，使用 `{kind:"sidecar_context", source_context_ref}`，内层的 `{kind:"strand", strand_id}` 或 `{kind:"relation", relation_id}` 必须与本流已接纳的 `ak.sidecar.context.attach` 精确相符。来源项目的可读权不能替代私人流的写入和展示资格。缺少同帧资格和关联依据时不得显示。

`ak.schema.signal_message_stream.v1` identity 固定 discussion family，plaintext frame 不携
`track_name`。Realm 分支的 sender MUST 同时持有 `ak.message.stream.send` 和目标
Message create 所需授权；因为精确 kind 与 target 按 §1 强制加密，service 只能执行外层实时
发送资格与 scope gate，recipient MUST 在展示前按 `authority_commit_id` basis 重验这两个产品级 action。
授权、scope、schema 或 AEAD 任一项不可验证时 MUST fail closed 且不得显示正文。

`ak.realm.owner` 的 grant-authority 有 `ak.message.stream.send` 这一明确 profile 例外，
可签发该独立 grant；owner role 不直接覆盖这个非 Event action，producer 仍须持有明确 grant。

recipient MUST 消费 §3.1 的单帧 `product_authority`，在 Realm 分支以解密出的 exact Strand、外层 Realm
scope、完整 sender Actor、discussion/message facts，分别求值 send 与 create。每个 action
均 MUST 在原 `sent_at` 和当前展示时刻通过共享 constraint 语义；同一 grant source MUST 在
两组求值中都有效，owner/profile 独立角色仍按其登记边界处理。任一 cut 的 deny、quarantine
或未解除 review 优先；quota 需要未提供的 reservation、未知字段/依赖均不能猜测满足。
Agent 的 controller 权限及 historical/current management 与 key ceiling 必须同时通过。
本地已知撤权、scope containment、current visibility、block/hide 与 session/generation fence
仍优先于已收到的投影；证据不存在只拒绝 MessageStream 展示，不阻塞其它已认证 profile 解密。
self advisory 的 Actor/context 不承载此授权证据，MUST NOT 以当前 advisory 替代原 basis。


### 7.2 帧与资源常数

每个 decrypted payload 都携带通用 `payload_sequence`，供 §2 的完整 Actor/verified endpoint/scope replay
处理；它与每条 stream 自己从 0 严格递增的 `sequence` 相互独立。`frame_kind` 是 closed 三值：

- `keyframe`：携带截至当前的完整 `text`、固定 `format=plain|markdown` 与 `truncated`；
- `delta`：只携带非空 `text_append`，并要求 `base_sequence` 等于 producer 上一正文帧的 `sequence`；
- `abort`：只携带低敏 `reason_code=generation_cancelled|generation_failed|superseded`。

`sequence=0` MUST 是 keyframe。format 在同一 stream 内不得改变；delta 只能追加有效 UTF-8，不支持
删除、替换或格式切换。正文允许 LF、CR、TAB，禁止其它 C0 控制字符和 DEL。

本 profile 的固定限制为：

| 维度 | v1 上限 |
| --- | ---: |
| 累积 plaintext preview | 16 KiB UTF-8 |
| 单 stream producer 发送率 | 5 frames/s |
| 单 verified sender endpoint 并发发送 stream | 8 |
| 单 stream 生命周期 | 10 min |
| consumer stalled 标记 | 30 s |
| 单 verified sender endpoint 同时展示 stream | 8 |

16 KiB 是 §2 的 46 KiB Signal plaintext / 64 KiB canonical envelope 总上限之内的 profile
子上限。conformance 必须覆盖 16,384 个 ASCII quote/backslash 的最坏 JSON 转义 keyframe；
合法最大 keyframe 仍须装入两层 Signal 上限，不得把超限帧静默截短。service 不得解密以执行
per-stream 限制；它只执行外层 envelope/rate/backpressure budget。producer 和 recipient 都
MUST 执行 plaintext、stream count、lifetime 与 frame-rate 边界。

### 7.3 Keyframe 调度

首帧之后，满足任一条件时 producer MUST 发 keyframe：

1. 当前 preview UTF-8 bytes 大于或等于
   `max(1, previous_keyframe_bytes * 2)`；
2. 距上一 keyframe 的单调时钟时间达到 15 seconds；
3. 即将达到 16 KiB profile 上限。

达到上限时 producer MUST 发 `truncated=true` 的自足 keyframe，停止发送 delta；在 final 或
abort 之前仍 MUST 每 15 seconds 以内重复同一正文的自足 keyframe。最终 Message 可继续增长，
并按普通 inline text 或 Blob-backed long text 规则提交。

### 7.4 attempt 与 consumer 状态机

receiver 对同一 `(sender_actor_id, verified sender endpoint domain, message_id)`：

1. 没有活动 preview，或收到更大 `attempt` 时，只有 `sequence=0` keyframe 能激活/替换；更大
   attempt 的 delta/abort 在该 keyframe 前忽略，已见更大 attempt 后的较小 attempt 永远忽略；
2. 同一 attempt 只允许一个 `stream_id`；出现第二个 stream id 表示 producer 分叉，receiver
   MUST 冻结该 Message preview、记录安全诊断并等待 final，不得按到达时间选 winner；
3. keyframe 仅在 `sequence > last_content_sequence` 时直接替换 preview；`highest_observed_sequence` 只用于
   诊断，不得阻止稍后到达但仍更新的 keyframe；
4. delta 仅在 `sequence > last_content_sequence && base_sequence == last_content_sequence` 时追加；否则忽略正文并
   等待 keyframe，不得清空已经认证的前缀；
5. 当前 attempt/stream 的 abort 终止该 attempt；未激活更大 attempt 的 abort 不影响当前
   preview；
6. 30 seconds 无有效帧则标记 stalled；10 minutes 后丢弃未完成 preview。

Signal rail 的丢失、重复、乱序、backpressure drop 和断线都是正常输入。consumer 不需要
reorder buffer；service MUST NOT 保存 stream `sequence`、attempt、正文、final/abort 或恢复缓存。

### 7.5 最终 Message 绑定

receiver 只有在以下条件全部成立时才把 durable final 绑定并替换 preview：

1. Event kind 为 `ak.message.create`，其 schema、proof、authorization 与 reducer 全部通过；
2. payload 不携带 `message_id`，物化 `Message.id` 等于把 `Event.event_id` 的完整33-octet token
   重类型为 `ak:message:`，且与 preview `message_id` 相等；
3. final Event 不含 `executed_by`；preview 的 `sender_actor_id == Event.actor_id`。ordinary preview
   的 `sender_endpoint.device_id` 等于 final proof 的已验证设备；Agent preview 与 final 的合法 signer evidence
   必须得到同一个 raw-key digest。same-key re-authorization 可改变 authorize Event ref，但两侧仍须
   分别通过 current/historical authority；正式换 key 不得继承旧 preview/attempt，必须使用新
   Event/Message identity；
4. preview 与 final 的 `scope_ref` 及路由上下文逐项一致。Realm 核对同一 Strand 与 discussion track。Sidecar 核对同一私人流、真实 Strand 及同一发送端公钥摘要。原生预览使用 strand 目标，项目侧写另核主讨论 M 与已关联的完整 `source_context_ref`。两种分支都须满足上述消息身份与签署条件。

final 正文可以与最后 preview 不同；receiver 直接以 final 为准，差异不是协议错误。preview
不增加 hash commitment，也不承诺一定出现 final。收到合格 final 后，receiver MUST 终止该
message 的全部 preview attempts。委托执行的 final 因 Signal 外层没有同时表达 principal of
record 与 executor provenance，MUST NOT 与本 profile 的 direct preview 绑定。
