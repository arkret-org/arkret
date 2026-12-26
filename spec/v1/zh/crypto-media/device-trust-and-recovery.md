---
title: To-Device Messaging, Trust Checkpoints & PCR Device Recovery
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. To-Device Messages

To-device message 是面向具体 principal/device 的非 Realm 持久消息，用于密钥交换、secret sharing 和通知。

To-device wire object MUST 使用 `DeviceMessageEnvelope`，而不是持久 `EventEnvelope`。标准 to-device kind 名称（`ak.read_cursor.update`、`ak.account_data.update` 等已定义的 actor-private update）在 to-device 通道中出现在 `kind` 字段；它们不得推进任何 stream 的 `StreamCommit.stream_position`、Realm reducer checkpoint 或持久 timeline。

`DeviceMessageEnvelope` 基本字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `device_message_id` | `id:device_message` | required | 发送方为一个逻辑消息分配的稳定 UUIDv7 typed ID；服务端在重试、分页和重投时 MUST 原样保留。接收端按完整 closed sender identity 与 `device_message_id` 去重。 |
| `kind` | `string` | required | 消息 kind，例如 Station 内部物化的 `ak.read_cursor.update`；`ak.secret.request` / `ak.secret.send` 不可接纳。标准 to-device kind 由 `device-message.schema.json` 与对应 profile 定义，不得登记成 Event.kind。 |
| `sender_account_id` + `sender_device_id` | `AccountId` + `id:device` | conditional | human device sender；完整账号与设备共同标识发送端，并与完整 `sender_agent_*` 三元组、`sender_station_id` 严格 XOR。 |
| `sender_agent_account_id` / `sender_agent_verification_method` / `sender_agent_key_authorize_event_id` | `AccountId` / `did_url` / `id:event` | conditional | Agent sender 的完整 signer-evidence 三元组；`sender_agent_account_id` 必须与当前会话账号完全相同，方法 bare DID 的登记投影必须等于其 principal_id，不得再携同值 principal 镜像。 |
| `sender_station_id` | `did_core_id` | conditional | 受限 Station sender。只允许 `device-message.schema.json#/$defs/actor_private_update_kind` 闭集，且 `sender_station_id == recipient_account_id.station_id`；不得自报 holder sender 身份。 |
| `recipient_account_id` | `AccountId` | required | 接收方完整账号；MUST 逐分量等于投递路径中的目标账号。 |
| `recipient_device_id` | `id:device` | required | 接收设备；MUST 等于投递路径中的目标设备。 |
| `sent_at` | `datetime` | required | 发送时间。 |
| `expires_at` | `datetime` | required | 新入队及接收端业务新鲜度截止时间；不得晚于该 kind/profile 声明的 TTL 上限，不能删除未 ACK 队列项。 |
| `content` | `object` | required | 类型相关内容；私密内容 SHOULD 端到端加密。 |

`device_message_id`、closed sender branch、`recipient_account_id` 和 `recipient_device_id` MUST 被签名、device proof 或加密 AAD 覆盖。发送接口的 `messages.{principal_id}.{device_id}` 是当前认证 Station 内显式登记的局部队列坐标；服务端在入队前 MUST 以当前 Station 补全目标 `AccountId`，不得跨 Station 解释该标量。接收端 MUST 拒绝 envelope 目标与当前登录完整账号或设备不一致的消息。

发送方 MUST 在第一次构造逻辑消息时分配 `device_message_id`，应用重试、HTTP batch 重试和服务端重投都 MUST 沿用该值；重新分配 ID 表示新的逻辑消息，接收端 MUST 独立处理。服务端 MUST 以完整 closed sender identity 与 `device_message_id` 维护至少到该消息 ACK 取消后短 grace period 的幂等记录：human device 使用 `(sender_account_id,sender_device_id,device_message_id)`，Agent 使用 `(sender_agent_account_id,sender_agent_verification_method,device_message_id)`，Station service 使用 `(sender_station_id,device_message_id)`。相同 canonical target intent 重试返回既有入队结果且不得新增队列项；该判定先于 `expires_at` 检查，因此 `expires_at` 之后的 exact retry 仍返回原结果；同 key 但 `kind`、recipient、`expires_at` 或 `content` 不同，MUST 以 `duplicate_conflict`（reason `device_message_id_conflict`）拒绝整个发送请求且不得入队任一冲突版本。canonical target intent 包含 `device_message_id`、`kind`、当前且仅当前 sender 分支的全部字段、`recipient_account_id`、`recipient_device_id`、`expires_at` 与 `content`；不含服务端物化的 `sent_at`、`unsigned` 或 HTTP `Idempotency-Key`。

`sender_station_id` 只表示 Station 对 holder actor-private CAS current state 已接受 revision 的内部队列物化者，不把 service 冒充成 holder，也不授予任意 service 发送普通 to-device kind 的能力。该分支不走 holder device revocation gate，不排除所谓 origin device，而是 fanout 到 holder 的全部 active devices；service identity 由当前 authenticated Station transport / service resolution 绑定，MUST NOT 作为可跨服务转交的 bearer delegation。`ak.self.device_messages.command.send.v1` 是规范客户端 surface，MUST 拒绝任何试图提交或诱导物化 service sender 的请求；只有 Station 内部 actor-private materializer 可以产生该分支。

To-device 消息不是长期 Event history。发送方 MUST 设置 `expires_at`；服务端 MUST 在新入队前拒绝缺失 `expires_at`、已经过期、早于 `sent_at` 或超过当前 service / Realm / profile TTL 上限的消息：未命中 exact 幂等记录的任一目标出现上述情形，整请求即以顶层 `param_invalid` 失败，零入队。默认最大入队 TTL 为 24 小时；高安全 profile SHOULD 使用更短值。`expires_at` 限制新入队与接收端业务新鲜度，不是队列删除条件：未 ACK 的 DeviceMessage MUST 持久保留，`GET /_arkret/self/device-messages` MUST 继续返回，直到该端点按原页下标确认它。接收端在处理密文或业务动作前独立判断过期；队列不得因过期或容量压力删除未确认项。容量满时按 [`client-sync.md` §10.1](../sync/client-sync.md) 按普通消息独立配额原子拒绝新入队且零部分写入。

发送接口：

```http
POST /_arkret/self/device-messages
Authorization: DPoP <session_grant>
DPoP: <dpop_proof_jws>
Idempotency-Key: <opaque-string>
Content-Type: application/json
```

请求字段：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `Idempotency-Key` | header | `string` | required | 发送方生成的幂等键，长度 1..128；服务端 MUST 以 `(sender, Idempotency-Key)` 去重，重复键但 body canonical hash 不同 MUST 拒绝。 |
| `Authorization` | header | 按 [`device-lifecycle.md` §3.3](./device-lifecycle.md#33-设备持有绑定与-grant-轮换normative) 的 DPoP 或 Arkret-Session 会话认证 | required | 必须绑定当前 principal 与发送设备。 |
| `messages` | body | `object` | required | 收件人 principal 到 device 消息的映射。 |
| `messages.{principal_id}` | body | `object` | required | map key MUST 是 `did_core_id`（`ak:did_core:<method>:<core>`），不是 bare DID、AccountId 或 ActorId JSON。 |
| `messages.{principal_id}.{device_id}` | body | `object` | required | 目标设备消息；`{device_id}` MUST 是完整 `id:device` wire key。 |
| `messages.{principal_id}.{device_id}.device_message_id` | body | `id:device_message` | required | 发送方分配的稳定逻辑消息 ID；服务端 MUST 原样复制到 `DeviceMessageEnvelope.device_message_id`。 |
| `messages.{principal_id}.{device_id}.kind` | body | `string` | required | 适用 profile 明确允许由认证发送者提交的 to-device kind；Station 专用物化更新不得由该请求提交。 |
| `messages.{principal_id}.{device_id}.expires_at` | body | `datetime` | required | 新入队及业务新鲜度截止时间；服务端物化 envelope 后必须复制到 `DeviceMessageEnvelope.expires_at`。 |
| `messages.{principal_id}.{device_id}.content` | body | `object` | required | 消息内容；私密内容 SHOULD 端到端加密。 |

**Station-local 边界（normative）**：本 `ak.self.device_messages.command.send.v1` 请求在认证绑定的被调用 Station 内寻址；`principal_id` 与该 Station 组成目标本地 AccountId，设备 MUST 来自该账号当前已接受的 device projection。队列、发送方幂等键、投递结果与接收 cursor MUST 同时受该 Station-local account 边界约束，同 DID 在另一 Station 的设备或消息不能被合并或命中。body 不承载远端 Station 路由，接收方 MUST NOT 从 principal DID、DID Document 或当前 handle 猜测跨 Station 目标；非本地可投递设备按 `unknown_devices` 处理。该有边界的 principal map 不替代 Event / membership / Relation 的完整 ActorId，也不得把 ActorId JSON 编成 map key。`delivered` / `unknown_devices` 使用同一 `did_core_id -> device_id` key grammar。

响应字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `delivered` | `object` | required | 已入队或已投递设备的 typed map；没有结果时为 `{}`。 |
| `unknown_devices` | `object` | required | 收件方不可投递且不可枚举设备的 typed map；没有结果时为 `{}`。 |

**Partial-success / 全局失败语义（normative）**：

- **整体拒绝**（请求级失败：认证 / 授权失败、`Idempotency-Key` 冲突、任一非 exact retry 目标的 `expires_at` 不合法（`param_invalid`）、body 非 canonical）MUST 走 HTTP 错误响应（4xx，按 [`../sync/api-conventions.md`](../sync/api-conventions.md) Problem Details）；此时不入队任何消息。
- **部分成功**（请求被接受、至少一个目标被处理，但部分设备落入 `unknown_devices`）：逐设备结果只由必填的 `delivered` / `unknown_devices` typed map 表达，不附加通用布尔判别。
- **条目类型**：`delivered` 的元素为 `DeviceMessageDeliveredEntry`，`unknown_devices` 的元素为 `DeviceMessageUnknownEntry`；两者都仅包含 `device_message_id` 与固定 `status`。这里的 delivered 包括已入队，MUST NOT 被解释为终端已收取或已读，也不是最终送达 Outcome。
- **覆盖关系**：`delivered` 与 `unknown_devices` 的设备集合 MUST 互不相交，且其并集 MUST 等于请求 `messages` 中的全部 `(principal_id, device_id)` 目标全集（每个目标恰好出现在二者之一）。consumer 据此可断言无目标被静默丢弃。
- `unknown_devices` 只表示收件方不可投递：设备不存在、不可见、已撤销、已 fence 或非本地时，条目只含 `device_message_id` 与 `status`，各原因 MUST 不可区分。`expires_at` 是发送方请求字段，其失败只走整体拒绝，MUST NOT 计入 `unknown_devices`。固定向量为 `ak.vector.sync.device_message_send_admission.v1`。

本站寻址形状见上表。Station 内部 `ak.read_cursor.update` 与 `ak.account_data.update` 的内容和 sender 分支以 `device-message.schema.json` 为准；它们不是本客户端发送接口的可用示例。
未被 `ak.device.authorize` durable accepted 的新设备没有合法的 human-device sender endpoint，也不得取得 restricted fresh-device SessionGrant；因此它 MUST NOT 调用本节 send/read/ack surface，MUST NOT 通过任何 to-device kind 发现或通知 sibling devices。配对通过 `AccountHandoff` 与 DPoP 创建，匿名 resolve/status 只提供最小引导与进度，禁止披露账号或其他设备集合。批准端经带外 fragment 或认证短码认领取得同一份目标证明并独立验签。

授权前没有签发 grant，因此不存在 bootstrap grant 撤销语义：pending pairing 只能过期、被成功授权原子消费，或在记录清理后变为不可解析；它从未授予账号能力。授权后的设备撤销使用普通 `ak.device.revoke` 合同。部署 MAY 在已认证账号边界内提供不含 token、pairing code、proof、attestation 或 sibling 列表的脱敏唤醒提示，但该提示不是配对传输、不得替代带外交付，也不得使匿名请求绑定 principal。

服务端 MUST 同时执行请求级 `(sender, Idempotency-Key)` 幂等与上述消息级 closed-sender 幂等；前者识别同一批 HTTP command，后者识别跨批次、跨连接的同一逻辑消息。规范客户端 send surface 上 endpoint 仍是当前 accepted `sender_account_id + sender_device_id`（或已授权 Agent endpoint）；内部 service fanout 按 `(sender_station_id, device_message_id)` 去重。已投递消息的队列删除只由接收设备的显式确认（`ak.self.device_messages.command.ack.v1`，见下文与 [`client-sync.md` §10.1](../sync/client-sync.md)）驱动；sync cursor 推进 MUST NOT 触发删除。To-device 消息 SHOULD 端到端加密；未加密消息只能用于能力发现和验证引导，以及 registry 明确为 Station plaintext CAS 的 actor-private update 提示。

若 `content` 已端到端加密，加密 AAD MUST 至少覆盖发送方在密封前已知且不可由队列服务物化的 `device_message_id`、`kind`、完整 closed sender branch、`recipient_account_id`、`recipient_device_id` 和 `expires_at`。`sent_at` 由队列服务入队时物化，不得进入发送方构造的通用 AAD；具体 kind MAY 增加发送前已知的业务关联字段。队列服务不得重写已进入 AAD 的字段。`Idempotency-Key` 是 HTTP 层语义，不进入 envelope，也不参与 AAD。

接收接口：

```http
GET /_arkret/self/device-messages?cursor=<cursor>&limit=<n>
Authorization: DPoP <session_grant>
DPoP: <dpop_proof_jws>
```

请求字段：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `Authorization` | header | 按 [`device-lifecycle.md` §3.3](./device-lifecycle.md#33-设备持有绑定与-grant-轮换normative) 的 DPoP 或 Arkret-Session 会话认证 | required | 必须绑定当前接收 human device 或 Agent runtime endpoint；Agent 不得借用 controller device。 |
| `cursor` | query | `cursor` | optional | 上次读取的同一 recipient queue 位置；它不是 account/Realm stream cursor。 |
| `limit` | query | `int` | optional | 返回数量上限；服务端 MUST enforce 最大值。 |

响应字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `deliveries` | `object[]` | required | 当前 endpoint 可见的有序 recipient delivery 判别联合：`device_message` 原样携 `DeviceMessageEnvelope`，`mls_welcome` 原样携 `MlsWelcomeDelivery`；均不是共享 Event Envelope。 |
| `acknowledgement_token` | `string` | optional | `deliveries` 非空时 MUST 返回。空页禁止签发。只冻结本页实际输出身份及原序，客户端逐项持久化后连同所选下标提交给 `ak.self.device_messages.command.ack.v1`。语义见 [`client-sync.md` §10.1](../sync/client-sync.md)。 |
| `next_cursor` | `cursor` | optional | 同一队列的只读可见位点；暂缓项恢复后仍可从此前的续点读到。 |
| `has_more` | `boolean` | required | 是否还有后续投递页。 |
| `lost` | `boolean` | optional | 仅当自该 endpoint 上次确认位置以来有持久证据证明历史缺口或故障时 SHOULD 置 `true`；正常 TTL／容量不得丢弃任一类未确认投递，满队列须在入队前拒绝。客户端见 `true` MUST 重建 MLS／密钥就绪状态。 |

上述联合按真实接收端分支取值。Realm Bot 或桥接网关的受管 Device 只允许 `mls_welcome`，
不具有 DeviceMessage sender／recipient 分支或 send 操作资格；混入未知或 `device_message` 项时必须整页隔离、告警，禁止处理或确认。
普通 Account／个人 Agent 的原有联合与发送合同保持不变，详见 [`realm-actors.md` §5](../extensions/realm-actors.md#5-devicehttp-与业务身份)。

确认接口：

```http
POST /_arkret/self/device-messages/ack
Authorization: DPoP <session_grant>
DPoP: <dpop_proof_jws>
Content-Type: application/json
```

请求字段：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `Authorization` | header | 按 [`device-lifecycle.md` §3.3](./device-lifecycle.md#33-设备持有绑定与-grant-轮换normative) 的 DPoP 或 Arkret-Session 会话认证 | required | 必须绑定当前接收设备。 |
| `acknowledgement_token` | body | `string` | required | 服务端签发给同一真实接收端及原授权实例的确认令牌，绑定见 client-sync §10.1。 |
| `acknowledged_indices` | body | `integer[]` | required | 本页原序的零起点下标，1–100 项，逐项 0–99，严格递增且唯一。 |

响应字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `pruned_count` | `int` | required | 冻结集合中本次首次确认的对象数；重复确认和永久失效的对象均计 0。 |

确认语义（normative，完整定义见 [`client-sync.md` §10.1](../sync/client-sync.md)）：只确认冻结页所选身份。已确认或已永久失效的项计零，其余首次确认项各计一；重复确认不回退或改写终态。认证后静态错误含乱序零查表返回 `422 schema_violation`。未知、过期、授权实例不符或超出实际页长统一返回 `400 invalid_request`（reason_code 为 `invalid_ack_token`）且 MUST NOT 删除任何排队消息。客户端 MUST 在所选项的密钥材料 / secret **持久化落盘之后**才 ack；未 ack 的消息在重连时由服务端重新投递，客户端 MUST 先按 closed sender 分支查询 durable 去重记录：human device 使用 `(sender_account_id,sender_device_id,device_message_id)`，Agent 使用 `(sender_agent_account_id,sender_agent_verification_method,device_message_id)`，Station service 使用 `(sender_station_id,device_message_id)`。已成功持久化的消息不得再次执行副作用，按重新读取的页内身份确认，禁止沿用旧下标。kind-specific `transaction_id` / `request_id` 只用于业务 transcript 关联，不得替代 envelope 级去重键。


## 2. 设备信任 checkpoint 与 Secret Sharing

设备 trust evidence 回答“这台设备及其密钥是否已被本账号在环确认过”。它与 device lifecycle 正交（§5.1）：evidence 取值只有 `verified | unresolved | stale`，本身**不授予**登录态、Realm 权限或长期设备权力：

- 同一 principal 的新设备仍 MUST 通过 `ak.device.authorize`、符合 DID method 的 key-log operation 或 recovery policy 才进入有效设备集合，并按 [`device-lifecycle.md` §5.4.1](./device-lifecycle.md#541-目标设备装配前的强制校验normative) 在本地装配前完成强制校验。
- `ak.session.grant` 只授予短期会话能力；取得 verification checkpoint 不得被升级为长期设备授权。
- v1 不定义 device-level 的跨 principal 人工验证协议；跨 principal 联系人验真不在 v1 范围（见 §2.1 末尾）。

已核验联系人更换设备世代、DID 根锚点或在自主与托管恢复模式间切换时，客户端 MUST 撤下旧核验徽章并显著提示重新核验。关闭提示只表示已读，成功重核后才恢复徽章。

### 2.1 Verification checkpoint（normative）

evidence=`verified` 只来自 **verification checkpoint**：一条绑定 exact `(AccountId, device_id, device signing key, hpke_key, authorize generation)` 的 durable 记录。v1 的 checkpoint 来源是**封闭集合**；机读真源是 [`account-operations.schema.json`](../../artifacts/schemas/account-operations.schema.json) 的 `device_summary.verification_source`，其取值只允许：

| `verification_source` | 唯一来源 | 建立条件 |
| --- | --- | --- |
| `genesis` | [`device-lifecycle.md` §5.1](./device-lifecycle.md#51-pcr-genesis-与首设备normative) PCR genesis 与首设备 | 初始账号创建 ceremony 中首设备对 exact device signing key 与 `hpke_key` 提供私钥持有证明，并被 accepted registration-anchor authorize 覆盖。 |
| `pairing_code` | [`device-lifecycle.md` §2.1](./device-lifecycle.md#21-配对流程-无密码登录) accepted-device pairing / re-verification ceremony；机制定义见 [`device-lifecycle.md` §2.1.4](./device-lifecycle.md#214-gate-落地与目标设备的结果观察normative) 的 pairing-originated verified checkpoint | 见下方五项条件。 |
| `reconfirmation` | [`device-key-directory.md` §1](./device-key-directory.md#1-设备公钥与信任状态目录keysquery) 换代后原端点重确认 | 新代逐项批准的幸存人类设备已通过原钥持有证明、新代锚点与完整双签复核，原站将接受的授权 Event 与消耗待确认记录原子提交后才建立。单独登记候选或收到回签均不建立 checkpoint。 |
| `recovery` | §5 PCR-policy device recovery | accepted recovery unit 按 recovery policy 为 replacement device 建立；checkpoint 绑定该 unit 的 result generation。 |

只有**同时**满足以下全部条件，一次 pairing 才产生 `verification_source=pairing_code` 的 checkpoint：

1. 批准方是该 exact AccountId 的 accepted、未撤销、current generation 内设备；
2. candidate 对 exact device signing key 与 `hpke_key` 提供 [`device-lifecycle.md` §5.2.2](./device-lifecycle.md#522-accepted_device-target-proofnormative) 的有效持有证明；
3. `pairing_code`、`device_pairing_request_id`、`gate_audience_uri`、`expires_at`、candidate keys 与 metadata 绑定到同一份 [`device-lifecycle.md` §2.1.2](./device-lifecycle.md#212-pairing-challenge-digestnormative) canonical transcript，完整 `AccountId` 由 [`device-lifecycle.md` §5.2.2](./device-lifecycle.md#522-accepted_device-target-proofnormative) target proof 的签名成员 `account_id` 绑定到同一份 target signature。
4. 用户通过扫码、输入短码（[`device-lifecycle.md` §2.1.1](./device-lifecycle.md#211-认证创建短链与-resolveserver-mediatednormative) 第 5 条的认证短码认领），或在配对链接流程中显式确认短码，完成带外确认；
5. accepted `ak.device.authorize` 与对应 checkpoint 在同一原子提交可见，或可从同一 accepted authorization 与已签 transcript 确定性重建。

以下 MUST NOT 单独产生 checkpoint：账号登录因子、SSO session、普通 `ak.session.grant`、仅向用户展示 fingerprint、服务端自报“这是同一设备”，以及任何未完成上述带外确认的候选流程。新增 verification source MUST 先扩展本节封闭集合与上述 schema 枚举；实现不得用任意字符串、profile 自报或本地标记进入该集合。`verification_source` 与 DID URL 形态的 `verification_method` 是两个不同字段，MUST NOT 互相替代。

checkpoint 的失效遵守既有 lifecycle 与 generation 规则，不另设独立超时：

- 目标设备被 revoke ：该 checkpoint MUST NOT 再用于 live authorization；
- authorize generation 被 fence，或设备 key rotation 后 checkpoint 不再绑定 exact key：evidence MUST 变为 `stale`；
- 没有可验证 checkpoint，或 PCR evidence 出现 gap / 冲突：evidence 保持 `unresolved`，MUST NOT TOFU。

account `device_summary` 的 `verification_source` MUST 在 evidence=`verified` 时出现，在 evidence=`unresolved` 时缺省；曾 verified 后转 `stale` 的 row 保留原 `verification_source` 作为 provenance，但 MUST NOT 据此继续 live authorization。该字段是 provenance 投影，不是第二个真相源：checkpoint 本身仍由 accepted PCR evidence（[`device-lifecycle.md` §5.5](./device-lifecycle.md#55-device-trust-projectionnormative)）与上述条件决定。`verified` 的 provenance 只由 `verification_source` 与 `authorized_event_id` 表达；`device_summary` 不携带 signer evidence ref，可移植签名者证据只经 [`device-key-directory.md` §1.2](./device-key-directory.md#12-设备验签公钥目录normative) 的 `account_device_signer_evidence` 交付，human 设备 producer 统一按 [`device-key-directory.md` §1.2.2](./device-key-directory.md#122-真实-account-device-producer-解析normative) 解析。

`stale` / `unresolved` 的历史设备、受控导入设备与 key rotation 后的设备统一重新走 [`device-lifecycle.md` §2.1](./device-lifecycle.md#21-配对流程-无密码登录) 的 account-bound pairing / re-verification ceremony 取得新 checkpoint。v1 不提供第二套 device-level 验证协议，也不定义独立的“验证设备”页面或 verification 专用二维码；[`device-lifecycle.md` §2.1.1](./device-lifecycle.md#211-认证创建短链与-resolveserver-mediatednormative) 的 pairing 二维码是唯一 QR 载体。

本节同账号流程不授权跨 principal 的联系人验真。v1 MUST NOT 以 device-level 验证消息、to-device transcript 或本地 trust receipt 冒充该能力。双人 Direct [本版签署设备的展示边界](../models/strand-and-message.md)不能替代独立的双方稳定身份与设备持钥核对。

**双人 Direct 发言来源核对（normative，`ak.vector.contact.device_verification.v1`）。** 仅选配 `ak.profile.contact_device_verification.v1` 的客户端实现下列核对流程。仅已建立的两个不同 Human Account 原生设备可使用下列独立用途。结果只在本机供[逐版展示](../models/strand-and-message.md)使用，绝不成为上文 verification checkpoint、设备授权、入群条件、Strict 收件承诺、登录、代签或新增读权。签名只用对应已授权设备的 Ed25519 签名私钥，不使用恢复、身份根、配对或 MLS 密钥。以 message Schema 中的闭合对象为准，签名为 UTF8(用途字符串和一个 LF) 后直接接 RFC 8785 JCS(core) 的 Ed25519 原签。对象必须按现有规范 JSON 严格解码并拒绝重复字段和非规范编码，禁止跨用途代用。

1. **限定一次请求。** R 为读者，A 为对方。双方用各自可信本机事实核完整账号和作为稳定身份根的 principal_id、Station、当前已获准设备与签名方法、实持公钥、确切设备授权 EventId 及其 authorized_device_generation。必须与该双人 Direct 的固定账号对、RealmId、双方有效联系轮次 contact_round_digest 和当前联系资格一致。R 从安全随机源生成一次性 32 字节 challenge，保存完整 request、用途、创建时间和本机短期截止，按 `ak.time_tolerance.contact_verification.v1` 核创建时间及寿命。线上消息以外层原签 Event.created_at 为准，独立核对时以各端自身保存的待核挑战创建时刻与截止为限，不在 request 中增补时间。每端核尚未到期，时间或消费状态不可靠即作废。切换账号、授权、联系轮次或 Direct 失效即取消。不得从站方目录自动确认。
2. **首次独立核对。** R 与 A 当面扫码或经独立可信渠道交换 request 与 A 新鲜生成的同长 peer_challenge。双方逐项比对同一个 contact_comparison_core，核自己的随机数、设备与授权原件，独立确认对方稳定身份及签名公钥。R 用 `ak.contact.comparison.reader.v1`、A 用 `ak.contact.comparison.peer.v1` 各签同一 core，双方交换并验完整 contact_comparison。每端只消费自己的待核挑战，保存对方为独立核对。仅依赖同一站方展示的比较值无效。
3. **直接确认一次换机。** 仅互相独立核对的 R 和 A 仍可安全收发时，R 以[加密控制内容](../models/content-types.md)发送新 request。A 核实际 R 发言原签与核对记录，并取得用户针对该联系人的同意。B 须为 A 亲自通过 accepted_device 批准的同账号不同新端。A 必须已逐字核验已接纳批准原件与自己签出的同一申请并留存最小批准记录（原授权 EventId、A 的签署实例、B 的确切绑定及接纳依据），不能只看名单、缓存申请或另一端的批准。A、B 现场扫码交换包含原请求和 B 绑定的 contact_introduction_core；B 在本机核实获准实例及完整用途。A 以 `ak.contact.introduction.approver.v1` 签署，B 以 `ak.contact.introduction.candidate.v1` 为同一 core 回签持钥。A 核 B 签名后用原 Direct 返回完整 contact_introduction。B 无须预先入群，不能为传挑战跳过未知叶停发或跨站使用 to-device。无安全通道、原件缺失或任一步不确定时回到独立核对。
4. **消费和展示。** R 核原待办、未到期、全部绑定、A 的控制消息原签与核对实例及 A、B 两个专用签名。接收方在同一防回滚持久事务消费挑战、保存本机证据及 §9.5.1 起点，冲突、失败、已消费或回滚不明确均不生效。B 只获直接确认标记，无继续确认权。每版按治理提交绑定的历史原签事实匹配实际账号、设备、方法、公钥和 authorization_ref.event_id。代次取与此确切授权原件绑定并由持钥端核实签入的 authorized_device_generation，不能以治理任期或当前代次代替。身份、代次或授权冲突立即停止沿用。禁止外发 PCR 原件、设备名单、配对秘密和恢复材料。该确认无法发现未披露的撤销、分叉或私钥滥用，不能证明操作者或全部收件人可信。

### 2.2 新设备 MLS 建立（normative）

新设备不得向旧设备请求或接收账户 secret、MLS epoch/exporter secret 或 active group state。完成 §2.1 verification checkpoint 与当前设备授权后，它只能发布自己的 KeyPackage，由每个目标 scope 的当前成员提交 Add，并通过该设备专属的 `MlsWelcomeDelivery` 取得 Welcome。Welcome 只建立从该次 Add 开始的成员资格，不补发加入前的解密材料。

`ak.secret.request` / `ak.secret.send` to-device 分支在 v1 中不可接纳。DeviceMessage 接纳与读取均 MUST 拒绝这两个 kind，不得把结构上看似合法的旧 HPKE 密文解释成获准的密钥传递；两者没有 v1 `info` transcript 或 conformance KAT。历史本地数据不得迁移为 §4 备份或 MLS Welcome。

账户级 `secret_storage` 恢复仅使用 §4 的端到端加密备份；identity root、device private key、MLS private state、sender counter 与 pending Welcome 永不通过 to-device 消息共享。配对二维码、短码和链接也不得携带这些材料。

## 3. Secret Storage（client-local cache form）

Secret storage 用于保存：

- recovery secret（仅 `personal_node + single_point_of_failure=true` 的显式降级可在可信本地 keychain 持久化；其他 profile 只能在 custody 仪式内瞬态存在，local cache 最多保留不可逆 fingerprint / durable checkpoint，不得保留 secret bytes）
- applet delegated device secret

`ak.secret_storage.v1` 是 **client-local** envelope，仅用于设备本地或可信操作系统 keychain；**不得作为线级 (wire) 上传格式**。

Station device/key surface 的 `ak.keys.backups.*` endpoint MUST 只接受 `ak.schema.key_backup.v1` wire envelope。任何不符合 `ak.schema.key_backup.v1` 顶层 `required`（含 `series_id` / `series_sequence`）的请求体 MUST 返回 `schema_violation`，原因码 `key_backup_wire_schema_required`。Client-local `ak.secret_storage.v1` 存储不受影响，但 MUST NOT 通过 `PUT /_arkret/self/keys/backups/{backup_id}` 同步。

任何同步到 Station device/key surface 或其它远端服务的 secret，MUST 使用 §4 的 `ak.schema.key_backup.v1` envelope，并设置对应 `backup_kind`：

| Secret 类别 | `backup_kind` |
| --- | --- |
| 账户级 secret-storage material | `secret_storage` |
| 外部托管或 profile 自定义 account secret | `secret_storage` |

每个 `backup_kind` MUST 使用独立 HKDF info 字符串派生 commitment / wrap key，禁止跨 class 共享密钥材料。规范权威表述见 [`../identity/key-backup.md` §1.1](../identity/key-backup.md#11-备份内容)：HKDF info 形如 `arkret-key-backup/<backup_kind>/<subdomain>/v1`（`/` 分隔，含 subdomain 维度）。任何 v1 wire 实现 MUST 跟随 `identity/key-management.md` 的 canonical 形式，本节描述只作为引导。

recovery secret、identity root seed、HKDF PRK 与完整派生 private key 不属于上表任何 wire 类别；即使本地 `ak.secret_storage.v1` 降级缓存允许持有 recovery secret，也 MUST NOT 把该 item 映射为 `ak.schema.key_backup.v1`、`ak.secret.send` 或任意远端同步对象。

Client-local secret storage 的存储格式仍可使用本节的 `ak.secret_storage.v1` envelope，但其字段不进入任何 wire / hash / 签名输入；服务端不接受该 envelope。

## 4. Key Backup

`backup_kind=secret_storage` 表示端到端加密备份。治理 Station 只保存密文、版本链和当前 Realm stream 的 `stream_commit_id` 锚点，不能解密、补发或据此取得 MLS 成员资格。重新加入 MLS group 必须由当前治理 Station 接受成员 Event 与 `mls_commit_submission`，再通过单独的 `MlsWelcomeDelivery` 私密投递 Welcome。

### 4.1 Backup API

备份上传、读取和删除仍使用 `ak.schema.key_backup.v1`。每个 successor 必须链接同一 series 的直接 predecessor；客户端验证密文摘要、设备签名以及可选 `source_commit_ref`（出现时其 `stream_commit_id` 与 `device_generation` 都必须存在），但该锚点只证明备份产生时观察到的 Realm stream 位置，不证明任何 Sidecar stream 的位置。envelope builder 只接受等价于 `KeyBackupSourceCommitRef{stream_commit_id: StreamCommitId,device_generation: u64}` 的 typed source value；该字段出现时在签名之前写入，验签后不得改名。它与 `series_sequence + supersedes_id + supersedes_digest` predecessor/CAS 链彼此独立，不能互相替代。`ak.key_backup.active_series` 的 signed payload 复用同一个闭合两字段锚：唯一顶层名是 `source_commit_ref`，`stream_commit_id` 直接使用强类型 `StreamCommitId`；`source_ref` 与内层 `commit_ref` 均无效，完整 `CommittedEventRef` 都不是 v1 wire；字符串 generation、Seal 与 frontier digest 也不是 v1 wire，MUST 在验签或状态写入前拒绝。

### 4.2 Retention and Erasure

服务端按账户保留策略删除密文；删除备份不删除 StreamCommit 或 Event。客户端不得把服务端持有密文解释为服务端持有解密能力。

## 5. PCR-Policy Device Recovery

见[安全事务](../identity/security-transactions.md)。创建 `POST /_arkret/self/recovery-sessions`、读取 `GET /_arkret/self/recovery-sessions/{recovery_session_id}` 与异步提交 `POST /_arkret/self/recovery-sessions/{recovery_session_id}/proofs` 共用以下规则。每次提交先核对未过期且未撤销的 RecoverySession SessionGrant、冻结的 grant 引用与 DPoP JKT 以及会话期限，失权或过期返回 401，禁止回放。仅异步证明提交按 `(recovery_session_id, session_grant_ref, session_grant_cnf_jkt, request_canonical_hash)` 原子保存每次完整请求正文的规范摘要与结果至会话到期。四类证明原像和 `recovery_session_challenge_mismatch` 保持不变。

| 当前条件（按顺序） | 结果 |
| --- | --- |
| 创建 | 首次创建与精确重放唯一成功状态均为 HTTP `200`。首次快照通常为 `pending`，合法内联单因子证明可直接进入 `verified` |
| 异步证明已记录的同摘要 | 原样返回该次确定性失败或 200 `{recovery_session_id, proof_summary}`，不重复计数，即使已进入 `completed` 或 `rejected` |
| `pending` 的新摘要 | 允许纠错或换因子。成功转 `verified`，失败计数加一，达限原子转 `rejected` 并设置 `rejection_reason_code=proof_failed` |
| `verified`、`completed` 或 `rejected` 的新摘要 | 返回 `409 failed_precondition` 与 `recovery_session_not_pending`，不改变状态 |
| 原子 RecoveryTransaction | 仅 `verified` 可进入 `completed`，`rejected` 与 `expired` 不得恢复 |

创建严格按[安全事务的创建与重放顺序](../identity/security-transactions.md)执行。先验 grant 和 DPoP，再核对主体、站和候选设备，在同一串行化边界内先查同请求与 grant 占用，再验新会话的持钥证明、PCR、策略和发布权限，最后检查内联 nonce 并原子写入。失权或到期的精确重试返回 401，不披露旧结果。同键异文、同 grant 另建、跨请求复用已消费的内联 nonce 均返回 `409 duplicate_conflict`。合法重试只回放首次 HTTP `200` 冻结快照，后续会话演进不改变该快照。

全设备丢失时，账号重新登录不能替代 PCR recovery proof。基础路径由丢失前已进入 accepted StreamCommit 的
recovery policy 授权，并由唯一的 RecoveryTransaction terminal commit
（[`../identity/security-transactions.md` §2](../identity/security-transactions.md)）在同一事务内提交两条 Event
与承载它们的、position 连续的首批新 generation StreamCommit（每条 Event 各一笔）：

1. replacement device 签署的、policy-authorized `ak.device.reanchor` 绑定 `recovery_policy_id` / `recovery_policy_revision` / `recovery_session_id`、exact `account_id`、replacement
   authorize payload digest 与 monotonic PCR generation CAS；
2. 同一 replacement device identity key 自签 `ak.device.authorize`，`authorization_binding_kind="pcr_recovery"`。
   它不携带任何指向 re-anchor Event 的信封字段：两条的唯一绑定是 re-anchor payload 中
   `replacement_authorize_payload_digest` 对本条 authorize payload 的**单向**承诺，次序由这份 unit 的
   wire 顺序与同一事务内 position 连续的两笔 StreamCommit 落定。

构造方必须先冻结该 recovery unit 唯一的 canonical 毫秒 authoring checkpoint `T`，再构造、求摘要并签署两条 Event；re-anchor、replacement authorize 及各自唯一 producer proof 的 `created_at` 必须全部逐字等于 `T`。`T` 是该 unit 在已签历史窗口比较中的唯一 Event-time / signer-window / policy-session 时间坐标，proof 不另建签名时间轴；接收方按 [`event-and-patch.md` §3.2](../models/event-and-patch.md) 在验签与任何 recovery 状态写入前 fail closed 比较，并继续以可信 `now` 独立执行现有 current session/lease expiry 等 live admission 检查。

两条 Event 与各自对应、位于同一 PCR stream 连续 position 的两笔新 generation StreamCommit 必须在同一原子提交中接受；两笔 StreamCommit 仅由当前治理 Station 签发，replacement device 只签两条 Event 与 receipt。接纳方逐一比对 receipt 的 `account_id`、`policy_id`、`policy_revision`、`recovery_session_id` 和新旧 generation 与 `ak.device.reanchor` payload，并将两条 Event 的 Realm scope 绑定到同一已验证会话的 PCR。任一绑定不一致时 MUST 以 `device_reanchor_authority_mismatch` 拒绝 `ak.self.security_transaction.command.create.v1`。re-anchor 与 replacement-authorize 摘要来自 `recovery_unit.events[]` 的 typed `event_id`。receipt 不另携 scope、DID version 或 DID publication 字段。接受后
generation fence 使旧 generation 全部失效。`current_device_generation` 是 PCR-local monotonic ref，
MUST NOT 使用或等于 DID `versionId`；resolution current state 不随基础恢复推进。

DID-root 只是在 recovery policy 中显式启用、可撤销的一种 proof kind。当前 DID root 本身不能
re-anchor；method 不支持 history/pre-rotation 或 policy 未启用时必须拒绝。RecoveryTransaction 不包含
DID publication；用户执行 resolution successor 时必须走独立 DID operation 发布流程，且其失败不得改变
PCR recovery transaction的已接受原子终局。

**候选设备 key 的唯一承诺与 PoP（normative）**：create request 在 `requesting_device_id` 后必须携带
`requesting_device_public_key_did` 与 `requesting_device_signature`，前者是无 fragment、规范编码的 Ed25519
`did:key` 公钥值。该公钥值本身是唯一冻结承诺，不另携可被替换的 key alias。它与 DPoP grant-binding key
独立，必须满足 [`device-lifecycle.md` §3](./device-lifecycle.md#3-企业单点登录-sso--oidc-gateway) 的身份 key/会话 key 分离规则。

create-time PoP 的封闭对象由
[`recovery-session.schema.json#/$defs/recovery_device_possession_transcript`](../../artifacts/schemas/recovery-session.schema.json#/$defs/recovery_device_possession_transcript)
定义：`schema="ak.identity.recovery_device_possession.v1"`、`request_id`、`session_grant_ref`、
`session_grant_cnf_jkt`、`account_id`、`requesting_device_id`、`requesting_device_public_key_did`、
`trust_domain` 和条件式 `expected_recovery_policy_ref`。grant完整issuer ref/JKT必须从认证本次请求的
`recovery_session` grant 取得，不能由未认证 body 指定；其它成员与 create request 逐字相同。
`expected_recovery_policy_ref` 仅在请求提供时包含，不得将省略改为 null。签名原像为
`UTF8("ak.identity.recovery_device_possession.v1\n") || JCS(上述对象)`，签名是 64 字节 Ed25519 signature
的 base64url 无填充编码。`requesting_device_signature` 本身不进入原像。未知 multicodec、错误长度、
非规范 key 编码、错误 PoP 或与 grant-binding key 复用均 fail closed，使用现有 `recovery_evidence_unbound`。

来源 Station 必须在生成 session/challenge 及写入 pending session **之前**验完 PoP，并把公钥值冻结在
`RecoverySessionState.requesting_device_public_key_did`。所有 factor（含显式 `did_root`）的
`did_root_transcript` / `generic_recovery_transcript` 均必须在 `requesting_device_id` 后包含此冻结值。
只证明持有 device id 字符串或 DPoP key 不满足该条件。session create 的 canonical intent 幂等摘要覆盖完整
请求（包括 PoP）；同 grant/request_id 异 intent 为 `duplicate_conflict`，精确重试不换 key、不换 challenge。

**签署前发现。** 新设备使用本账号受限 grant 读取 `ak.self.recovery_policy.resource.get.v1`，按 [`recovery-policy.md` §1.1](../identity/recovery-policy.md#11-policy-生命周期) 核对账号、当前政策引用、设备世代和权限快照。必须先复算完整上下文的 JCS SHA-256，核对 `authority_commit_id == active_policy.acceptance_basis_commit_id`，并确认所选方法确实列于对应规则的签发者中。只有零冷却且上述检查通过时才能签入摘要和 `current_device_generation + 1`。服务端在创建事务内按同一算法重新求值；政策、世代或摘要失配须在消费 nonce 与占用 grant 之前以 `409 recovery_policy_mismatch` 零写入拒绝。客户端可刷新后用全新请求标识和 nonce 重签，或用原 grant 创建无内联证明的 pending 会话。不得为获取摘要而预建会话。

**创建时内联单因子证明** 请求可携 `recovery_proof`，此时必须携带 `expected_recovery_policy_ref`。仅允许 `did_root`、`recovery_unlock` 或 `trusted_recovery_service` 在当前生效政策明确允许该因子独立授权且 `cooldown_ms == 0` 时使用。正冷却期必须以 `409 recovery_policy_mismatch` 零写入拒绝，客户端应改为创建 pending 会话并在冷却期满后异步提交。`device_quorum` 必须按原挑战与异步提交路径收集不同设备签名。不得以单设备替代 quorum 或忽略无效的内联证明。

签名输入为 `UTF8("ak.identity.inline_recovery_proof.v1") || 0x0A || JCS(inline_recovery_transcript)`。`possession` 是上述由服务端重建并已验签的完整创建转录（含政策引用与 grant 绑定），其余字段逐字取内联证明并排除签名。客户端使用独立 256 bit 随机 nonce，目标 `audience_id` 必须等于已认证的账号归属站。首次验证按 `ak.time_tolerance.inline_recovery.v1` 核 `created_at`，窗口须为正，同时不得超过原 grant 有效期。验证方法必须唯一匹配该政策与当前有效 DID 历史、恢复解锁钥或受信服务的相应授权。受信服务必须按 [`recovery-policy.md` §1.2](../identity/recovery-policy.md#12-恢复授权方与精确授权normative) 唯一匹配方法、主体与本站受众。服务端要求 `expected_recovery_policy_ref` 精确等于当前生效的 `{policy_id, policy_revision}`，`device_generation` 等于当前授权世代加一，`publication_authority_context_digest` 等于当前发布权限上下文的规范摘要。

内联验证成功时 `proof_summary.kind` 等于原证明种类，`proof_summary.proof_digest = "sha256:" + lowercase_hex(SHA-256(JCS(inline_recovery_transcript)))`，不含签名、域前缀或换行。禁止将其转换成异步证明。按 [`key-backup.md` §1.8](../identity/key-backup.md#18-server-side-hardening-for-backup-access) 原子冻结备份解锁清单，原样保存并返回新挑战供 [`key-backup.md` §1.7.1](../identity/key-backup.md#171-backup-unlock-proof-与-plaintext-keybagnormative) 使用。

服务端在同一事务内重核政策、账号、设备、世代、发布权限上下文摘要及受众，验证 Ed25519 原签，按完整账号与签名方法占用 nonce，创建独立服务器会话标识与挑战并原子进入 `verified`。原始证明和转录只保留在私有日志。服务器挑战不能替换内联 nonce，两个域的证明不得互换。授权后先查精确幂等结果再检查 nonce，冲突或失败零写入。已验证不授予重锚权限，完成时仍须重验全部围栏。没有内联证明时保留 `pending` 和原有异步提交流程。

`recovery_unlock` 只以同一 proof 中已签名的 exact `verification_method` 选择 recovery signing key：该值必须是
可解析的真实 DID URL，并在 session `created_at` 时逐字唯一匹配 session 冻结的 accepted policy/version 的
`methods[kind=recovery_unlock].keys[]` entry。proof 不携 `recovery_secret_ref`、调用方公钥或其它第二 key identity，
也不携对同一公开 transcript 的 `unlock_commitment`；持钥、freshness、Account/Station、grant/JKT、replacement
device、policy/generation、authority digest、challenge 与时间窗全部由 `ak.identity.recovery_proof.v1` 的唯一
Ed25519 signature 认证。consumer 不得查询 current DID Document、current policy 或 deployment fallback 改选 key。

**unit admission 与原子边界（normative）**：两条 Event 的 proof method 均使用同一已验证 account DID 下、
fragment 精确等于 `requesting_device_id` 的设备 method。verifier 从该账号已有可信 binding/accepted PCR
resolution evidence 校验 principal 投影，不要求重新在线读取 current DID history；不得以设备 `did:key` 为
Event actor 或把它冒充 account DID。unit-local overlay 的 key、session 冻结 key、两条 Event 实际验签 key
与 authorize payload key 必须逐字相符；authorize 的 device id 必须等于 session requesting device id。
先验 candidate key 的签名不是授权：接收方仍必须验证 exact AccountId/Station/PCR lineage、当前有效的
policy/version、已 verified 且未过期的 session、原 grant/JKT、challenge、generation 与完整 checkpoint CAS、
re-anchor 的 authorize payload digest 承诺，以及该 unit 恰为两条 Event、wire 顺序固定、并在同一 PCR stream 上取得 position 连续的两笔 StreamCommit。

RecoveryTransaction 终结时，reanchor Event 与 replacement-device authorize Event 必须分别取得同一 PCR stream 中连续的 `CommittedEventRef`。generation CAS、设备目录变更、session 消费与 transaction completion 在同一事务提交；失败为零写入。byte-identical retry 返回同一 receipt，异内容返回 conflict。

基础 `pcr_policy` 恢复 MUST NOT 要求 `registry_head`、current DID updateKeys、`did_recovery_anchor` ref、
旧 `payload.did_version_id` 或 DID publication；session schema 不含 `registry_head`。DID 服务不可达不得
成为基础 policy 恢复的额外前提。显式启用 `did_root` factor 时，该 factor 自身的 current authority、
history/pre-rotation 验证仍须完成；即使它验证成功，两条 Event 也仍由上述 replacement key 签署。

### 5.1 Device lifecycle 与 trust 正交状态

设备 lifecycle 为 `active | revoked | expired | generation_fenced`；pending/rejected re-anchor 候选数目不改变 lifecycle，generation 的推进唯一遵循完整 unit 的 StreamCommit committed 结果；承载两条 recovery Event 的两笔连续 StreamCommit 只能由当前治理 Station 在 RecoveryTransaction 的 单次create原子提交中签发，terminal completed 而缺少任一 StreamCommit、或任一 StreamCommit 已提交而 transaction 未 completed 都不是可观察状态。验证状态为 `verified | unresolved | stale`。**两维都是读侧折叠而非存储轴**：lifecycle 五值的封闭折叠输入与固定优先序见 [`device-lifecycle.md` §5.5.3](./device-lifecycle.md#553-device_status-是读侧折叠不是存储轴normative)，设备授权事实与 generation 的存储形态见 [`device-lifecycle.md` §5.5.1](./device-lifecycle.md#551-device-authorization-current-state-的封闭-valuenormative) / [`device-lifecycle.md` §5.5.4](./device-lifecycle.md#554-generation-result-与-genesis-同批登记normative)。两维 MUST 分开投影——此处「投影」指分别折叠、分别呈现，MUST NOT 读成分别存储——account `device_summary` 不得用 verification 值代替 lifecycle status，也不得因 evidence unresolved 省略 lifecycle。新 live 业务授权要求 lifecycle=`active`、evidence=`verified`、authorize generation 等于治理 Station 在接纳事务中验证的 current generation，并遵守本节撤销及世代隔离规则。设备 authorize/re-anchor 的权威来源必须是已确认 PCR 安全状态；普通目标 Event 不要求 producer 先取得额外的新 StreamCommit basis，也不要求 origin Station 在线，但它自身必须由目标 stream 的 current governance Station 在解析授权实例、依赖与关闭集合后签发 covering StreamCommit，才成为 accepted。安全目标继续按其 state-changing Event/unit 的附加事务规则生效。历史资格按 event-auth-state-resolution 的精确授权实例与 committed 关闭边界判断，不以当前查询 TTL 追溯抹除合法历史。任何实际必要的单一条件失败都不能由账号 session、DPoP 或 transport service signature 补足。

### 5.2 Recovery UI requirements

客户端必须在任何网络副作用前 durable 保存本次流程需要的 device identity、HPKE、DPoP keys 与完整 onboarding/recovery draft；新注册还须保存 identity root/recovery material，基础 policy recovery 不要求持有注册 identity root。恢复 secret 按 key-management 的本地保管规则处理。UI 应区分：可 exact retry、genesis 已由另一 unit 赢得、必须 re-anchor、以及无 proof 无法恢复；不得让用户通过再次注册静默替换既有 PCR。


### 5.3 完整内容恢复结果

RecoveryTransaction两Event unit的completed只表示身份原子提交。内容尚pending不禁止下一次合法身份恢复；前序scope安全义务独立保管，按content-history §10.1的终局同切面核销规则收敛，新授权不恢复旧episode读取权或覆盖其历史结果。原签ak.mls.history_recovery检查点按content-encryption.schema.json独立表示pending／ready，原RecoveryReceipt不可事后修改；ready 只确认本次完整库存逐项隔离，不能替代 PCR 控制原件核验或历史可读性。正式普通会话的账号管理、合法换机、换钥、轮换恢复词及健康群通信均不等待失联群。旧generation设备、session、队列和KeyPackage不得等TTL而继续使用；历史重放不恢复旧authorize。闭合空群库存、全发送者屏障、旧端新消息／备份隔离及24词充分路径见[可恢复内容 §5](./content-history.md#5-pcr24词恢复与旧端失效)。
已退群或不可逆终止的目标仍保留在库存，按[可恢复内容 §10.1](./content-history.md#101-失去参与资格的scope收尾normative)
以原签removed／terminated窄证明完成；不重新入群或交付新根，archive／断连不构成终态。

**跨时钟判定（normative）** 依[时钟注册表](../../artifacts/registry/contract-registry.json)按场景执行。寿命、重放缓存、传播期限和实际生效窗口独立，偏差不得延长有效期。

- `candidate_issued_at`（candidate_issue）使用 `ak.time_tolerance.candidate_issue.v1`。
- `not_before`（certificate_signing）使用 `ak.time_tolerance.certificate_signing.v1`。
- `issued_at`（reconfirmation）使用 `ak.time_tolerance.reconfirmation.v1`。
- `attested_at`（endpoint_attestation）使用 `ak.time_tolerance.endpoint_attestation.v1`。
- `requester_authorization.signed_at`（claim_request）使用 `ak.time_tolerance.claim_request.v1`。
- `not_before`（policy_republication）使用 `ak.time_tolerance.policy_republication.v1`。
