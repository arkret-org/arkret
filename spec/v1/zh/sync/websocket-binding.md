---
title: WebSocket Binding Extension
status: candidate
normative: true
stability: v1
updated: 2026-12-11
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按
[`normative-language.md`](../conformance/normative-language.md) 解释。

## 1. Profile 与边界

本扩展注册 profile `ak.profile.binding.websocket.v1` 与 binding kind `websocket`。它不是
Arkret v1 core mandatory transport；服务与客户端不支持本 profile 时继续使用 canonical
HTTP/JSON、NDJSON binding。

第一版只覆盖：

- `ak.self.account.stream.subscribe.v1`
- `ak.self.committed_event.stream.subscribe.v1`
- `ak.self.signal.stream.subscribe.v1`

它不覆盖 Event submit、Signal send、Blob、媒体、federation peer 或其它 command/resource/query
operation。普通写操作继续使用 canonical HTTPS binding。LiveKit/SFU 等媒体 WebSocket 不属于
本 profile，不得放进 `ServiceDescribe.transport_bindings` 的 Arkret `websocket` 条目。

[Transport Bindings §3](./transport-bindings.md#3-binding-requirements) 的逐 operation 义务仅适用
于这三个订阅。它们通过 HTTPS Describe 发现，按本章执行认证、授权、错误、限额与流控；各订阅只保留
自己登记的游标与补读语义。HTTP 的写入、资源读取及媒体合同由其本身的 binding 提供。

一个 authenticated Station session **SHOULD** 只建立一个 Arkret WebSocket；上述
operation 作为逻辑 channel 在该物理连接内多路复用。operation 的授权、cursor、filter、
dedupe、catch-up 与完成语义保持独立，不因共享连接而合并。

## 2. Discovery

服务只有在实现并通过本 profile conformance 时，才能广告：

```json fragment
{
  "kind": "websocket",
  "base_url": "wss://server.example/_arkret/ws",
  "max_frame_bytes": 262144,
  "max_channel_count": 16
}
```
transport descriptor 只承载连接坐标与传输 limit，**MUST NOT** 携带自己的 operation 列表：
`kind="websocket"` 通过 binding-kind registry 与 schema identity 固定
`ak.profile.binding.websocket.v1`、`arkret.v1` subprotocol 和 `challenge_dpop_session_v1`
authentication，descriptor 不回显这三项固定参数；任一参数变化必须发布新的 binding profile。
它由 [`service-describe.schema.json`](../../artifacts/schemas/service-describe.schema.json)
的 `transport_binding_websocket` 闭合（`additionalProperties: false`）。operation 可达性的唯一真源是
同一 `ServiceDescribe` 的 `supported_operation_bundles` 展开后的 `(operation, binding_kind)` union
（见 [`service-surface.md` §3.0](./service-surface.md)）。

`base_url` **MUST** 使用下面的 canonical `wss` URI 形态：

- encryption_profile 固定为小写 `wss`；
- DNS host 使用小写 A-label，禁止 userinfo、尾随点、query 与 fragment；
- 默认端口 `443` 必须省略，非默认端口使用无前导零的十进制；
- path 必须是非空 absolute path，移除 dot segment；percent-encoding 使用大写十六进制，
  且 unreserved 字符不得 percent-encode；
- UTF-8 长度不得超过 2048 bytes。

该值不得含 bearer、session grant、proof、DID、device id、cursor 或其它 credential。客户端
**MUST** 请求 WebSocket subprotocol `arkret.v1`，服务端未选择该 subprotocol 时客户端
**MUST** 关闭连接。

广告本 profile 的服务 **MUST** 在同一 `ServiceDescribe` 的 `supported_operation_bundles` 中
公告 `ak.operation_bundle.station.websocket.v1`；该 bundle 在
[`operation-registry.json`](../../artifacts/registry/operation-registry.json) 中的成员恰好是
§1 三个 operation 与 `binding_kind=websocket` 的配对，因此"部分覆盖"没有可广告形态。
这三个配对的唯一登记位置是该 bundle。服务不得只公告 transport descriptor 而不公告该 bundle，
也不得用其它 bundle 组合等价替代。

客户端遇到未知 kind/profile、缺字段、非 `wss` URL、超出自身 limit，或该 `ServiceDescribe` 的
bundle 展开缺少上述任一 `(operation, websocket)` 配对时，**MUST** 忽略该条 binding 并回退
mandatory HTTP binding；不得猜测 endpoint，也不得按 descriptor 单独推断 operation 支持集。

## 3. Origin 与认证

服务端在 HTTP Upgrade 阶段 **MUST**：

1. 校验 TLS、Host 与配置的公开 service origin；
2. 要求且只接受一个语法合法的 `Origin`，按 RFC 6454 serialization 得到小写
   encryption_profile/host、移除默认端口且不带 path 的 canonical origin，并精确属于允许集合；
3. 拒绝缺失、重复或值为 `null` 的 `Origin`；本 profile 不定义无 Origin 的 native 旁路；
4. 不从 URL query、cookie fallback 或 `Sec-WebSocket-Protocol` 接受长期 bearer。

Upgrade 成功不表示 authenticated。服务端首先发送：

```json fragment
{
  "kind": "challenge",
  "connection_nonce": "opaque-random",
  "nonce": "base64url-random",
  "expires_at": "2026-07-28T12:00:30.000Z"
}
```
客户端须立即返回 `authenticate`。服务端以 §3.1 的挑战槽消费时限判定成功。

```json fragment
{
  "kind": "authenticate",
  "connection_nonce": "opaque-random",
  "session_grant": "opaque-session-grant",
  "dpop_proof": "compact-jws"
}
```
### 3.1 `challenge_dpop_session_v1` proof（normative）

本认证 proof 使用 RFC 9449 DPoP proof JWT 的 JOSE、`ath`、`nonce` 与 holder-key 规则，
但它位于 Upgrade 后的 Arkret `authenticate` application frame，不是 HTTP `DPoP` header。
因此 `htm="ARKRET-WEBSOCKET-AUTH"` 与 `htu=wss://...` 是本 profile 独有的 application
context。通用 HTTP DPoP verifier **MUST NOT** 接受 `ws` / `wss` 或该 method token；只有显式
进入 `challenge_dpop_session_v1` validator 的调用才能接受它。实现不得把它改写成 Upgrade
请求的 `GET` / `https` proof，也不得全局放宽 HTTP DPoP URI validator。

compact JWS 的 protected header 必须精确符合
`ak.schema.websocket_dpop_protected_header.v1`：

```json fragment
{"alg":"Ed25519","jwk":{"crv":"Ed25519","kty":"OKP","x":"<43-char-base64url>"},"typ":"dpop+jwt"}
```
payload 必须精确符合 `ak.schema.websocket_dpop_claims.v1`，字段为：

| claim | 固定规则 |
| --- | --- |
| `jti` | 16..128 个 base64url 字符，生成时至少 96 bit 随机熵。 |
| `htm` | 精确字符串 `ARKRET-WEBSOCKET-AUTH`。 |
| `htu` | discovery `base_url` 通过 §2 canonical URI 校验后的**原字符串**；禁止 `ws`、`http`、`https` 映射。 |
| `iat` | NumericDate integer。按 `ak.time_tolerance.dpop.v1` 与消费方当前整数 Unix 秒比较，独立于挑战时限。 |
| `ath` | `BASE64URL_NOPAD(SHA-256(ASCII(session_grant)))`，固定 43 字符，不带 `sha256:` 前缀。 |
| `nonce` | 当前 `challenge.nonce` 原字符串。 |

`authenticate.session_grant` 必须是 1..16384 bytes 的可见 ASCII opaque token；这使 `ASCII(...)`
输入唯一，服务不得先做 Unicode normalization、trim 或其它重编码。

protected header 与 payload 不接受额外 member、duplicate member、`kid`、`x5*` 或 private JWK
member。两段 JSON 使用 RFC 8785 JCS UTF-8 bytes；签名输入精确为
`BASE64URL_NOPAD(protected_bytes) || "." || BASE64URL_NOPAD(payload_bytes)`，签名算法为
Ed25519，第三段是 64-byte signature 的无 padding base64url。`websocket-binding-fixture.json`
给出可重算的完整 KAT；只复制 expected compact string 而不验签不算通过。

服务发送 challenge 前，必须在当前连接所有者唯一的待验 challenge 槽 原子写入：

```text
(connection_nonce, nonce) ->
  {canonical_origin, canonical_base_url, issued_at, expires_at, monotonic_start, consumed=false}
```

`connection_nonce` 与 `nonce` 各至少含 128 bit 随机熵；连接所有者在签发挑战时同时记录本机单调起点和 UTC 签发时刻。
按 `ak.time_tolerance.websocket_challenge.v1`，`challenge_ttl_ms = expires_at - issued_at`（毫秒）须为正且不超过登记上限。
连接所有者在原子消费点 MUST 重核 `0 ≤ elapsed_ms < challenge_ttl_ms`，包括异步验签、排队和等锁耗时。
收件时有效不保证消费成功。恰好到期、无法证明单调计时连续或连接所有者变更均须销毁旧槽。
不得对挑战时限另加容差，也不得要求 `iat` 落在挑战票面区间内。客户端不得凭本机墙钟对比挑战截止自行断开。
`connection_nonce` 和 Origin **不进入私有 JWT claim**：它们由该 server-side record 间接绑定。
服务验证 `authenticate.connection_nonce`、claim `nonce`、当前 socket 的 canonical Origin 与
claim `htu` 全部等于 record 后，才验证 grant active、audience、device binding、expiry、
scope、JWK thumbprint 等于 grant `cnf.jkt`，以及 `ath` 等于当前 frame 中
`session_grant` 的 hash。任一失败不得消费为成功或建立部分 session。

首次验证成功时连接所有者 MUST 原子核对当前槽仍匹配且未过期、消费该槽并安装会话。验证包括本次 proof 的 jti。并发验证至多一笔成功，不得凭相同 jti 或旧槽恢复会话。缺槽、已消费、重放、绑定不符或超时均按 policy failure 关闭连接。断线即销毁槽，切换实例必须重新挑战。reauth 用新挑战替换未消费槽，不延长原授权。不得附加旧的重放域标签。HTTP DPoP 的防重放规则不变。

认证成功后服务端发送 `welcome`，至少包含 实际 limits 与 heartbeat
interval。认证完成前双方不得发送/接受 `open`、`data` 或业务 control frame。

Session 临近过期时服务端可发 `reauth_required`；它建立一条新的上述 challenge record。
客户端用刷新后的 session grant 发送同一个 `authenticate` schema，proof 的 `nonce`、`ath`、
`iat`、`jti` 必须全部更新。旧 challenge、旧 proof 或旧 grant 的 `ath` 不得复用。reauth
成功前旧授权只可服务已 admission 的 channel，且不得超过原 grant expiry；失败或超时以
`1008` 关闭整个连接，客户端不得在旧授权下继续 channel。

## 4. Connection Frame

所有 frame 是一个完整 WebSocket text message，内容是一个 UTF-8 JSON object；binary
message 一律以 `1002` 拒绝。禁止一个 message 放多个 JSON value。WebSocket fragmentation
可由实现重组，但解析 JSON 前必须累计 bytes，并取 discovery、`welcome.max_frame_bytes` 与
1 MiB hard ceiling 的最小值；超限立即以 `1009` 关闭，不得先分配无界 buffer。

解析器必须在 schema validation 前拒绝 duplicate member；然后按方向使用
`ak.schema.websocket_server_frame.v1` 或 `ak.schema.websocket_client_frame.v1` 验证。客户端 open 仅在方向层匹配 `#/$defs/open_envelope`。必须有 kind 和合法 channel_key，禁止其它顶层字段，允许省略 operation 或 parameters。若出现，operation 必须是 1 至 128 字节无空白可见 ASCII 字符串，parameters 必须是对象，内部成员在通道层检查。其余
object 都是 `additionalProperties=false`；字符串、selector array、credential、pending
bytes/frames 与 reconnect delay 上限由 schema 固定。JSON Schema 的 `maxLength` 计 code
point，不替代上述 UTF-8 byte gate。

连接层 frame kind 是封闭集合：

- server → client：`challenge`、`welcome`、`opened`、`data`、`control`、`error`、
  `closed`、`ping`、`reauth_required`
- client → server：`authenticate`、`open`、`close`、`pong`

每种 kind 的 schema registry id 是
`ak.schema.websocket_<kind>_frame.v1`；全集使用 `ak.schema.websocket_frame.v1`。未知 kind、
错误方向、方向层必填字段缺失、未知顶层字段、重复成员、非法 selector 类型或字符、welcome 前 open 均使用 `1002`。字节超限使用 `1009`。重认证到期未通过使用 `1008`。以上连接级失败均不占用 channel_key。业务 operation 错误使用 `error`
frame，不依赖 WebSocket reason string 传递完整诊断。

`data`、channel-scoped `control` / `error`、`close`、`closed`、`open` 与 `opened` 必须带
`channel_key`；connection-scoped `control` / `error` 禁止带该字段。该值是单连接内客户端生成
的 1..64 字符 opaque token；一旦用于 `open`，即使 channel 已失败或关闭也不得在同连接复用。
连接层 challenge/welcome/ping/pong/reauth frame 禁止 channel field。

## 5. Channel Open

客户端发送：

```json fragment
{
  "kind": "open",
  "channel_key": "account-1",
  "operation": "ak.self.account.stream.subscribe.v1",
  "parameters": {
    "after": "ak:cursor:opaque",
    "catchup_requested": true
  }
}
```
`open` 是按 operation discriminator 闭合的 union：

- account：`parameters={after?,catchup_requested?,filter?,wait_for?}`；`filter` 只有
  `realm_ids/stream_refs/max_window_event_count/member_lazy_loading_requested/include_redundant_members`；Event kind 与 Strand 展示过滤由客户端在完整 Commit 链上完成；
- events：`parameters={stream_refs?,actor_ids?,after?,catchup_requested?,include_authority_signatures?}`，`stream_refs` / `actor_ids` 至少一个出现。显式流为最多 64 个互异的完整 StreamRef，按账号过滤的同一授权边界独立选择。仅指定 Actor 不选择私人流。`actor_ids` 为完整 canonical `ActorId` 对象数组，不接受裸 DID；
- signal：`parameters={}`。

这些字段与 canonical HTTP operation 的 query/header 语义一致；`wait_for` 对应
`X-Arkret-Wait-For`。参数别名、未知参数或超限 selector 在通道内按所选操作校验。服务端
重新执行 session、device、scope、Realm selector 与 capability authorization，不能因为连接
已认证而跳过 operation authorization。

`open.operation` 是 WebSocket 的强制 operation selector：缺失时 channel-scoped
`error.error_code` MUST 为 `operation_selector_required`；值未注册、未公告为 exact
`(operation, websocket)` 对（包括只经 HTTP 或 tus 可达的 operation）、无版本或非当前版本时 MUST 为
`unsupported_operation_version`。这两项检查 MUST 先于 `parameters` 解码和业务授权；服务端
不得从参数 shape、无版本别名或相邻版本推导。连接级 challenge/welcome 不选择业务
operation，不适用该字段。

连接级大小、UTF-8、重复键、方向 Schema 和 welcome 后状态检查通过后，服务端先在本物理连接原子保留新 `channel_key`。已出现的键（未决、已打开、失败、已关闭）只对本次尝试回一帧 `{kind:"error",channel_key,error:{error_code:"channel_key_reused",message}}`，不发 `closed`，原请求可继续完成。不得改变原操作、过滤器、游标、ACK、活跃槽或其它通道，不得复活已关通道。

首次保留后严格依次执行下列检查。任一步失败仅发一帧通道 error，不追加 closed，不改变兄弟通道或物理连接。释放本次占用的并发槽，保留失败键墓碑至断开。

1. 已发送连接级 drain 时拒绝新键，使用 `temporarily_unavailable`，`retry_after_ms` 取生效的 `reconnect_after_ms`。
2. 核验上述选择器，包含本站当前公告的 WebSocket 订阅对。
3. 其它 pending 与 opened 合计已达 `max_channel_count`，或同类 account、signal 达上限，返回 `rate_limited`，不驱逐已有通道。
4. 按已选操作匹配 `#/$defs/open`（`ak.schema.websocket_open_frame.v1`）的完整三分支契约。缺 parameters、错族、未知键、缺必填组合或非字符串 after、wait_for 返回 `param_invalid`。先检查非游标结构，再对字符串游标依次检查语法、种类与 TTL 上限（`cursor_invalid`）、到期（`cursor_expired`）、句柄和会话链绑定（`cursor_integrity_invalid`）。
5. 重验会话、端点、作用域、可见性与权限，通过才返回 opened 并冻结操作与过滤器。

客户端可以同时打开一个 account channel、零或多个 events channel和一个 signal channel；
部署可以把 events channel 数限制得更低，但必须在 advertised `max_channel_count` 和 operation
limit 内一致执行。

## 6. Data 与 Control 映射

`data` frame 形态：

```json fragment
{
  "kind": "data",
  "channel_key": "account-1",
  "payload": {}
}
```
`payload` 必须逐 operation 使用 canonical frame schema：

| operation | payload |
| --- | --- |
| `ak.self.account.stream.subscribe.v1` | `AccountSubscribeFrame` |
| `ak.self.committed_event.stream.subscribe.v1` | canonical `EventsSubscribeFrame` |
| `ak.self.signal.stream.subscribe.v1` | `data.payload` 直接承载 `SignalEnvelope`，同帧必须同时携带 `delivery_authority` |

`data.payload` 只接受 account `delta`、events `committed_event` 或 Signal 原始信封。仅 Signal 分支必须有同级 `delivery_authority`，按同一可信投递切点逐条核验，禁止独立缓存或跨帧借用。物理连接从 challenge 建立并保存标识，welcome 和续认证挑战不回显标识，续认证严格复用该连接标识配合新 nonce，禁止跨连接移植。
由 `channel_key` 是否存在区分 channel 和 connection 控制或错误。带该字段的 control 只承载对应 operation 已定义的 heartbeat/drain/dropped/resync_required/unauthorized/
checkpoint/catchup_complete/epoch_rotation/quarantined（仅影响可披露的确切流）/call_media_lease（仅内存使用）等 control payload，均不得推进无关位置。接收方先由 channel state 取得 operation，再用该
operation 的 canonical payload schema 与已打开的订阅过滤验证；仅仅匹配其它 operation 的 union branch 或不属于已选流的事件仍必须
拒绝并关闭该 channel。connection-scoped `control` 只接受 closed drain payload
`{kind:"drain",reconnect_after_ms,close_at,reason?}`。连接层 `ping`/`pong` 只判断物理连接
存活，不得等同于各逻辑订阅健康，也不得推进任何业务 cursor。

### 6.1 Durable stream

Account/events channel 保持 canonical cursor 语义：

- cursor-bearing payload 才能推进 durable resume point；
- client 只有在 frame 已通过 schema/authorization并完成所需本地 durable checkpoint 后，
  才能把 cursor 用于下一连接；
- 连接断开后客户端用最后 durable cursor 重新 `open`；
- `dropped`、`resync_required`、catch-up 与 filter digest 规则与 HTTP binding 相同。
- Account 订阅打开时的 `after` 与 `wait_for` 遵循[游标校验顺序](./client-sync.md)。HTTP 的 `400 invalid_request` 游标拒绝映射为 `cursor_invalid`，`stream_resync_required` 的 409 与 400 分别映射为 `cursor_expired` 与 `cursor_integrity_invalid`。仅在该通道发送错误帧，不影响同连接其它通道。外层参数错误保持 `param_invalid`。接收端 MUST NOT 根据自由文本判断。

共享物理连接不得让一个 channel 的 cursor、error、close 或 filter 影响其它 channel。

### 6.2 Signal stream

Signal channel 无 cursor、catch-up、ack 或 delivery receipt。断线期间 Signal 不补发；重连只
重新建立 live fanout。`SignalStreamFrame.kind=drain` 的 `reconnect_after_ms` 只限制相同
session/device Signal channel，不限制 account/events 或其它 HTTP operation。

## 7. Flow Control 与公平性

服务必须同时限制：

- connection 与 channel 的 pending item 数；
- connection 与 channel 的 pending bytes；
- frame bytes、每秒 frame/bytes、idle 与最大 lifetime；
- 单 session/device 的 connection 数。

调度 **MUST** 防止 Signal 洪峰饿死 account/to-device 或 events cursor 推进。实现应给予
account control/data 最高或独立保留配额；达到 Signal queue limit 时允许丢弃 Signal，并可发
channel-scoped `control(kind="drain")`，不得删除 durable account/events frame来腾空间。

慢消费者导致 durable channel 无法在 limit 内排空，应对该 channel发送 `error`/`closed`，
让客户端按 cursor恢复；只有 connection-level protocol/auth/resource failure才关闭整个连接。

## 8. Close、错误与回退

WebSocket `error.error` 使用本 binding 的 closed transport error body
`{error_code,message,retry_after_ms?}`。连接错误仅允许 20 项活跃基础码，通道错误另允许 `operations-error-mapping.json` 的 7 项 `websocket_open_errors`，扩展码仅用于打开失败。不附 HTTP Problem。未知值 fail closed。Channel-scoped `error`
另带 `channel_key`；connection-scoped `error` 禁止该字段。`closed` 表示该 channel 终止，
不等于 cursor checkpoint或Signal delivery receipt。

服务部署 drain 时应先停止接受新 channel，发送 connection-scoped drain control，并在 `close_at` 前给现有 durable channel 有限的 checkpoint 时间。drain 时复用键仍优先返回 `channel_key_reused`，新键执行 §5 退避拒绝。客户端收到连接关闭后：

1. 持久化已完成处理的 durable cursor；
2. 遵守 `reconnect_after_ms`；
3. 尝试重新连接；
4. WebSocket 不可用、代理阻断、profile不匹配或连续握手失败时回退 canonical HTTP。

客户端 **MUST NOT** 同时保留 WebSocket 与 HTTP 两套相同 account/events/signal consumer；
transport切换必须先终止旧 owner，再启动新 owner。Web多标签页环境还必须先满足单 writer/
single leader要求，WebSocket multiplex不能替代跨标签页协调。

### 8.1 WebSocket close code（normative）

实现只使用 RFC 6455 标准 code，不登记私有 `4xxx`：

| code | 使用条件 |
| --- | --- |
| `1000` | 双方正常结束物理连接；channel 正常结束只用 `closed` frame。 |
| `1001` | 已发送 drain 且到达 `close_at`，服务停止。 |
| `1002` | binary、JSON/UTF-8/duplicate/unknown/direction/schema/state/subprotocol 协议错误。 |
| `1008` | Origin、challenge、proof、grant、reauth 或 connection-level authorization 失败。 |
| `1009` | 重组后的 text message 超过有效 byte limit。 |
| `1011` | 服务内部错误，不能继续保证 connection state。 |
| `1012` | 服务重启；若此前发过 drain，客户端遵守其 `reconnect_after_ms`。 |

reason string 若出现必须是 UTF-8、最多 123 bytes、不得含 grant、proof、nonce、DID、cursor 或
完整诊断。`1002` / `1009` 表示当前 binding 不兼容，客户端终止所有 channel并立即切换 HTTP，
直到 descriptor 变化或用户显式重试；`1008` 只允许一次 fresh grant + fresh socket 重试，
再次失败切换 HTTP；`1001` / `1012` 遵守 drain 后重连，连续三次未到 `welcome` 则切换 HTTP；
代理失败、Upgrade 非 `101` 或 subprotocol 未选择均立即切换 HTTP。切换前必须确认旧物理连接
已关闭，禁止双 consumer。

## 9. WebTransport 非继承

本 profile 不定义 WebTransport。实现不得把相同 frame直接搬到WebTransport后广告
`ak.profile.binding.websocket.v1`。WebTransport profile必须单独定义HTTP/3版本、双向/
单向stream、datagram size与loss/ordering、0-RTT replay、Origin、认证、连接迁移和可靠
fallback；没有该 profile时不得在Arkret discovery中广告WebTransport。

## 10. Conformance

双通道对照必须分别验证方向外壳、完整订阅形状、键保留、drain、选择器、满额、参数和游标、授权的顺序。检查失败通道不推进其它通道 ACK 或游标。

声明本 profile的实现必须覆盖：

- Origin缺失/错误、subprotocol不匹配、认证超时、nonce/proof重放；
- 三种operation并发open与duplicate/越权channel；
- account/events断线按durable cursor恢复，Signal断线不补发；
- 单channel schema/error/close不误伤其它channel；
- Signal洪峰下account/to-device保留配额；
- server drain、reauth、session撤销与HTTP fallback；
- 两标签页中只有single leader拥有物理连接和durable writer。

上述发现、认证、多路复用隔离、backpressure、reconnect/downgrade与HTTP fallback由
`ak.vector.binding.websocket.v1`固定。实现只有运行
`websocket-binding-fixture.json`并通过全部正负向case后，才可在
`ServiceDescribe.transport_bindings`广告本profile；未知/不完整descriptor永远回退mandatory
HTTP/JSON与bounded NDJSON。

fixture 的 runner suite 固定为 `ak.suite.binding.websocket.v1`，必须执行而不是只加载 JSON：
逐条验证 exact UTF-8 frame bytes、方向 schema、DPoP KAT/变异、单连接 challenge 消费、
三 channel trace、reauth、drain、close code 和 HTTP fallback。profile requirement 同时登记
该 vector、fixture、runner suite、全部 frame schema 与三个 canonical payload schema；缺少
任一 runner mapping 的实现不得声称通过。

fixture 的 `discovery_cases[]` 只覆盖 transport descriptor 自身的封闭性；operation 可达性由
`bundle_closure_cases[]` 在完整 `ServiceDescribe` 上执行：公告 bundle 与 websocket transport
时选中 websocket，缺 bundle 或缺 websocket transport 时都必须回退 mandatory HTTP binding。
[`schema-validation-fixture.json`](../../artifacts/fixtures/schema-validation-fixture.json) 验证同形
`open` 接受 Signal 订阅，拒绝 Event submit、Signal send 和 Blob GET。运行时仍执行 §5 的
channel-scoped 拒绝合同。
runner **MUST** 真正 materialize 每个 case 的 mutation，mutation 指向的 carrier 不存在时
**MUST** 判为 fixture 失败，而不是跳过该 case。

Account open 的 filter、realm_list_parameters、filter_replaced 与按需 baseline 完全复用 [client-sync §2.3](./client-sync.md#23-按需列表详情与分段-baselinenormative)。filter 使用 realm_ids，不接受旧 realms 别名；channel 重开不能清空账号全局进度。
