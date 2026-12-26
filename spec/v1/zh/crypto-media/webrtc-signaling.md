---
title: WebRTC Calls and Meetings
status: candidate
normative: true
stability: v1
updated: 2026-11-15
sidebar:
  label: WebRTC Calls
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

Arkret 支持音频通话、视频通话、屏幕共享和多人会议。实时媒体本身不进入 Realm Event history；信令、会议状态、邀请、参与者变化、录制引用和通话摘要按不同持久性处理。

本文件定义 **ephemeral 信令与 WebRTC 传输面**：

- 一对一 WebRTC P2P 通话
- TURN / STUN / ICE server 动态发现与 in-call 凭证刷新
- 信令 envelope（offer/answer/candidate/renegotiate 等）、多设备冲突处理
- 屏幕共享、推送集成、信令层安全与隐私

相邻规范：

- 媒体服务发现、token / participant binding 兑换、focus 选举、SFU 权限、媒体 E2EE 帧密钥注入与治理绑定，见 [`media-service-binding.md`](./media-service-binding.md)。
- 通话模型与状态机、durable `ak.call.state` 字段语义、录制 / 转写生命周期，见 [`call-state.md`](./call-state.md)。

## 2. 设计原则

### 2.1 信令是 Ephemeral

Offer、Answer、ICE candidate、renegotiation、speaking update 等高频信令 SHOULD 通过 Station sync surface 的 Signal Extension 或等价 streaming transport 发送。

会议实体、录制 artifact、会议权限变化 MAY 作为 Durable Event 写入 Realm Event history。

### 2.2 信令必须认证和加密

WebRTC 信令会暴露设备、网络和媒体能力。所有信令 MUST：

- 绑定 Realm id、call id、device id、actor id。
- 由发送设备签名，并封装在已认证的 encrypted Signal rail。
- 对同一 Realm / DM 的授权成员端到端加密。
- 防重放，至少包含 timestamp、sequence 或 frame id。

### 2.3 媒体路径不等于信任路径

媒体可能经过 TURN、SFU 或 MCU。它们可以转发包或混流，但不得因此获得 Realm 权限。媒体服务 MUST 有 service DID，并由 Realm policy 显式允许。

## 3. 权限模型

标准 actions（canonical 命名以 capability registry / `contract-registry.json` 为唯一真源；正文与实现 MUST 使用带 `ak.` 前缀的形态，MUST NOT 接受裸 `call.*` 名）：

- `ak.call.join` —— 创建或加入 call。发起方必须先提交 `ak.call.create`，由其 Event ID 派生 `call_id`；后续所有 `ak.call.state` 与信令只能引用已 accepted 的 create。
- `ak.call.signal.send` —— 发送 call signaling frame，含邀请（`ak.call.signal{kind=invite}`）。v1 不注册独立的 `call.invite`，邀请通过该 signaling action 表达。
- `ak.call.screen_share`
- `ak.call.record`
- `ak.call.transcribe`
- `ak.call.moderate` —— 主持 / 管理操作，含对全体结束 call。v1 不注册独立的 `call.end_for_all`，end-for-all 由 `ak.call.moderate` 授权。
- `ak.realm.settings.update`

默认规则：

- offer / answer / candidate / invite / focus_join 发送、push 响铃与媒体 token 签发都 MUST 在服务端解析到同一父域的 accepted `ak.call.create` 后才可执行；裸 `call_id` 不能创建会话占位。
- Realm 成员不自动拥有 `ak.call.record`。
- `ak.call.screen_share` SHOULD 独立授权。
- `ak.realm.settings.update` 只应授予管理员或受信服务。
- 治理站按父域核对入会资格。普通 Realm 核对当前 join 和有效授权，Sidecar 核对主人或已完成当前世代握手的 Agent、join 和 signal.send 权限。两者均要求账号、端点和授权仍有效。
- `signal_kind=invite` 的产品准入按 §3b 执行，并 MUST 通过 [`identity/consent-model.md` §6.2](../identity/consent-model.md) 的 `voice_call` / `video_call` consent gate；服务端投递、目标客户端响铃 UI 与 media token 签发都不得仅信任发起方 preflight。
- 外部 guest 加入必须通过 invite 或 meeting-specific guest grant。

### 3a. 主持 / 审核（kick / ban / end-for-all，normative）

主持操作统一由 `ak.call.moderate` capability 授权(§3)。无该 capability 的 actor 发出任一主持信令 / 写任一主持字段，接收方与 reducer MUST 拒绝，错误码 `call_moderation_unauthorised`。

v1 的参与管理动作包括 kick／ban／end-for-all：通过 `ak.call.signal{signal_kind=moderation}` 表达瞬时控制，并在 durable `ak.call.state` 留痕，前两者写入 `moderation_delta`，后者写入 `state_transition.to="ended"`。具备 SFU 控制能力时由 call-state 的 stop_track 停止指定轨转发；§6.1 的 `mute_state{by=moderator}` 即使可从加密信令解出，也 MUST 以 `unsupported_feature` 拒绝，不得改变本地或服务端媒体权限。`moderation` payload `data` 形态:

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "60",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "moderation",
  "sequence": "30",
  "data": {
    "action": "kick",
    "target_actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:zHuXvTbhiRsj2KEPE64TLhzG4","station_id":"ak:did_core:web:station.example"}},
    "target_endpoint": {"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000000"},
    "reason": "policy_violation"
  }
}
```
- `action` MUST 为 `kick` / `ban` / `end_for_all` 之一；不得把强制静音编码成第四种 `moderation` action。
- `target_actor_id` MUST 为完整 ActorId，account 分支同时保留 principal_id 与 station_id；kick 使用真实 target_endpoint，ban MUST 省略 device，end_for_all MUST 省略全部 target。不得用 principal 相等替代完整账号相等。
- `kick`:移除某 `(target_actor_id, target_endpoint)` 的当前 call leg。被点名设备收到后 MUST 立即拆除媒体并退出；SFU 部署中 backend 同时按 token issuer 通知断开该 `participant_id`。kick 不阻止该 actor 重新发起 join。
- `ban`:移除某 `target_actor_id`(其全部设备)并在本通话生命周期内禁止其重新加入。被 ban 的 actor 重新兑换 join token 时，token issuer MUST 拒绝 `call_participant_removed`。
- `end_for_all`:对全体结束通话。它由 `ak.call.moderate` 授权(v1 不注册独立的 `call.end_for_all`)，并 MUST 紧随一条携带 `ak.call.state.state_transition.to="ended"` 的 durable event；收到的客户端 MUST 全部挂断。
- kick / ban MUST 以 `ak.call.state.moderation_delta.operation="remove_participant"` 留痕(其 `removal` 为 `{ actor_id, endpoint?, action, removed_by, removed_at }`;`ban` 省略 `endpoint` 表示按 actor 维度)。token issuer 与 SFU 在签发 / 接纳 participant 前 MUST 校验目标不在 `call_moderation` 完整有效 entries 的 ban 集合内，违反 `call_participant_removed`。entries 保留原 remove 与 Commit；同设备最新 kick 的来源晚于当前 join 时拒绝该旧 leg refresh，后来合法 join 不被旧 kick 永久禁止，restore 仅解 ban。确定性投影、来源与整轴 revision 见 [call-state §4.3](./call-state.md#43-完整有效-current-与接受来源normative)。
- v1 的参与者媒体令牌只授予已验证的参与权限，不授予远程采集控制。主持人的 `stop_track` 只经已接纳的 durable CallState 路径由具备控制能力的 SFU 停止指定轨转发，不通过参与者 token 或客户端信令取得后端管理权。
- 所有主持信令受 §5 的 `sequence` 单调性防回滚；`moderation` 帧 MUST 由具备 `ak.call.moderate` 的 actor 签名。

### 3b. 通话邀请的三层 Consent 准入（normative）

`signal_kind=invite` 的服务端投递义务是 **holder Station 产品／通知路径的准入**。通用 Signal rail 仍是 encrypted-only 盲转发；普通 rail 的接收、解密或 `ak.call.create` 的存在均 **MUST NOT** 被视为通话产品准入。通用 envelope **MUST NOT** 增加 kind、holder、call 或 Consent 字段。MessageStream product authority 也 **MUST NOT** 替代本节材料。

#### 3b.1 关系、来源与签名

唯一关系载体为 [invitation_envelope](../../artifacts/schemas/call-invitation-operations.schema.json)。签名覆盖完整 inviter_actor_id、holder_account_id、scope_ref、call_id、media、envelope_digest、expires_at 和实际存在的准入世代。父域必须逐字等于已接纳 CallCreate 的 CallScopeRef，call_id 从该原件派生。Sidecar 中若发起者或目标为 Agent，分别必填 inviter_admission_generation 或 holder_admission_generation，非 Agent 一侧省略，普通 Realm 两项都省略。提交、投递与接听时逐一核对连续有效的世代，失配即终止。准入查询的 subject_endpoint 绑定实际认证端点。

`media` 是闭合 `{audio_enabled,video_enabled,screen_share_enabled}`，三个布尔值必填，至少一个为 true。解密 Invite 的可选 `media.screen_share_enabled` 缺席仅在比较时归一化为 false。`video_enabled=true` 或 `screen_share_enabled=true` 对应 `video_call`，否则 `audio_enabled=true` 对应 `voice_call`；视频不是 voice 与 video 的隐含双许可。后续 media token 的 desired media **MUST** 是该关系 media 的子集；增加 video／screen 必须取得覆盖扩展媒体的新邀请关系与新准入，不能借 voice 成功扩大权限。

`envelope_digest` 是 SHA-256 的 RFC 8785 JCS **完整 producer-signed SignalEnvelope（含 proof）**，仅绑定此次 exact 密文。它 **MUST NOT** 成为持久 Signal ID，也不能证明明文为 invite。关系 `expires_at` **MUST** 不晚于 envelope expiry；各消费者仍独立检查实际时间和 Invite 的解密 lifetime。每个 holder 单独签一份关系，禁止一个 holder 的通过覆盖多人邀请。

关系由实际 producer 以与 envelope.proof 相同的受权 verification method 签名。签名输入为 `UTF8("ak.call.invitation.v1") || 0x0A || RFC8785_JCS(invitation_envelope 去除 proof)`，邀请、准入决定与跨站主动入会的 `proof` 均仅含 `verification_method,signature`。Ed25519 直接签署各域的前缀、LF 和无证明投影 JCS 拼接字节，64 字节签名以无填充 Base64URL 表示，禁止添加 JOSE 头。验证者 **MUST** 校验完整 inviter 等于已验证 envelope sender、scope 与 Realm 相等、exact digest、当前设备／Agent key 权限以及原 Signal rail 的 membership／capability／AEAD 规则。仅 requester 自报关系、签名有效但来源未受权或 digest 相等都不足以准入。不得改变、解密、重签或再加密原 envelope。

#### 3b.2 受权提交、交付与 current 判定

正式 operations、HTTP 绑定 及 closed DTO 以 canonical registry 为准：

| operation | HTTP | request / outcome |
| --- | --- | --- |
| `ak.self.call.invitation.command.send.v1` | `POST /_arkret/self/calls/invitations` | `send_request_body` / `send_response_body` |
| `ak.peer.call.invitation.command.relay.v1` | `POST /_arkret/peer/calls/invitations/relay` | 同上 |
| `ak.peer.call.invitation_admission.read.resolve.v1` | `POST /_arkret/peer/calls/invitations/admission/resolve` | `admission_request_body` / `admission_decision` |

sender 向自身 Station 提交 exact `{invitation,envelope}`；认证主体 **MUST** 等于 inviter。Station 在校验 producer 与现有 call signaling 权限后，只向 holder hosting Station 作单跳 relay。peer relay 的来源 **MUST** 是已验证实际 inviter hosting Station；Agent 来源按现有受权托管关系解析。peer operations 的 RFC 9421 覆盖集、窗口、参数与 shared-ingress 条件只引用 `ak.http_signature.scenario.service_to_service.v1`。relay 不允许提交者指定另一来源、另一消费者或任意 audience。

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- 仅发行方读取 Agent 并指定授权事件时还须覆盖 `@query`。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

两个 send／relay operation 对合法形状与受权来源一律返回闭合 `{"status":"deferred"}`，不披露 holder existence、Consent、限速结果、产品送达／响铃。schema／producer authentication／来源权限错误可按已有错误合同拒绝，但不得以 holder 或 Consent 相关错误区分正常投递与静默拒绝。无 Consent 的 call invite **MUST NOT** 进入响铃／push；本通话接口不提供 quarantine 的自动产品 fallback。

自有 Agent 的 PCR 不维护人类陌生人 Consent。目标为 Sidecar Agent 时，由 H 按 [通话状态 §4](./call-state.md) 在邀请、投递、获胜入册、兑换与续租时重新核对主人原签、准确的 holder 账号及准入世代、允许媒体和当前运行授权。目标失效时不投递，不复用人类授权，不向来源项目转发。下述 holder Consent 查询限适用该门的人类目标。

holder hosting Station 只能向 **holder PCR 的当前 authority** 发起 `admission_phase=product_delivery` 判定；`audience_actor_id` 必须是该 hosting Station 的完整 Service ActorId，subject 必须是 holder Account ActorId，device 必须是将消费的 holder 当前受权设备。media_token消费者必须先向holder hosting Station请求；hosting Station在自己的实际call product/Realm消费边界验证exact token issuer命中目标Realm当前media service binding，然后以自己的受认证Service身份将原canonical请求转发给当前holder PCR authority（若同站则内部调用）。PCR authority仅信任受权hosting Station对该exact caller角色的绑定，不要求它取得目标Realm私有正文；audience仍为原token issuer，request_digest绑定原请求而不是代理身份。authority只求值当前Consent，不成为目标Realm授权writer。媒体服务只允许上述已验证的exact token issuer，发起 `admission_phase=media_token` 判定；subject 仍是 exact holder Account ActorId／本次请求设备，focus 与 desired media 必填并核对原 token 请求。每个设备／holder 分别检查。服务身份、角色、完整 scope／Call 与 Realm current membership／capability **MUST** 独立验证；requester 及其它 Station／Service **MUST NOT** 调用此受权读取。Human holder PCR 的 authority 固定为其账号 Station。归属站负责从本地 accepted genesis 核对完整 Account 与当前设备授权，媒体 issuer 按 [媒体绑定 §3](./media-service-binding.md) 验证该归属站的 media_token 裁决。只有具备原 Consent 能力和 accepted 独立组织来源的 Organization PCR 才可按 [authority log §8.1](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative) 的可信治理链解析切换；用户管理 Agent PCR 固定原站，不能借本条取得 Device／Consent 能力。目标 Realm governance 不成为 Consent writer。

判定请求必须携带 exact invitation 与 envelope、stage、audience、subject actor／device 和 CSPRNG 至少 128 bit 的 nonce。每次实际放行须有新的 outstanding request，不能复用旧 nonce／旧 outcome。authority 在同一个 PCR serializable admission cut 读取 exact peer 唯一完整集合，只校验所需 concrete scope 条目的 `not_before <= cut_time < expires_at` 与 constraints；缺席时间端点无相应界。empty、never_written 或缺项均不授权，无 any／其它记录兜底。当前 v1 的 Consent constraints 无已登记非空子字段语义，只有缺席或空数组不收窄；任一非空约束数组 **MUST** 使该 scope 条目 不可授权，而不能跳过约束。不得寻找其它同 scope record 兜底。

`admission_decision` 只包含 `request_digest, admitted, authority_generation, evaluated_at, expires_at, proof`；request_digest 是完整 canonical 请求的 SHA-256。它不披露 Consent ID／revision／值／列表／PCR head／历史。签名输入为 `UTF8("ak.call.invitation.admission.v1") || 0x0A || RFC8785_JCS(outcome 去除 proof)`；key **MUST** 命中独立锚定的 holder 当前 PCR governance Station signing key，generation **MUST** 等于同一可信配置，表示实际 PCR 治理任期；Human 同 Station endpoint／key 轮换不推进它。每次实时求值的签名结果必须按[协议时间总表](../conformance/scalability-constraints.md)的 `ak.time_tolerance.call_invitation_admission.v1` 核验 `evaluated_at`、签名寿命和严格截止，且不得晚于 invitation expiry。发起判定的消费者在发送前记录单调起点，在实际放行时核验本次预算并原子消费该请求。超时、取消或丢失起点须换 nonce 重查。后续转交的 `delivery_view` 无接收设备自身请求起点，只证明原产品切面，不可重新开始计时或替代响铃前的设备读取。消费者必须核验 exact outstanding request digest、audience／subject／stage 和当前 generation。`admitted=false` 及不可验证 authority／outcome 均不放行，不向原 requester 转发判定。

只有通过 holder product cut 的 exact envelope 才能在自身受认证 live Signal stream 的 `delivery_authority.call_invitation` 携带闭合 `delivery_view`。它包含 exact invitation、该设备的 product request 与 outcome，**MUST** 绑定同 frame recipient、sender、scope 和 envelope；不扩展 generic envelope／peer Signal relay。push 只能由同 product gate 的内部交付动作产生，不携带公开可转用材料。没有该材料的普通 rail Invite 可以解密，但客户端 **MUST** 丢弃其响铃、push 与首次接触 token 产品路径；不得再查“Call 存在”后绕过材料要求。

创建者验证 ak.call.create 的提交响应原件后即可用父域 MLS 发出首声 Invite，并行准备首腿与通话组。此 Invite 豁免发送者已入册条件，仍须核验创建者端点、可响铃状态、邀请关系、Consent 和全部产品门。不得等待同一提交订阅回流。早接听只进入连接中，建组与媒体授权完成前禁止媒体。双人 P2P 的 Offer、Answer、Candidate 和 Hangup 仍使用通话子群，未接听的父域设备不得取得 SDP。

#### 3b.3 响铃、时间与撤销竞争

目标客户端在响铃前 **MUST** 核对已解密 plaintext 确为 Invite，call_id、normalized media、verified sender／device 与 exact关系一致，holder 等于当前登录完整 Account，scope 与已安装 accepted Call 相等；声明／明文不一致立即拒绝产品。客户端随后独立读取并验证／安装 holder-private **完整** Consent typed current（正式 `ak.self.consent.read.current.v1`，见 consent-model §6.3.1）；list／get仅供展示，summary 不能授权。consumer必须向当前holder PCR authority取得本次 exact peer 的完整 present／明确 never_written、同cut head与generation，验证并安装，检查时间／constraints，已知更晚revoke／revision不回退；读取失败、材料不完整或 authority 变化须刷新；明确 never_written／empty／缺项只作拒绝，不可猜有效值。读取前后的 account、设备、authority、current reset generation 改变使本次 attempt 无效。响铃仍独立执行本地 blocklist 和现有产品 gate。

三层各自的线性化点为：(1) holder PCR authority 的 **本次 product 放行**串行 cut；(2) holder 客户端使用新鲜已验证／安装 current 的本次响铃产品 cut；(3) token issuer 为已准备但尚未释放的 token 所请求的 **本次 media_token** holder authority cut。revoke 在对应 authority cut 前 accepted 必须使该 cut 不得以该 record 放行；在 cut 后 accepted 不追溯取消已完成该 cut 的动作，但下一层／下一次邀请必须重验。网络在途 revoke 的意义按 holder authority 的 Commit 顺序决定，不能按 requester 时间戳或两站墙钟猜顺序。远端 verdict 只证明绑定请求的该 cut；其 TTL／签名不等于后续 cut 的 current freshness。

排队、断线、设备切换、authority 切换或等待后不得用预检查／旧 outcome 放行，**MUST** 发起新 current 判定。token 在取得 final verdict 后必须立即释放，不能保存为将来兑换的凭据；若继续等待、发现已知撤销或 generation 改变，则废弃未释放 token 并重验。已知 revoke 即时失效相关缓存与尚未放行决定；旧 read／exact accepted Event retry 不得回退 revision、解除已知 revoke 或 resurrect active。empty 替换使该 exact peer 的全部 derived scope cache 失效；单 scope 移除只关闭该项，所有复用仍须满足新的 current revision 与当前窗口，没有 any／独立 record 兜底。

不可验证、窗口过期、authority 暂不可用或材料未到时，本次产品准入 **MUST** 有界刷新／等待或拒绝，使用已有 `temporarily_unavailable`／`failed_precondition` 语义；合法材料恢复后允许新的合法重试，不得永久禁用通话来代替 gate。对原 requester 的结果仍为 deferred。较早 cut 后发生 revoke 时，本节不要求挂断已 established 通话，也不把 first-contact 关系当 durable roster／participant authorization。

#### 3b.4 Token 生命周期分支

`CallMediaTokenExchangeRequestBody.join_context` 必填，是闭合 union，原 body 其它字段保持各自语义：

- `kind=invitation` 携带此次 invitation 与 exact envelope。首次邀请导致的加入及尚未完成相应准入只能走此分支；请求 actor 必须是 holder，media 不超过关系，token issuer 在 §3b.3 final cut 向 holder current authority 重新求值，不能以 product verdict 替代。重复邀请必须重新检查。此分支绝不适用首腿引导，当服务将解密媒体时要求通话专属 MLS 组已创世且父域与通话组均已覆盖各自当前修订。
- `kind=voluntary` 必填 `created_at,expires_at,nonce`，按 `ak.time_tolerance.call_voluntary.v1` 验证起点、正寿命及严格截止，nonce 为至少 128 bit CSPRNG；不得重放为另一次主动意图。媒体服务 M 与入口 H 经受信绑定确认同一服务时，或 M 确认同一通话中精确 (actor_id, endpoint) 仍活跃且仅原权限续期时，MUST 省略 `proof`。其余跨服务主动入会 MUST 携带并验证独立 detached proof（离会、过期、换端、提权均不得沿用续期豁免），表达本次请求 actor／endpoint 的显式主动建会／加入意图。签名输入为 `UTF8("ak.call.voluntary_join.v1") || 0x0A || RFC8785_JCS(完整 token RequestBody 仅去除 join_context.proof)`，preserve 所有 optional 成员存在性。verification method 必须是当前受权请求设备／Agent endpoint 的 signer；接收邀请、后台重试、自动 push handler 不得选择或生成此分支，客户端必须由新的明确主动用户意图驱动。该分支无 inviter／holder 推断，不取消 membership／capability／focus／device 检查。仅当请求命中 [`media-service-binding.md` §3](./media-service-binding.md) 的精确创建者原发起端、已接纳 `ringing`、名册从未入册且通话组从未创世条件时，本分支可作为首腿引导豁免此时的通话组存在性（仍须通过适用父域屏障且在建组前不授予任何实际媒体或帧密钥权限）；同主体另一端点、非创建者或名册曾入册后的 `voluntary` 请求仍要求通话组已创世且覆盖当前修订。
- `kind=refresh` 必填 `participant_id`。issuer **MUST** 从 accepted durable roster 校验同 Realm／Call／完整 actor／device 的当前 active participant 与 participant binding，不接受 requester 自报 established；媒体只能在现有已接受 participant 授权范围内。没有 accepted participant、尚未完成 first invite 或扩大媒体不得走 refresh；前两者须 invitation／显式 voluntary，扩大媒体需适用的新准入及既有独立 capability。此分支绝不适用首腿引导，服务解密时同样要求通话组已存在且父域与通话组各自覆盖当前修订。

三分支都继续执行 [`media-service-binding.md` §3／§6](./media-service-binding.md) 的全部参与授权与后续 durable roster 落账。本节关系／判定不签发 Realm membership、不替代 participant binding，不把 call.create 作者当 inviter，不引入第二 Consent 授权账本。

本节向量 `ak.vector.consent.call_invitation_admission.v1` 属于原 `ak.suite.consent.cache_invalidation.v1` 生产执行义务，必须覆盖合法成功与三层拒绝／恢复、exact关联、逐 holder、Human／用户管理 Agent PCR 跨站交接零效果拒绝、独立 Organization PCR 在已具备原 Consent 能力及合法独立来源时的 authority 切换，以及跨站在途 revoke；禁止仅凭 non-Human 标签推导交接或 Consent 资格，拒绝所有合法邀请不能证明实现完成。

## 4. ICE Server Discovery

客户端向当前账号归属 Station 获取本设备的 ICE servers。媒体服务本身的 multi-focus 声明（`ak.realm.settings.update`）见 [`media-service-binding.md` §2](./media-service-binding.md)。

### 4.1 ICE Config Endpoint

默认 HTTP binding：

```http
POST /_arkret/self/calls/ice-configurations/resolve
Authorization: DPoP <session_grant>
DPoP: <dpop_proof_jws>
Content-Type: application/json
```

请求 schema 见 [`media-operations.schema.json#/$defs/media_ice_configuration_request_body`](../../artifacts/schemas/media-operations.schema.json)。字段语义如下：

首次获取、定时续期、ICE restart、冷恢复及新设备均 MUST 使用下表相同的五字段 closed body；MUST NOT 回传旧 TURN username、credential、pseudonym、participant_id 或私有恢复票据。每次调用都重新认证完整 ActorId（包括 Account 的 Station）与完整 EndpointId，验证当前设备有效性、Realm membership、适用 policy 和归属站绑定；旧响应或用户名的持有不构成上述认证。

本 endpoint 是传输配置发现，允许在 Call 创建／accepted roster join 之前调用。`call_id` 在此仅限定本次凭据作用域，既不证明 Call 存在，也不建立或恢复 accepted leg。入会、媒体 token、已接受 participant 的续期和最终媒体交付仍 MUST 通过 §3b 及 [`media-service-binding.md` §3／§6](./media-service-binding.md) 的独立当前授权门；同一五字段请求的重复出现 MUST NOT 被解释为已入会或恢复成功。

设备 MUST 向本账号归属 Station 的已认证 `self/rtc/ice-config` 取得用于本设备的 ICE 配置，包括 P2P、强制 TURN、SFU 接入及其续期（媒体服务描述符中的其它 URL 不得覆盖所选本人归属站）。归属站验证当前会话、完整账号、设备、Realm 成员及适用的中继策略；要求纯中继时只能返回 TURN，设备 MUST 设置 relay-only。本响应不携带 detached `signature` 或同包裸公钥，亦不要求普通客户端执行 DID 历史解析或独立对象验签；按 [`server-trusted-results.md`](../sync/server-trusted-results.md) 与 [`server-threat-model.md`](../security/server-threat-model.md) 的普通端信任边界，当次网络接入配置的完整性依赖已持久接纳的本人归属站身份、受认证 TLS 通道与当次请求绑定，明确放弃仅响应通道被改写时由独立对象签名提供的额外检测（且本响应不得作为可转交凭证）。客户端 MUST 为每次调用在本地冻结会话、scope、call、actor、endpoint 与 `ice_transport_kind`，逐字段核对回显四坐标与当前有效调用、拒绝策略/模式变更后迟到的旧响应、校验 `issued_at`/`ttl_ms`/`refresh_lead_ms` 范围与加法不溢出；请求为 `turn` 或有效策略要求中继时，只接受携带有效凭证的 TURN 并强制 relay-only。房间媒体服务指派决定 SFU 签发方。归属站的中继凭据只授权网络接入，不得从中推导成员权或延长媒体租约。

**凭证缓存与日志脱敏（normative）**：ICE config 响应体携带短期 TURN `credential` / `username`（bearer 性质）。`POST /_arkret/self/calls/ice-configurations/resolve` 响应 MUST 携带 `Cache-Control: private, no-store`；服务端 MUST NOT 在 access log / metrics / tracing 中记录响应体中的 `credential` 与 `username` 原文，客户端 MUST NOT 把 TURN credential 持久化到普通日志 / 浏览器历史 / analytics。这与 blob presign bearer URL（[`media-and-blob.md` §5.4.3](./media-and-blob.md)）同级:虽然媒体帧另有 SFrame E2EE 且 credential 短时效 per-call，被缓存 / 落日志的 credential 在 TTL 窗口内仍可被取用以滥用 TURN 中继资源。

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `Authorization` | header | `DPoP <session_grant>` | required | 调用者出示与 `actor_id`、`endpoint` 绑定的会话。 |
| `DPoP` | header | `<dpop_proof_jws>` | required | 与会话及本次请求绑定的持有证明。 |
| `scope_ref` | body | `CallScopeRef` | required | 通话的完整 CallScopeRef。 |
| `call_id` | body | `id` | required | 通话 ID。 |
| `actor_id` | body | `ActorId` | required | 请求 ICE 配置的 Actor，完整 tagged `ActorId` 对象（`common-ids.schema.json#/$defs/actor_id`）；裸 DID 字符串 MUST `schema_violation`。 |
| `endpoint` | body | `EndpointId` | required | 请求端点。 |
| `ice_transport_kind` | body | `enum(p2p,sfu,turn)` | required | **传输模式请求**，与 [`call-state.md` §2](./call-state.md) 的会议拓扑 `call_mode`（`{p2p,mesh,sfu,mcu}`）**不是同一枚举、不是同一概念**：本字段表达"客户端希望服务端为本次 ICE 协商返回何种传输面凭证"，`call_mode` 表达"整通会议在 §2 模型下的拓扑形态"。二者同名值（`p2p` / `sfu`）只是巧合，MUST NOT 互相推导或混用。各取值语义：`p2p` = 请求直连 / srflx candidate 优先的对等传输；`sfu` = 请求接入 SFU focus 所需的 ICE/TURN 凭证；`turn` = 请求纯 TURN 中继传输（强制经 TURN server 转发，不暴露 host/srflx candidate，等价于 `force_turn=true` 的传输诉求，用于高隐私 / 受限网络）。本字段不决定也不改写 `ak.call.state.focus.ice_transport_kind`；会议拓扑的权威值始终是 `call-state.md` 的 `call_mode`。**call_mode → 传输 ice_transport_kind 映射（normative）**：`call_mode=mesh` 的各对等腿请求 `ice_transport_kind=p2p`（或受限网络下 `ice_transport_kind=turn`）；`call_mode=mcu` 与 `call_mode=sfu` 均请求 `ice_transport_kind=sfu`（接入 focus 的 ICE/TURN 凭证；纯中继诉求用 `ice_transport_kind=turn`）。即 `mesh` 映射到对等传输、`mcu`/`sfu` 映射到 focus 传输，不存在未覆盖的拓扑→传输空白。 |

请求示例：

```json schema=schemas/media-operations.schema.json#/$defs/media_ice_configuration_request_body
{
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "actor_id": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:z6mkfixture",
      "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
    }
  },
  "endpoint": {"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000000"},
  "ice_transport_kind": "p2p"
}
```

响应字段（schema 见 [`media-ice-configuration-response-body.schema.json`](../../artifacts/schemas/media-ice-configuration-response-body.schema.json)，schema id `ak.schema.media_ice_configuration_response_body.v1`）：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `scope_ref` | `CallScopeRef` | required | 回显请求父域，客户端 MUST 与本地冻结请求比对，防止跨父域错配。 |
| `call_id` | `id` | required | 回显请求 call，客户端 MUST 与本地冻结请求比对，防止跨通话错配。 |
| `actor_id` | `ActorId` | required | 回显请求的完整 tagged `ActorId`（与本地冻结请求逐字节相等）。 |
| `endpoint` | `EndpointId` | required | 回显请求设备，客户端 MUST 与本地冻结请求比对。 |
| `ttl_ms` | `int` | required | ICE 配置有效期（毫秒）。建议 ≤ 1 小时（3600000 ms）。 |
| `refresh_lead_ms` | `int` | required | 客户端在剩余有效期 ≤ 此值时 SHOULD 提前刷新；建议 `ttl_ms / 4`。schema 合法范围为 `minimum=10000`、`maximum=1800000`。**服务端 MUST 保证 `refresh_lead_ms` 严格小于 `ttl_ms`**（否则客户端在签发瞬间即判定 credential 需刷新，陷入刷新风暴)。推荐 floor 60000ms 仅在 `60000 < ttl_ms` 时适用，否则 `refresh_lead_ms < ttl_ms` 优先于推荐 floor（floor 让位的完整论证与取值规则见 §4.2 服务端规则）。让所有客户端按统一节奏 refresh，server 也据此设计 secret rotation grace 窗口。 |
| `issued_at` | `timestamp` | required | 服务端签发时间，用于计算 300 秒 bucket 与凭证到期时间。 |
| `ice_servers` | `object[]` | required | STUN/TURN server 配置数组。 |
| `ice_servers[].urls` | `string[]` | required | STUN/TURN URL。 |
| `ice_servers[].username` | `string` | TURN 时 required | TURN 用户名（per-call pairwise pseudonym，REST-style: `<expiry-unix>:<pseudonym>`）。 |
| `ice_servers[].credential` | `string` | TURN 时 required | 短期 TURN credential（HMAC-SHA256 of username）。 |
| `ice_servers[].credential_type` | `string` | optional | credential 类型，例如 `password`。 |
| `turn_required` | `boolean` | optional | 是否强制 TURN（高隐私 Realm）。 |
| `constraints` | `object` | optional | 候选地址与传输策略（`udp_allowed` / `tcp_allowed` / `ipv6_allowed`）。 |
| `next_retry_at` | `timestamp` | optional | 软失败（如 `turn_credential_expired`）时返回；客户端 MUST NOT 在此前重试。 |

响应示例：

```json schema=schemas/media-ice-configuration-response-body.schema.json
{
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "actor_id": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:z6mkfixture",
      "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
    }
  },
  "endpoint": {"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000000"},
  "ttl_ms": 600000,
  "refresh_lead_ms": 60000,
  "issued_at": "2026-04-26T00:00:00.000Z",
  "ice_servers": [
    {
      "urls": [
        "stun:stun.example.com:3478"
      ]
    },
    {
      "urls": [
        "turns:turn.example.com:5349?transport=tcp"
      ],
      "username": "1699999999:ak_pseudonym_call_4f7c3b2a9e1d5a6f",
      "credential": "H1qD0S6dbc7Xk3mPZ4Nn2QWQ8o9tQ3vJ5UcxGsq4Xf0",
      "credential_type": "password"
    }
  ],
  "turn_required": false,
  "constraints": {
    "udp_allowed": true,
    "tcp_allowed": true,
    "ipv6_allowed": true
  }
}
```

要求：

- TURN credential MUST 短期有效，SHOULD 使用 REST-style ephemeral credential（draft-uberti-rtcweb-turn-rest-00 风格 username = `<expiry-unix>:<pairwise-pseudonym>`，password = `HMAC-SHA256(turn_shared_secret, username)`；实现不得降级为 HMAC-SHA1）。
- TURN `username` 中的"身份段" MUST 是 **per-call pairwise pseudonym**（建议形态 `ak_pseudonym_call_<random>` 或等价 random tag）。它不得是 principal DID、handle、邮箱或可跨呼叫关联的稳定 ID；该不可关联性只针对 TURN 运营方成立，不对签发凭据的账号归属 Station 成立。
- v1 固定 `ice_bucket(t)=UTC_timestamp(floor(unix_seconds(t)/300)*300)`。server 与 client MUST 从响应中的 `issued_at` 计算该值；不得在 response wire 中另传 bucket 常量或 bucket 起点。客户端 MUST 按 `ak.time_tolerance.ice_config.v1` 检查 `issued_at`，消费时必须严格早于凭证截止；SHOULD 在跨越下一 300 秒 bucket 前 refresh。credential expiry 同样只计算为 `issued_at + ttl_ms`，不得另传 `expires_at`；canonical timestamp 加法溢出 MUST fail closed。
- 每次 ICE config 签发（包括同一设备、同一 Call、同一 bucket 内的续期或并发请求）MUST 生成新的 pseudonym。生成由账号归属 Station 独占，派生输入中的 media_service_id 取该 Station 的 ServiceId，使用至少 128 bit CSPRNG fresh nonce，且至少绑定 `(scope_ref, call_id, actor_id, endpoint, ice_bucket(issued_at), media_service_id)`；推荐：

  ```text
  pseudonym = "ak_pseudonym_call_" ||
    base64url(HMAC-SHA256(media_service_pseudonym_secret,
      canonical_json({scope_ref, call_id, actor_id, endpoint, ice_bucket: ice_bucket(issued_at), media_service_id, nonce})
    )[0:16])
  ```

  `nonce` MUST 对每次签发 fresh，不得由主体元组、bucket 或私有密钥确定性重算；输出随机 tag 至少 128 bit。不得把 nonce 或可关联的内部输入复制到响应的其它字段、TURN 请求或 telemetry。客户端只把归属站响应中的完整 username／credential 交给 ICE agent，不生成、选择、镜像或认领 pseudonym。无需建立用于跨签发复用的 pseudonym→leg 身份映射、持久化 nonce 回执或客户端匿名主体。完整主体仍对 issuer 可见；该最小披露不承诺抵抗 IP、时序或流量关联。
- **信任边界与响应校验（normative）**：`POST /_arkret/self/calls/ice-configurations/resolve` 响应不携带 detached `signature` 字段，也不携带内联公钥；封闭响应 schema MUST 拒绝混带旧 `signature` 或未声明公钥的输入。当次接入配置依赖已持久接纳的本人归属站身份、受认证 TLS 与当前请求上下文（明确放弃仅响应通道被篡改时的独立对象签名检测；不以无独立锚的方式宣称防任意合法形状改写）。客户端 MUST 在本地冻结当次请求的 `(session, scope_ref, call_id, actor_id, endpoint, ice_transport_kind)`，逐字段验证响应回显四坐标与当前有效调用一致、拒绝策略或 `ice_transport_kind` 更新后迟到的旧响应、校验 `issued_at` / `ttl_ms` / `refresh_lead_ms` 与加法不溢出；当请求 `ice_transport_kind=turn` 或有效策略要求中继时，MUST 只接受携带有效 `username`/`credential` 的 TURN 项并强制 `relay-only`，拒绝含直连 `stun:`/`stuns:` 项的配置。TURN 凭证认证、`participant_binding`、媒体令牌与 SFU 独立证明均保持不变。
- 客户端 MUST 尊重 `ttl_ms`，过期后重新获取。
- 高隐私 Realm MAY 设置 `turn_required=true`，禁止 host/srflx candidate 泄露本地或公网 IP。

### 4.2 In-call Credential Refresh

通话进行中 TURN credential 可能在 `ttl_ms` 之前到期或被 server 主动撤销。客户端 MUST 实现在通话期间的 credential refresh，避免 mid-call 失联：

| 触发条件 | 客户端行为 |
| --- | --- |
| 当前剩余有效期 ≤ `max(ttl_ms * 0.25, refresh_lead_ms)`（响应中携带的 `refresh_lead_ms` 为权威阈值；由于 §4.1 规定 `refresh_lead_ms < ttl_ms`，该阈值始终在 TTL 窗口内，不会触发签发即刷新的风暴) | 在不中断通话的情况下重新调用 ICE config endpoint，获取新一组 `ice_servers[]` 与 credential。 |
| TURN 返回 `438 Stale Nonce` | ICE agent 按 TURN challenge 使用新 nonce 重试原请求；它本身不表示 Arkret credential 过期，不单独触发 ICE config 重新签发或 ICE restart。 |
| ICE agent 报告凭据失效、`441 Wrong Credentials`、allocation 丢失（如 `437 Allocation Mismatch`）或无法恢复的 allocation refresh 失败 | 重新调用 ICE config endpoint，并对受影响 candidate 触发 ICE restart（`signaling.payload.signal_kind = renegotiate`）。 |
| ICE config endpoint 返回 `turn_credential_expired` | 客户端按服务器返回的 `next_retry_at` / `Retry-After` 退避；超过 30 秒仍无新 credential 时通过 `ak.call.signal` 发出 `error` payload 并以 graceful hangup 收尾。 |

新 credential 应用规则：

- Arkret ICE config 续期与 TURN `Refresh` transaction 是两个操作。TURN 按 transport 5-tuple 定位 allocation，并要求后续请求使用创建它时的完整 username；即便伪名后缀相同，新 expiry 前缀也不能接管旧 allocation。客户端 MUST 将新配置用于新的 allocation／ICE 协商，不能把新 credential 填进旧 allocation 的 `Refresh` 请求；应通过 ICE restart 完成受影响 candidate 的迁移。
- 在旧凭据、allocation 和当前媒体授权仍有效时，客户端 MUST 保留旧路径至新 candidate pair 被选中、现有 RTP 已迁移；迁移后由 TURN agent 使用旧 allocation 的认证上下文发送 `Refresh(LIFETIME=0)` 删除旧 allocation，或关闭对应 transport 并按其 lifetime 回收。`CREATE-PERMISSION` 只创建／刷新 peer permission，不释放 allocation。此规则不得延长旧凭据 TTL、绕过撤权或承诺已失效路径无损；新路径不能在旧路径失效前建立时，按现有错误／graceful hangup 规则处理。原生浏览器由其 ICE agent 执行底层 TURN 操作，不新增 Arkret HTTP 操作。
- 多对多会议中，客户端 MUST 周期检查 `ttl_ms`（默认每 30 秒），不得依赖单一 timer。
- Refresh 流程不重放 user-facing UI 提示；通话状态保持 `active`。
- Refresh 继续使用 §4.1 五字段请求；issuer 每次签发 fresh pseudonym，无跨签发复用条件或 `ttl_ms + refresh grace` 恢复窗口。

| 场景 | 输入与事实 owner | 凭据／leg 处理 |
| --- | --- | --- |
| 首领／入会前协商 | 当前认证主体、设备、membership／policy；issuer 签发 | fresh pseudonym；不要求先有 accepted leg，也不建立 leg。 |
| 定时续期／同 bucket 并发签发 | 同一五字段 body，逐次重新认证；issuer 签发 | 各次独立 fresh；不按请求顺序选定或替换 Call winner，不猜测任何 peer leg。 |
| ICE restart／ice_transport_kind 切换／mesh 多 peer leg | 同一设备的五字段 body；ICE agent 管理各 allocation／candidate pair | 新签发 fresh；同一有效配置可供本设备各 peer connection 使用，allocation 仍各自独立。`ice_transport_kind` 不选择或改写 durable leg。 |
| 冷恢复／凭据过期／issuer 重启 | 重新认证并重新获取配置；accepted Call current 是已有参与资格的 owner | fresh；不凭旧 username 恢复身份或媒体资格。SFU accepted participant 的恢复仍按 media-service-binding §3.2，不用本 endpoint 替代。 |
| 新 Account／Station／device／Realm／Call／issuer | 新请求坐标与各自当前认证／服务绑定 | fresh 且不得继承旧主体的响应、allocation 或 accepted leg。即使 principal_id 相同而 Station 不同，也不是同一 Account。 |
| membership／设备／policy 撤权，或 Call leave／kick／ban／终态 | 当前身份与 membership 门负责配置签发；Call admission／issuer／最终媒体门负责参与资格 | 身份／membership 门失败不得再签发；Call 撤权立即阻止媒体续期与交付，旧 TURN bearer 或资源残留不恢复媒体授权。 |

服务端规则：

- ICE config endpoint MUST 在响应中携带 `refresh_lead_ms`（推荐 60000、可调），且 MUST 保证 `refresh_lead_ms < ttl_ms`，让客户端按统一节奏 refresh。当 `ttl_ms` 较小(如 60000ms 下限)以致无法同时满足推荐 floor 60000ms 与 `refresh_lead_ms < ttl_ms` 时，`refresh_lead_ms < ttl_ms` 优先，服务端 MUST 选取更小的 lead 值。
- TURN shared secret MUST 周期轮换（默认 ≤ 24 小时）。轮换时 TURN server MUST 保留验证旧 secret 的能力，至少到所有由其签发且未撤销的 credential 的原 expiry；该重叠只保护原有效窗口，MUST NOT 延长 credential expiry 或允许新签发继续使用已停用 secret。新配置使用当前 secret；紧急撤销可提前终止旧凭据并走恢复／失败流程。
- Credential expiry 固定为签名 `issued_at + ttl_ms`；TURN allocation 与 permission／channel 各按 TURN lifetime 管理，凭据过期不等于旧 allocation 已物理删除。无 TURN 管理面强制终止能力的部署 MUST NOT 宣称单个 bearer 可即时回收；短 TTL、secret overlap 或伪名轮换均不能代替 Call 撤权后的最终媒体授权。客户端 MUST NOT 在凭据过期后继续用其申请或刷新资源；恢复一律重新认证并 fresh 签发。
- `turn_credential_expired` 响应 MUST 包含 `next_retry_at`；不得让客户端进入 tight retry loop。

底层 allocation 认证、`438` 重试与删除语义依据 [RFC 8656 §5／§8／§9](https://www.rfc-editor.org/rfc/rfc8656.html)。本节可执行合同材料见 [`ice-credential-lifecycle-fixture.json`](../../artifacts/fixtures/ice-credential-lifecycle-fixture.json)；它验证签发派生与生命周期决策，不替代真实 TURN／浏览器迁移验收。

## 5. Signaling Envelope

所有 call signaling frame 使用 [`SignalEnvelope`](../sync/signal.md)，外层只允许
`signal_class` 三值分类。`call_id`、`signal_kind`、sequence、SDP、ICE candidate 与媒体状态
全部位于 `encrypted_payload` 内；服务端不得看见或按它们路由。`invite` 等需要唤醒的 frame
使用 `signal_class=setup`，moderation frame 使用 `moderation`，其余使用 `session`。

发送端和接收端以签名作用域、已接受的 CallCreate 与父流依据核对同一通话。`invite` 仅含 lifetime_ms 和 media，连同入组前的 reject 使用父域 MLS。父域不能验证时以 `mls_activation_required` 拒绝。其余帧限当前通话 MLS，首次直连协商在获胜腿 consume 后以 `offer` 发起，既有腿改用 renegotiate。只有 actor_id 与 endpoint 同时相等才过滤本机回声。

接收方 MUST 在 ringing、candidate application 或任何副作用之前验证外层 device proof、
StreamCommit basis、scope/MLS epoch 与 AAD，然后解密并检查 plaintext sequence 在
`(scope_ref, call_id, actor_id, endpoint)` 上单调递增。失败、过期、重放、未知 signal kind
或被吊销设备的 frame 必须 fail closed。规范外层 schema 是
[`signal-envelope.schema.json`](../../artifacts/schemas/signal-envelope.schema.json)；
proof context 固定为 `ak.signal_proof.v1`。

解密后的 plaintext 顶层必须通过 [`call-signal-plaintext.schema.json`](../../artifacts/schemas/call-signal-plaintext.schema.json)（`ak.schema.call_signal_plaintext.v1`），闭合字段为 `kind=ak.call.signal`、
`payload_sequence`、`call_id`、`signal_kind`、`sequence` 与 `data`。`payload_sequence` 是
[`../sync/signal.md` §1.1](../sync/signal.md) 对全部 plaintext profile 强制的通用字段，按
完整 sender Actor、端点序号域与 signed scope 单调，服务于 §2 的 `(sender_actor_id, sender_endpoint.device_id 或 agent_signing_public_key_digest, canonical scope_ref,
payload_sequence)` 去重；它与本节按 `(scope_ref, call_id, actor_id, endpoint)` 防回滚的
`sequence` 相互独立，任一方 MUST NOT 替代另一方。允许的 `signal_kind` 为 `invite` / `offer` / `answer` /
`candidate` / `reject` / `hangup` / `renegotiate` / `mute_state` / `media_state` /
`speaking` / `focus_join` / `focus_leave` / `moderation` / `error`。

## 6. 一对一通话

以下示例给出解密后的 `ak.call.signal` plaintext 对象；外层加密形态见 §5。

Invite payload:

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "30",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "invite",
  "sequence": "12",
  "data": {
    "lifetime_ms": 60000,
    "media": {
      "audio_enabled": true,
      "video_enabled": true,
      "screen_share_enabled": false
    }
  }
}
```
Answer payload:

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "31",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "answer",
  "sequence": "13",
  "data": {
    "answer": {
      "type": "answer",
      "sdp": "v=0\r\n..."
    },
    "accepted_media": {
      "audio_enabled": true,
      "video_enabled": true
    }
  }
}
```
Candidate payload:

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "32",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "candidate",
  "sequence": "14",
  "data": {
    "candidates": [
      {
        "candidate": "candidate:...",
        "sdp_mid": "0",
        "sdp_m_line_index": 0
      }
    ]
  }
}
```
字段名在 Arkret envelope 中使用 snake_case；浏览器原生 `sdpMid` / `sdpMLineIndex` MUST 映射为 `sdp_mid` / `sdp_m_line_index`。

下列闭合 data 合同均由 call-signal-plaintext.schema.json 固定。未列出的成员一律拒绝；Signal service 仍不解密。

| signal_kind | data 成员（? 表示可省略） |
| --- | --- |
| invite | lifetime_ms（整数 1–120000，不延长邀请有效期）、media |
| offer | offer、media，限通话组内首次 SDP 协商 |
| answer | answer、accepted_media |
| candidate | candidates；元素为 candidate、sdp_mid?、sdp_m_line_index? |
| reject | reason（受控短码，如 call_already_answered、timeout、declined、busy） |
| hangup | reason?；普通挂断可发送空对象 |
| renegotiate | reason_code、ice_restart_requested、offer 或 answer（恰一个）、media? |
| mute_state | audio_muted、video_muted、by、target_actor_id?、target_endpoint?；self 禁止两个 target，moderator 只能识别形状，语义层仍拒绝 |
| media_state | screen?；screen 是 enabled、source_id?、audio_enabled? |
| speaking | speaking、audio_level?（0 到 1） |
| focus_join / focus_leave | focus_handle，采用已登记媒体 focus handle |
| moderation | 保持 §3a 已登记的 action、目标与 reason 条件 |
| error | code、message?（1–256 字符，不携私有后端细节） |

offer / answer 的 type 分别固定为 offer / answer，SDP 非空；media 和 accepted_media 均为 audio_enabled、video_enabled、screen_share_enabled?。省略末项仅在比较时等价于 false，不回填原签字节。受控短码由 1–64 个小写 ASCII 字母、数字或下划线组成，以字母开头。

### 6.1 通话内状态信令（renegotiate / mute_state / speaking）

以下信令的 `payload` 外层形态同 §5；`payload.data` 形态如下。它们同时适用于一对一与多方场景；`mute_state` / `speaking` 在多方 SFU 会议中按 §5 的 `sequence` 单调性逐 `(scope_ref, call_id, actor_id, endpoint)` 防回滚。

`renegotiate` payload —— 媒体协商变更（增删轨道、编解码变更、ICE restart）。一帧 MUST 仅携带 `offer` 与 `answer` 之一：发起侧帧带 `offer`，应答侧帧带 `answer`。

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "40",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "renegotiate",
  "sequence": "20",
  "data": {
    "reason_code": "add_track",
    "ice_restart_requested": false,
    "offer": {
      "type": "offer",
      "sdp": "v=0\r\n..."
    },
    "media": {
      "audio_enabled": true,
      "video_enabled": true,
      "screen_share_enabled": false
    }
  }
}
```
- `reason_code` MUST 为 `add_track` / `remove_track` / `codec_change` / `ice_restart_requested` 之一。
- `ice_restart_requested=true` 时 MUST 触发 ICE restart（见 §4.2 凭证刷新触发）；此时 `offer` / `answer` 中的 SDP MUST 携带新的 ICE ufrag/pwd。
- `media` optional，反映本帧后发送侧期望的媒体轨道集合。

`mute_state` payload —— 音频/视频静音状态变更。

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "41",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "mute_state",
  "sequence": "21",
  "data": {
    "audio_muted": true,
    "video_muted": false,
    "by": "self"
  }
}
```
- `audio_muted` / `video_muted` 为 boolean，required。
- v1 的 `by` MUST 为 `self`。`by=moderator` 及其 `target_actor_id`／`target_endpoint` 分支 MUST 以 `unsupported_feature` 拒绝，接收端不得因此执行静音。`by=self` 不得携带 `target_*` 字段。

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "42",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "mute_state",
  "sequence": "22",
  "data": {
    "audio_muted": true,
    "video_muted": true,
    "by": "moderator",
    "target_actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:zHuXvTbhiRsj2KEPE64TLhzG4","station_id":"ak:did_core:web:station.example"}},
    "target_endpoint": {"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000000"}
  }
}
```
`speaking` payload —— voice activity 指示，高频、best-effort。接收方 MAY 丢弃乱序/过期帧而不报错。

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "43",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "speaking",
  "sequence": "23",
  "data": {
    "speaking": true,
    "audio_level": 0.42
  }
}
```
- `speaking` 为 boolean，required。
- `audio_level` optional，归一化 RMS（`0.0`–`1.0`）；不得携带原始音频样本或可重建语音内容的数据。
- `speaking` 帧 SHOULD 限频（建议 ≤ 5 帧/秒），且 MUST NOT 触发 push 唤醒。

## 7. 多设备冲突处理

同一 actor 的多个设备 MAY 同时收到 invite。P2P/mesh 接听设备 MUST 对 [通话状态 §4.1](./call-state.md) 的 join Event 使用标准 Event producer 签名。SDP Answer 仍在端到端密文中。

接听账号归属 Station 在本地接纳前、或每次为跨站转发准备绑定该完整 Event 和治理站受众的设备证据前，MUST 从有效期内已验证的投递关系核对签名邀请摘要、holder、inviter、Call、scope、有效期、真实接听设备和媒体子集，并向 holder PCR authority 重新检查本次通话 Consent。原邀请缺失、已过期、设备撤销或同意失效均拒绝。缓存不可用时可重发新邀请。跨站只通过既有受认证的普通 Event authority-forward 提交给 Realm 当前治理站；原站对本次转发的产品检查负责。治理站独立验证来源确为该账号归属站、其设备证据的受众与 exact request、原设备 Event 签名和当前 Realm 权限，并在同一接纳事务核对实际 Call、scope、终态、moderation、有效期和唯一胜者。本站同时承担两种角色时仍执行两层检查。不得信任客户端的时钟决定过期。

已接受 Event 的完全相同重试只返回原 Commit，包括过期后查询原成功结果。一个 invitation_digest 只能产生一次获准接听；离会后换 Event、换设备或换 Call 重放仍拒绝。再次邀请产生新关系。发起设备、其它设备与接收设备均须取得实际的 accepted roster 后才认可对应 leg。

规则：

- `answer` signaling frame 只是候选应答，不是 winner 真相。winner 必须由接收方的 call admission 接受一条 durable `ak.call.state.payload.roster_delta.operation="join"` 后才成立。P2P / mesh 候选不取得 `participant_binding`；SFU / MCU 的每个候选设备 MAY 在提交 join 前兑换短期 `participant_binding` 与 media token，winner 仍由首条 accepted roster join 确立。非 winner 的 binding / token MUST 由 issuer 立即撤销，或在不超过 `ring_timeout_ms`（[`call-state.md` §5](./call-state.md) 的登记常量，默认且最大 60,000 ms）的短 TTL 后失效，不得据此进入 media roster。
- Admission service MUST 按 `(call_id, actor_id)` 串行化 accepted participant entry：若当前 accepted call roster effective authority-ordered keyed set 已存在同一 actor 的 active call leg，后续 answer MUST 拒绝 `call_already_answered`，并要求该设备停止响铃。
- 治理站只在当前治理任期按 `(call_id, actor_id)` 串行接纳单项 join。并发设备即使读到相同 prior basis，也只有首个成功提交的 StreamCommit 建立有效 leg，其余返回 `call_already_answered`。胜者以 accepted stream 顺序确定，不按设备墙钟、Signal 到达顺序或客户端预测决定。精确重试优先恢复原 outcome，不能推翻已落账胜者。
- 发起端、其它接收端与 SFU MUST 以 accepted `call_roster` effective authority-ordered keyed set 中的 participant entry 为权威，停止同 actor 其它设备的 ringing / offer-answer 流程；它们 MUST NOT 因先收到某个通过签名验证的 answer 就本地承认 winner。
- 被拒绝或超时的设备 SHOULD 发送 `reject`，reason 为 `call_already_answered` 或 `timeout`，但拒绝帧本身不改变 durable winner。

## 8. 屏幕共享

屏幕共享是一种独立 media source：

```json fragment
{
  "kind": "ak.call.signal",
  "payload_sequence": "50",
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "signal_kind": "media_state",
  "sequence": "7",
  "data": {
    "screen": {
      "enabled": true,
      "source_id": "screen_01",
      "audio_enabled": false
    }
  }
}
```
规则：

- 需要 `ak.call.screen_share` capability。
- 客户端 MUST 在本地展示正在共享状态。
- 会议主持人 MAY 使用 `ak.call.moderate` 请求停止某人的 screen share。

## 9. 推送集成

`ak.call.signal` 中 `signal_kind=invite` SHOULD 触发 VoIP push。push 必须遵循 [`crypto-media/device-lifecycle.md` §5.6 Privacy-Preserving Push](./device-lifecycle.md) 的 pairwise pseudonym 规则；不得在投递给 APNs / FCM / Push Gateway 的 payload 中携带 principal DID、device verification-method DID URL、Realm id、call id 或 sender DID。

脱敏 push payload（推送上游可见部分）:

```json fragment
{
  "notification": {
    "push_target_id": "ak:pseudonym:push:lg8aqJ2eJjms1GQpkzloxGn8F802f8RfmfmfsC85eRo",
    "wakeup_kind": "call_invite",
    "push_hint": "incoming_call"
  }
}
```
设备本地 OS 收到唤醒后，App 拉起 P2P / Sync 通道，使用本地密钥解密 `ak.call.signal{signal_kind=invite}` envelope，从签名 envelope 中获得真实 `scope_ref`、`call_id`、`sender_actor_id` 等字段并展示来电 UI。Push 上游永远看不到这些字段。

Push payload MUST NOT 包含 SDP、ICE candidate、TURN credential、principal DID、Realm id、call id 或明文会议标题；provider-facing body 的唯一权威形态是 [`discovery/push-notifications.md` §5.1](../discovery/push-notifications.md) 的 blind notification。WebRTC call invite 只允许使用 `notification.push_target_id`、`notification.wakeup_kind`、可选 `notification.push_hint="incoming_call"` 以及该节允许的本地化 / 计数字段；不得携带 `urgency`、`expires_at` 或任何未登记字段。其它一切信息必须通过本地解密获得。

**Push wakeup 与 invite lifetime（normative）**: VoIP push wakeup 仅传 "incoming call" 信号，不携带 invite envelope；客户端唤醒后 MUST fresh fetch 当前 invite envelope。若本地 invite 已过期（超出 `lifetime_ms` = 60s 默认），客户端 MUST 拒绝复用 envelope，触发新的 `ak.call.signal{signal_kind=invite}` 邀请流程。push wakeup 自身的 TTL（默认 24h）与 invite signaling lifetime 是不同语义，不构成死锁。

## 10. 安全与隐私

实现 MUST：

- 验证所有 signaling sender 的 membership 和 device validity。
- 防止 replay、sequence rollback 和 stale invite。
- 对 TURN credential 使用短期凭证。
- 对高隐私 Realm 支持 `turn_required`。
- 不把 SDP / ICE candidate 写入 durable public event。
- 对 SFU/MCU/recording service 使用 service DID 和 policy allowlist。
- 在 E2EE 降级、MCU 混流、录制、外部 PSTN bridge 时显示明确提示。

实现 SHOULD：

- 支持 IP 泄露最小化 profile。
- 支持 bandwidth / resolution policy。
- 对会议服务做 region / data residency 限制。
- 对呼叫滥用做 rate limit 和 block。

## 11. 错误码

| code | 含义 |
| --- | --- |
| `call_not_found` | 票据兑换找不到可见的 accepted Call scope。首枚票据可早于 roster，缺少 roster 本身允许兑换。 |
| `call_expired` | 票据兑换携带的匹配 invitation 已过期。 |
| `call_already_answered` | 其他设备已经接听。 |
| `media_permission_denied` | 票据兑换请求超出 invitation 授权的媒体范围，或缺少对应媒体权限。 |
| `ice_config_denied` | 无权获取 ICE 配置。 |
| `turn_credential_expired` | TURN credential 已过期。 |
| `sfu_not_allowed` | 尚未提交 `session_focus` 时，所请求 SFU 未列入当前 Realm 绑定允许的 `foci[]`。已提交 focus 的冲突使用 `focus_mismatch`。 |
| `recording_denied` | 录制启动 Event 缺少能力或 policy 拒绝，以 `reason_code` 返回。 |
| `transcription_denied` | 转写未授权或 policy 禁止(见 [`call-state.md` §5.1](./call-state.md))。 |
| `recording_consent_required` | 捕获媒体令牌兑换或制品上传缺少对应有效 Start 时返回 409 failed_precondition，Start 字段非法返回 422 schema_violation(见 [`call-state.md` §5.2](./call-state.md))。 |
| `call_moderation_unauthorised` | v1 已开放的主持动作(kick / ban / end-for-all)由不具 `ak.call.moderate` 的 actor 发起(见 §3a)。 |
| `call_participant_removed` | 被 kick / ban 的参与者尝试重新建立 media leg 或重新兑换 join token(见 §3a)。 |
| `session_focus_already_committed` | 已提交的 call `session_focus` 不可在同一生命周期内改写。 |
| `call_state_terminal` | `ak.call.state` 不能从 `ended` / `missed` / `failed` / `cancelled` 终态转出。 |

媒体服务绑定相关错误码（`unknown_focus_type`、`focus_mismatch`、`token_issuer_unauthorised`、`participant_binding_invalid`、`participant_id_unrecognised`、`e2ee_key_source_unauthorised`、`recording_artifact_pipeline_bypassed`、`media_service_foci_required`、`media_service_binding_uncovered`、`focus_unavailable_for_client`、`media_plaintext_service_not_authorised`、`mls_governance_binding_stale` 等）见 [`media-service-binding.md`](./media-service-binding.md) 与 `error-code-registry.json`。

## 12. 与 Matrix Call 的关系

Arkret 借鉴 Matrix call event、VoIP push、group call / SFU 方向，但采用自己的 Realm、capability、device trust 和 transport binding 模型。

Matrix 风格的 call invite/answer/candidates 可通过 Applet/bridge 映射为 `ak.call.signal`，但 durable meeting state、recording artifact 和 Realm policy 必须遵守 Arkret 规则。
