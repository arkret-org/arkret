---
title: LiveKit Backend Binding
status: candidate
normative: true
stability: v1
profile: ak.profile.media_service_binding.livekit.v1
updated: 2026-07-02
sidebar:
  label: LiveKit Binding
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [`conformance/normative-language.md`](../../../zh/conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 范围

本附录定义 `realm_settings.media_service.foci[].focus_kind = "livekit"` 的 backend binding 细节。它 **不替代** [`../media-service-binding.md`](../media-service-binding.md) 与 [`../call-state.md`](../call-state.md)——参见 media-service-binding §2（multi-focus schema）、§3（token exchange 通用契约）、§5（focus selection）、§7（participant identity 校验）、§8.1（E2EE key injection 通用契约），及 call-state §4（ak.call.state 字段）。

声明 `ak.profile.media_service_binding.livekit.v1` 的部署 MUST 同时声明上游 `ak.profile.media_service_binding.v1`。本 binding 在 v1 周期内为 **optional** sub-profile；core conformance 不强制实现 LiveKit binding。

## 2. Token Claims

`backend_token` 是 LiveKit JWT（[LiveKit Authentication](https://docs.livekit.io/home/get-started/authentication/)），由 Arkret-side token issuer 用 LiveKit API Key/Secret 派生。Issuer MUST 注入下列 LiveKit standard claims：

| LiveKit claim | Arkret 字段映射 | 约束 |
| --- | --- | --- |
| `iss` | LiveKit API Key | issuer 标识；MUST 与 Realm 声明的 LiveKit deployment 一致 |
| `sub` | `participant_id` | LiveKit participant identity；MUST 与响应顶层 `participant_id` 一致 |
| `nbf` / `iat` | token 签发时刻 | — |
| `exp` | `expires_at` Unix epoch | MUST ≤ 600s after `iat`（media-service-binding §3 TTL 上限） |
| `name` | optional display label | MUST NOT 携带可关联 actor 身份信息（与 [`../media-service-binding.md` §3](../media-service-binding.md) pairwise pseudonym 对齐）；推荐留空或使用 `participant_id` |
| `video.room` | `backend_room_id` | MUST 是 issuer 从 `(scope_ref, call_id, focus_handle)` 派生的稳定后端 room handle；MUST 与请求的 `call_id` 唯一绑定，但 MUST NOT 等于 raw `call_id` 或暴露 raw Realm/call id（建议 `ak_call_<sha256(scope_ref \|\| 0x00 \|\| call_id \|\| 0x00 \|\| focus_handle)>` 的短截断形式） |
| `video.roomJoin` | `true` | join 权限 |
| `video.canPublish` | `desired_media.audio ∨ video ∨ screen` | issuer 按 capability 派生 |
| `video.canPublishSources[]` | `["microphone","camera","screen_share"]` 子集 | 与 `ak.call.screen_share` 等子 capability 对齐 |
| `video.canSubscribe` | `true` | 接收者权限 |
| `video.hidden` | `false` | Arkret 不使用 LiveKit hidden participant |
| `video.recorder` | `false` | recording 走 Arkret blob pipeline（§5），不通过 LiveKit recorder claim |

Issuer MUST NOT 注入：

- `metadata`：LiveKit 允许任意 JSON 字符串，但携带 `metadata` 会绕过 Arkret `participant_binding` 真源。Arkret participant metadata MUST 通过 `ak.call.state.roster_delta` 写入。
- `video.canUpdateOwnMetadata`：禁止 client 改写 LiveKit metadata。

## 3. Connect Handshake

客户端用 `connect_url`（典型 `wss://livekit-<region>.example.com`）与 `backend_token` 建立 WebSocket。LiveKit SDK 处理 SDP 协商、ICE、SFrame 协商等内部协议；Arkret 协议层不规定具体 wire 形态。

约束：

- 客户端 SDK 接到 LiveKit `ParticipantConnected` 事件时，MUST 按 [`../media-service-binding.md` §7](../media-service-binding.md) 做 participant identity 交叉校验：以 LiveKit `participant.identity` 为索引在 `call_roster` 已确认活跃集合 中找匹配项，验证 `participant_binding` 签名。未匹配或签名失败 → 拒绝建立媒体流，错误码 `participant_id_unrecognised`。
- 客户端 MUST NOT 信任 LiveKit SDK 透传的 `participant.name`、`metadata` 或其它字段作为 actor 身份判定来源；唯一权威来源是 `call_roster` 已确认活跃集合 + `participant_binding`。

## 4. E2EE Key Injection

LiveKit 通过 [SFrame](https://www.rfc-editor.org/rfc/rfc9605.html) 实现 frame-level E2EE。Arkret-LiveKit binding 的 key 注入按 [`../media-service-binding.md` §8.1](../media-service-binding.md) 通用契约：

1. 用[媒体绑定 §8.1](../media-service-binding.md#81-e2ee-key-injection-通用契约normative) 的通话专属 MLS exporter 和 focus 上下文为每腿派生 32 字节密钥。
2. 调 LiveKit SDK 的 `Room.setE2EEEnabled(true)` 并通过 `keyProvider` 注入 `key_bytes`。
3. MLS epoch 或 participant set 变化 → 调 `keyProvider.setKey(keyBytes, keyIndex=<sender-bound-key-index>)` 触发 LiveKit SFrame ratchet。`keyIndex` MUST 是当前 active `(epoch_id, participant_id)` 集合内无冲突的 adapter-local 映射；MUST NOT 仅用 `epoch_id % 256`。
4. backend SDK 若试图通过 LiveKit Cloud 的 internal key distribution（如 LiveKit Cloud E2EE Token Service）注入 key，客户端 MUST 拒绝，错误码 `e2ee_key_source_unauthorised`。

`media_service_decryption_allowed=true` 时（少数合规部署）：客户端按 [`../media-service-binding.md` §8.2](../media-service-binding.md) 完成三层校验，且 MUST 通过 Arkret-controlled keying path 把 `key_bytes` 提交给 LiveKit decryption oracle；不得使用 LiveKit Cloud 自动 key escrow。

## 5. Capability Mapping

| Arkret `desired_media` | LiveKit claim |
| --- | --- |
| `audio: true` | `video.canPublishSources` 含 `microphone` |
| `video: true` | `video.canPublishSources` 含 `camera` |
| `screen: true` + `ak.call.screen_share` | `video.canPublishSources` 含 `screen_share` |
| `ak.call.record` | recording 走 §6 不签 LiveKit recorder claim |
| `ak.call.moderate` | v1 不向参与者签发 `video.roomAdmin=true`。Arkret 服务以单条已接纳控制意图为依据，按 §5.1 复核并执行。 |

### 5.1 控制执行与撤权（normative）

本绑定遵循[媒体服务通用执行合同 §6](../media-service-binding.md#6-sfu-权限)。控制执行方 MUST 将 §2 的后端 room handle 与当前 `session_focus` 对齐，并用 Arkret 已确认的 `participant_id`、完整 Actor／设备及其入会事实核对 LiveKit 房间内的当前连接。精确停轨 MUST 同时核对该连接上的轨 SID、当前发布关系和媒体种类。JWT `sub` 与顶层 `participant_id` 的绑定保持 §2 的语义，后端连接和发布标识只能补充此核对。

宣称支持 `stop_track` 的 LiveKit focus MUST 实际关闭该旧发布的转发和恢复路径。`MutePublishedTrack` 的静音结果、撤掉整个来源的发布权限或断开整个参与者都不足以确认只停止了指定旧轨。后端必须能验证旧轨无法重新转发，并保持其他获准媒体的权限。不能确认此能力时适用通用合同的准入拒绝规则。

踢出、封禁或其它媒体资格撤销时，后端 MUST 结束受影响的连接，并在首次入会及恢复连接时拒绝已撤销入会的旧凭据。`RemoveParticipant` 用于断开当前连接。部署 MUST 在自己的实际 LiveKit 版本和配置上分别验证实际断流和旧凭据失效，接口调用成功不足以确认这两个效果。旧凭据仍可重用的部署 MUST 在准入路径提供当前撤权校验。迟到或重复的后端操作 MUST 仍绑定原被撤销的入会和连接。使用 E2EE 时客户端按 §4 与[媒体服务 §8.1](../media-service-binding.md#81-e2ee-key-injection-通用契约normative)安装获胜新周期的密钥。

LiveKit 部署的控制验收复用 `ak.vector.media_binding.exact_track_stop.v1` 与 `ak.vector.media_binding.revocation_disconnect_rejoin.v1`。

## 6. Recording

Arkret-LiveKit 部署 MAY 使用 LiveKit Egress 触发录制，但 Egress endpoint MUST 是 Arkret-side proxy；录制 artifact 流向严格按 [`../call-state.md` §5](../call-state.md) 与 [`../media-service-binding.md` §8.1](../media-service-binding.md)：

任何 backend-generated recording 或 transcript 都意味着 media service 获得明文媒体。其启动与产物发布 MUST 以 `media_service_decryption_allowed=true` 为前置，并完整通过 [`../media-service-binding.md` §8.2](../media-service-binding.md) 的三层校验（policy component、`plaintext_visible_services` 授权、MLS governance binding 覆盖）；缺任一条件 MUST fail closed。该明文可见事实 MUST 进入 governance binding 覆盖的成员可见 metadata。

- Egress destination MUST 是 Arkret media service 的 authenticated upload endpoint；不得 LiveKit Cloud 直传 S3 / GCS。
- 录制加密 key 来自 MLS exporter，label 固定为 ASCII 字符串 `"ak.rtc.recording_key.v1"`（与 SFrame `"ak.rtc.frame_key.v1"` 区分；`Context=canonical_json({scope_ref, call_id, focus_handle, recording_id, media_service_id, recording_start_event_id})`，`KDF.Nh=32`）。实现若复用 SFrame label、空 Context，或接受 LiveKit/KMS 自行生成的 recording key，MUST fail closed `e2ee_key_source_unauthorised`；LiveKit 不持久化明文。独立执行服务的原段 DEK 交付仅按 [call-state.md §5.3.1.1](../call-state.md#5311-指派媒体服务的单段密钥交付normative)，不得使用 frame key 注入代替。
- 录制完成后通过 `ak.call.state` 发布 `recording_transition.to="ready"` 及 `recording_transition.capture_metadata` content digest。
- 客户端检测到 LiveKit Egress 配置指向非 Arkret endpoint → fail closed `recording_artifact_pipeline_bypassed`。
- 转写(`capture_kind="transcript"`)走同一 Egress / Arkret blob 路径，但加密 key label 固定为 `"ak.rtc.transcript_key.v1"`(`Context=canonical_json({scope_ref, call_id, focus_handle, recording_id, media_service_id, transcript_start_event_id})`,`KDF.Nh=32`),与录制 / SFrame label 区分；复用其它 label 或空 Context MUST fail closed `e2ee_key_source_unauthorised`；backend 自生成 transcript key 或绕过 Arkret artifact pipeline 才使用 `transcription_artifact_pipeline_bypassed`。转写完成后通过 `ak.call.state` 发布 `transcript_transition.to="ready"` 及独立 result。见 [`../call-state.md` §5.1](../call-state.md)。

## 7. Cascading

LiveKit Cloud SFU mesh 是 backend-internal 概念；Arkret 通过 `foci[].cascade_group` 仅向用户披露 "跨区域会议由 backend 内部级联，媒体延迟取决于 backend 配置"。协议层不规范 cascading wire 形态，也不暴露 LiveKit internal node 路由信息。

## 8. Failure Mode 映射

| LiveKit 失败 | Arkret 错误码 |
| --- | --- |
| LiveKit JWT 签名无效或过期 | 签名无效时 token exchange 返回 `proof_invalid`。已过期凭据由 LiveKit 拒绝。 |
| `video.room` mismatch | `focus_mismatch`（issuer 派生出的 `backend_room_id` 与该 `(scope_ref, call_id, focus_handle)` 不一致时返回；否则客户端在 connect 阶段 fail closed） |
| LiveKit `ConnectionState.Disconnected` (auth) | 客户端 MUST 重新走 media-service-binding §3 token exchange，不得复用旧 token |
| LiveKit SFU not reachable | 按 [`../media-service-binding.md` §5](../media-service-binding.md) `session_focus` 持久化规则，**不静默切 focus**；暴露为 `focus_unavailable_for_client` |

## 9. Participant Identity 验证

按 §3 / [`../media-service-binding.md` §7](../media-service-binding.md)。LiveKit `Participant.identity` 即 Arkret `participant_id`，由 token issuer 在 media-service-binding §3 响应里给出，并已被 `participant_binding` 签名覆盖。客户端 MUST 在 connect / track-published 事件上完整校验该 binding；MUST NOT 信任 LiveKit `Participant.metadata` 字段中可能携带的任何身份字符串。

## 10. Conformance Vectors

实现声明 `ak.profile.media_service_binding.livekit.v1` 时，适用的 active normative vector 集合与数量以
[`vector-registry.json`](../../../artifacts/registry/vector-registry.json) 中 active 的
`ak.vector.media_binding.*` profile 登记为唯一权威，本节不复述清单或计数。

LiveKit-specific vectors (JWT claim shape conformance、SFrame key injection cross-check) 在 v1 cycle 内非 normative；录制 exporter label 已由 `ak.vector.media_binding.recording_exporter_label.v1` 固定，任何 label/context 变更都必须开新 profile。

具体向量 fixture 与脚本由 [`../../../artifacts/registry/vector-registry.json`](../../../artifacts/registry/vector-registry.json) 编排。
