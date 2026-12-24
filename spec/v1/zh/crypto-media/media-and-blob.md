---
title: Media and Blob
status: candidate
normative: true
stability: v1
updated: 2026-11-13
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

Blob service 提供内容寻址存储。Media profile 在 Blob 之上定义 MIME、缩略图、认证下载、加密附件和保留策略。

## 2. Blob Metadata

```json fragment
{
  "blob_id": "ak:blob:019a7360-0000-7000-8000-000000000004",
  "schema": "ak.schema.blob.v1",
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "content_digest": "sha256:...",
  "size_bytes": 1234,
  "media_type": "image/png",
  "created_by": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:webvh:z6mkfixturestationexample"}},
  "created_at": "2026-04-26T00:00:00Z",
  "encryption": null
}
```
字段规则：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `blob_id` | `string` | required | Blob metadata 资源的 producer-allocated UUIDv7 身份；不承诺内容字节。 |
| `schema` | `ak.schema.blob.v1` | required | Blob metadata schema discriminator。 |
| `scope_ref` | chat_scope_ref | conditional | 流附件必填真实 Realm 或 Sidecar，参与授权、隐私策略、保留和 GC。账号级无流对象及明确授权的全局对象省略。 |
| `content_digest` | `digest` | required | 服务端计算的内容 digest，wire 形态为 `<algo>:<lowercase_hex>`。 |
| `size_bytes` | `int` | required | 字节大小。 |
| `media_type` | `string` | required | 物化 MIME。上传未声明时填 `application/octet-stream`。 |
| `filename` | `string` | optional | 用户提供或服务生成的文件名；不得用于路径拼接。 |
| `encryption` | `object/null` | required | 最小存储加密分类：plaintext 为 `null`；ciphertext 为 closed `{encryption_profile}`，encryption_profile 只取 `ak.blob.whole_file_aead.v1` / `ak.blob.stream_aead.v1`。不含密钥、group refs、明文 MIME / size 或完整 Content Block descriptor。 |
| `thumbnail_blob_ref` | BlobRef | optional | 缩略图引用。 |
| `created_by` | `ActorId` | required | 上传 Actor 或 service 的完整 Arkret 身份。 |
| `created_at` | `datetime` | required | 服务端接收时间。 |
| `updated_by` | `ActorId` | optional | 最近更新 Blob metadata 的 Actor 或 service 的完整 Arkret 身份。 |
| `updated_at` | `datetime` | optional | 最近更新时间。 |

命名说明：`blob_id=ak:blob:<uuidv7>` 只标识 Blob metadata 资源，`blob_ref=ak:blob:<suite>:<hex>` 只标识并承诺 exact content bytes；两者的 schema 形态互斥，consumer 不得按值猜测一种字段的含义。Blob metadata、Media metadata 和 Content Block descriptor 中的字节数统一使用 `size_bytes`；不得使用裸 `size` 表示字节数（见 [`models/common-fields.md` §3.0.1](../models/common-fields.md#301-size-字段命名)）。Blob metadata 以 `content_digest` 承诺其 metadata id 对应的内容；任何携带 content-addressed `blob_ref` 的 carrier 不得再携同原像 `content_digest` / `ciphertext_digest` 镜像。

上传请求 schema 见 [`blob-operations.schema.json#/$defs/blob_upload_request_body`](../../artifacts/schemas/blob-operations.schema.json)，响应 schema 见 [`blob-operations.schema.json#/$defs/blob_upload_response_body`](../../artifacts/schemas/blob-operations.schema.json)。

**创建请求身份（normative）。** multipart 与 tus 创建 POST 均 MUST 携带签入请求的 Idempotency-Key。按认证主体、操作、键串行去重，绑定传输分支、获准目标及 SHA-256(JCS(规范意图))。同键改分支、目标或完整意图均返回 duplicate_conflict（409）。BlobRef 只识别字节，不授权、不替代请求键。

- multipart 规范意图为请求的闭合元数据对象，保留原 filename、声明 content_digest、核过的 size_bytes、必填 encryption（可显式 null）与适用的 scope_ref。media_type 取有效 MIME，均缺时为 application/octet-stream。将 content 替换为 {size_bytes:实长, sha256:实收字节的 SHA-256 小写十六进制}。其它可选项缺席保持缺席，拒绝重复、未知、缺必填、长度或 MIME 冲突。分隔符、部件顺序、传输分块及服务端清理结果不参与，重试仍核实收字节。
- tus 规范意图为 {upload_length, metadata, first_chunk_present, first_chunk_size_bytes, first_chunk_sha256}。upload_length 取最终 Upload-Length，metadata 取解码后与 multipart 同义的闭合元数据（不含 content、size_bytes），首段是否存在按 creation-with-upload 区分，实长与小写十六进制 SHA-256 只计算本次 POST 的字节，无首段按空字节计算。先核上限及配额，再完整接收本次 POST 并验证签名、长度及适用校验和。总长不要求等于首段长度。
- 断开且本次请求未收全时丢弃暂存，不发布资源、占键或扣额。通过后在同一事务提交资源、键、意图和首次结果，tus 同时提交 URL 和初始 Upload-Offset。并发或丢回信时重验权限，只返回同一资源及原结果，不重复计费、不追加首段或重置偏移。用原 URL 和 HEAD 查实际偏移续传。过期、终止或失权不得凭旧键重建。
- 普通与 Direct 附件绑定实际 Realm，私人附件绑定 Sidecar。跨群恢复库存及清理物料归恢复主体，按固定引用与原授权核验，省略 scope_ref。捕获产物绑定通话父流，另核原 Start、段、生产者、BlobRef、寄存与段读权。续传、完成、下载和预签兑现逐次重验授权及加密要求。完成时再核配额、总长与最终声明摘要。

上传规则：

- `encryption` 缺失不得猜测为明文；非 null 为密文，服务端 MUST 持久化分类且 MUST 拒绝 presign。完整附件 descriptor 只留在获准 Content Block 中，不上传给 Blob storage。密文 transport `media_type` MUST 为 `application/octet-stream`，不得嗅探或公开明文 MIME。
- `media_type` 表单字段存在时是声明 MIME；content part `Content-Type` 同时存在且不同则以 `schema_violation` 拒绝并零写入。无表单字段时使用 content part 类型；均无则 octet-stream。只有 `encryption=null` 时允许下述内容校正。
- 上传请求不承载自由 `purpose`；用途权限来自 owning Realm policy 与已验证 source refs，不得以客户端自报 purpose 扩大 scope / privacy / presign 权限。MLS `ak.mls.genesis` 与 `ak.mls.commit` 的公开 `GroupInfo`／`ratchet_tree` 材料随 `ak.self.events.command.submit.v1` 单轨内联交付（见 `encryption-and-audit.md` §5.1.2），不经本通用媒体上传接口预传。
- Realm Bot 或桥接网关的首次用途建立遵守 [device-lifecycle §16.1](device-lifecycle.md#161-原签-scopeaction-配对normative)：现有 Device 签名中的 exact scope 仅表达创建目标，治理方从 accepted Realm 独立核实目标、当前成员及原上传权限后，MUST 在同一接受事务保存 Blob metadata、配额结果与不可变私有上传绑定。绑定包含完整 BlobRef、exact ScopeRef、实际上传 Actor、原 Device／authorization 实例和接受时间；同 BlobRef 的重试保留原记录，异 scope／上传者／授权实例不得覆盖。上传成功不授发布或读取权；后续内容来源、history、当前权限与隐私门分别验证。该私态随 Realm 治理交接完整移交，缺项不得默认补全。不新增 multipart 字段，不改变普通 Account 合同。

- Canonical HTTP upload body MUST be `multipart/form-data` with a required `content` binary part and required `size_bytes` metadata field and required `encryption` UTF-8 JSON metadata part (`null` or the closed storage classification above). The `content` part `Content-Type` is optional; its default value is `application/octet-stream`.
- 客户端 SHOULD 提供准确 `Content-Type`，但服务端 MUST 把上传声明的 MIME 和文件名视为不可信 metadata。
- 如果服务端发现声明 MIME 与内容明显冲突，MAY 把 `media_type` 降级为 `application/octet-stream`，并记录安全标记。
- 文件名 MUST 做控制字符、路径分隔符和过长字段清理；不得影响 `blob_ref` 或存储路径。
- 上传成功只返回 `blob_ref`、`size_bytes` 与可选 `media_type`。客户端必须据完整原件复核大小与引用。上传结果不得作为第三方可转交的存储或持久性证明。
- 大文件 / 弱网场景 MAY 通过 §2.1 的可续传上传 binding 完成同一次上传；该 binding 是可选扩展，是否支持以及如何发现见 §2.1 与 [`sync/service-surface.md` §3](../sync/service-surface.md)。

**独立媒体服务的封存上传（规范性）**

仅在当前父作用域治理站 G 的已验证服务描述声明 `ak.operation_bundle.station.capture_blob.v1` 时，原指派 Media Service 才能调用 `ak.edge.capture_blob.command.upload.v1`（`POST /_arkret/edge/capture-blobs/upload`）。逐次从完整父作用域及当前治理关系核定 G、任期和实际 HTTPS 入口，禁止重定向、异站存储、采集中暂存、续传或通用服务上传。能力发现不授予权限，缺能力或无法确认权威即关闭。普通 `/self` 与 tus 的身份不变。

请求按 `capture_blob_upload_request_body` 使用 multipart/form-data，依次且各一次传递 UTF-8 JSON `artifact`、纯文本原 Stop 的 `stopped_state_commit_id`、application/octet-stream `content`。拒绝额外或重复部分、重复 JSON 键、替代编码和任何密钥材料。仅接受冻结的完整 STREAM 密文。由 artifact 的 schema 唯一确定 recording 或 transcript，分别验证授权，禁止互换。以 `ak.http_signature.scenario.service_to_service.v1` 验证原服务自身现行密钥、时效及防重放，按下列场景覆盖整包及目标。本操作不涉及 MIMI。G 必须重算整包摘要，并独立流式重算 content 的完整 BlobRef 与长度，对照 artifact，按 `ak.blob.stream_aead.v1` 存储。校验完成前不得发布对象或建立可引用关系。

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->

G 在接收内容前和原子提交时均须核对同一治理任期、完整 scope_ref、call_id、用途、recording_id、真实原 Start 与正常 Stop、原指派服务等于签名源及 produced_by、原密钥上下文、当前生产资格与 pending 产物。适用 [通话封存规则](./call-state.md) 的失权优先顺序，正常停段后断连本身不算失权。两次均须早于原 Stop 的 committed_at 加 120000 ms，换任期、重试和上传均不重置。身份或资格不符返回 `media_permission_denied`，状态、期限或权威不成立返回 `failed_precondition`。

按原 Start、用途及段全局串行选定唯一提交。按原 Start 的父作用域计费，预留与提交均检查该域剩余存储配额和 effective_max_blob_bytes。在途只允许一个尝试，字节上限为预留的 artifact.size_bytes，超预算返回 `blob_quota_exceeded`。按源服务与操作固定幂等键到 G、Stop、完整 JCS artifact 和密文承诺。同键改变意图、换键争用或重复提交返回 `duplicate_conflict`。失败或超时先原子废止旧尝试、释放预留并清理暂存，旧写者不得再提交。摘要或长度不符返回 `blob_digest_mismatch`。新加密须换新前缀和键。丢响应后用新签名及同键、原冻结字节和相同意图重验全部门，仅恢复原成功结果，不重复扣费。

G 原子提交可用对象、配额结果、幂等结果及私有授权关联（上述完整绑定、完整 artifact、BlobRef 与实测长度）。物理去重仍须独立授权、建关联和计费。返回 `blob_upload_response_body` 仅供生产者核对，不授予读权、解密权或发布权。未发布对象受既有保留与回收约束。首次 Ready 必须另验当前资格、生产者原签与完全相同的 artifact、该私有记录和对象可用性，缺任一项即拒绝。不得凭回执、裸 HEAD 或额外读权补证。

### 2.1 可续传上传（Resumable Upload binding，optional extension）

可续传上传是 `ak.self.blob.command.upload.v1` 操作的**可选替代传输 binding**，面向大文件与弱网下的断点续传。它不是新的 operation_id，也不改变 Blob 的内容寻址与 receipt 语义；§2 的上传规则（声明 metadata 不可信、文件名清理、receipt 签名）对该 binding 同样适用。普通实现 MAY 暴露该 binding；当服务端未在 `/_arkret/describe` 声明该能力时，客户端 MUST 回退到 §2 的 canonical `multipart/form-data` 上传，不得对猜测的 endpoint 直接发起续传。

TUS 创建的 `POST` 及上传资源的 `PATCH`、`HEAD`、`DELETE` 通过其登记的 HTTP 方法与路径
唯一绑定 `ak.self.blob.command.upload.v1`。服务端 MUST 在读取 upload metadata/body 前核对
该操作已按 TUS binding 广告，并对上传资源继续验证创建时持久化的绑定与授权。

**协议绑定（normative）**

- 该 binding MUST 采用 tus resumable upload 协议，当前 baseline 为 `tus 1.0.0`。服务端 MUST 支持 `creation` 扩展；SHOULD 支持 `creation-with-upload`、`checksum`、`expiration` 与 `termination`。
- tus POST 在接纳首块前 MUST 对适用账号和作用域原子预留完整 Upload-Length 和一个未完成名额。各维度均有有限上限，同一账本只计一次，capture_blob 复用原段预约。并发创建、multipart 和其他计费写入统一扣除在途预留，幂等重试不得新增预留。完成复核抵扣自身预留并原子转实占，零长和首块完成同样适用。未引用对象在实际回收前继续计费，保留令优先。可续传失败保留预留，终止、创建失败、不可恢复失败或到期须先阻断迟到写者再清理并恰好释放一次。重启须恢复账本及写入资格后才开放写入。
- 创建续传资源（tus `POST`、`ak.self.blob.command.upload.v1`，强制携带精确 `Upload-Length`，不接受 `Upload-Defer-Length`）时，服务端 MUST 在创建续传会话的第一跳（客户端开始流式分块加密与 `PATCH` 传输包体之前）同时校验 `Upload-Length <= effective_max_blob_bytes` 及调用方账户／目标作用域当前剩余存储配额；配额不足时立即在 `tus POST` 返回 `blob_quota_exceeded`，并在最终完成落库事务中再次原子复核配额以防并发超支。后续 `PATCH`（写入 segment）、`HEAD`（查询 `Upload-Offset` 续传点）、`DELETE`（终止）作用于服务端返回的 upload URL，是 tus 原生 verb，不注册为独立 arkret operation。

**完成载体与恢复（normative）**

- 创建请求（含 creation-with-upload，HTTP 201）或最后 PATCH（HTTP 204）达到 Upload-Length 时，MUST 原子完成长度、完整摘要、最终配额和持久化结果后才报告完成偏移及结果，不得出现已完成偏移但未落库的成功响应，并发不得重复计费。零长度创建适用同一规则。
- 完成响应 MUST 携带单值 Arkret-Blob-Result；值为 blob_upload_response_body 的 RFC 8785 JCS UTF-8 字节经无填充 base64url 编码，不超过 4096 ASCII 字节。PATCH 204 不带响应体。浏览器可用时 MUST 在 Access-Control-Expose-Headers 暴露该头。
- 对完成资源使用旧偏移重发 PATCH MUST 返回 409 Conflict 且不修改资源。断连、超时或 409 后通过已授权 HEAD 恢复；保留期内已完成资源的 HEAD MUST 返回同一个 Arkret-Blob-Result。仅见完成偏移但无合法结果头 MUST NOT 判定成功。保留期 MUST 至少覆盖原会话向客户端声明的有效期；过期后不得重新执行该次完成。
- 不存在额外 finalize 路径。

**内容寻址不变式（normative）**

- 续传只是字节传输方式。所有 segment 组装完成后，服务端 MUST 对完整字节计算 Realm-selected digest 并编码为最终 `blob_ref`；同一字节序列走 §2 canonical multipart 上传必须得到 byte-identical `blob_ref`，并按 §2 返回相同的上传结果。独立 Blob metadata 资源仍以 `blob_id` + `content_digest` 表达其身份与内容承诺。
- tus 的 offset 分块（`Upload-Offset` / 每个 `PATCH` chunk）是**传输层切分**，与加密附件 `ak.blob.stream_aead.v1`（§3.3）的 **AEAD segment** 是两个独立维度：实现 MUST NOT 把 tus chunk 边界与 AEAD segment 边界互相约束或混为一谈。续传承载的始终是（可能已在客户端 AEAD 加密的）Blob 字节，加密形态由客户端在上传前决定。

**能力发现（normative）**

- 该 binding 按 [`sync/transport-bindings.md` §6.1](../sync/transport-bindings.md) 分类为 **per-operation HTTP 伴生 binding**：本节即其 normative binding 文档，不需要独立 `ak.profile.binding.*` profile。
- 支持该 binding 的服务端 MUST 在 `/_arkret/describe` 同时声明：
  - `supported_features` 含 `ak.feature.blob.resumable_upload.tus.v1`；
  - `transport_bindings` 含一条 `kind="tus"` 的 binding，携带 tus endpoint 的 `base_url`、`extension_profile_required: null`、`tus_version`（支持的协议版本列表）与 `tus_extensions`（支持的扩展列表）；
  - `limits` 携带下文的续传相关上限。
- 该 binding 只伴随 authenticated `ak.self.blob.command.upload.v1`，目标固定为当前账号会话已经绑定的自己 Station；v1 不允许客户端从任意 `blob_node` describe 选择一个写入目标。客户端首次接受 binding、binding / policy 变化或会话/route freshness 失效时，MUST 核对当前会话的 exact Station/HTTPS origin 与 describe 中该 operation 的声明；不得为此下载 DID 历史或信任陌生 endpoint 自报。`/_arkret/describe` 是**服务级**能力声明面；tus `OPTIONS` 响应（`Tus-Resumable`、`Tus-Version`、`Tus-Extension`、`Tus-Max-Size`）是 **endpoint 级**的线上确认。二者 MUST 一致；冲突时客户端以已绑定自己 Station 的 describe 与服务端实际拒绝为准，不得仅凭对猜测 endpoint 的裸 `OPTIONS` 探测作为发现手段。跨 Station/独立 Blob 服务若未来需要该 binding，必须先登记具体代理/结果合同；本节不提供该能力。

**隐私（normative）**

- tus `Upload-Metadata` header MUST NOT 携带私有或 E2EE Blob 的明文文件名、MIME 或任何可枚举本地路径；此类 Blob 的 `Upload-Metadata` 只允许必要的 scope_ref、声明摘要和必填 encryption，scope_ref 用 Base64 编码的 UTF-8 JCS 对象。创建时 `encryption` metadata 是 Base64 编码的 UTF-8 RFC 8785 JCS（`null` 或上述 closed `{encryption_profile}`），服务端冻结至完成事务，后续 PATCH 不得变更；不得携带完整附件 descriptor、解密材料或明文 MIME / group refs。原始文件名 / MIME 的归属与 [`models/file-transfer.md` §2](../models/file-transfer.md) 的 file-transfer 规则一致。
- upload URL MUST 按 authenticated 资源处理：每个 tus 请求（`POST`/`PATCH`/`HEAD`/`DELETE`）MUST 独立认证；upload URL MUST NOT 作为可转发 bearer 凭证对待——这与 §5.4 presign 的只读 bearer URL 边界相反：presign 仅授权只读 `get`/`head`，续传是写路径。

**过期与 GC**

- 未完成的续传资源 MUST 有有限生命周期。服务端 SHOULD 支持 tus `expiration` 扩展并通过 `Upload-Expires` 暴露过期时间。未完成上传 MUST NOT 产生可被 Event / account-data 引用的 `blob_ref`；到期后服务端 MAY 直接回收已接收的部分字节。

**`limits` 键**

- `blob_max_bytes`（支持基础 Blob 上传 bundle 时必填）：`integer >= 1`，单对象最大允许密文字节数。
- `unreferenced_blob_ttl_ms`（支持基础 Blob 上传 bundle 时必填）：`integer >= 3600000`（协议硬下限 1 小时，推荐生产缺省 `86400000`），未引用草稿 Blob 的最短保留毫秒数。
- `resumable_upload_incomplete_ttl_ms`（支持 `ak.operation_bundle.station.tus_upload.v1` 时必填）：`integer >= 3600000`，未完成续传 part 的最短保留毫秒数。
- `resumable_upload_max_bytes`（optional）：单次续传上传上限；省略时回退到 canonical `blob_max_bytes` / `max_body_bytes` 语义。
- `resumable_upload_min_chunk_bytes`（optional）：服务端要求的最小非末段 `PATCH` chunk 字节数。

**版本与前向兼容**

- 当前 baseline 是 tus 1.0.0。IETF httpbis 的 *Resumable Uploads*（`draft-ietf-httpbis-resumable-upload`）标准化后，其 binding MUST 通过单独登记的 feature id 与新的 `transport_bindings.kind` 增量声明，不改写本节 tus 1.0.0 语义；客户端按 describe 声明的 feature / binding 选择具体协议，对两者均可同时声明的服务端 SHOULD 优先选用其支持的最新标准化形态。

## 3. Encrypted Attachment

加密附件的 `key_ref` MUST 是 closed MLS group-binding 对象 `{algorithm:"MLS",group_state_ref}`；current v1
不存在 `{algorithm,key_id}` 或其他 profile 分支。MLS 附件 epoch 不在 wire 上重复声明；其唯一派生式为
`attachment_epoch = resolve_exact_winning_group_state(key_ref.group_state_ref).epoch`。Event ref 必须解析到
accepted genesis 或 winning commit，proof hash 必须解析到等价的 exact winning group state；无法解析、非
winning state、hash/ref 歧义或缺少该 state 时 MUST 在密钥派生和解密前 fail closed。

这里的 proof hash **仅指该 accepted `ak.mls.genesis` 或 winning `ak.mls.commit` Event 的内容摘要**，
不是 producer proof、签名、GroupInfo、公共树或 checkpoint 的摘要。其原像、JCS canonical bytes、
字段省略与 digest construction MUST 逐字使用 Event ID 的既有规范；不引入附件专属 digest 域。
`Hash` 的 suite MUST 等于该 EventId header 编码的 suite，digest bytes MUST 等于该 EventId 的全部
32 digest octets。current v1 Event identity 固定为 JCS + SHA-256，因此该分支仅接受 `sha256:`；
Blob 的 `blake3:` 支持不得扩展到 group-state proof hash。解析者 MUST 将 `suite || digest` 重编码成 canonical EventId，并复用 Event-ref 的
同一认证读取／winning-state 解析路径；现有 group-state-material 的 EventId selector 即是解析入口，
不得增设 hash 查询协议。不得只凭 ID 重编码成功就认定 Event 已被认证或 state 已被接受。

两种引用均 MUST 验证 exact accepted Event 的 producer proof、治理接受及 effective scope，并从同一
已验证 group provenance 恢复 immutable genesis、epoch；持有的 checkpoint MUST 对应该 state 且有
独立历史读取授权。错误原像、错误 suite、非 winner、歧义、scope/genesis 不符或缺授权均在派生前
拒绝。EventId 重编码只用于解析，不改变已认证 descriptor 中的 raw `key_ref` 或其 AAD。

```json fragment
{
  "blob_ref": "ak:blob:sha256:...",
  "encrypted": true,
  "key_ref": {
    "algorithm": "MLS",
    "group_state_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
  },
  "content_key_salt": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "size_bytes": 1234,
  "media_type": "image/png",
  "encryption_algorithm": "xchacha20_poly1305",
  "producer": {
    "actor_id": {
      "kind": "account",
      "account_id": {
        "principal_id": "ak:did_core:webvh:z6mkfixture",
        "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
      }
    },
    "endpoint": {
      "kind": "device",
      "device_id": "ak:device:019a0000-0000-7000-8000-000000000001"
    },
    "authorization_event_id": "ak:event:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
    "signature_key_base64url": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
  },
  "key_commitment": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
}
```
### 3.0 MLS per-object 内容密钥（normative）

closed `encrypted_attachment` 在 `key_ref` 后增加 required `content_key_salt`，值为
`base64url_no_pad(CSPRNG(32 octets))`，canonical wire 恰为 43 chars。salt 是公开派生输入，不是
content key、key envelope、Blob 上传 metadata 或新对象 ID。每个新附件 object（包括缩略图）独立生成，
先与 immutable descriptor intent 耐久冻结；exact retry、上传恢复与同一密文再次引用 MUST 复用原
salt／descriptor／密文，改变明文或加密参数的重新加密 MUST 创建新 salt。不同 object MUST NOT 复用 salt。

Producer 使用冻结的 authoring scope 与已验证 group provenance；接收端先验证承载 descriptor 的
ContentBlock 与 enclosing Event。双方均按 §3 解析 exact winning
MLS state、其 epoch、immutable genesis Event ref 和 effective scope。Producer MUST 恢复获授权的该epoch专用内容根R，按下式派生附件DEK；Receiver MUST 使用下述根派生或单项DEK接收路径。effective scope 使用 encryption-and-audit §5.1 的 closed 形态，必须与 enclosing Event
及该 group provenance 逐字段匹配，不从下载 URL 或当前 UI 推断。historical epoch 不得替换为当前 epoch；
拥有 ref、salt 或密文字节不授予历史读取或密钥恢复权。缺已验证state、缺所选路径必需的key、非 winning state、scope 不符、
非 canonical salt 或未授权时 MUST 在派生／解密前 fail closed，不使用其它 epoch、随机 key 或其它 label fallback。

```text
Context = JCS({effective_scope,genesis_event_id,epoch,encryption_profile,encryption_algorithm,content_key_salt,producer})
content_key = ExpandWithLabel(R, "ak.blob-content-key-v1", Hash(Context), 32)
```

primitive是ExpandWithLabel，R是content-history.md中同一accepted状态的专用内容根；不得保留底层exporter_secret。使用MLS
cipher suite 的 Hash／KDF；不是 Realm ID 的 digest suite，也不是对 secret 直接 HKDF。label 的唯一真源是
exporter-label-registry。Context 的逻辑字段顺序如上，实际 UTF-8 字节严格由 RFC 8785 JCS 排序，
不加换行、BOM、null、未知成员或字符串化的数字；`epoch`为canonical uint64 decimal string。whole-file descriptor MUST 显式携带
`encryption_profile="ak.blob.whole_file_aead.v1"`；algorithm 保持 descriptor 的 exact registered string。
`genesis_event_id` 是已验证 group 的 immutable genesis EventId，不是当前 Commit ref；Event ref 与等价
proof-hash `key_ref` 解析到同一 group state 时 MUST 得到同一 Context 与 key，wire `key_ref` 不直接进入 KDF。
32 bytes对应已登记AES-256-GCM／XChaCha20-Poly1305。producer使用content-history.md的原作者端点事实；descriptor新增required producer和key_commitment，后者为SHA256(UTF8("ak.content.key_commitment.v1\n") || Context || content_key)。两者进入原件认证和immutable AAD。指定DEK的历史grant必须有source_event_ref及content_path，不能用一个Event ID混淆正文与多个附件。

Receiver 的两条合法key输入路径（normative）：

- 根派生：已按content-history验证且获授权的该epoch专用R，按上式派生32-byte附件DEK；历史epoch_root交付仍须完整且封闭epoch的授权证明。
- 单项DEK接收：先按content-history §4验证accepted request、原签grant、exact recipient、当前交付资格及HPKE header；按该章的source_event_ref＋content_path定位并认证原附件descriptor，HPKE open后仅接受恰好32-byte的指定DEK。此路径 MUST NOT 要求持有R、exporter_secret或旧MLS私态，也 MUST NOT 对收到的DEK再次执行根派生公式。无R本身不得使合法单项DEK失败；它不取消 §3 的公开group provenance、原件或授权检查。

两条路径 MUST 重建同一原始Context，并在AEAD前核对descriptor的key_commitment；其后使用原descriptor的immutable AAD、nonce／分段规则、replay约束及BlobRef密文承诺。只改key输入来源，不重签、改写或重新加密原历史。单项DEK不解锁同Event其它正文、metadata、附件或缩略图，不恢复current MLS端点。缺原descriptor或其认证所需的合法正文key时保持未完成，不能从Blob metadata、grant签发者自报descriptor或当前UI补全。

`blob_ref`、密文 digest、enclosing Event ID 和接受后的 Commit 不得进入 KDF：它们依赖密文，会造成循环。
`content_key_salt` MUST 同时进入 §3.1／§3.3.3 的 immutable AAD。原 canonical `key_ref` 继续进入 AAD，
所以等价 ref 的 key 相同不允许在加密后替换 descriptor 的 ref。完整 descriptor（包括 salt、ref、encryption_profile、
algorithm、分段参数、明文尺寸与 MIME）必须由已认证 ContentBlock／Event 绑定，
Blob metadata 的最小 encryption 分类不携带这些字段，也不能作为派生权威。thumbnail 使用独立 salt
与独立派生的密钥，仍是本合同的附件；不另登记 thumbnail 密钥载体或 label。

字节级 KAT、Context 分离、ref 等价与失败关闭向量见
`ak.vector.blob.content_key_derivation.v1`；此合同不修改非 MLS file-transfer 的独立 key_delivery。
无R单项DEK、父正文依赖、exact source／path及原AEAD拒绝向量由 `ak.vector.crypto.content_history.v1` 的 `content-history-fixture.json` 承担；参考字节不替代原生授权、耐久交付或replay验收。

### 3.1 AEAD nonce uniqueness（normative）

1. **单次密钥**：每一次 MLS 附件或缩略图加密 MUST 独立生成 256-bit CSPRNG `content_key_salt`，按 §3.0 派生一次性密钥。整文件 nonce 为 `AEAD.Nn` 个零字节（XChaCha20-Poly1305 为 24，AES-GCM 为 12）。同一密钥、同一位置只能加密一次。网络重试只可重传已冻结的原密文字节；崩溃、并发或丢失密文导致不能确认盐是否已用时，必须换盐换钥重新加密整个对象。

2. **AAD binding（normative）**: Blob / attachment envelope 的 AEAD AAD MUST 是 本节 **pre-encryption immutable header** 的 RFC 8785 JCS UTF-8 bytes。该 header 对整文件形态 (`ak.blob.whole_file_aead.v1`) 至少绑定：

   - `encryption_profile`、`alg`、`key_ref`（canonical 形态）、按本节唯一规则派生的 `epoch`；
   - `content_key_salt`；
   - `purpose = "blob-attachment"`、`aead_profile`；
   - `media_type`；
   - `size_bytes`——在 `encrypted_attachment` descriptor 中它是**明文**字节数（§3.3.1 的段数只从它与 `segment_bytes` 派生），在 authority commit 之前即已确定，因此进入 AAD 不产生任何循环。它与 Blob metadata 顶层的 `size_bytes`（存储的密文字节数）是两个不同对象上的不同量，实现 MUST NOT 互相替代；descriptor 中 MUST NOT 再增加第二个明文尺寸字段；
   - 任何 profile 声明的 content policy digest（该 digest 必须在加密前已确定）。

   分块形态的逐段 AAD 见 §3.3.3。**content-addressed `blob_ref` MUST NOT 进入 AAD**：其内嵌 digest 覆盖含 AEAD tag 的完整密文，进入生成同一 tag 的 AAD 会形成不可构造循环（本节 immutable header 规则）。它是 post-encryption commitment，MUST 由引用该附件的已签名 Event / encrypted descriptor / upload receipt 覆盖；若某条 Blob 路径没有任何外层认证，MUST 补齐该认证，MUST NOT 把 ref 或其 digest 塞回 AEAD AAD。

3. **接收**：整文件与分段 MLS 附件均不得在线上或 AAD 中携带 `nonce` 或 `nonce_prefix`。接收方按 §3.0 重建完整 canonical Context、验证密钥承诺及密文摘要，验证 AEAD 后原子绑定 `(Context, purpose)` 到 `blob_ref`。精确重放折叠，异密文冲突以 `failed_precondition` 拒绝，验证失败不得污染索引。

E2EE 附件 metadata MUST 使用 [`blob.schema.json#/$defs/encrypted_attachment`](../../artifacts/schemas/blob.schema.json) 的 wire 形态。Producer 必须提供由 stored ciphertext bytes 派生的 content-addressed `blob_ref`，不得再提供 sibling `ciphertext_digest` 或明文 hash；若 deployment 出于审计需要保留 plaintext commitment，必须使用每事件随机 salt 的 commitment 或服务持有的 HMAC / pepper commitment，边界见 [`encryption-and-audit.md` §2.3](./encryption-and-audit.md)。

### 3.2 形态选择：整文件 AEAD 与分块流式 AEAD

加密附件 envelope 通过 `encryption_profile` 字段声明密文构造形态，v1 定义两种**并存**的合法形态：

| `encryption_profile` | 形态 | 适用 |
| --- | --- | --- |
| `ak.blob.whole_file_aead.v1` | 整文件单次 AEAD：固定全零 nonce；整体密文 digest 由 content-addressed `blob_ref` 内嵌承诺，校验通过后才释放明文。 | 默认形态；小文件、缩略图。 |
| `ak.blob.stream_aead.v1` | 分块流式 AEAD（STREAM / OAE2）：明文切成固定大小 segment，每段独立 AEAD 加密，可边下边验、内存有界。 | 大文件、流式播放、跨设备传输。见 §3.3。 |

- envelope **MUST** 携带 `encryption_profile` 字段。缺失时 MUST 拒绝，不得补默认值。
- 发送方 **MAY** 对任意附件选用 `ak.blob.stream_aead.v1`；大文件 **SHOULD** 选用分块形态（见 [`models/file-transfer.md`](../models/file-transfer.md)）。
- 接收方 **MUST** 按 envelope 的 `encryption_profile` 字段分派解密路径；遇到未知 `encryption_profile` MUST fail closed（`unsupported_attachment_scheme`），不得回退到任何其它形态尝试解密。
- **`ak.content.long_text` 例外（normative）**：[`../models/content-types.md` §4.1.1](../models/content-types.md) 的 E2EE 长文本正文 **MUST** 使用 `ak.blob.stream_aead.v1` 与对应的 `_stream` 算法，MUST NOT 使用整文件形态；其 `blob_ref` MUST 是 content-addressed（`ak:blob:(sha256|blake3):<64 hex>`），且内嵌 digest MUST 等于完整 stored ciphertext bytes 的 digest。attachment 不再携 sibling `ciphertext_digest`；独立 Blob metadata 的 `content_digest` 必须与 ref 内嵌值一致。plaintext 长文本的 `blob_ref` 同样承诺完整规范化正文字节；`blob_id` 不得用于该 Content Block。强制 streaming 是为了让超过 256 KiB 的正文能边下边验且内存有界，不是同一语义的第二种可选形态。
- 两种形态的 envelope 都 MUST 满足 §3.1 的 AEAD nonce 纪律；分块形态的 nonce 兼容关系见 §3.3.2。

### 3.3 Streaming Chunked AEAD（`ak.blob.stream_aead.v1`，normative）

本节的 `key_ref`、MLS epoch 派生与 §3.3.3 AAD 字段表属于 `encrypted_attachment` 合同。holder-private
file-transfer 复用本节的段长、段数、nonce、末段与密文拼接算法；它不携 MLS `key_ref`，fresh content key 与
逐段 AAD 的唯一合同在 [file-transfer.md §4](../models/file-transfer.md#4-加密与-key-delivery)。两种上下文不得
混用 AAD，也不得为了套用 attachment 模型给 file-transfer record 添加未登记字段。

Call recording 仅复用本节的 XChaCha STREAM nonce／分段／tag 拼接算法；其 Start 冻结 key_ref、RTC exporter、ciphertext 长度反解和独立在线 AAD 唯一合同在 [call-state.md §5.3](./call-state.md#53-录制-blob-的单一-stream-编码normative)。不得借附件 Context、salt、key commitment 或总长 AAD 冒替录制来源；本节附件合同不变。

本节定义分块流式 AEAD encryption_profile。其构造采用业界已生产化的 STREAM（OAE2，online authenticated encryption）形态，使接收方能在收到每个 segment 时增量验证并安全释放对应明文段，同时保留顶层单值整体完整性语义。

#### 3.3.1 Segment 切分

- 明文按 `segment_bytes` 字节切成有序 segment 序列；除最后一段外每段长度 MUST 恰为 `segment_bytes`，最后一段长度 MUST 在 `1 .. segment_bytes` 区间（空明文按单个长度为 0 的末段处理，且该段仍携带末段 flag）。
- `segment_bytes` MUST 在 envelope 中显式声明，单位为字节。v1 默认值为 `262144`（256 KiB）。取值范围与派生段数上限见 [`conformance/scalability-constraints.md`](../conformance/scalability-constraints.md) §6。
- verifier MUST 令 `N = max(1, ceil(size_bytes / segment_bytes))`。`N` 是本地派生值，envelope MUST NOT 携带 `segment_count` 镜像字段。
- segment_index 从 `0` 开始连续单调递增，无空洞；第 `N - 1` 段是末段。

#### 3.3.2 Segment nonce 构造与 §3.1 兼容关系（normative）

每个 segment 独立用同一 content key 做 AEAD 加密，但使用各自的 nonce。segment nonce 构造为：

```text
nonce = nonce_prefix || u32_be(segment_index) || last_segment_flag

其中：
  nonce_prefix       MLS 附件固定为 N_AEAD - 5 个零字节
  u32_be(segment_index)  4 字节 unsigned big-endian segment 序号
  last_segment_flag  1 字节：0x00 普通段 / 0x01 末段
```

`N_AEAD` 取值见 §3.1（XChaCha20-Poly1305 → 24，因此 `nonce_prefix` 为 19 字节；AES-GCM → 12，`nonce_prefix` 为 7 字节）。

- 仅 MLS 附件按上述规则隐式生成零前缀。跨设备文件传输与通话录制、转写各自按其独立合同取得前缀和 AAD，不得将附件规则套用于这些密钥。
- 因 `segment_index` 为 `u32`，单 object 的 segment 数硬上界为 `2^32`；v1 实际派生段数上限远低于此（见 scalability-constraints §6），二者 MUST 同时满足。

#### 3.3.3 AAD binding（normative）

每个 segment 的 AEAD AAD MUST 绑定以下 canonical 形态，使任一 segment 密文不能被挪用到其它 object、其它位置或另一末段判定：

- `encryption_profile = "ak.blob.stream_aead.v1"`
- `key_ref`（canonical 形态，见 §3）
- `content_key_salt`（canonical 形态，见 §3.0）
- `segment_index`
- `last_segment_flag`
- `segment_count = N`（从已认证的 `size_bytes` 与 `segment_bytes` 重算，只存在于 AAD，不是 envelope 字段）
- §3.1 第 2 条要求的 envelope 绑定项：`media_type`、`size_bytes` 与任何 profile 声明的 content policy digest

`segment_index`、`last_segment_flag` 已进入 nonce，本节要求其同时进入 AAD，使重排、截断与末段伪造在 AEAD 层即被拒绝（tag 校验失败）。

上述字段全部在 AEAD authority commit 前确定，构成本节的 pre-encryption immutable header，其 canonical bytes 使用 RFC 8785 JCS。**逐段 AAD MUST NOT 包含 `blob_ref` 或其内嵌 digest**（§3.3.5 的整体 digest 覆盖每段的 tag，进入 AAD 会形成循环）、也 MUST NOT 包含任何其它 post-encryption 值。整体 commitment 的认证归属见 §3.1 第 2 条与 §3.3.5。

#### 3.3.4 Content key 与 thumbnail

- 每个附件 object MUST 使用 §3.0 的 fresh per-object content key；content key MUST NOT 跨 object / 跨 transfer 复用，不能把 PrivateMessage 的 application ratchet 当附件 KDF。
- thumbnail 在分块形态下仍走 §4 / §5.3 的**整文件形态**：其独立 salt、key 与固定全零 nonce 按 §3.0／§3.1 产生，`purpose` 仍为 `blob-attachment`。正文密文使用 `ak.blob.stream_aead.v1` 时，其缩略图附件 envelope 仍 SHOULD 使用 `ak.blob.whole_file_aead.v1`。

#### 3.3.5 `blob_ref` 内嵌 digest（分块形态语义，normative）

为保持与整文件形态一致的**单值整体完整性**语义：

- `blob_ref=ak:blob:<suite>:<hex>` 的 `<suite>:<hex>` = 对全部 segment 密文（每段含其各自 AEAD tag）按 segment_index 升序拼接后的完整字节流，用该 Blob ref 显式选择的 active Blob digest suite（见 [`../conformance/encoding.md` §3.2](../conformance/encoding.md)）求得；不由 Realm/Event identity suite 或 MLS cipher suite 推断。
- 拼接顺序 MUST 严格按 segment_index 升序，且覆盖恰好派生的 `N` 段、不含其它字节。
- 语义分层：per-segment AEAD tag 提供**增量**校验（边下边验），content-addressed `blob_ref` 提供**整体**完整性（防止整体替换 / 段集合层面的攻击）。两者都 MUST 校验通过。
- **认证归属（normative）**：`blob_ref` 是 post-encryption commitment，MUST NOT 出现在任何 segment 的 AEAD AAD 中（本节 immutable header 规则）。它自身的真实性由引用该附件的已签名 Event / encrypted descriptor（例如 `ak.content.file` / `ak.content.long_text` 的 attachment、file-transfer record）或 upload receipt 承担；接收方 MUST 以外层已认证值为准，MUST NOT 采信仅由传输层提供的 digest。

#### 3.3.6 解密 MUST（normative）

接收方解密 `ak.blob.stream_aead.v1` 附件时：

1. **按序处理**：MUST 按 segment_index 从 `0` 起严格升序处理 segment；segment_index 跳变、乱序、出现空洞 MUST 拒绝（`segment_sequence_invalid`），并丢弃已缓冲明文。
2. **逐段 AEAD 校验**：每段 MUST 用 §3.3.2 的 nonce 与 §3.3.3 的 AAD 做 AEAD 解密；tag 校验失败 MUST 拒绝（`segment_aead_failed`）。在第 N 段 AEAD 校验通过前，MUST NOT 释放第 N 段明文。
3. **末段判定**：MUST 仅在见到 `last_segment_flag = 0x01` 的合法末段（且其 `segment_index == N - 1`）并通过 AEAD 校验后，才认为附件完整。在见到合法末段前，接收方 MUST NOT 把附件视为已完整接收。
4. **缺末段拒绝**：流在未出现合法末段时即终止（连接中断，或派生的 `N` 段已耗尽但末段 flag 仍为 `0x00`）MUST 拒绝（`segment_stream_truncated`），并丢弃已释放/缓冲明文，不得把已得明文当作完整文件。
5. **重复拒绝**：同一 segment_index 出现多次 MUST 拒绝（`segment_replay`）。
6. **越界拒绝**：`segment_index >= N`、或非末段长度不等于 `segment_bytes`、或末段长度超出 `1 .. segment_bytes`（空明文 0 例外）MUST 拒绝（`segment_bounds_invalid`）。
7. **整体 digest 校验**：全部 segment 接收完毕后，MUST 按 §3.3.5 重算拼接密文 digest 并与 `blob_ref` 内嵌值比对；不匹配 MUST 拒绝、丢弃全部明文、不得渲染或写入持久缓存（与 §5 digest mismatch 规则一致）。Range / 分段流式播放场景下允许在整体 digest 完成前消费已通过 per-segment 校验的明文段，但**最终持久化或标记完整**前 MUST 完成整体 digest 校验。

任一上述校验失败 MUST fail closed，按 §5 规则丢弃已下载字节、不得渲染、不得写入持久缓存，并 SHOULD 记录安全审计事件。

#### 3.3.7 JSON 示例

```json fragment
{
  "blob_ref": "ak:blob:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "encrypted": true,
  "encryption_profile": "ak.blob.stream_aead.v1",
  "key_ref": {
    "algorithm": "MLS",
    "group_state_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
  },
  "content_key_salt": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "segment_bytes": 262144,
  "size_bytes": 3211264,
  "media_type": "video/mp4",
  "encryption_algorithm": "mls_exporter_aead_xchacha20poly1305_stream",
  "producer": {
    "actor_id": {
      "kind": "account",
      "account_id": {
        "principal_id": "ak:did_core:webvh:z6mkfixture",
        "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
      }
    },
    "endpoint": {
      "kind": "device",
      "device_id": "ak:device:019a0000-0000-7000-8000-000000000001"
    },
    "authorization_event_id": "ak:event:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
    "signature_key_base64url": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
  },
  "key_commitment": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
}
```
整文件形态见 §3 示例，不携带分段参数。

## 4. Thumbnail

Thumbnail descriptor:

```json fragment
{
  "source_blob_ref": "ak:blob:sha256:...",
  "thumbnail_blob_ref": "ak:blob:sha256:...",
  "width": 320,
  "height": 180,
  "media_type": "image/webp"
}
```
## 5. Authenticated Download

```text
GET /_arkret/self/blobs/{blob_ref}?blob_ref=<ref>
```

请求字段：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `blob_ref` | query | `string` | required | 内容寻址 blob 引用。 |
| `Authorization` | header | `bearer token` 或 `device proof` | 私有 blob required | 调用者认证。 |
| `Range` | header | `string` | optional | Range 下载范围。 |
| `X-Arkret-Wait-For` | header | `cursor` | optional | barrier cursor（`cursor_kind=barrier`）；服务端在 checkpoint 覆盖该 cursor 描述的 target event 前阻塞响应。 |

成功响应分支（normative）：

| 请求 | 状态 | 交付内容 |
| --- | --- | --- |
| 完整 Blob GET | `200` | Station 在本次响应中交付完整 Blob 字节。 |
| 获准且接受的 GET Range | `206` | Station 在本次响应中交付对应字节，`Content-Range` 说明所返回的区间。 |
| `HEAD /_arkret/self/blobs/{blob_ref}` | `200` | Station 返回已获准读取的完整表示的适用元数据。`Range` 不改变 HEAD 的状态或元数据，成功与错误均无正文。 |

GET 和 HEAD 的服务端 MUST NOT 返回 3xx 状态或 `Location` 头。客户端 MUST 将 3xx 视为下载失败，且 MUST NOT 根据响应中的 `Location` 发起后续下载。Station MAY 从内部对象存储读取，并在自身响应中交付，后端地址与凭据留在服务端。§5.4 的 presign 签发命令返回的 URL 用于向签发站的 Blob 读取操作发起独立请求。合规向量为 `ak.vector.blob.direct_download.v1`。

成功响应字段 / header：

| 字段 | 位置 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- | --- |
| body | response | `bytes` | GET required | blob 字节内容。 |
| `Content-Length` | header | `int` | optional | 可见时返回内容长度。 |
| `Digest` | header | `string` | optional | 内容摘要。 |
| `Cache-Control` | header | `string` | required | 缓存策略；私有内容必须保守。 |
| `Content-Type` | header | `string` | 可见时 required | MIME 类型；不得泄露不可见资源。 |
| `Content-Disposition` | header | `string` | 可见时 required | `inline` 或 `attachment`，并可携带安全清理后的 `filename`。 |
| `Content-Range` | header | `string` | `206` required | 实际返回字节范围。 |
| `Accept-Ranges` | header | `string` | optional | 服务支持 Range 时 MAY 返回 `bytes`。 |

服务 MUST check:

- actor authorization
- Realm scope visibility
- retention / legal hold
- unsafe media policy

Retention 与 erasure 规则：

跨 Realm / Sidecar 的来源 scope、Blob owning Realm、实际保留副本与 hold 的适用边界见
[`scope-settings.md` §4](../governance/scope-settings.md#4-retention-与-legal-hold-的跨-scope-适用边界)。
保留副本不授予读取／解密；已覆盖该对象的 hold 不因导航移动或普通披露失效而解除。

- Blob 删除 MUST 由 Realm policy、对象所有权、account lifecycle、retention expiry 或签名 compliance decision 授权。
- 处于 legal hold 的 blob MUST NOT 被物理删除；服务可以通过 redaction 或 policy 在普通视图中隐藏。
- Blob 被擦除后，服务 SHOULD 只保留最小 receipt：content-addressed `blob_ref`（包含唯一 digest commitment）、策略允许时的 size class、erasure reason、执行服务 DID、执行时间和签名；不得再携同原像 sibling digest。
- 缩略图、preview、转码、搜索文本、embedding 和通知摘要等派生内容 MUST 在源 blob 或源 event 被 redacted / erased 后删除或重新最小化。
- E2EE 附件密钥销毁只能阻止后续访问，不能撤回已被授权接收方下载或解密的明文。

受保护内容默认必须走 authenticated download。公开 blob MAY 允许匿名读取，但私有 Realm、受控组织、E2EE 附件和任何带访问策略的媒体 MUST 要求认证。

下载请求 SHOULD 支持：

```text
Authorization: DPoP <ak.session.grant>
X-Arkret-Wait-For: <cursor>
Range: bytes=<start>-<end>
```

规则：

- `X-Arkret-Wait-For` 接受 [`cursor.schema.json`](../../artifacts/schemas/cursor.schema.json) 的 `cursor_kind=barrier` cursor，用于避免客户端刚收到引用但 Blob 服务尚未完成授权物化。Blob 服务 SHOULD 等待本地授权 checkpoint 覆盖该 cursor 描述的 target event，超时返回 `revision_stale` 或 `temporarily_unavailable`。
- 下载授权 MUST 绑定 actor DID、device/session、Realm id、blob ref、purpose 和过期时间。服务端不得只凭 URL 随机串放行私有媒体。
- 受保护下载 MUST NOT 接受 query string 中的 session credential 或长期 capability。浏览器客户端应通过 `Authorization` header、service worker 代理或 device-bound proof 获取媒体。
- 客户端 MUST 重新计算完整下载的内容 digest，并与 content-addressed `blob_ref` 内嵌值比对；若同时读取独立 Blob metadata，其 `content_digest` 也必须相等。
- 如果内容 hash、`Digest` header 或 `blob_ref` 不匹配，客户端 MUST 拒绝该响应、丢弃已下载字节、不得渲染、不得写入持久缓存，并 SHOULD 记录安全审计事件。上传声明摘要与实收不符 MUST 返回 `blob_digest_mismatch`（422，`https://arkret.org/problems/blob_digest_mismatch`），不签成功收据、不新增计费、不发布可用元数据。镜像或代理操作的独立摘要错误仍按各自合同返回 `digest_mismatch`，并不得生成可用 blob metadata。
- Range / HEAD download MUST 绑定同一授权上下文；服务端不得让 Range probe 或 HEAD response 泄露不可见 blob 的大小、MIME、文件名或存在性。
- 对采用 `ak.blob.stream_aead.v1`（§3.3）的加密附件，Range 下载的语义从"密文任意字节分片"升级为"可独立验证的明文分段"：客户端 SHOULD 按 segment 边界（`segment_bytes` 的整数倍偏移）请求 Range，使每个取回的 segment 能立即用 per-segment AEAD tag 增量校验并安全释放对应明文，无需先下完整文件。客户端仍 MUST 按 §3.3.6 完成按序、末段与 `blob_ref` 内嵌整体 digest 校验后才认为附件完整；服务端对密文字节本身的 Range 语义不变（仍以 `Content-Range` 描述密文字节区间）。
- 对不可见 blob，服务端 SHOULD 返回与不存在资源一致的 `not_found`，并避免返回 `Content-Length`、`Content-Type`、`Content-Disposition`、`Accept-Ranges` 等可枚举 header。

`HEAD /_arkret/self/blobs/{blob_ref}` 使用 `ak.self.blob.resource.head.v1`。成功与失败都不得发送响应正文。向获准读取的调用方可披露同一资源的响应元数据；不可见 Blob 沿缺失 Blob 的 `404` 与同一响应头边界处理，不披露对象元数据。

### 5.1 Content-Type 与 Content-Disposition

下载或 HEAD 响应在资源对调用方可见时 MUST 返回 `Content-Type`。返回值 SHOULD 是上传 metadata 中的 `media_type`，但允许以下安全校正：

- 对 `text/*` 添加 charset。
- 对未知或未提供 MIME 返回 `application/octet-stream`。
- 当服务端判定声明 MIME 明显错误或危险时，返回 `application/octet-stream`。

下载或缩略图响应在资源可见时 MUST 返回 `Content-Disposition`：

- 原始下载 MUST 使用 `inline` 或 `attachment`。
- 缩略图 SHOULD 使用 `inline`，并 MAY 使用服务生成文件名。
- 如果存在安全清理后的 `filename`，`Content-Disposition` SHOULD 携带它；否则不携带文件名。
- 服务端 SHOULD 仅对安全类型使用 `inline`，其他类型使用 `attachment`。

建议允许 `inline` 的类型：

```text
text/css
text/plain
text/csv
application/json
application/ld+json
image/jpeg
image/gif
image/png
image/apng
image/webp
image/avif
video/mp4
video/webm
video/ogg
video/quicktime
audio/mp4
audio/webm
audio/aac
audio/mpeg
audio/ogg
audio/wave
audio/wav
audio/x-wav
audio/x-pn-wav
audio/flac
audio/x-flac
```

`text/html`、`text/javascript`、`image/svg+xml` 和未知脚本型内容不得默认 `inline`。

### 5.2 缓存

私有或受控 blob response MUST 设置保守缓存头：

```text
Cache-Control: private, no-store
```

如果服务明确允许客户端缓存，MAY 使用 `private, max-age=<n>`，但 MUST 绑定用户 / device 授权，不得被共享代理缓存。

公开不可变 blob MAY 使用长缓存：

```text
Cache-Control: public, immutable, max-age=31536000
```

前提是内容地址包含强 hash，且 metadata 不泄露私有 Realm 信息。

### 5.3 缩略图与预览

缩略图、OCR 文本、转码副本、媒体探测 metadata 都是派生内容：

- E2EE 附件的缩略图 SHOULD 由客户端生成并加密上传，或只在本地生成。
- 服务端生成私有明文缩略图前，该服务 MUST 列入 `plaintext_visible_services`，且 `data_classes[]` 覆盖 `thumbnail` / `attachment_preview`。
- 预览 URL、尺寸、MIME、文件名和 unsafe 标记都必须服从 Realm policy 与 capability，不能绕过正文授权。
- 缩略图必须重新绑定源 blob、生成参数、生成服务 DID 和可见性；删除、撤回、保留策略或 legal hold 改变时，派生内容必须随源内容重新判定。
- 明文缩略图 descriptor MUST 至少绑定 content-addressed `source_blob_ref`、`thumbnail_blob_ref`、`width`、`height`、`media_type`、`generated_by?`、`visibility` 和 `derivation_profile`；两项 ref 的内嵌 digest 分别是 exact stored bytes 的唯一承诺，descriptor 不携 `source_ciphertext_digest` / `thumbnail_ciphertext_digest`。若源附件是 E2EE，缩略图必须使用独立 AEAD key / nonce context，密钥按 §3.0 的独立 salt 派生，AAD 使用 §3.1 的 `purpose="blob-attachment"`；两项 ref、尺寸和生成参数由外层已认证 thumbnail descriptor 绑定，`thumbnail_blob_ref` 不进入 KDF／AAD；不得复用原附件正文 key+nonce，也不得把明文缩略图 hash 暴露给未获授权服务。
- 普通媒体块的线上预览 MUST 使用 thumbnails 数组。加密项只含 source_blob_ref、attachment、width、height、visibility、derivation_profile 和可选 generated_by。source_blob_ref 必须逐字等于主件 attachment.blob_ref，预览引用及类型唯一取自本项独立 encrypted_attachment 的 blob_ref 与 media_type，不再重复。可见性不得宽于主件。此分支不放宽明文媒体元数据。
- producer SHOULD 使用 `thumbnails[]` 数组表达上述绑定。Consumer 收到只含 `media-metadata.schema.json` 的 `preview_blob_ref`、缺少 `thumbnails[]` descriptor 的 metadata 时，必须按源 blob 的最严格可见性处理，不得因缺少 descriptor 而放宽访问或缓存。

`media-metadata.visibility` 的标准取值是 `public` / `realm_bound` / `actor_private` / `device_bound`。`realm_bound` 表示访问受 owning Realm 与 capability 共同约束；它不是 Space 边界。`actor_private` 表示仅 issuing actor 的授权会话可通过 header auth 获取，MUST NOT 被转换为 bearer presign URL。`presign` 是 §5.4 定义的**下载通道机制**（发放短 TTL bearer URL），不是 visibility 维度上的取值；blob 的 visibility 仍按上述四值之一判定，是否允许 presign 由 §5.4.4.1 的 fail-closed 规则按 visibility 与 Realm policy 决定（例如 `actor_private` MUST NOT 走 presign）。`presigned` 不是合法 visibility 枚举值。

### 5.4 Pre-Signed URL（浏览器原生标签认证例外）

§5 与 [`server-threat-model.md` §2.1 #21 URL 凭证泄露](../security/server-threat-model.md) 规定受保护下载 MUST NOT 接受 query string 中的认证材料。该规则的存在原因是 query string 会被 HTTP access log、代理、CDN、浏览器历史、复制链接和 `Referer` 头无差别记录，长期 capability 一旦落入 URL 即等价于失控。

然而浏览器原生媒体标签（`<img src>`、`<video src>`、`<audio src>`、`<link href>`、CSS `background-image: url(...)` 等）**无法附加 `Authorization` header**——浏览器在解析这些属性时直接对目标 URL 发起未带认证 header 的 GET。`fetch()` API 本身可以附加 `Authorization`，但其返回的 `Response` 仅能转换为 Blob URL 后由 JS 注入 DOM 才能让原生标签消费，无法直接代替原生 src 的同源加载语义。若严格执行"无 URL 认证"规则，受保护媒体只能通过 service worker 代理或 JS Blob URL 间接渲染——这在很多原生体验、邮件预览、跨页面共享场景中是死路。

为此 v1 定义 **`ak.self.blob.command.presign.v1`** 作为该规则的**狭窄定制例外**：发出短 TTL、单对象、只读、可撤销的 pre-signed URL，让浏览器原生标签直接使用，同时通过严格 access_scope 限制把 URL 泄露的最大损失收敛在一个具体 blob 的短时间访问。

#### 5.4.1 流程

```text
1. 客户端 → POST /_arkret/self/blobs/presign
   body: { blob_ref, max_age_ms?, purpose? }
   auth: 按该操作登记的会话与持钥证明

2. 服务端 (ak.self.blob.command.presign.v1 capability 通过后):
   - 为单一授权对象签发站内不透明令牌（见 §5.4.2）
   - 返回 url、expires_at

3. 浏览器 / 客户端:
   <img src="<url with embedded presign=...>" />
   → GET /_arkret/self/blobs/{blob_ref}?blob_ref=...&presign=...
   → 服务端验证令牌并完成交付点授权后返回字节
```

#### 5.4.2 Presign 令牌

`presign` MUST 是单个无填充 canonical base64url 不透明值，由交付站签发且只能交回该站。URL 不得编码可读的 Realm、DID、`scope_ref`、`audience_hint` 或可复用身份凭据。禁止将令牌本身作为日志或持久索引键。

签发站可用 256-bit CSPRNG 随机值（43 字符），仅存其 SHA-256 摘要与授权记录；也可用站内轮换密钥按独立用途进行 AEAD 密封，保证同钥 nonce 唯一、验证完整性并在到期前保留解密能力。两者都必须能独立撤销。下文 envelope 专指站内验证还原的授权记录，不是 URL 传输对象。

记录绑定签发站、唯一撤销标识 `nonce`、精确 `blob_ref`、实际 `scope_ref`（流对象必填）、签发与到期时间、`purpose`（`media_inline`、`thumbnail` 或 `download`）、允许的 GET/HEAD 方法及可选字节范围。默认有效期 SHOULD 不超过 5 分钟。`audience_hint` 仅作站内诊断，不授予权限。

#### 5.4.3 接收方校验

处理带 `presign` 的 `GET`（含 `Range`）或 `HEAD /_arkret/self/blobs/{blob_ref}` 时：

1. **互斥检查**：`Authorization` header 与 `?presign=` 同时出现 MUST 拒绝 `param_invalid`，避免混合 auth 模式
2. **令牌校验**：检查唯一参数和规范编码，按摘要检索授权或认证解密；不能确定签发站、用途或完整性的请求拒绝。
3. **范围校验**：请求返回的全部字节都必须在授权范围内；不得以省略 Range 或多段请求绕过限制。令牌有效仍须逐次执行以下实时检查。
4. **blob_ref 一致性**：envelope `blob_ref` 与 query `blob_ref` 必须完全相同
5. **作用域绑定校验**：若 blob metadata 有 `scope_ref`，envelope `scope_ref` MUST 存在且完全相同；若 envelope 省略 `scope_ref`，该 blob **MUST** 是 deployment public/global 白名单中**显式登记**的 blob。服务端 **MUST NOT** 仅因 blob metadata 缺 `scope_ref` 即推断其为 public/global——"缺失 `scope_ref`"与"已授权公开"必须解耦：未显式登记在白名单的 realm-less blob（例如因上传 bug 漏设 `realm_id` 的 Realm-owned blob）MUST fail closed（`not_found`），不得为其签发无 Realm 绑定的 bearer URL。为 Realm A 签发的 presign 不能作为 Realm B 的授权使用。
6. **method 校验**：本次请求方法在 envelope `access_scope.method` 列表内
7. **TTL 校验**：接收方 MUST 按 [`contract-registry.json#protocol_time_tolerance_registry`](../../artifacts/registry/contract-registry.json) 的 `ak.time_tolerance.blob_presign_ttl.v1` 校验 `issued_at` 与 `expires_at`：未来 `issued_at` 和过去 `expires_at` 各自只获得该场景登记的短窗口宽限，边界包含在可接受区间内。实现 MUST NOT 换用 approval／temporal 场景的容差或方向，也 MUST NOT 自定义更宽容差使过期 presign 在无界时间内被接受。
8. **nonce / 撤销校验**：`nonce` 未在撤销列表内；普通 `media_inline` / `thumbnail` presign 是短 TTL 多次可用 bearer URL，服务端 MUST NOT 把浏览器正常的重复 GET / HEAD / Range 请求当作 replay 拒绝。只有 profile 显式声明 single-use presign 时，才可维护 consumed set。
9. **撤销判定**：最终交付方 MUST 在每次请求的交付点按 [§5.4.3.1](#5431-撤销判定与交付点normative) 对照当前权威状态。步骤 8 的 nonce 撤销也 MUST 在该交付点确认。
10. **Blob 绑定与签发者校验**：签发时服务端 MUST 已确认请求方有权为该 `blob_ref` mint presign；响应时 MUST 重新确认 envelope 绑定的 Realm 与 Blob 仍一致、issuer service DID 仍被部署信任。v1 bearer presign 无法在响应阶段证明当前请求者属于某个 audience。
11. **Realm presign 资格实时重判（normative）**：服务端在响应阶段 MUST 重判该 `blob_ref` 所属 Realm 当前是否已收紧为 routing-unlinkable（Realm asset policy 声明 `routing_unlinkability_required=true`），并重判 `ak.realm.settings.update`（§6）是否仍**显式**声明 `direct_download_allowed=true`。routing unlinkability 命中，或 asset policy 缺失、不可验证、未成为该 Realm 当前已确认的 `realm_settings.asset_privacy_policy` typed current、字段缺失、字段为 false 时，MUST 拒绝（`not_found`，audit `routing_unlinkability_presign_forbidden` / `direct_download_disallowed_presign_forbidden`），不得仅凭签发时该 Realm 尚未收紧或曾允许 direct download 就放行。这闭合"签发时允许、签发后 policy 收紧/移除、已发 presign 仍在 TTL 内被拉取"的竞态，与 §5.4.4.1 签发侧的同名禁令构成两侧闭合。

除步骤 1 的 `param_invalid` 外，校验失败 MUST 返回 `not_found`（不区分 envelope 无效与 Blob 不可见，避免暴露存在性）。服务端 MAY 在 audit log 中记录具体原因，如 `presign_invalid` / `presign_expired` / `presign_scope_mismatch`。

##### 5.4.3.1 撤销判定与交付点（normative）

最终交付方 MUST 在每次 presign GET、HEAD 和 Range 请求释放首个受保护响应头或字节之前完成交付判定。判定 MUST 与适用的权威更新有可确定的先后关系。撤销先于该判定生效时，即使请求已经开始且链接仍有效，也 MUST 拒绝。每次后续请求重新判定。适用 scope、来源和实际保留副本按 [Scope Settings §4.2](../governance/scope-settings.md#42-blob派生副本与删除) 确定。

| 状态 | 权威判据与生效点 | presign GET、HEAD、Range |
| --- | --- | --- |
| Redaction | `ak.redaction` 的适用结果已被权威接纳且对该 Blob 的当前披露生效。 | 自生效起拒绝，可审计为 `blob_redacted`。 |
| 读取封禁 | 已接纳的 `moderation_state` 的有效决定按[内容审核 §2.6](../governance/content-moderation.md#26-moderation-决策-must-committed) 拒绝读取，且适用于该 Blob 的本次交付。 | 自封禁生效起拒绝。 |
| Legal hold | 持有该副本的 Station 的已生效保留状态确认 hold 覆盖该副本。 | 自生效起拒绝，可审计为 `legal_hold_active`。 |
| 硬擦除 | 权威执行记录确认该 Blob 在适用存储边界已擦除，或已发布且可验证的 `ak.audit.erasure_receipt` 的 `outcome=completed` 覆盖该 Blob 及适用边界。`partially_completed`、`blocked_by_legal_hold` 或 peer 接收确认本身不能证明完成。 | 自权威确认完成起拒绝，可审计为 `blob_redacted`。 |
| 适用状态无法确认 | 缺少可验证的当前权威状态、来源不可达，或现有索引无法证明覆盖交付判定所需的权威状态。 | 拒绝。 |

各项拒绝在外部 MUST 与缺失 Blob 的 `404` / `not_found` 同形，且 MUST NOT 返回 Blob 的长度、类型、文件名、Range 能力、摘要或其它受保护响应头。HEAD 全程无正文。仅当适用状态均已确认、没有有效撤销且其余校验通过时，才可交付。可证明与权威一致的本地事务或索引 MAY 用于判定。v1 presign MUST NOT 以有界传播窗口、仅凭索引未命中、envelope 剩余 TTL 或时钟容差放行。合规向量为 `ak.vector.blob.presign_revocation_at_delivery.v1`。

#### 5.4.4 安全约束

**MUST**：

- TTL ≤ 1h（硬上限）；deployment policy MAY 收紧到更短
- 单 blob，不接受通配
- 仅读（GET / HEAD），不接受 PUT / POST / DELETE
- envelope 不得包含可重用 credential（refresh token、session token、long-lived capability 等）
- 仅受信的交付站可签发；每次 GET、HEAD 和 Range 在交付点都必须重新核验当前权威状态，令牌查表或解密成功本身不授予交付权。
- 已 revoked / redacted / erased blob 即使 envelope 仍有效 MUST 拒绝
- presign nonce 撤销 / 失效记录 MUST 保留至该 envelope 按 §5.4.3 步骤 7 仍可通过校验的最后时刻（含容差边界）。普通 `media_inline` / `thumbnail` presign 的正常重复请求继续按 §5.4.3 步骤 8 处理。
- presign URL MUST 指向签发站的 Blob 读取操作，且不得透传给第三方 origin。

**MUST NOT**：

- 用于 E2EE 附件 ciphertext fetch — E2EE 附件的 `blob_ref` + decryption key 都 MUST NOT 出现在服务端可记录的 URL；E2EE 客户端坚持 header auth 路径，由 client-side `fetch()` 配合 `Authorization` 完成
- 用于 `ak.self.blob.command.upload.v1`、删除、mutation 或任何写/副作用操作；presign 只对 envelope 明确授权的 `ak.self.blob.resource.get.v1` / `ak.self.blob.resource.head.v1` 只读路径有效
- 由 user device 凭 capability 自签自用（必须经过 `ak.self.blob.command.presign.v1` operation 走一次服务端签发，进 audit log 与 capability check）

**SHOULD**：

- deployment 对 presign 签发频率限流（按 issuer service DID + 请求方 actor），防止滥用作为隐蔽 oracle
- audit log 记录每次签发（actor、blob_ref、purpose、TTL、issuer）以便事后追溯
- 客户端 SHOULD 优先用 header auth；仅在浏览器原生标签场景使用 presign

#### 5.4.4.1 `audience_hint` 与 bearer-token 边界（normative）

`audience_hint` 是 **诊断 hint**，**不是访问控制**。原因：浏览器原生标签（`<img>` / `<video>`）在加载 presign URL 时不会附加任何调用者凭据；服务端无法在响应阶段验证当前请求确实来自 `audience_hint` 指向的 actor。任何把 `audience_hint` 当作 audience 强制的实现都会形成假阳性安全感。本节固定如下规则：

- **实现 MUST NOT** 把 `audience_hint` 当成访问控制 — 它只能进入 audit log 用于事后排查"presign 给谁发的"。
- presign 是一个**短 TTL bearer URL**：持有该 URL 的请求可在有效期内按 `access_scope.method` / `access_scope.byte_range` 读取，且每次交付都须通过当前撤销判定。
- `nonce` 不提供普通媒体 presign 的单次消费语义。浏览器原生标签可能对同一 URL 执行 `HEAD` + `GET`、Range、retry 或解码器重复拉取；v1 `media_inline` / `thumbnail` presign MUST 允许这些重复请求。需要单次下载时必须声明独立 profile（例如 `single_use=true` 或专用 purpose），且不得用于原生媒体标签。
- **下列 blob 类别 MUST 走 fail-closed 规则，不得发 presign**：
  - **E2EE ciphertext** — 已经在 §5.4.4 MUST NOT 列出。E2EE 附件 fetch 走 client-side `fetch()` + `Authorization` header 路径。
  - **已撤销或状态不明的 Blob** — 签发 MUST 按 §5.4.3.1 的同一组 Blob 状态判据检查。适用的 redaction、读取封禁、legal hold、已确认硬擦除或状态无法确认时 MUST 拒绝签发，即便申请方持有 `ak.self.blob.command.presign.v1` capability。签发后每次读取仍须独立判定。
  - **private attachment 私有附件**（`visibility=actor_private` 或附 `ak.actor_private` policy 标签）— MUST NOT 走 presign 路径（`private_attachment`）。该类 blob 只允许 issuing actor 本人通过 header auth fetch。
  - **routing-unlinkable Realm-owned blob** — blob metadata 绑定的 Realm 的 asset policy 声明 `routing_unlinkability_required=true` 时，服务端 MUST NOT 签发 bearer presign URL（`routing_unlinkability_presign_forbidden`）。该类 Realm 的下载必须走 header auth、`provider_proxy`、`ohttp_relay` 或等价的不把 `blob_ref` / bearer envelope 暴露到可转发 URL 的路径。认证头不能豁免路由义务。无 Realm 绑定时仅显式允许公开直连的 deployment-public/global 白名单可继续。
  - **未显式允许 direct download 的 Realm-owned blob** — blob metadata 绑定的 Realm 只有在当前 effective `ak.realm.settings.update`（§6）中显式声明 `direct_download_allowed=true` 时，服务端才 MAY 继续评估 bearer presign；policy 缺失、不可验证、未成为该 Realm 当前已确认的 `realm_settings.asset_privacy_policy` typed current、字段缺失或字段为 false，一律按 `direct_download_allowed=false` fail closed，MUST NOT 签发 bearer presign URL（`direct_download_disallowed_presign_forbidden`），即便该 Realm 未声明 `routing_unlinkability_required`、即便申请方持有 `ak.self.blob.command.presign.v1` capability。presign 产出的就是一个可转发的 bearer download URL；缺省放行会把成员限定读取权降格为“持链接即可读取”。该类 Realm 的媒体必须走 authenticated header fetch 或 `download_mode` 声明的 `provider_proxy` / `ohttp_relay` / `client_mirror` 路径。只有 effective policy 显式 `direct_download_allowed=true` 的 Realm-owned blob，以及 deployment-public/global 白名单中的 realm-less blob，才可继续评估 presign 的其余 gate。
- **最小 conformance matrix（normative）**：实现 MUST 覆盖四个 case：(a) Realm-owned blob 无 asset policy → 拒绝；(b) `direct_download_allowed=false` → 拒绝；(c) 当前已确认的 `realm_settings.asset_privacy_policy` typed current 显式声明 `direct_download_allowed=true` → 仅在本节其它 gate 全部通过时允许；(d) URL 签发后 `realm_settings.asset_privacy_policy` typed current 缺失、未确认、不可验证或 `direct_download_allowed` 改为 false → 后续 GET / HEAD / Range 立即按步骤 11 拒绝。测试不得把 deployment-public/global realm-less 白名单分支当作 Realm-owned blob 的缺省回退。

已认证合法请求先确认对象可见，缺失、不可见或可见性不明统一 `404 not_found`。确认可读且通过签发授权后，权威依赖中断返回 `503 service_unavailable`。策略禁止时返回 `403`，Problem `type=https://arkret.org/problems/capability_denied`，根 `reason_code` 为 `routing_unlinkability_presign_forbidden`（已确认路由义务优先）或 `direct_download_disallowed_presign_forbidden`（含策略缺失、不可验证、许可或模式不符）。绑定不明禁止退回无 Realm 分支。交付时按步骤 11 重判，不对外披露策略原因。
- **future audience-bound 机制**（未来评估方向，不属于 v1）：若未来需要真正绑定 audience，方案有 (a) 把 presign 升级为 cookie-bound URL（依赖 `__Host-` cookie + SameSite=Strict + presign 校验 cookie binding），(b) 通过 session-bound token 把 presign 换给 client 后只在该 session 内可用。两条都需要客户端配合，不属于 v1 范围。

#### 5.4.4.2 Bearer URL 泄漏面控制（normative）

为限制 bearer URL 泄漏后的最大损失：

- 服务端 MUST 在响应 header 中加：
  - `Cache-Control: private, no-store, max-age=0`
  - `Referrer-Policy: no-referrer`
  - `X-Content-Type-Options: nosniff`
- 服务端 MUST NOT 在 access log / metrics / tracing 中记录 `?presign=` query 参数原文；记录 audit log 时 SHOULD 把 envelope hash 而不是原文写入。
- 服务端 MUST 限制 presign URL 在反向代理 / CDN 层不被缓存（`Cache-Control: private` 不够时还要 set `Vary: Authorization` 或显式 surrogate-control）。
- 客户端 MUST NOT 把 presign URL 持久化到 app state、route state、analytics、crash report、local storage、普通日志或浏览器历史中；SHOULD 仅在最终消费节点（`<img src=...>` 注入或 fetch）处构造 presign URL。

#### 5.4.5 与 capability 的衔接

`ak.self.blob.command.presign.v1` capability action（action_risk_tier=medium）控制谁可以**为某 blob 签发 presign**。grant 上的两个 constraint 收紧使用范围：

- `blob_presign_max_ttl_ms`：grant 允许的最大 TTL 上限（硬上限不超过 3600000 ms）
- `blob_presign_scope`：grant 允许的 purpose 集合（`media_inline` / `thumbnail` / `download`）与可选 blob_ref pattern（按 Realm / purpose 细分）

服务端在 `ak.self.blob.command.presign.v1` 调用时按 grant constraint 收窄请求的 `max_age_ms` / `purpose`；超过 constraint 返回 `capability_denied`。成功响应仅返回 `url` 和 `expires_at`，用途由请求和签发的 URL 绑定。

#### 5.4.6 与 §5.2 / §5.3 的关系

- §5 仍是 **认证下载默认路径**；pre-signed 仅作为 §5 的 narrow 例外
- `ak.self.blob.command.presign.v1` 在响应正文返回 URL。随后对该 URL 发起的读取按 §5 直接交付，缓存按 §5.4.4.2 处理。
- §5.3 缩略图通常通过 `purpose=thumbnail` presign 让 `<img>` 直接渲染；服务端 SHOULD 设更短 TTL（默认 ≤ 60s）

## 6. Asset Privacy Policy

私有附件下载本身会暴露元数据，例如调用方 IP、在线时间、服务域名关系、blob 大小和下载频率。Realm SHOULD 使用 `ak.realm.settings.update` 声明媒体上传、下载和代理隐私要求；无论 Realm 的 discoverability、join rule、history visibility 或 encryption profile 如何，Realm-owned blob 的 bearer presign 资格都采用 fail-closed 缺省：只有 effective policy 显式 `direct_download_allowed=true` 才可签发，缺失 policy 不等于允许。

```json fragment
{
  "kind": "ak.realm.settings.update",
  "payload": {
    "expected_commit_id": null,
    "settings": {
      "join_rule": "invite",
      "discoverability": {
        "discoverability": "invite_only"
      },
      "history_access": "since_join",
      "schema_refs": [
        "ak.schema.realm.v1"
      ],
      "default_strand_id": null,
      "preview_policy": {
        "preview_kind": "none",
        "audiences": [
          "invited"
        ],
        "fields": [
          "title"
        ]
      },
      "asset_privacy_policy": {
        "download_mode": "provider_proxy",
        "allowed_modes": [
          "provider_proxy",
          "ohttp_relay"
        ],
        "routing_unlinkability_required": true,
        "direct_download_allowed": false,
        "upload_ids": [
          "ak:did_core:webvh:z9L9sKcFqigzdgN2ucF1V6ztq"
        ],
        "download_proxy_ids": [
          "ak:did_core:webvh:zGKqLZm5euMAfKUjGMsFkXR9E"
        ],
        "ohttp_gateway_ids": [
          "ak:did_core:webvh:zAQ5daUZibU8q3K1aaxD9vMRg"
        ],
        "max_plaintext_metadata": [
          "size_bucket",
          "media_type_family"
        ],
        "client_digest_check_required": true
      },
      "read_receipt_policy": {
        "disclosure": "disabled"
      },
      "search_policy": {
        "enabled_profile_refs": [],
        "allowed_service_ids": [],
        "data_classes": []
      },
      "plaintext_visible_services": [],
      "media_service": null,
      "policy_components": {
        "policy_revision": 1,
        "federation_policy": "closed"
      }
    }
  }
}
```
该 Event 使用 closed `realm_asset_privacy_policy_payload`；策略字段只能位于 whole-value `payload.value`，未知字段以 `schema_violation` 拒绝。

`download_mode` 取值：

| 值 | 含义 |
| --- | --- |
| `direct` | 客户端直接从 Blob / 对象存储下载。只适合公开内容、同一信任域或明确接受 IP 暴露的 Realm。 |
| `provider_proxy` | 通过调用方或 Realm policy 指定的受信 media proxy 下载，隐藏源 Blob 服务或对象存储细节。 |
| `ohttp_relay` | 通过 OHTTP 或等价 oblivious relay 取回内容，降低 Blob 服务同时观察调用方身份和目标 blob 的能力。 |
| `client_mirror` | 客户端从多个 authorized mirror 选择，按内容 hash 验证，适合高可用或隔离网络。 |

规则：

- 私有 Realm、E2EE 附件和高隐私 Realm 默认 SHOULD 使用 `provider_proxy` 或 `ohttp_relay`。`routing_unlinkability_required` 与 `direct_download_allowed` 仅在求值时缺省为 false，不回填原件。前者为 true 时禁止后者为 true、选择或列出 direct，禁止 bearer 与公开直连（含 MIMI）。显式选择或列出 direct 必须有显式许可。`download_mode` 是首选，`allowed_modes` 若存在必须非空、包含已选模式且在许可为真时包含 direct。
- 冲突写入以 `schema_violation` 零效果拒绝。每次使用重验，冲突不得放行。
- `direct_download_allowed` 的 presign 缺省值是 false：只有本 policy 的 `realm_settings.asset_privacy_policy` 安全 current state 在当前已确认状态中已设置且字段逐字为 true，才允许继续评估 presign。policy 缺失、未确认、不可验证或字段省略都 MUST 按 false 处理；deployment-wide “允许 direct”不得覆盖 Realm-owned blob 的该缺省。
- `direct_download_allowed=false` 时，客户端 MUST 遵守该 Realm 的代理等交付路径，不得通过外部 URL 绕过策略。服务端 MUST NOT 为此类 Realm-owned Blob 签发 `ak.self.blob.command.presign.v1` URL（§5.4.4.1 `direct_download_disallowed_presign_forbidden`），因为 presign 是可转发的 direct bearer URL。
- Proxy 服务不因参与下载而获得正文解密权。E2EE 附件必须保持密文，proxy 只能处理密文字节、size bucket、content hash 和授权 envelope。
- `max_plaintext_metadata` 控制服务可见 metadata。高隐私 Realm SHOULD 使用 bucketed size、MIME family，而不是精确文件名、精确字节数或完整 MIME。
- 无论采用哪种下载路径，客户端 MUST 校验内容 hash、ciphertext digest 和 E2EE attachment metadata；proxy 成功不等于内容可信。
- `ak.realm.settings.update` 通过 `settings.asset_privacy_policy` 写入 `realm_settings.asset_privacy_policy`。该 metadata/下载策略由普通 Event/authority-commit/StreamCommit admission 保护；它本身不改变 MLS key 持有人，必须排除在 `key_access_revision` 外。

## 7. Safety

Blob service SHOULD:

- validate declared `size_bytes`
- compute digest server-side
- reject digest mismatch
- store MIME metadata as untrusted
- support malware scanning metadata
- support unsafe flag
- support GC grace period

tus 上传能力由 Describe 的 `supported_operation_bundles` 声明 `ak.operation_bundle.station.tus_upload.v1`；transport binding 不再重复操作数组。

## 8. Lifecycle

部署 MUST 同时在服务端执行并在 `ServiceDescribe.limits.unreferenced_blob_ttl_ms`（`>= 3600000`，推荐缺省 `86400000`）中机器可读披露未引用 Blob 的最短保留毫秒数，覆盖成功上传至合法引用接纳之间的窗口及精确重试；严禁配置低于 `3600000` ms 的短命孤儿回收。一旦客户端已向归属站 `H` 提交引用某本地已上传 Blob 的共享 Event 且处于 `queued` / `forwarding` 待跨站投递状态，`H` MUST 将该待投递队列项视为对该 Blob 的本地活跃出站引用（`pending_outbound_reference`），在该队列项终结（远端返回权威 `committed` 并转入正常对象引用保护，或远端返回确定性不可重试 `rejected`）前，严禁按孤儿 TTL 回收该 Blob。客户端挂起本地草稿接近或超过 `unreferenced_blob_ttl_ms` 时，MUST 在签名提交前先调用既有 `HEAD /_arkret/self/blobs/{blob_ref}`（`ak.self.blob.resource.head.v1`）探活；对象尚未引用且按策略合法回收后，读取返回既有 `not_found`，客户端保留原材料并按目标 scope 的当前权限重新上传再提交引用，不能把回收失败当作原 Event 已接纳。legal hold 与已引用内容的保管义务继续生效。

Blob MAY be GC'ed if:

- no live object references it
- grace period elapsed
- not under legal hold
- policy permits deletion
