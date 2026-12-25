---
title: Query JSON Schema
status: candidate
normative: true
stability: v1
updated: 2026-11-15
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [normative-language.md](./normative-language.md) 解释；仅大写形式具规范约束力。

> **Wire schema canonical source（informative）**: query / projection 请求体（`query_request_body`）以及单 Realm 受权明文检索请求／响应体（`search_request_body`、`search_match_view`、`search_response_body`）的 wire-level canonical schema 已抽出为独立 JSON Schema [`../../artifacts/schemas/query.schema.json`](../../artifacts/schemas/query.schema.json)（schema id `ak.schema.query.v1`，含 `query_filter` / `field_filter` / `boolean_filter` / `sort_specification` / `relation_query` 等可复用 `$defs`）；OpenAPI 的 `QueryRequestBody` / `SearchRequestBody` / `SearchMatchView` / `SearchResponseBody` / `QueryFilter` / `FieldFilter` / `BooleanFilter` / `SortSpecification` / `RelationQuery` 组件均 `$ref` 该文件，故为单一真源。本文为人类可读的语义注释与字段说明，**不**作为 wire validator 的真源；字段以 `query.schema.json` 为准。

公共查询 schema、文档具名的投影和分页别名以及部署保留的 MutualTls 定义均保留原用途。单凭 OpenAPI 路径未直接引用不得取消这些公开承诺。

## 1. 目标

本文定义 Realm 内置投影、客户端本地搜索、inbox 和可选受托 search / projection 扩展可复用的标准查询形状。该形状不是必需的远端索引 API；实现是否提供搜索、如何维护本地索引、是否暴露网络查询接口，均由客户端或扩展 profile 决定。任何查询执行都必须可序列化、可验证、可分页，并且不能绕过 Realm policy、`allowed_tracks` action scope、E2EE 可见性与 capability。

## 2. Query 对象

```json schema=schemas/query.schema.json#/$defs/query_request_body
{
  "realm_ids": [
    "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
  ],
  "object_kinds": [
    "strand",
    "message"
  ],
  "facets": [
    "assignable"
  ],
  "context_ref": "ak:strand:ATnpmocFhz_fKex3WQSfweBfBfLKp8y4i_EfWE_daew7",
  "filters": [],
  "order_by": [],
  "projection": "collection",
  "limit": 50
}
```
字段：

- `realm_ids`: REQUIRED，查询范围。
- `object_kinds`: OPTIONAL，限制标准对象类型，例如 `realm`、`space`、`strand`、`message`、`relation`。对象类型只在这里表达；不得用 `filters.field=type` 作为别名。`card` 是 看板展示形式，不是 canonical object type；Board/List 容器必须表达为 `object_kinds=["space"]` + `filters` 限制 Space `kind`。Board/List 内部 item 查询仍按被投影对象表达，例如 `object_kinds=["strand"]` 并通过 `contains` relation 约束到目标 Space。
- `facets`: OPTIONAL，schema-declared capability hint 过滤。Facet 不替代对象类型，也不绕过授权、schema、policy、`allowed_tracks` action scope 或 E2EE 可见性；查询命中某 facet 不表示调用方获得该 facet 暗示的写入、排序、状态转换或 renderer 能力。
- `context_ref`: OPTIONAL，`timeline` / `renderer="timeline"` 或 Strand context 的上下文对象引用；它指向业务上下文对象，不指向 StreamCommit。
- `filters`: OPTIONAL，过滤条件。
- `relation`: OPTIONAL，关系扩展条件。
- `order_by`: OPTIONAL，排序规则。
- `projection`: OPTIONAL，闭合枚举 `raw | collection | timeline | graph | document | composite`，选择结果形态，不是字段选择数组。
- `cursor`: OPTIONAL，不透明分页游标。
- `limit`: OPTIONAL，默认 50，执行方 MAY 限制最大值。
- `wait_for`: OPTIONAL，仅在操作明确登记等待绑定时可用的顶层 cursor，当前通用查询没有该绑定；以 `query.schema.json` 的顶层 `wait_for` 为准，不使用 `consistency` 包装对象。

### 2.1 单 Realm 受权明文检索请求与响应（`search_request_body` / `search_response_body`）

单 Realm 只读服务端检索操作 `ak.self.realm.content.read.search.v1`（`POST /_arkret/self/realms/{realm_id}/search`，归属可选扩展 `ak.profile.search.authorized_plaintext.v1` 与操作束 `ak.operation_bundle.station.authorized_plaintext_search.v1`）以 URL 路径参数 `{realm_id}` 唯一锁定单个目标 Realm，请求体 `search_request_body`（`additionalProperties: false`）不重复携带 `realm_ids`：

- `query`: REQUIRED，检索关键词字符串（`1..=512` 字符）。
- `space_ids`: OPTIONAL，限定匹配的同 Realm `SpaceId` 去重集合。
- `strand_ids`: OPTIONAL，限定匹配的同 Realm `StrandId` 去重集合。
- `object_kinds`: OPTIONAL，闭合去重子集 `["space", "strand", "message"]`。
- `stages`: OPTIONAL，限定匹配的 `Strand.stage` 8 值枚举去重集合。
- `states`: OPTIONAL，限定匹配的对象生命周期状态去重子集 `["active", "archived"]`。
- `assigned_actor_ids`: OPTIONAL，限定当前可见活跃 `assigned_to` 关系命中任一指定完整 `ActorId` 的 Strand。
- `time_range`: OPTIONAL，闭合 `{after?, before?}` UTC 时间窗口过滤。
- `include_committed_events`: OPTIONAL 布尔开关；设为 `true` 时在每个命中项内联返回原签 `committed_event`（`CommittedEventView`）。
- `cursor`: OPTIONAL，绑定该 Realm、调用方身份与原筛选范围的不透明续页游标。
- `limit`: OPTIONAL，单页上限 `1..=100`（默认 `20`）。

响应体 `search_response_body`（`additionalProperties: false`）闭合携带 `{matches, next_cursor?, has_more}`（`has_more == true` 当且仅当 `next_cursor` 存在）；每个 `search_match_view` 元素必带 `{object_ref, scope_ref, event_id, commit_id, stream_position, created_at}`，并可选携带非权威预览文本 `snippet`（最大 512 字符）与按需内联的 `committed_event`。

## 3. Filter

```json fragment
{
  "field": "metadata.fields.review_status",
  "operator": "eq",
  "value": "in_review"
}
```
`filters[].operator` 的合法取值是下方**封闭枚举**（normative）。`operator` 的 canonical 真源是 `artifacts/schemas/query.schema.json`（`ak.schema.query.v1`），本表为人类可读视图；执行方 MUST 拒绝表外取值（`schema_violation` / `param_invalid`）。

| `operator`（normative enum） | 语义 |
| --- | --- |
| `eq` | 等于 |
| `neq` | 不等于 |
| `in` | 属于给定集合 |
| `not_in` | 不属于给定集合 |
| `lt` | 小于 |
| `lte` | 小于等于 |
| `gt` | 大于 |
| `gte` | 大于等于 |
| `contains` | 包含（集合 / 子串） |
| `exists` | 字段存在 |
| `prefix` | 前缀匹配 |
| `full_text` | 全文匹配 |

字段路径 MUST 使用 dot path。实现 MUST 拒绝访问未授权字段。

## 4. Boolean Filter

```json fragment
{
  "and": [
    { "field": "fields.workflow_type", "operator": "eq", "value": "review" },
    { "field": "stage", "operator": "neq", "value": "done" }
  ]
}
```
支持：

- `and`
- `or`
- `not`

执行方 MAY 限制嵌套深度，防止高成本查询。

## 5. Relation Query

```json fragment
{
  "kind": "assigned_to",
  "direction": "out",
  "target_ref": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z2gNJAM6eKtNKMnbxHuqHCnaw","station_id":"ak:did_core:web:alice-station.example"}}
}
```
`direction` 的合法取值是下方**封闭枚举**（normative）。Relation Query `direction` 的 canonical 真源是 `artifacts/schemas/query.schema.json`（`ak.schema.query.v1`），本表为人类可读视图；执行方 MUST 拒绝表外取值。

| `direction`（normative enum） | 语义 |
| --- | --- |
| `out` | 从当前对象出发 |
| `in` | 指向当前对象 |
| `both` | 双向查询 |

Relation Query 字段：

- `kind`: REQUIRED，关系类型，例如 `contains`、`belongs_to`、`assigned_to`、`derived_from`。
- `direction`: REQUIRED，`out` / `in` / `both`。
- `source_ref`: OPTIONAL，限制 relation 起点；使用与 Relation 相同的 typed object-reference string 或完整 ActorId object。
- `target_ref`: OPTIONAL，限制 relation 终点；使用相同 `RelationEndpoint` union。Actor 匹配 MUST 包含 Station，不能只按 DID 匹配。`source_actor_id` / `source_realm_id` / `target_actor_id` / `target_realm_id` 不再是并行 wire 字段；所有端点只由 `source_ref` / `target_ref` 表达。
- endpoint 的 kind 与 carrier 由 `source_ref` / `target_ref` 的闭合 `RelationEndpoint` union 决定，不另设 `source_type` / `target_type` wire 字段。业务分类通过 Realm schema/profile、`metadata.fields`、Relation 或 labels 表达；不得把 `card` / `room` 当作 canonical endpoint kind。
- `depth`: OPTIONAL，关系展开深度；跨 Realm 规则见 `views.md` Lazy Link。

Strand synthesis 与 discussion 的 relation 查询必须遵守有效 access 授权：

- `derived_from` 可显示 synthesis 条目来自 discussion 的沉淀关系。
- Strand synthesis 可见只有在有效 access policy 继承或授予 discussion 读取时，才代表 discussion timeline 可读。
- Discussion 可读不代表 Strand synthesis 可写。

查询执行方 MUST reject 含糊或互相矛盾的 Relation Query。

## 6. Sort

```json fragment
{
  "field": "rank",
  "direction": "asc",
  "nulls": "last"
}
```
`direction` MUST 是 `asc` 或 `desc`。  
`nulls` MAY 是 `first` 或 `last`。

## 7. Projection

`projection` 选择 §2 登记的结果形态。例如看板可选 `collection`，讨论流可选 `timeline`。执行方 MUST 先按请求范围与当前权限裁剪结果，分页游标绑定原范围，切换上下文不得扩大读取。渲染方式由独立的 `renderer` 指定，`raw` 不允许同时指定 `renderer`。

## 8. Response

[`query.schema.json`](../../artifacts/schemas/query.schema.json) 提供可复用的 `query_request_body` 查询构造块，并为 `ak.self.realm.content.read.search.v1` 明确定义闭合的 `search_request_body`、`search_match_view` 与 `search_response_body`；它不定义跨所有查询端点通用的开放响应 envelope。每个 URL endpoint 的响应必须以 operation registry 的 `response_schema_ref` 与 OpenAPI binding 为准；v1 没有要求所有查询响应携带 `basis` / `grade`，也没有登记跨 operation 通用的 `key_view_ref` 字段。

若某个 operation 需要 `checkpoint`、barrier cursor、StreamCommit basis 或可验证 proof，必须在该 operation 的 response schema 中逐字段登记（如 `search_match_view` 直接登记精确 `{event_id, commit_id, stream_position}` 提交坐标与可选 `committed_event`）。实现不得把私有响应扩展描述成 v1 core 的通用响应契约。

## 9. 安全规则

任何对外暴露可互操作 query / search / projection 语义的执行方 MUST:

- 对 query 做 schema validation。
- 对 Realm、Strand、Message、Relation和字段做 authorization filtering，并在首页与每一次 `cursor` 续页请求时实时重验当前 `member_state`、目标 `Space` / `Strand` 可读性、`history_access`（含 `since_join` 下界）、`moderation_state` 与 `object_redaction`。
- 把 `facets` 仅作为过滤条件和 projection hint；不得因 facet 字符串扩大授权、启用未声明 reducer或绕过 schema 校验。
- 对 Strand 的所有 track 按所属 Realm 检查成员资格和历史可见性；synthesis 与 discussion 共享相同读取边界。
- 对高成本 full_text / relation expansion 限流。
- 不泄露不可见对象是否存在。
- 在任何未满足 [`../sync/privacy-preserving-search.md` §4.1](../sync/privacy-preserving-search.md) 机器授权谓词（`search_policy.enabled_profile_refs` 含 `"ak.profile.search.authorized_plaintext.v1"`、`search_policy.allowed_service_ids` 含当前 Station `service_id`，且 `realm_settings.plaintext_visible_services` 存在 `service_id == current_station_service_id`、`service_kind == "station"`、`data_classes` 同时包含 `"full_text_index"` 与所查对象对应 `"message_content"`／`"strand_content"` 的未过期条目；非空 `snippet` 另须包含 `"search_snippet"`，`purposes[]` 不替代 `data_classes`）的已激活 MLS E2EE Realm、Direct Conversation 或个人 Sidecar 中，绝对禁止建立服务端明文索引或执行服务端全文搜索：向此类加密作用域调用 `POST /_arkret/self/realms/{realm_id}/search` MUST 确定性返回 HTTP `403`（`error_code: "capability_denied"`，`reason_code: "encrypted_scope_server_search_forbidden"`）；加密作用域检索默认仅由客户端本地搜索（或 `ak.profile.search.client_index.v1` 端侧加密分片）覆盖本设备已解密且当前 actor 仍有权读取的内容。

通用多域 `query_request_body` 必须显式携带非空且去重的 `realm_ids`，逐 Realm 验权；单 Realm 路由 `POST /_arkret/self/realms/{realm_id}/search` 由路径 `{realm_id}` 唯一锁定单域范围。本地模板只可由明确且有权的容器补全，验证、签名或执行前必须形成完整对象。省略范围绝不表示全站。项目查询、计数及游标不得隐式并入挂载于同一上下文的 Sidecar 私人结果，私人检索按实际 scope 独立验权后才在客户端合并展示。

多副本分页游标签发时间适用 `ak.time_tolerance.cursor_issue.v1`，不得延长原游标截止、最大年龄或业务授权。
