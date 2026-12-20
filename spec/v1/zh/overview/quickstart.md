---
title: 10 分钟报文导览
status: candidate
normative: false
stability: v1
updated: 2026-12-06
---

这条导览从机器契约走到签名验证、服务接纳和客户端读取。可以在规范仓本地重现校验；接入实际 Station 时，还需要自己的账号、设备、会话和部署地址。公开 fixture 的测试私钥只能用于本地验证。

## 1. 发现操作与请求形状

先读 [服务 API](../sync/service-api-schema.mdx)，在 Describe 中核对实现声明的操作与 Profile，再调用该操作登记的 HTTP 方法与路径。以 [actor-private 提交](../models/actor-private-effects.md) 为例，操作为 `ak.self.actor_private_events.command.submit.v1`；请求、响应、HTTP path 与错误映射均从 [操作目录](../../artifacts/registry/operation-registry.json) 读取。不要从操作名称猜 URL，也不要将 Realm Event 交给这个私有入口。

在仓库根目录运行：

```sh
python tools/artifact_pipeline.py check
```

这一步核对正文、注册表、JSON Schema 和生成的 OpenAPI 是否一致；它不会启动 Station。

## 2. 跟踪签名的真实字节

打开 [签名向量](../../artifacts/fixtures/crypto-signature-fixture.json)：`vectors` 给出绑定对象、Canonical JSON、protected header、公开测试密钥和 detached JWS；`domain_separation_kats` 给出六类实际宿主对象及其 LF 域前缀。签名前先移除合同指定的签名字段，再按 [编码规则](../conformance/encoding.md) 形成字节，不要把 JSON 文本的显示顺序当作签名输入。

```sh
python -m unittest tools.test_domain_signature_kats
```

该命令验证宿主 Schema、实际签名、错误的旧 NUL 前缀和篡改拒绝。它验证密码学字节，不授予测试身份任何生产权限。

## 3. 从请求走到接纳结果

对照 [私有提交向量](../../artifacts/fixtures/actor-private-events-submit-fixture.json) 的 `world`、`cases` 和 `variants`，按顺序跟踪一个 Event 的第一次接纳、完全相同字节的重试和重复冲突。每个变体给出期望私有写入次数和 StreamCommit 次数；私有写入不产生 StreamCommit。Schema 输入来自 [报文样例](../../artifacts/fixtures/schema-validation-fixture.json) 中命名的 case，不能只复制 Event kind 而遗漏完整签名和当前授权。

真实客户端按照 [HTTP 绑定](../sync/service-http-binding.md) 发送请求，核对结果的封闭分支。请求失联时按该操作的恢复合同重试；不要把未知结果当成失败后重新产生业务意图。

## 4. 读取当前状态并处理冲突

接纳结果中的 revision 是随后精确读取和比较写的依据。按 [当前状态读取](../sync/current-state.md) 区分 `present`、合法的 `never_written` 与读取失败；跨站结果必须来自当前治理方。分页集合按 [API 约定](../sync/api-conventions.md) 的固定值 cut、当前授权复核和 cursor 规则读取，通知仅用于触发重读。

最后运行完整规范门禁：

```sh
python tools/release_gate.py --strict --base-ref origin/main
```

通过表示这个 checkout 的契约、引用与工具自测闭合。服务部署的接纳、持久化、跨站和客户端呈现仍须在对应实现中验证，不能用本地规范门禁替代。
