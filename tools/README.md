# 协议工具入口

正式验证使用 `python tools/release_gate.py --strict`：工件与严格正文检查、目录引用检查、完整 `unittest discover` 分开给出结果。生成物使用 `python tools/artifact_pipeline.py generate`，候选契约变更复核后才使用 `python tools/artifact_pipeline.py refresh-operation-closure-locks`。

以下维护入口保留为人工运行的公开 CLI，不要求每次验证重复生成：

- `python tools/refresh_normative_title_inventory.py`：协议复核确认标题增删后刷新具名规范标题库存。
- `python tools/artifact_pipeline.py refresh-normative-clause-digests AK-NC-001`：预览具名条款摘要；复核原章节与向量证据后加 `--reviewed` 保存，不随 `generate` 自动覆盖。
- `python tools/regenerate_did_webvh_witness_fixture.py`：从固定测试种子重新生成 did:webvh witness 原始字节向量；输出由正常 fixture 检查消费。
- `python tools/regenerate_crypto_signature_fixture.py --check`：核对原签名算法向量及六个 LF 域的确定性字节。

这些命令不授予服务实现、数据库或跨站运行验收。过程日志放本项目已忽略的 `artifacts/`，不得在仓库根目录落临时文件。
