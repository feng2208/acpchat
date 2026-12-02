# acpchat

OpenAI Chat Completions 兼容网关，将 Open WebUI 的对话请求通过 ACP（Agent Client Protocol，`github.com/coder/acp-go-sdk` v0.20.0）转发给本地编码 Agent（例如 `opencode acp`）。

## 主要特性

- **Go 1.27** 构建，零 CGO 纯 Go SQLite（`modernc.org/sqlite`）持久化会话映射。
- **单并发 + LIFO 队列**：每个 Agent 同一时刻只处理 1 个请求，新请求入队（默认上限 5，可配置）；队列按**后进先出**调度，排队最长等待默认 3 分钟，队满返回 HTTP `429`。
- **请求随机冷却**：每个 Agent 两次请求间按配置的秒数范围（如 `15-20`）随机间隔（基于上次完成时间计算）。
- **多模态输入**：支持文本、`image_url`（`data:` URI 与 `http/https` 图片自动抓取转 base64）以及 `input_audio`（base64 音频）。
- **流式与非流式**：支持 SSE 流式与标准 JSON 响应，并将 Agent 的 `AgentThoughtChunk` 映射为 `reasoning_content`。
- **严格会话绑定与消息链校验**：基于 `X-Conversation-Id` 请求头与 ACP `session_id` 持久化绑定，并通过 `X-Assistant-Message-Id`（本轮回复 ID，必填）与 `X-Previous-Assistant-Message-Id`（上一轮回复 ID）校验上一轮回复确由本程序提供，防止中途切换其他提供商后上下文丢失；仅发送最后一轮用户消息（剔除 `system`/`developer`/`tools` 与历史消息）；若无对应会话且请求为多轮对话或消息链校验失败，直接报错 `400`；重启后优先使用 `session/resume`，其次 `session/load`（自动屏蔽历史回放）。
- **调试日志**：启用 `-debug` 时在终端以格式化 JSON 打印「用户请求 / 发送给 Agent / Agent 返回 / 返回给用户」四部分内容。

## 快速运行

```powershell
go run . -config config.yaml -debug
```

或编译后运行：

```powershell
go build -o acpchat.exe .
.\acpchat.exe -config config.yaml
```

## Open WebUI 接入说明

1. 在 Open WebUI 的 OpenAI API 设置中将 Base URL 指向 `http://<host>:3002/v1`，API Key 填写 `config.yaml` 中的 `api_keys`。
2. 确保请求携带 `X-Conversation-Id` 与 `X-Assistant-Message-Id` 请求头；续聊时需携带 `X-Previous-Assistant-Message-Id` 与上一轮保存的回复 ID 一致。
3. 通过 `GET /v1/models` 可自动发现配置中的 `<agent>/<model>`（例如 `opencode/deepseek-4.1-flash`）。
