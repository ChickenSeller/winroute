---
description: 改包脚本的标准接口：handler(event, context) 的输入和返回值格式，与脚本语言无关。
---

# 改包脚本接口

[改包](./modify)脚本的接口与具体语言无关，形式类似无服务器函数：

```
handler(event, context) -> result
```

- 原始消息全部通过 `event` 传入，处理结果全部通过返回值传出。
- 输入和返回值都是纯 JSON 数据，不会就地修改任何对象。
- 每种脚本语言都使用同一套格式。
- 同一条规则的脚本在多次调用之间保留全局状态，比如计数器。

## event

```json
{
  "version": 1,
  "stage": "request",
  "rule": "规则名称",
  "connection": {
    "id": 42,
    "source": "local",
    "app": "chrome.exe",
    "host": "www.example.com",
    "port": 443,
    "tls": true
  },
  "request": {
    "method": "POST",
    "url": "https://www.example.com/api/login?x=1",
    "path": "/api/login?x=1",
    "version": "HTTP/1.1",
    "headers": [["Host", "www.example.com"], ["Content-Type", "application/json"]],
    "body": "{\"user\":\"alice\"}",
    "isBase64Encoded": false
  }
}
```

| 字段 | 说明 |
| --- | --- |
| `version` | 接口版本，当前为 `1` |
| `stage` | `request`、`response`、`ws_send`（客户端发出）、`ws_receive`（服务器发来） |
| `rule` | 命中的规则名称 |
| `connection` | `id` 抓包中的连接编号；`source` 为 `local` 或 `gateway`；`app` 程序名或网关客户端；`host`、`port` 连接目标；`tls` 是否为解密后的 HTTPS/WSS |
| `request` | `request` 阶段：完整请求。`response` 阶段：只有 `method` 和 `url`。WebSocket 阶段：只有 `url` |
| `response` | 仅 `response` 阶段：`status`、`reason`、`version`、`headers`、`body`、`isBase64Encoded` |
| `message` | 仅 WebSocket 阶段：`type`（`text` 或 `binary`）、`data`、`isBase64Encoded` |

- `headers` 是 `[名称, 值]` 的列表，保留原有顺序和重复项。
- 正文是有效 UTF-8 时，以文本放在 `body`/`data` 中，`isBase64Encoded` 为 `false`；否则用 base64 编码，`isBase64Encoded` 为 `true`。二进制 WebSocket 消息一律使用 base64。
- chunked 正文已去掉分块格式，交给脚本的是完整正文。

## context

```json
{ "rule": "规则名称", "timeoutMs": 2000 }
```

## 返回值

| 返回值 | 效果 |
| --- | --- |
| `null`、不返回、`{"action": "pass"}` | 原样放行 |
| `{"action": "drop"}` | 按规则的 **丢弃时** 设置处理 |
| `{"action": "replace", "request": {...}}` | 修改请求；响应用 `response`，WebSocket 消息用 `message` |
| `{"action": "respond", "response": {...}}` | 仅 `request` 阶段：不发往服务器，直接用该响应应答 |

`replace` 只需给出要改的字段，省略的字段保持不变：

- 请求：`method`、`path`、`version`、`headers`、`body`
- 响应：`status`、`reason`、`version`、`headers`、`body`
- WebSocket 消息：`type`、`data`

给出 `headers` 时会替换整个头部列表。正文可以配合 `isBase64Encoded: true` 用 base64 给出。改了 `status` 但没给 `reason` 时，会自动填上标准原因短语。

`respond` 的 `response` 默认为 `200 OK`、无头部、空正文。

无论是 `replace` 还是 `respond`,`Content-Length` 都会按新正文重新计算，`Transfer-Encoding` 会被去掉。

```js
// 示例：给接口返回模拟数据，不访问服务器
function handler(event, context) {
    if (event.stage === "request" && event.request.path.indexOf("/api/config") === 0) {
        return {
            action: "respond",
            response: {
                status: 200,
                headers: [["Content-Type", "application/json"]],
                body: JSON.stringify({ debug: true })
            }
        };
    }
    return null;
}
```

## 错误处理

以下情况，消息都会原样放行，并在日志中记录原因:
- 脚本有语法错误，或没有定义 `handler`;
- 执行时抛出异常;
- 运行超过 `timeoutMs`;
- 返回值格式无效，比如未知的 `action`、头部名称含空格、base64 无效。

同一错误只记录一次。

## 支持的语言

| 语言 | 说明 |
| --- | --- |
| JavaScript | ECMAScript 7（Qt QJSEngine）。`event` 和 `context` 是普通对象，返回普通对象或 `null`。`console.log()` 写入 WinRoute 日志 |
