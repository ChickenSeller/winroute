---
description: The standard interface of modify scripts — the input and result of handler(event, context), whatever the language.
---

# Modify Script Interface

[Modify](./modify) scripts use one interface whatever the language, like a serverless function:

```
handler(event, context) -> result
```

- The original message comes in through `event`, and what to do with it goes out as the return value.
- Both are plain JSON data; nothing is changed in place.
- Every script language uses this same format.
- A rule's script keeps its global state between calls, such as a counter.

## event

```json
{
  "version": 1,
  "stage": "request",
  "rule": "rule name",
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

| Field | Description |
| --- | --- |
| `version` | Interface version, currently `1` |
| `stage` | `request`, `response`, `ws_send` (from the client), `ws_receive` (from the server) |
| `rule` | The name of the matching rule |
| `connection` | `id` the connection's number in the capture; `source` `local` or `gateway`; `app` the program or gateway client; `host`, `port` the target; `tls` whether it is decrypted HTTPS/WSS |
| `request` | At `request`: the whole request. At `response`: `method` and `url` only. At WebSocket stages: `url` only |
| `response` | At `response` only: `status`, `reason`, `version`, `headers`, `body`, `isBase64Encoded` |
| `message` | At WebSocket stages only: `type` (`text` or `binary`), `data`, `isBase64Encoded` |

- `headers` is a list of `[name, value]`, in order, duplicates kept.
- A body that is valid UTF-8 is given as text in `body`/`data`, with `isBase64Encoded` `false`. Otherwise it is base64, with `isBase64Encoded` `true`. Binary WebSocket messages are always base64.
- A chunked body arrives whole, without its chunked framing.

## context

```json
{ "rule": "rule name", "timeoutMs": 2000 }
```

## Result

| Result | Effect |
| --- | --- |
| `null`, nothing, `{"action": "pass"}` | Pass unchanged |
| `{"action": "drop"}` | As the rule's **When dropped** says |
| `{"action": "replace", "request": {...}}` | Change the request; `response` for a response, `message` for a WebSocket message |
| `{"action": "respond", "response": {...}}` | At `request` only: answer with this response, without the server |

With `replace`, give only the fields to change; the others stay as they are:

- request: `method`, `path`, `version`, `headers`, `body`
- response: `status`, `reason`, `version`, `headers`, `body`
- WebSocket message: `type`, `data`

`headers`, when given, replaces the whole list. A body can be given as base64 with `isBase64Encoded: true`. A changed `status` without a `reason` gets the standard reason phrase.

For `respond`, the `response` defaults to `200 OK` with no headers and an empty body.

Either way, `Content-Length` is set for the new body and `Transfer-Encoding` is removed.

```js
// Example: mock an API without the server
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

## Errors

In these cases the message passes unchanged and the log says why:
- the script does not compile, or defines no `handler`;
- it throws;
- it runs over `timeoutMs`;
- its result is not usable, such as an unknown `action`, a header name with spaces, or invalid base64.

Each error is logged once.

## Languages

| Language | Notes |
| --- | --- |
| JavaScript | ECMAScript 7 (Qt's QJSEngine). `event` and `context` are plain objects; return a plain object or `null`. `console.log()` writes to the WinRoute log |
