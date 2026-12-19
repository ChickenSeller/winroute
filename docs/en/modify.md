---
description: Intercept and modify captured HTTP requests, responses and WebSocket messages by rules — pass unchanged, drop, edit at a breakpoint, or run a script.
---

# Intercept and Modify

Capture tab, second row: **Modify**.

Intercepts HTTP requests and responses and WebSocket messages of the captured connections by rules, and decides what happens to each: pass it unchanged, drop it, edit it by hand at a breakpoint, or hand it to a script.

## Turning it on

1. Start the capture, and make sure the connections pass the [capture filter](./capture#filter).
2. Check **Modify: This computer** and/or **Proxy gateway** (each source on its own, off by default).
3. HTTPS also needs [HTTPS decryption](./https) for that source; plain HTTP does not.
4. Add rules in **Modify Rules...**.

Only HTTP/1.x, and the WebSocket it upgrades to, is handled. Other protocols, and TLS that is not decrypted, pass as they are. A browser's HTTP/3 (QUIC) requests can be modified only once **Block QUIC** (on by default) makes it use TCP.

## Rules

Rules are matched **from the top**, and the **first match** decides; messages no rule matches pass unchanged.

| Item | Description |
| --- | --- |
| Source | This computer, Proxy gateway |
| Applications | Program names or paths, as in [proxification rules](./rules); empty for any |
| URLs | Wildcards `*` `?`, several separated by `;`; without `://` the URL is matched without its scheme, such as `*.example.com/api/*`; WebSocket messages match their `ws(s)://` URL as well as the `http(s)://` one |
| Methods | Such as `GET; POST`; empty for any (not used for WebSocket messages) |
| Stages | **Request**, **Response**, **WebSocket sent**, **WebSocket received**, any combination |
| Action | **Pass unchanged**, **Drop**, **Breakpoint**, **Script** |
| When dropped | **Answer with status** (403 by default) or **Close the connection** |

The rules window and the rule editor have **Apply** (Ctrl+S in the editor). It puts what is there in force on live traffic at once, without saving or closing, so you can edit and watch the effect. **OK** saves; **Cancel** takes back what was tried and returns to the saved rules.

Use **Pass unchanged** to exempt some messages from the rules below.

What **Drop** does:
- A dropped request is not sent to the server, and the application gets a response with the chosen status.
- A dropped response is replaced with a response with that status.
- A dropped WebSocket message is left out.
- With **Close the connection**, the connection is closed instead.

Drops at a breakpoint or by a script follow the same setting.

### Export and import

Use **Export** and **Import** on the right of the rules window to back up rules or share them between computers, scripts included.

- **Export** saves the rules to a JSON file. With only some rules selected, you choose between the selected rules and all of them.
- **Import** reads a rules file exported by WinRoute. If you already have rules, you choose to **Add** the imported rules after them or to **Replace** them.

As with any other change, imported rules are saved only when you click **OK**.

## Breakpoints

A message a breakpoint rule matches is held, and the **Breakpoints** window opens:

- The held messages are listed on the left.
- The selected message can be edited on the right: start line, headers and body. Edit the body as **Text (UTF-8)** or **Hex**.
- **Send Edited** (Ctrl+Enter) sets `Content-Length` for the body.
- The other buttons are **Send Unchanged**, **Drop** and **Send All Unchanged**.

Notes:
- While a message is held, what follows it in the same direction waits behind it, so the order is kept.
- A message not answered within 5 minutes passes unchanged.
- A held message whose connection closes is removed.

## Scripts

A script rule hands each matched message to the script's `handler(event, context)`. The return value decides what happens to the message:

```js
function handler(event, context) {
    if (event.stage === "response" && !event.response.isBase64Encoded) {
        return {
            action: "replace",
            response: { body: event.response.body.replace('"vip":false', '"vip":true') }
        };
    }
    return null;   // pass unchanged
}
```

- JavaScript (ECMAScript 7) is supported.
- The editor has **Insert Template** and **Check**, and the script is also checked when the rule is saved. The templates: all stages with the full interface; HTTP, changing requests and responses; HTTP, answering without the server (mock); WebSocket, changing or dropping messages. An empty script starts from the template for the stages chosen.
- `console.log()` writes to the log.
- Each message gets 2 seconds. On a timeout, an error or an unusable result, the message passes unchanged and the log says why.
- The [modify script interface](./modify-script) describes the input and the result in full.

## Notes

- When a rule may change a response, WinRoute sets the request's `Accept-Encoding` to `identity`, so the server sends the body uncompressed.
- When a rule may change WebSocket messages, the compression extension is removed from the handshake. Messages that are still compressed pass unchanged.
- Only messages a rule acts on are collected whole first. Everything else is forwarded as it arrives, so downloads and long-lived streams are not affected. Messages over 16 MB pass unchanged.
- The capture records what was actually forwarded, that is, the modified messages. The **Action** column of the capture list shows what rules did to each connection as "rule:action" (Modified, Dropped, Scripted — answered by the script — or Pass), or "Pass (no rule matched)".
- Every hold, change and drop is logged.
- The rules are kept in `WinRoute.ini`, not in a [profile](./profiles).
