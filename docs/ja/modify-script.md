---
description: 書き換えスクリプトの標準インターフェース。言語を問わない handler(event, context) の入力と戻り値の形式。
---

# 書き換えスクリプトのインターフェース

[書き換え](./modify)スクリプトのインターフェースは、言語を問わず共通です。サーバーレス関数と同じ形をしています。

```
handler(event, context) -> result
```

- 元のメッセージはすべて `event` で受け取り、処理結果はすべて戻り値で返します。
- どちらも純粋な JSON データで、オブジェクトをその場で書き換えることはありません。
- どのスクリプト言語でも、この同じ形式を使います。
- 同じルールのスクリプトは、呼び出しの間でグローバルな状態（カウンターなど）を保持します。

## event

```json
{
  "version": 1,
  "stage": "request",
  "rule": "ルール名",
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

| フィールド | 説明 |
| --- | --- |
| `version` | インターフェースのバージョン。現在は `1` |
| `stage` | `request`、`response`、`ws_send`（クライアントから）、`ws_receive`（サーバーから） |
| `rule` | 一致したルールの名前 |
| `connection` | `id` キャプチャ内の接続番号。`source` は `local` または `gateway`。`app` はプログラムまたはゲートウェイのクライアント。`host`、`port` は接続先。`tls` は復号した HTTPS/WSS かどうか |
| `request` | `request` では完全なリクエスト。`response` では `method` と `url` のみ。WebSocket では `url` のみ |
| `response` | `response` のみ：`status`、`reason`、`version`、`headers`、`body`、`isBase64Encoded` |
| `message` | WebSocket のみ：`type`（`text` または `binary`）、`data`、`isBase64Encoded` |

- `headers` は `[名前, 値]` のリストで、順序と重複がそのまま保たれます。
- 本文が有効な UTF-8 なら、テキストとして `body`/`data` に入り、`isBase64Encoded` は `false` です。そうでなければ base64 になり、`isBase64Encoded` は `true` です。バイナリの WebSocket メッセージは常に base64 です。
- chunked の本文は、チャンクの区切りを除いた完全な本文として渡されます。

## context

```json
{ "rule": "ルール名", "timeoutMs": 2000 }
```

## 戻り値

| 戻り値 | 動作 |
| --- | --- |
| `null`、何も返さない、`{"action": "pass"}` | そのまま通す |
| `{"action": "drop"}` | ルールの **破棄時** の設定に従う |
| `{"action": "replace", "request": {...}}` | リクエストを書き換える。レスポンスは `response`、WebSocket メッセージは `message` |
| `{"action": "respond", "response": {...}}` | `request` のみ：サーバーに送らず、このレスポンスで応答する |

`replace` では、変更するフィールドだけを指定します。省略したフィールドは元のままです。

- リクエスト：`method`、`path`、`version`、`headers`、`body`
- レスポンス：`status`、`reason`、`version`、`headers`、`body`
- WebSocket メッセージ：`type`、`data`

`headers` を指定すると、ヘッダーのリスト全体が置き換わります。本文は `isBase64Encoded: true` と組み合わせて base64 でも指定できます。`status` だけを変えて `reason` を省くと、標準の理由句が入ります。

`respond` の `response` は、既定で `200 OK`、ヘッダーなし、本文は空です。

どちらの場合も、`Content-Length` は新しい本文に合わせて設定され、`Transfer-Encoding` は削除されます。

```js
// 例：サーバーにアクセスせず API のモックを返す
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

## エラー

次の場合、メッセージはそのまま通り、理由がログに記録されます。
- スクリプトがコンパイルできない、または `handler` が定義されていない。
- 実行中に例外が発生した。
- `timeoutMs` を超えた。
- 戻り値が使えない（不明な `action`、空白を含むヘッダー名、無効な base64 など）。

同じエラーは 1 回だけ記録されます。

## 対応言語

| 言語 | 説明 |
| --- | --- |
| JavaScript | ECMAScript 7（Qt の QJSEngine）。`event` と `context` は普通のオブジェクトで、普通のオブジェクトか `null` を返します。`console.log()` は WinRoute のログに書き込まれます |
