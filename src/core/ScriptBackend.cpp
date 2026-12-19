#include "ScriptBackend.h"
#include "JsScriptBackend.h"
#include "TrafficEditor.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QStringDecoder>

namespace editscript {

namespace {

QString stageKey(EditStage s)
{
    switch (s) {
    case EditStage::Request: return QStringLiteral("request");
    case EditStage::Response: return QStringLiteral("response");
    case EditStage::WsSend: return QStringLiteral("ws_send");
    case EditStage::WsReceive: return QStringLiteral("ws_receive");
    }
    return QString();
}

// A body as JSON: text when it is valid UTF-8, else base64.
void putBody(QJsonObject *o, const QString &key, const QByteArray &bytes)
{
    QStringDecoder dec(QStringDecoder::Utf8, QStringDecoder::Flag::Stateless);
    const QString text = dec(bytes);
    if (!dec.hasError()) {
        o->insert(key, text);
        o->insert(QStringLiteral("isBase64Encoded"), false);
    } else {
        o->insert(key, QString::fromLatin1(bytes.toBase64()));
        o->insert(QStringLiteral("isBase64Encoded"), true);
    }
}

bool getBody(const QJsonObject &o, const QString &key, QByteArray *out, QString *error)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined())
        return true;   // unchanged
    if (v.isNull()) {
        out->clear();
        return true;
    }
    if (!v.isString()) {
        *error = QCoreApplication::translate("TrafficEditor", "\"%1\" must be a string").arg(key);
        return false;
    }
    if (o.value(QStringLiteral("isBase64Encoded")).toBool()) {
        const auto r = QByteArray::fromBase64Encoding(v.toString().toLatin1());
        if (!r) {
            *error = QCoreApplication::translate("TrafficEditor", "\"%1\" is not valid base64").arg(key);
            return false;
        }
        *out = *r;
    } else {
        *out = v.toString().toUtf8();
    }
    return true;
}

QJsonArray headersToJson(const QList<HttpHeader> &headers)
{
    QJsonArray a;
    for (const HttpHeader &h : headers)
        a.append(QJsonArray{h.name, h.value});
    return a;
}

bool headersFromJson(const QJsonValue &v, QList<HttpHeader> *out, QString *error)
{
    if (v.isUndefined())
        return true;
    if (!v.isArray()) {
        *error = QCoreApplication::translate("TrafficEditor", "\"headers\" must be a list of [name, value]");
        return false;
    }
    QList<HttpHeader> hs;
    for (const QJsonValue &h : v.toArray()) {
        QString name, value;
        if (h.isArray()) {
            name = h.toArray().at(0).toString();
            const QJsonValue val = h.toArray().at(1);
            value = val.isDouble() ? QString::number(val.toDouble()) : val.toString();
        } else if (h.isObject()) {
            name = h.toObject().value(QStringLiteral("name")).toString();
            value = h.toObject().value(QStringLiteral("value")).toString();
        }
        if (name.isEmpty() || name.contains(u':') || name.contains(u' ') || name.contains(u'\n') || value.contains(u'\n')
            || value.contains(u'\r')) {
            *error = QCoreApplication::translate("TrafficEditor", "invalid header \"%1\"").arg(name);
            return false;
        }
        hs.append({name, value});
    }
    *out = hs;
    return true;
}

bool sameMessage(const EditItem &a, const EditItem &b)
{
    if (a.body != b.body || a.wsText != b.wsText || a.method != b.method || a.target != b.target
        || a.version != b.version || a.status != b.status || a.reason != b.reason || a.headers.size() != b.headers.size())
        return false;
    for (int i = 0; i < a.headers.size(); ++i)
        if (a.headers[i].name != b.headers[i].name || a.headers[i].value != b.headers[i].value)
            return false;
    return true;
}

// Fields of a response object onto `item` (a response).
bool readResponse(const QJsonObject &o, EditItem *item, QString *error)
{
    if (o.contains(QStringLiteral("status"))) {
        const int status = o.value(QStringLiteral("status")).toInt();
        if (status < 100 || status > 999) {
            *error = QCoreApplication::translate("TrafficEditor", "\"status\" must be a number from 100 to 999");
            return false;
        }
        if (status != item->status && !o.contains(QStringLiteral("reason")))
            item->reason = reasonPhrase(status);
        item->status = status;
    }
    if (o.contains(QStringLiteral("reason")))
        item->reason = o.value(QStringLiteral("reason")).toString();
    if (o.contains(QStringLiteral("version")))
        item->version = o.value(QStringLiteral("version")).toString();
    return headersFromJson(o.value(QStringLiteral("headers")), &item->headers, error)
           && getBody(o, QStringLiteral("body"), &item->body, error);
}

} // namespace

QString reasonPhrase(int status)
{
    switch (status) {
    case 200: return QStringLiteral("OK");
    case 201: return QStringLiteral("Created");
    case 204: return QStringLiteral("No Content");
    case 301: return QStringLiteral("Moved Permanently");
    case 302: return QStringLiteral("Found");
    case 304: return QStringLiteral("Not Modified");
    case 307: return QStringLiteral("Temporary Redirect");
    case 308: return QStringLiteral("Permanent Redirect");
    case 400: return QStringLiteral("Bad Request");
    case 401: return QStringLiteral("Unauthorized");
    case 403: return QStringLiteral("Forbidden");
    case 404: return QStringLiteral("Not Found");
    case 410: return QStringLiteral("Gone");
    case 429: return QStringLiteral("Too Many Requests");
    case 500: return QStringLiteral("Internal Server Error");
    case 502: return QStringLiteral("Bad Gateway");
    case 503: return QStringLiteral("Service Unavailable");
    case 504: return QStringLiteral("Gateway Timeout");
    default: return status < 400 ? QStringLiteral("OK") : QStringLiteral("Error");
    }
}

QJsonObject toEvent(const EditItem &item)
{
    QJsonObject ev;
    ev.insert(QStringLiteral("version"), kVersion);
    ev.insert(QStringLiteral("stage"), stageKey(item.stage));
    ev.insert(QStringLiteral("rule"), item.ruleName);
    const bool tls = item.url.startsWith(QLatin1String("https:"), Qt::CaseInsensitive)
                     || item.url.startsWith(QLatin1String("wss:"), Qt::CaseInsensitive);
    ev.insert(QStringLiteral("connection"), QJsonObject{
        {QStringLiteral("id"), double(item.connection)},
        {QStringLiteral("source"), item.gateway ? QStringLiteral("gateway") : QStringLiteral("local")},
        {QStringLiteral("app"), item.app},
        {QStringLiteral("host"), item.host},
        {QStringLiteral("port"), int(item.port)},
        {QStringLiteral("tls"), tls},
    });
    switch (item.stage) {
    case EditStage::Request: {
        QJsonObject r{
            {QStringLiteral("method"), item.method},
            {QStringLiteral("url"), item.url},
            {QStringLiteral("path"), item.target},
            {QStringLiteral("version"), item.version},
            {QStringLiteral("headers"), headersToJson(item.headers)},
        };
        putBody(&r, QStringLiteral("body"), item.body);
        ev.insert(QStringLiteral("request"), r);
        break;
    }
    case EditStage::Response: {
        ev.insert(QStringLiteral("request"), QJsonObject{{QStringLiteral("method"), item.method}, {QStringLiteral("url"), item.url}});
        QJsonObject r{
            {QStringLiteral("status"), item.status},
            {QStringLiteral("reason"), item.reason},
            {QStringLiteral("version"), item.version},
            {QStringLiteral("headers"), headersToJson(item.headers)},
        };
        putBody(&r, QStringLiteral("body"), item.body);
        ev.insert(QStringLiteral("response"), r);
        break;
    }
    case EditStage::WsSend:
    case EditStage::WsReceive: {
        ev.insert(QStringLiteral("request"), QJsonObject{{QStringLiteral("url"), item.url}});
        QJsonObject m{{QStringLiteral("type"), item.wsText ? QStringLiteral("text") : QStringLiteral("binary")}};
        if (item.wsText) {
            m.insert(QStringLiteral("data"), QString::fromUtf8(item.body));
            m.insert(QStringLiteral("isBase64Encoded"), false);
        } else {
            m.insert(QStringLiteral("data"), QString::fromLatin1(item.body.toBase64()));
            m.insert(QStringLiteral("isBase64Encoded"), true);
        }
        ev.insert(QStringLiteral("message"), m);
        break;
    }
    }
    return ev;
}

QJsonObject toContext(const QString &rule, int timeoutMs)
{
    return QJsonObject{{QStringLiteral("rule"), rule}, {QStringLiteral("timeoutMs"), timeoutMs}};
}

bool applyResult(const QJsonValue &result, const EditItem &item, EditResult *out, QString *error)
{
    *out = EditResult{};
    if (result.isNull() || result.isUndefined())
        return true;
    if (!result.isObject()) {
        *error = QCoreApplication::translate("TrafficEditor", "the result must be an object or null");
        return false;
    }
    const QJsonObject r = result.toObject();
    const QString key = item.isHttp() ? (item.stage == EditStage::Request ? QStringLiteral("request") : QStringLiteral("response"))
                                      : QStringLiteral("message");
    QString action = r.value(QStringLiteral("action")).toString();
    if (action.isEmpty())
        action = r.contains(key) ? QStringLiteral("replace") : QStringLiteral("pass");

    if (action == QLatin1String("pass"))
        return true;
    if (action == QLatin1String("drop")) {
        out->kind = EditResult::Drop;
        return true;
    }
    if (action == QLatin1String("respond")) {
        if (!item.isHttp()) {
            *error = QCoreApplication::translate("TrafficEditor", "\"respond\" is for HTTP requests and responses");
            return false;
        }
        EditItem resp;
        resp.stage = EditStage::Response;
        resp.status = 200;
        resp.reason = reasonPhrase(200);
        resp.method = item.method;
        resp.url = item.url;
        resp.noBody = item.stage == EditStage::Response && item.noBody;
        if (!readResponse(r.value(QStringLiteral("response")).toObject(), &resp, error))
            return false;
        out->kind = item.stage == EditStage::Request ? EditResult::Respond : EditResult::Replace;
        out->item = resp;
        return true;
    }
    if (action != QLatin1String("replace")) {
        *error = QCoreApplication::translate("TrafficEditor", "unknown action \"%1\"").arg(action);
        return false;
    }

    const QJsonValue v = r.value(key);
    if (!v.isObject()) {
        *error = QCoreApplication::translate("TrafficEditor", "\"replace\" needs a \"%1\" object").arg(key);
        return false;
    }
    const QJsonObject o = v.toObject();
    EditItem next = item;
    if (item.stage == EditStage::Request) {
        if (o.contains(QStringLiteral("method")))
            next.method = o.value(QStringLiteral("method")).toString();
        if (o.contains(QStringLiteral("path")))
            next.target = o.value(QStringLiteral("path")).toString();
        if (o.contains(QStringLiteral("version")))
            next.version = o.value(QStringLiteral("version")).toString();
        if (next.method.isEmpty() || next.method.contains(u' ') || next.target.isEmpty() || next.target.contains(u' ')) {
            *error = QCoreApplication::translate("TrafficEditor", "\"method\" and \"path\" must be non-empty and without spaces");
            return false;
        }
        if (!headersFromJson(o.value(QStringLiteral("headers")), &next.headers, error)
            || !getBody(o, QStringLiteral("body"), &next.body, error))
            return false;
    } else if (item.stage == EditStage::Response) {
        if (!readResponse(o, &next, error))
            return false;
    } else {
        if (o.contains(QStringLiteral("type")))
            next.wsText = o.value(QStringLiteral("type")).toString() != QLatin1String("binary");
        if (!getBody(o, QStringLiteral("data"), &next.body, error))
            return false;
    }
    if (!sameMessage(item, next)) {
        out->kind = EditResult::Replace;
        out->item = next;
    }
    return true;
}

} // namespace editscript

namespace scriptbackend {

QStringList languages()
{
    return {QStringLiteral("javascript")};
}

QString displayName(const QString &language)
{
    if (language == QLatin1String("javascript"))
        return QStringLiteral("JavaScript");
    return language;
}

std::unique_ptr<ScriptBackend> create(const QString &language)
{
    if (language == QLatin1String("javascript"))
        return std::make_unique<JsScriptBackend>();
    return nullptr;
}

} // namespace scriptbackend
