#include "JsScriptBackend.h"
#include "Logger.h"

#include <QCoreApplication>
#include <QJSEngine>
#include <QJsonArray>
#include <QJsonDocument>

// Exposed to scripts as __wrHost, for console.log().
class JsScriptHost : public QObject {
    Q_OBJECT
public:
    QString rule;
    Q_INVOKABLE void log(const QString &text)
    {
        logNormal(QCoreApplication::translate("TrafficEditor", "Modify rule %1 script: %2").arg(rule, text));
    }
};

namespace {

const char *kPrelude = R"JS(
var console = {
    log: function () {
        __wrHost.log(Array.prototype.map.call(arguments, function (a) {
            return (typeof a === 'object' && a !== null) ? JSON.stringify(a) : String(a);
        }).join(' '));
    }
};
console.info = console.warn = console.error = console.debug = console.log;
function __wrInvoke(handler, event, context) {
    var r = handler(JSON.parse(event), JSON.parse(context));
    return r === undefined ? 'null' : JSON.stringify(r);
}
)JS";

// The script runs inside a function, so its top-level names stay its own.
QString wrap(const QString &code)
{
    return QStringLiteral("(function () {\n") + code
           + QStringLiteral("\n;return typeof handler === 'function' ? handler : null; })");
}

QString errorText(const QJSValue &e)
{
    const int line = e.property(QStringLiteral("lineNumber")).toInt();
    return line > 1 ? QCoreApplication::translate("TrafficEditor", "%1 (line %2)").arg(e.toString()).arg(line - 1)
                    : e.toString();
}

QString noHandler()
{
    return QCoreApplication::translate("TrafficEditor", "The script does not define handler(event, context).");
}

} // namespace

JsScriptBackend::JsScriptBackend() = default;

JsScriptBackend::~JsScriptBackend()
{
    m_compiled.clear();
    delete m_engine.load();
}

QJSEngine *JsScriptBackend::engine()
{
    if (QJSEngine *e = m_engine.load())
        return e;
    auto *js = new QJSEngine;
    js->evaluate(QString::fromUtf8(kPrelude));
    m_host = new JsScriptHost;
    m_host->setParent(js);
    js->setObjectOwnership(m_host, QJSEngine::CppOwnership);
    js->globalObject().setProperty(QStringLiteral("__wrHost"), js->newQObject(m_host));
    m_engine = js;
    return js;
}

const JsScriptBackend::Compiled &JsScriptBackend::compile(const QString &code)
{
    auto it = m_compiled.find(code);
    if (it != m_compiled.end())
        return *it;
    Compiled c;
    const QJSValue fn = engine()->evaluate(wrap(code), QStringLiteral("script"));
    const QJSValue handler = fn.isError() ? fn : fn.call();
    if (handler.isError())
        c.error = errorText(handler);
    else if (!handler.isCallable())
        c.error = noHandler();
    else
        c.handler = handler;
    return *m_compiled.insert(code, c);
}

bool JsScriptBackend::invoke(const QString &code, const QJsonObject &event, const QJsonObject &context,
                             QJsonValue *result, QString *error)
{
    const Compiled &c = compile(code);
    if (!c.error.isEmpty()) {
        *error = c.error;
        return false;
    }
    QJSEngine *js = engine();
    m_host->rule = context.value(QStringLiteral("rule")).toString();
    const QJSValue r = js->globalObject().property(QStringLiteral("__wrInvoke")).call({
        c.handler,
        QString::fromUtf8(QJsonDocument(event).toJson(QJsonDocument::Compact)),
        QString::fromUtf8(QJsonDocument(context).toJson(QJsonDocument::Compact)),
    });
    if (js->isInterrupted()) {
        js->setInterrupted(false);
        *error = QCoreApplication::translate("TrafficEditor", "the script ran too long and was stopped");
        return false;
    }
    if (r.isError()) {
        *error = errorText(r);
        return false;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson("[" + r.toString().toUtf8() + "]", &pe);
    if (pe.error != QJsonParseError::NoError) {
        *error = QCoreApplication::translate("TrafficEditor", "the result is not JSON: %1").arg(pe.errorString());
        return false;
    }
    *result = doc.array().at(0);
    return true;
}

void JsScriptBackend::interrupt()
{
    if (QJSEngine *js = m_engine.load())
        js->setInterrupted(true);
}

QString JsScriptBackend::check(const QString &code)
{
    // A throwaway engine, so the check runs none of the rules' state.
    JsScriptBackend probe;
    return probe.compile(code).error;
}

QList<ScriptBackend::Template> JsScriptBackend::templates() const
{
    const int http = 1 | 2, request = 1, ws = 4 | 8;
    QList<Template> out;

    out.append({QCoreApplication::translate("TrafficEditor", "All stages, with the full interface"), 15,
                QStringLiteral(R"JS(// handler(event, context) is called for each message the rule matches.
//
// event.stage: "request", "response", "ws_send" or "ws_receive"
// event.connection: { id, source, app, host, port, tls }
// event.request:  { method, url, path, version, headers, body, isBase64Encoded }
// event.response: { status, reason, version, headers, body, isBase64Encoded }
// event.message:  { type: "text" | "binary", data, isBase64Encoded }
// headers is a list of [name, value].
//
// Return:
//   null                                     pass the message on unchanged
//   { action: "drop" }                       drop it (as the rule's drop setting says)
//   { action: "replace", request: {...} }    change it (response / message likewise);
//                                            fields left out stay as they are
//   { action: "respond", response: {...} }   answer a request without the server
// console.log() writes to the WinRoute log.

function handler(event, context) {
    console.log(context.rule, event.stage, event.request.url);
    return null;
}
)JS")});

    out.append({QCoreApplication::translate("TrafficEditor", "HTTP: change requests and responses"), http,
                QStringLiteral(R"JS(// HTTP requests and responses.
//
// event.stage: "request" or "response"
// event.request:  { method, url, path, version, headers, body, isBase64Encoded }
//                 (at "response": method and url only)
// event.response: { status, reason, version, headers, body, isBase64Encoded }
// headers is a list of [name, value]; a body that is not UTF-8 text is base64.
//
// Return null to pass the message on unchanged, { action: "drop" } to drop it,
// or { action: "replace", request: {...} } / { action: "replace", response: {...} }
// with only the fields to change. Content-Length is set for a new body.

function getHeader(headers, name) {
    name = name.toLowerCase();
    for (var i = 0; i < headers.length; i++)
        if (headers[i][0].toLowerCase() === name)
            return headers[i][1];
    return null;
}

function setHeader(headers, name, value) {
    var lower = name.toLowerCase();
    return headers.filter(function (h) { return h[0].toLowerCase() !== lower; }).concat([[name, value]]);
}

function handler(event, context) {
    if (event.stage === "request") {
        var req = event.request;
        // Add a header to the request.
        return { action: "replace", request: { headers: setHeader(req.headers, "X-Debug", "1") } };
    }

    if (event.stage === "response") {
        var res = event.response;
        var type = getHeader(res.headers, "Content-Type") || "";
        if (res.isBase64Encoded || type.indexOf("json") < 0)
            return null;
        try {
            var data = JSON.parse(res.body);
            // Change the JSON, for example: data.vip = true;
            return { action: "replace", response: { body: JSON.stringify(data) } };
        } catch (e) {
            console.log("not JSON:", event.request.url);
            return null;
        }
    }
    return null;
}
)JS")});

    out.append({QCoreApplication::translate("TrafficEditor", "HTTP: answer requests without the server (mock)"), request,
                QStringLiteral(R"JS(// Answers requests itself: the request is not sent to the server, and the
// client gets the response returned here. Requests this does not answer
// go on as usual.
//
// event.request: { method, url, path, version, headers, body, isBase64Encoded }

function handler(event, context) {
    if (event.stage !== "request")
        return null;
    var req = event.request;
    if (req.method === "GET" && req.path.indexOf("/api/config") === 0) {
        return {
            action: "respond",
            response: {
                status: 200,
                headers: [["Content-Type", "application/json; charset=utf-8"]],
                body: JSON.stringify({ debug: true })
            }
        };
    }
    return null;
}
)JS")});

    out.append({QCoreApplication::translate("TrafficEditor", "WebSocket: change or drop messages"), ws,
                QStringLiteral(R"JS(// WebSocket messages, both ways.
//
// event.stage: "ws_send" (from the client) or "ws_receive" (from the server)
// event.request.url: the WebSocket's URL
// event.message: { type: "text" | "binary", data, isBase64Encoded }
//                (binary data is base64)
//
// Return null to pass the message on unchanged, { action: "drop" } to leave it
// out, or { action: "replace", message: { data: "..." } } to change it.

function handler(event, context) {
    var m = event.message;
    if (m.type !== "text")
        return null;

    if (event.stage === "ws_send")
        console.log("sent:", m.data);

    // Leave out messages from the server that contain "heartbeat".
    if (event.stage === "ws_receive" && m.data.indexOf("heartbeat") >= 0)
        return { action: "drop" };

    // Change a field of JSON messages.
    if (m.data.charAt(0) === "{") {
        try {
            var data = JSON.parse(m.data);
            // data.debug = true;
            return { action: "replace", message: { data: JSON.stringify(data) } };
        } catch (e) {
        }
    }
    return null;
}
)JS")});
    return out;
}

#include "JsScriptBackend.moc"
