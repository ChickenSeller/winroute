#pragma once

#include "HttpParse.h"
#include "ScriptBackend.h"

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QMutex>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QThread>

#include <atomic>
#include <functional>
#include <memory>

// Intercept and modify ("改包"): HTTP requests and responses and WebSocket
// messages of the connections the capture records (HTTPS once decrypted) are
// matched against an ordered list of rules; the first match decides what
// happens to the message: pass it on unchanged, drop it, hold it at a
// breakpoint for the user to edit, or hand it to a JavaScript function.
//
// TrafficEditor holds the rules, the breakpoints waiting for the user and the
// script engine. It is shared by the relay and the proxy gateway threads and
// the UI; every public function is thread-safe. The per-connection parsing is
// TrafficStream's.

enum class EditStage : int {
    Request = 1,     // HTTP request, client -> server
    Response = 2,    // HTTP response, server -> client
    WsSend = 4,      // WebSocket message, client -> server
    WsReceive = 8,   // WebSocket message, server -> client
};

enum class EditAction { Pass, Drop, Breakpoint, Script };

// What dropping a message does: answer the client with an error response of
// its own (an HTTP request, or a response replaced; WebSocket messages are
// just left out), or close the connection.
enum class DropMode { Respond, Close };

struct EditRule {
    bool enabled = true;
    QString name;
    bool local = true;          // this computer's connections
    bool gateway = true;        // the proxy gateway's
    QString applications;       // rule syntax ("chrome.exe; *\\steam*"); empty: any
    QString urls;               // wildcards, ";" separated; without "://" the scheme is ignored; empty: any
    QString methods;            // "GET; POST"; empty: any (HTTP stages only)
    int stages = int(EditStage::Request);   // EditStage flags
    EditAction action = EditAction::Breakpoint;
    DropMode dropMode = DropMode::Respond;
    int dropStatus = 403;       // the status of the response a drop sends
    QString scriptLanguage = QStringLiteral("javascript");   // for EditAction::Script
    QString script;             // its handler(event, context); see ScriptBackend.h
};

// A message held for a decision: an HTTP request or response, or a WebSocket
// message (its payload in `body`).
struct EditItem {
    quint64 id = 0;
    EditStage stage = EditStage::Request;
    bool gateway = false;       // from the proxy gateway
    QString app;                // program, or the gateway client
    QString host;               // the connection's target host (or address)
    quint16 port = 0;
    quint64 connection = 0;     // capture id of the connection
    QString ruleName;
    qint64 timeMs = 0;

    // HTTP. For a response, method and url are those of its request.
    QString method;
    QString url;                // full URL, for display and matching
    QString target;             // request-target as sent ("/path?query")
    QString version = QStringLiteral("HTTP/1.1");
    int status = 0;
    QString reason;
    QList<HttpHeader> headers;
    bool noBody = false;        // a response that carries no body (HEAD, 1xx, 204, 304)

    // HTTP body, or the WebSocket payload.
    QByteArray body;
    bool wsText = false;        // WebSocket: a text message (else binary)

    bool isHttp() const { return stage == EditStage::Request || stage == EditStage::Response; }
    QString header(const QString &name) const;
    void setHeader(const QString &name, const QString &value);   // replaces all of that name
    void removeHeader(const QString &name);

    // The HTTP message as bytes: start line, headers, body. Content-Length is
    // set for the body (and Transfer-Encoding dropped) unless the message
    // carries no body.
    QByteArray serialize() const;
    // The head as editable text ("GET /x HTTP/1.1\nHost: a\n..."), and back.
    QString headText() const;
    bool setHeadText(const QString &text, QString *error);
};

struct EditResult {
    enum Kind {
        Pass,      // send the message on unchanged
        Replace,   // send `item` instead
        Drop,      // as the rule's drop mode says
        Respond,   // a request: answer it with the response `item`, without the server
    };
    Kind kind = Pass;
    EditItem item;   // for Replace and Respond
};

class ScriptRunner;

class TrafficEditor : public QObject {
    Q_OBJECT
public:
    enum class Source { Local, Gateway };

    explicit TrafficEditor(QObject *parent = nullptr);
    ~TrafficEditor() override;

    void setEnabled(Source source, bool on);
    bool enabled(Source source) const;
    bool anyEnabled() const { return enabled(Source::Local) || enabled(Source::Gateway); }

    void setRules(const QList<EditRule> &rules);
    QList<EditRule> rules() const;
    static QList<EditRule> loadRules();
    static void saveRules(const QList<EditRule> &rules);
    // Rules as a JSON file, for export and import: {"format":
    // "winroute-modify-rules", "version": 1, "rules": [...]}. rulesFromJson
    // fails (with a message in *error) on anything that is not such a file.
    static QByteArray rulesToJson(const QList<EditRule> &rules);
    static bool rulesFromJson(const QByteArray &data, QList<EditRule> *rules, QString *error);

    // The first enabled rule for the message, or null. `method` is ignored for
    // WebSocket stages.
    std::shared_ptr<const EditRule> match(Source source, EditStage stage, const QString &app, const QString &appPath,
                                          const QString &method, const QString &url) const;
    // Whether a rule that does more than pass could act on any of `stages` of
    // this URL (to ask for uncompressed responses, or plain WebSocket frames).
    bool mayAct(Source source, int stages, const QString &app, const QString &appPath, const QString &url) const;

    // Decides a message by its rule. `done` is called once, in `context`'s
    // thread, possibly before process() returns (Pass, Drop); not at all if
    // `context` is destroyed first.
    void process(const EditRule &rule, EditItem item, QObject *context, std::function<void(const EditResult &)> done);

    // Breakpoints (for the UI).
    QList<EditItem> pending() const;
    void resolve(quint64 id, const EditResult &result);
    void resolveAll(EditResult::Kind kind);
    // A connection went away: its held messages are forgotten.
    void cancel(const QList<quint64> &ids);
    // Seconds a breakpoint waits before passing the message on unchanged.
    static constexpr int kBreakpointTimeoutSec = 300;

    // Compiles a script, for checking it in the editor: empty, or the error.
    static QString checkScript(const QString &language, const QString &script);
    // Starting points for scripts (ScriptBackend::templates), and the one that
    // fits a rule's stages best.
    static QList<ScriptBackend::Template> scriptTemplates(const QString &language);
    static QString scriptTemplate(const QString &language, int stages = 15);
    static constexpr int kScriptTimeoutMs = 2000;

signals:
    void pendingChanged();   // a breakpoint was added or settled

private:
    struct Held {
        EditItem item;
        QPointer<QObject> context;
        std::function<void(const EditResult &)> done;
        qint64 deadlineMs = 0;
    };
    static void deliver(QObject *context, std::function<void(const EditResult &)> done, const EditResult &r);
    void expire();

    mutable QMutex m_mutex;
    std::atomic<bool> m_local{false}, m_gateway{false};
    std::shared_ptr<const QList<EditRule>> m_rules;
    QHash<quint64, Held> m_held;
    QList<quint64> m_heldOrder;
    std::atomic<quint64> m_nextId{1};
    QThread m_scriptThread;
    ScriptRunner *m_runner = nullptr;
};

QString editStageText(EditStage stage);
