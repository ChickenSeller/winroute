#pragma once

#include <QJsonObject>
#include <QJsonValue>
#include <QString>
#include <QStringList>

#include <memory>

struct EditItem;
struct EditResult;

// The scripting interface of intercept and modify, the same for every
// language: like a serverless function, a script defines one entry point,
//
//     handler(event, context) -> result
//
// that gets the message as plain data and returns what to do with it as plain
// data (JSON values both ways; nothing is changed in place). The event and the
// result are described in docs/modify-script.md; editscript::toEvent() and
// editscript::applyResult() are their one implementation, so a language only
// has to run a function on JSON.
//
// event = {
//   "version": 1,
//   "stage": "request" | "response" | "ws_send" | "ws_receive",
//   "rule": "<rule name>",
//   "connection": { "id", "source": "local" | "gateway", "app", "host", "port", "tls" },
//   "request":  { "method", "url", "path", "version", "headers": [[name, value], ...],
//                 "body", "isBase64Encoded" },        // at "response": method and url only
//   "response": { "status", "reason", "version", "headers", "body", "isBase64Encoded" },
//   "message":  { "type": "text" | "binary", "data", "isBase64Encoded" }
// }
// context = { "rule", "timeoutMs" }
//
// result = null (or nothing)                      -> pass on unchanged
//        | { "action": "pass" }
//        | { "action": "drop" }                    -> as the rule's drop setting says
//        | { "action": "replace", "request" | "response" | "message": { fields to change } }
//        | { "action": "respond", "response": { "status", "reason", "headers", "body", "isBase64Encoded" } }
//                                                  -> at "request": answer without asking the server
namespace editscript {

constexpr int kVersion = 1;

QJsonObject toEvent(const EditItem &item);
QJsonObject toContext(const QString &rule, int timeoutMs);
// Turns a handler's result into what to do with `item`; false with *error
// when the result cannot be used (the message then passes unchanged).
bool applyResult(const QJsonValue &result, const EditItem &item, EditResult *out, QString *error);
// "OK", "Not Found"...
QString reasonPhrase(int status);

} // namespace editscript

// One scripting language. An instance lives in the script thread and runs one
// call at a time; interrupt() may be called from any thread.
class ScriptBackend {
public:
    virtual ~ScriptBackend() = default;
    // Calls the script's handler; false with *error when it could not be
    // compiled, has no handler, threw, or was interrupted.
    virtual bool invoke(const QString &code, const QJsonObject &event, const QJsonObject &context,
                        QJsonValue *result, QString *error) = 0;
    // Stops the call in progress (it then fails).
    virtual void interrupt() = 0;
    // Compiles a script without running a message through it: empty, or the error.
    virtual QString check(const QString &code) = 0;
    // Starting points for a script, for each kind of use. `stages` (EditStage
    // flags) says which stages a template is meant for; the first is the
    // general one, for any stage.
    struct Template {
        QString title;
        int stages = 15;
        QString code;
    };
    virtual QList<Template> templates() const = 0;
};

namespace scriptbackend {
// The languages there are: their keys ("javascript") and names for display.
QStringList languages();
QString displayName(const QString &language);
// A new backend for a language, or null when there is none.
std::unique_ptr<ScriptBackend> create(const QString &language);
} // namespace scriptbackend
