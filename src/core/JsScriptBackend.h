#pragma once

#include "ScriptBackend.h"

#include <QHash>
#include <QJSValue>

#include <atomic>

class QJSEngine;
class JsScriptHost;

// JavaScript through Qt's QJSEngine (ECMAScript 7). The script defines
// `function handler(event, context)`; event and result cross as JSON text, so
// the script sees plain objects and returns one. console.log() writes to the
// WinRoute log.
class JsScriptBackend : public ScriptBackend {
public:
    JsScriptBackend();
    ~JsScriptBackend() override;

    bool invoke(const QString &code, const QJsonObject &event, const QJsonObject &context,
                QJsonValue *result, QString *error) override;
    void interrupt() override;
    QString check(const QString &code) override;
    QList<Template> templates() const override;

private:
    struct Compiled {
        QJSValue handler;
        QString error;
    };
    QJSEngine *engine();
    // The handler of a script, compiled once.
    const Compiled &compile(const QString &code);

    std::atomic<QJSEngine *> m_engine{nullptr};
    JsScriptHost *m_host = nullptr;
    QHash<QString, Compiled> m_compiled;   // by script text
};
