#include "TrafficEditor.h"
#include "Logger.h"
#include "ScriptBackend.h"
#include "RuleEngine.h"
#include "Utils.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QSet>

#include <map>
#include <QSettings>
#include <QTimer>

// --- EditItem --------------------------------------------------------------

QString EditItem::header(const QString &name) const
{
    for (const HttpHeader &h : headers)
        if (h.name.compare(name, Qt::CaseInsensitive) == 0)
            return h.value;
    return QString();
}

void EditItem::setHeader(const QString &name, const QString &value)
{
    bool set = false;
    for (int i = 0; i < headers.size();) {
        if (headers[i].name.compare(name, Qt::CaseInsensitive) == 0) {
            if (set) {
                headers.removeAt(i);
                continue;
            }
            headers[i].value = value;   // keeps its place in the head
            set = true;
        }
        ++i;
    }
    if (!set)
        headers.append({name, value});
}

void EditItem::removeHeader(const QString &name)
{
    for (int i = headers.size() - 1; i >= 0; --i)
        if (headers[i].name.compare(name, Qt::CaseInsensitive) == 0)
            headers.removeAt(i);
}

QByteArray EditItem::serialize() const
{
    QByteArray out;
    if (stage == EditStage::Request)
        out = method.toLatin1() + ' ' + target.toUtf8() + ' ' + version.toLatin1() + "\r\n";
    else
        out = version.toLatin1() + ' ' + QByteArray::number(status) + ' ' + reason.toUtf8() + "\r\n";
    EditItem copy = *this;
    if (!noBody) {
        copy.removeHeader(QStringLiteral("Transfer-Encoding"));
        // A request without a body and without a length keeps it that way
        // (a GET with "Content-Length: 0" is legal but unusual).
        const bool hadLength = !header(QStringLiteral("Content-Length")).isEmpty()
                               || !header(QStringLiteral("Transfer-Encoding")).isEmpty();
        if (stage == EditStage::Request && body.isEmpty() && !hadLength)
            copy.removeHeader(QStringLiteral("Content-Length"));
        else
            copy.setHeader(QStringLiteral("Content-Length"), QString::number(body.size()));
    }
    for (const HttpHeader &h : copy.headers)
        out += h.name.toUtf8() + ": " + h.value.toUtf8() + "\r\n";
    out += "\r\n";
    if (!noBody)
        out += body;
    return out;
}

QString EditItem::headText() const
{
    QString out = stage == EditStage::Request ? QStringLiteral("%1 %2 %3").arg(method, target, version)
                                              : QStringLiteral("%1 %2 %3").arg(version).arg(status).arg(reason);
    for (const HttpHeader &h : headers)
        out += u'\n' + h.name + QStringLiteral(": ") + h.value;
    return out;
}

bool EditItem::setHeadText(const QString &text, QString *error)
{
    // Parsed into a copy, so a mistake changes nothing.
    EditItem next = *this;
    QStringList lines = text.split(u'\n');
    for (QString &l : lines)
        if (l.endsWith(u'\r'))
            l.chop(1);
    while (!lines.isEmpty() && lines.last().trimmed().isEmpty())
        lines.removeLast();
    if (lines.isEmpty()) {
        *error = QCoreApplication::translate("TrafficEditor", "The first line is missing.");
        return false;
    }
    const QString first = lines.first().trimmed();
    const qsizetype s1 = first.indexOf(u' ');
    const qsizetype s2 = s1 < 0 ? -1 : first.indexOf(u' ', s1 + 1);
    if (stage == EditStage::Request) {
        if (s1 <= 0 || s2 <= s1 + 1) {
            *error = QCoreApplication::translate("TrafficEditor", "The request line must read \"METHOD target HTTP/1.1\".");
            return false;
        }
        next.method = first.left(s1);
        next.target = first.mid(s1 + 1, s2 - s1 - 1);
        next.version = first.mid(s2 + 1).trimmed();
    } else {
        bool ok = false;
        const int code = first.mid(s1 + 1, s2 < 0 ? -1 : s2 - s1 - 1).toInt(&ok);
        if (s1 <= 0 || !ok || code < 100 || code > 999) {
            *error = QCoreApplication::translate("TrafficEditor", "The status line must read \"HTTP/1.1 200 OK\".");
            return false;
        }
        next.version = first.left(s1);
        next.status = code;
        next.reason = s2 < 0 ? QString() : first.mid(s2 + 1);
    }
    next.headers.clear();
    for (int i = 1; i < lines.size(); ++i) {
        const QString &l = lines[i];
        if (l.trimmed().isEmpty())
            continue;
        const qsizetype colon = l.indexOf(u':');
        if (colon <= 0 || l.left(colon).trimmed().contains(u' ')) {
            *error = QCoreApplication::translate("TrafficEditor", "Line %1 is not a header (\"Name: value\").").arg(i + 1);
            return false;
        }
        next.headers.append({l.left(colon).trimmed(), l.mid(colon + 1).trimmed()});
    }
    *this = next;
    return true;
}

QString editStageText(EditStage stage)
{
    switch (stage) {
    case EditStage::Request: return QCoreApplication::translate("TrafficEditor", "Request");
    case EditStage::Response: return QCoreApplication::translate("TrafficEditor", "Response");
    case EditStage::WsSend: return QCoreApplication::translate("TrafficEditor", "WebSocket sent");
    case EditStage::WsReceive: return QCoreApplication::translate("TrafficEditor", "WebSocket received");
    }
    return QString();
}

// --- Scripts ---------------------------------------------------------------

// Runs the rules' scripts in its own thread, one backend per language.
class ScriptRunner : public QObject {
public:
    std::atomic<qint64> callStartMs{0};

    EditResult run(const EditRule &rule, const EditItem &item)
    {
        std::unique_ptr<ScriptBackend> &backend = m_backends[rule.scriptLanguage];
        if (!backend)
            backend = scriptbackend::create(rule.scriptLanguage);
        if (!backend) {
            report(rule, QCoreApplication::translate("TrafficEditor", "there is no script language \"%1\"").arg(rule.scriptLanguage));
            return EditResult{};
        }
        QJsonValue result;
        QString error;
        m_current = backend.get();
        callStartMs = QDateTime::currentMSecsSinceEpoch();
        const bool ok = backend->invoke(rule.script, editscript::toEvent(item),
                                        editscript::toContext(rule.name, TrafficEditor::kScriptTimeoutMs), &result, &error);
        callStartMs = 0;
        m_current = nullptr;
        EditResult out;
        if (!ok || !editscript::applyResult(result, item, &out, &error)) {
            report(rule, error);
            return EditResult{};
        }
        return out;
    }

    void interrupt()
    {
        if (ScriptBackend *b = m_current.load())
            b->interrupt();
    }

private:
    // Logs a script's error once (until the script or the error changes).
    void report(const EditRule &rule, const QString &error)
    {
        const QString key = rule.name + u'\n' + rule.script + u'\n' + error;
        if (m_reported.contains(key))
            return;
        m_reported.insert(key);
        logError(QCoreApplication::translate("TrafficEditor", "Modify rule %1: script error, the message passes unchanged: %2")
                     .arg(rule.name, error));
    }

    std::map<QString, std::unique_ptr<ScriptBackend>> m_backends;
    std::atomic<ScriptBackend *> m_current{nullptr};
    QSet<QString> m_reported;
};

// --- TrafficEditor ---------------------------------------------------------

TrafficEditor::TrafficEditor(QObject *parent)
    : QObject(parent), m_rules(std::make_shared<const QList<EditRule>>())
{
    m_scriptThread.setObjectName("scripts");
    m_runner = new ScriptRunner;
    m_runner->moveToThread(&m_scriptThread);
    connect(&m_scriptThread, &QThread::finished, m_runner, &QObject::deleteLater);
    m_scriptThread.start();

    // Stops a script that runs too long, and passes breakpoints on whose time
    // is up or whose connection went away.
    auto *timer = new QTimer(this);
    timer->setInterval(250);
    connect(timer, &QTimer::timeout, this, [this] {
        const qint64 started = m_runner->callStartMs.load();
        if (started && QDateTime::currentMSecsSinceEpoch() - started > kScriptTimeoutMs)
            m_runner->interrupt();
        expire();
    });
    timer->start();
}

TrafficEditor::~TrafficEditor()
{
    m_scriptThread.quit();
    m_scriptThread.wait();
}

void TrafficEditor::setEnabled(Source source, bool on)
{
    (source == Source::Local ? m_local : m_gateway).store(on);
    if (!on) {
        // Messages held for this source go on unchanged.
        QList<quint64> ids;
        {
            QMutexLocker lock(&m_mutex);
            for (auto it = m_held.cbegin(); it != m_held.cend(); ++it)
                if (it->item.gateway == (source == Source::Gateway))
                    ids << it.key();
        }
        for (quint64 id : ids)
            resolve(id, EditResult{});
    }
}

bool TrafficEditor::enabled(Source source) const
{
    return (source == Source::Local ? m_local : m_gateway).load();
}

void TrafficEditor::setRules(const QList<EditRule> &rules)
{
    QMutexLocker lock(&m_mutex);
    m_rules = std::make_shared<const QList<EditRule>>(rules);
}

QList<EditRule> TrafficEditor::rules() const
{
    QMutexLocker lock(&m_mutex);
    return *m_rules;
}

static QString actionKey(EditAction a)
{
    switch (a) {
    case EditAction::Pass: return QStringLiteral("pass");
    case EditAction::Drop: return QStringLiteral("drop");
    case EditAction::Breakpoint: return QStringLiteral("breakpoint");
    case EditAction::Script: return QStringLiteral("script");
    }
    return QString();
}

QList<EditRule> TrafficEditor::loadRules()
{
    QSettings s = util::appSettings();
    QList<EditRule> out;
    const int n = s.beginReadArray(QStringLiteral("trafficEditor/rules"));
    for (int i = 0; i < n; ++i) {
        s.setArrayIndex(i);
        EditRule r;
        r.enabled = s.value(QStringLiteral("enabled"), true).toBool();
        r.name = s.value(QStringLiteral("name")).toString();
        r.local = s.value(QStringLiteral("local"), true).toBool();
        r.gateway = s.value(QStringLiteral("gateway"), true).toBool();
        r.applications = s.value(QStringLiteral("applications")).toString();
        r.urls = s.value(QStringLiteral("urls")).toString();
        r.methods = s.value(QStringLiteral("methods")).toString();
        r.stages = s.value(QStringLiteral("stages"), int(EditStage::Request)).toInt() & 15;
        const QString a = s.value(QStringLiteral("action")).toString();
        for (EditAction x : {EditAction::Pass, EditAction::Drop, EditAction::Breakpoint, EditAction::Script})
            if (a == actionKey(x))
                r.action = x;
        r.dropMode = s.value(QStringLiteral("dropMode")).toString() == QLatin1String("close") ? DropMode::Close : DropMode::Respond;
        r.dropStatus = qBound(100, s.value(QStringLiteral("dropStatus"), 403).toInt(), 599);
        r.scriptLanguage = s.value(QStringLiteral("scriptLanguage"), QStringLiteral("javascript")).toString();
        r.script = s.value(QStringLiteral("script")).toString();
        if (r.stages == 0)
            r.stages = int(EditStage::Request);
        out << r;
    }
    s.endArray();
    return out;
}

void TrafficEditor::saveRules(const QList<EditRule> &rules)
{
    QSettings s = util::appSettings();
    s.remove(QStringLiteral("trafficEditor/rules"));
    s.beginWriteArray(QStringLiteral("trafficEditor/rules"), int(rules.size()));
    for (int i = 0; i < rules.size(); ++i) {
        const EditRule &r = rules[i];
        s.setArrayIndex(i);
        s.setValue(QStringLiteral("enabled"), r.enabled);
        s.setValue(QStringLiteral("name"), r.name);
        s.setValue(QStringLiteral("local"), r.local);
        s.setValue(QStringLiteral("gateway"), r.gateway);
        s.setValue(QStringLiteral("applications"), r.applications);
        s.setValue(QStringLiteral("urls"), r.urls);
        s.setValue(QStringLiteral("methods"), r.methods);
        s.setValue(QStringLiteral("stages"), r.stages);
        s.setValue(QStringLiteral("action"), actionKey(r.action));
        s.setValue(QStringLiteral("dropMode"), r.dropMode == DropMode::Close ? QStringLiteral("close") : QStringLiteral("respond"));
        s.setValue(QStringLiteral("dropStatus"), r.dropStatus);
        s.setValue(QStringLiteral("scriptLanguage"), r.scriptLanguage);
        s.setValue(QStringLiteral("script"), r.script);
    }
    s.endArray();
}

static const char kRulesFormat[] = "winroute-modify-rules";

static const QList<QPair<EditStage, QString>> &stageKeys()
{
    static const QList<QPair<EditStage, QString>> keys = {
        {EditStage::Request, QStringLiteral("request")},
        {EditStage::Response, QStringLiteral("response")},
        {EditStage::WsSend, QStringLiteral("ws_send")},
        {EditStage::WsReceive, QStringLiteral("ws_receive")},
    };
    return keys;
}

QByteArray TrafficEditor::rulesToJson(const QList<EditRule> &rules)
{
    QJsonArray list;
    for (const EditRule &r : rules) {
        QJsonArray stages;
        for (const auto &[stage, key] : stageKeys())
            if (r.stages & int(stage))
                stages << key;
        QJsonObject o;
        o[QStringLiteral("name")] = r.name;
        o[QStringLiteral("enabled")] = r.enabled;
        o[QStringLiteral("local")] = r.local;
        o[QStringLiteral("gateway")] = r.gateway;
        o[QStringLiteral("applications")] = r.applications;
        o[QStringLiteral("urls")] = r.urls;
        o[QStringLiteral("methods")] = r.methods;
        o[QStringLiteral("stages")] = stages;
        o[QStringLiteral("action")] = actionKey(r.action);
        o[QStringLiteral("dropMode")] = r.dropMode == DropMode::Close ? QStringLiteral("close") : QStringLiteral("respond");
        o[QStringLiteral("dropStatus")] = r.dropStatus;
        o[QStringLiteral("scriptLanguage")] = r.scriptLanguage;
        o[QStringLiteral("script")] = r.script;
        list << o;
    }
    QJsonObject root;
    root[QStringLiteral("format")] = QLatin1String(kRulesFormat);
    root[QStringLiteral("version")] = 1;
    root[QStringLiteral("rules")] = list;
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

bool TrafficEditor::rulesFromJson(const QByteArray &data, QList<EditRule> *rules, QString *error)
{
    auto fail = [error](const QString &message) {
        if (error)
            *error = message;
        return false;
    };
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(data, &pe);
    if (pe.error != QJsonParseError::NoError)
        return fail(QCoreApplication::translate("TrafficEditor", "Not valid JSON: %1 (at byte %2)")
                        .arg(pe.errorString()).arg(pe.offset));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("format")).toString() != QLatin1String(kRulesFormat))
        return fail(QCoreApplication::translate("TrafficEditor", "This is not a WinRoute modify rules file."));
    if (root.value(QStringLiteral("version")).toInt() > 1)
        return fail(QCoreApplication::translate("TrafficEditor",
                                                "The file was written by a newer WinRoute (format version %1).")
                        .arg(root.value(QStringLiteral("version")).toInt()));
    QList<EditRule> out;
    for (const QJsonValue &v : root.value(QStringLiteral("rules")).toArray()) {
        const QJsonObject o = v.toObject();
        EditRule r;
        r.name = o.value(QStringLiteral("name")).toString();
        r.enabled = o.value(QStringLiteral("enabled")).toBool(true);
        r.local = o.value(QStringLiteral("local")).toBool(true);
        r.gateway = o.value(QStringLiteral("gateway")).toBool(true);
        r.applications = o.value(QStringLiteral("applications")).toString();
        r.urls = o.value(QStringLiteral("urls")).toString();
        r.methods = o.value(QStringLiteral("methods")).toString();
        r.stages = 0;
        for (const QJsonValue &s : o.value(QStringLiteral("stages")).toArray())
            for (const auto &[stage, key] : stageKeys())
                if (s.toString() == key)
                    r.stages |= int(stage);
        if (r.stages == 0)
            r.stages = int(EditStage::Request);
        const QString a = o.value(QStringLiteral("action")).toString();
        for (EditAction x : {EditAction::Pass, EditAction::Drop, EditAction::Breakpoint, EditAction::Script})
            if (a == actionKey(x))
                r.action = x;
        r.dropMode = o.value(QStringLiteral("dropMode")).toString() == QLatin1String("close") ? DropMode::Close
                                                                                               : DropMode::Respond;
        r.dropStatus = qBound(100, o.value(QStringLiteral("dropStatus")).toInt(403), 599);
        r.scriptLanguage = o.value(QStringLiteral("scriptLanguage")).toString(QStringLiteral("javascript"));
        r.script = o.value(QStringLiteral("script")).toString();
        out << r;
    }
    *rules = out;
    return true;
}

static bool urlMatches(const QString &patterns, const QString &url)
{
    if (patterns.trimmed().isEmpty())
        return true;
    const qsizetype sep = url.indexOf(QLatin1String("://"));
    const QString noScheme = sep < 0 ? url : url.mid(sep + 3);
    for (const QString &p : util::splitList(patterns))
        if (util::wildcardMatch(p, p.contains(QLatin1String("://")) ? url : noScheme))
            return true;
    return false;
}

static bool ruleMatches(const EditRule &r, TrafficEditor::Source source, int stages, const QString &app,
                        const QString &appPath, const QString &method, const QString &url)
{
    if (!r.enabled || !(r.stages & stages))
        return false;
    if (!(source == TrafficEditor::Source::Local ? r.local : r.gateway))
        return false;
    if (!r.applications.trimmed().isEmpty() && !RuleEngine::matchAppList(util::splitList(r.applications), appPath, app))
        return false;
    if (!method.isEmpty() && !r.methods.trimmed().isEmpty()) {
        bool ok = false;
        for (const QString &m : util::splitList(r.methods))
            ok = ok || m.compare(method, Qt::CaseInsensitive) == 0;
        if (!ok)
            return false;
    }
    return urlMatches(r.urls, url);
}

std::shared_ptr<const EditRule> TrafficEditor::match(Source source, EditStage stage, const QString &app, const QString &appPath,
                                                     const QString &method, const QString &url) const
{
    std::shared_ptr<const QList<EditRule>> rules;
    {
        QMutexLocker lock(&m_mutex);
        rules = m_rules;
    }
    const bool http = stage == EditStage::Request || stage == EditStage::Response;
    for (const EditRule &r : *rules)
        if (ruleMatches(r, source, int(stage), app, appPath, http ? method : QString(), url))
            return std::make_shared<const EditRule>(r);
    return nullptr;
}

bool TrafficEditor::mayAct(Source source, int stages, const QString &app, const QString &appPath, const QString &url) const
{
    std::shared_ptr<const QList<EditRule>> rules;
    {
        QMutexLocker lock(&m_mutex);
        rules = m_rules;
    }
    for (const EditRule &r : *rules)
        if (r.action != EditAction::Pass && ruleMatches(r, source, stages, app, appPath, QString(), url))
            return true;
    return false;
}

void TrafficEditor::deliver(QObject *context, std::function<void(const EditResult &)> done, const EditResult &r)
{
    if (!context || !done)
        return;
    QMetaObject::invokeMethod(context, [done, r] { done(r); }, Qt::QueuedConnection);
}

void TrafficEditor::process(const EditRule &rule, EditItem item, QObject *context, std::function<void(const EditResult &)> done)
{
    item.ruleName = rule.name;
    item.timeMs = QDateTime::currentMSecsSinceEpoch();
    switch (rule.action) {
    case EditAction::Pass:
        done(EditResult{});
        return;
    case EditAction::Drop: {
        EditResult r;
        r.kind = EditResult::Drop;
        done(r);
        return;
    }
    case EditAction::Script: {
        QPointer<QObject> ctx(context);
        QMetaObject::invokeMethod(m_runner, [this, rule, item, ctx, done] {
            const EditResult r = m_runner->run(rule, item);
            deliver(ctx, done, r);
        }, Qt::QueuedConnection);
        return;
    }
    case EditAction::Breakpoint: {
        item.id = m_nextId++;
        {
            QMutexLocker lock(&m_mutex);
            Held h;
            h.item = item;
            h.context = context;
            h.done = std::move(done);
            h.deadlineMs = item.timeMs + qint64(kBreakpointTimeoutSec) * 1000;
            m_held.insert(item.id, h);
            m_heldOrder << item.id;
        }
        emit pendingChanged();
        return;
    }
    }
}

QList<EditItem> TrafficEditor::pending() const
{
    QMutexLocker lock(&m_mutex);
    QList<EditItem> out;
    for (quint64 id : m_heldOrder)
        out << m_held.value(id).item;
    return out;
}

void TrafficEditor::resolve(quint64 id, const EditResult &result)
{
    Held h;
    {
        QMutexLocker lock(&m_mutex);
        if (!m_held.contains(id))
            return;
        h = m_held.take(id);
        m_heldOrder.removeOne(id);
    }
    deliver(h.context, h.done, result);
    emit pendingChanged();
}

void TrafficEditor::resolveAll(EditResult::Kind kind)
{
    QList<quint64> ids;
    {
        QMutexLocker lock(&m_mutex);
        ids = m_heldOrder;
    }
    EditResult r;
    r.kind = kind;
    for (quint64 id : ids)
        resolve(id, r);
}

void TrafficEditor::cancel(const QList<quint64> &ids)
{
    bool any = false;
    {
        QMutexLocker lock(&m_mutex);
        for (quint64 id : ids)
            if (m_held.remove(id)) {
                m_heldOrder.removeOne(id);
                any = true;
            }
    }
    if (any)
        emit pendingChanged();
}

void TrafficEditor::expire()
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QList<quint64> late, gone;
    {
        QMutexLocker lock(&m_mutex);
        for (auto it = m_held.cbegin(); it != m_held.cend(); ++it) {
            if (!it->context)
                gone << it.key();
            else if (now >= it->deadlineMs)
                late << it.key();
        }
    }
    if (!gone.isEmpty())
        cancel(gone);
    for (quint64 id : late) {
        logNormal(QCoreApplication::translate("TrafficEditor", "Breakpoint not answered in %1 seconds; the message passes unchanged")
                      .arg(kBreakpointTimeoutSec));
        resolve(id, EditResult{});
    }
}

QString TrafficEditor::checkScript(const QString &language, const QString &script)
{
    std::unique_ptr<ScriptBackend> b = scriptbackend::create(language);
    return b ? b->check(script) : QCoreApplication::translate("TrafficEditor", "there is no script language \"%1\"").arg(language);
}

QList<ScriptBackend::Template> TrafficEditor::scriptTemplates(const QString &language)
{
    std::unique_ptr<ScriptBackend> b = scriptbackend::create(language);
    return b ? b->templates() : QList<ScriptBackend::Template>();
}

QString TrafficEditor::scriptTemplate(const QString &language, int stages)
{
    // The first template made for exactly these stages, else the general one.
    const QList<ScriptBackend::Template> all = scriptTemplates(language);
    for (const ScriptBackend::Template &t : all)
        if (t.stages == stages)
            return t.code;
    return all.isEmpty() ? QString() : all.first().code;
}
