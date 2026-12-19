#include "TrafficStream.h"
#include "HttpParse.h"
#include "Logger.h"

#include <QCoreApplication>
#include <QRandomGenerator>

namespace trafficstream {

QByteArray wsFrame(int opcode, const QByteArray &payload, bool mask)
{
    QByteArray f;
    f.append(char(0x80 | (opcode & 0x0f)));
    const quint64 n = quint64(payload.size());
    const char maskBit = mask ? char(0x80) : char(0);
    if (n < 126) {
        f.append(char(maskBit | char(n)));
    } else if (n <= 0xffff) {
        f.append(char(maskBit | 126));
        f.append(char(n >> 8));
        f.append(char(n & 0xff));
    } else {
        f.append(char(maskBit | 127));
        for (int i = 7; i >= 0; --i)
            f.append(char((n >> (8 * i)) & 0xff));
    }
    if (!mask)
        return f + payload;
    const quint32 k = QRandomGenerator::global()->generate();
    const char key[4] = {char(k >> 24), char(k >> 16), char(k >> 8), char(k)};
    f.append(key, 4);
    QByteArray body = payload;
    for (qsizetype i = 0; i < body.size(); ++i)
        body[i] = char(body[i] ^ key[i % 4]);
    return f + body;
}

QByteArray errorResponse(int status)
{
    QByteArray reason;
    switch (status) {
    case 400: reason = "Bad Request"; break;
    case 401: reason = "Unauthorized"; break;
    case 403: reason = "Forbidden"; break;
    case 404: reason = "Not Found"; break;
    case 410: reason = "Gone"; break;
    case 429: reason = "Too Many Requests"; break;
    case 500: reason = "Internal Server Error"; break;
    case 502: reason = "Bad Gateway"; break;
    case 503: reason = "Service Unavailable"; break;
    case 504: reason = "Gateway Timeout"; break;
    default: reason = status < 300 ? "OK" : "Blocked"; break;
    }
    const QByteArray body = status == 204 || status == 304 ? QByteArray() : QByteArray("Blocked by WinRoute\n");
    QByteArray out = "HTTP/1.1 " + QByteArray::number(status) + ' ' + reason + "\r\n";
    if (status != 204 && status != 304)
        out += "Content-Type: text/plain; charset=utf-8\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n";
    return out + "\r\n" + body;
}

} // namespace trafficstream

namespace {

bool headerHas(const EditItem &item, const char *name, const char *token)
{
    return item.header(QLatin1String(name)).contains(QLatin1String(token), Qt::CaseInsensitive);
}

// The head of a message as bytes, as it stands (no length fix-up).
QByteArray headBytes(const EditItem &item)
{
    QByteArray out = item.stage == EditStage::Request
                         ? item.method.toLatin1() + ' ' + item.target.toUtf8() + ' ' + item.version.toLatin1() + "\r\n"
                         : item.version.toLatin1() + ' ' + QByteArray::number(item.status) + ' ' + item.reason.toUtf8() + "\r\n";
    for (const HttpHeader &h : item.headers)
        out += h.name.toUtf8() + ": " + h.value.toUtf8() + "\r\n";
    return out + "\r\n";
}

// "HTTP/1.1 200 OK" or "GET / HTTP/1.1" plus header lines, into an item.
bool parseStartAndHeaders(const QByteArray &head, bool request, EditItem *item)
{
    const QList<QByteArray> lines = head.split('\n');
    QByteArray first = lines.value(0);
    if (first.endsWith('\r'))
        first.chop(1);
    const qsizetype s1 = first.indexOf(' ');
    const qsizetype s2 = s1 < 0 ? -1 : first.indexOf(' ', s1 + 1);
    if (request) {
        if (s1 <= 0 || s2 <= s1 + 1 || !first.mid(s2 + 1).startsWith("HTTP/"))
            return false;
        item->stage = EditStage::Request;
        item->method = QString::fromLatin1(first.left(s1));
        item->target = QString::fromUtf8(first.mid(s1 + 1, s2 - s1 - 1));
        item->version = QString::fromLatin1(first.mid(s2 + 1));
    } else {
        if (s1 <= 0 || !first.startsWith("HTTP/"))
            return false;
        bool ok = false;
        const int code = first.mid(s1 + 1, s2 < 0 ? -1 : s2 - s1 - 1).toInt(&ok);
        if (!ok || code < 100 || code > 999)
            return false;
        item->stage = EditStage::Response;
        item->version = QString::fromLatin1(first.left(s1));
        item->status = code;
        item->reason = s2 < 0 ? QString() : QString::fromUtf8(first.mid(s2 + 1));
    }
    item->headers.clear();
    for (int i = 1; i < lines.size(); ++i) {
        QByteArray l = lines[i];
        if (l.endsWith('\r'))
            l.chop(1);
        if (l.isEmpty())
            continue;
        const qsizetype colon = l.indexOf(':');
        if (colon <= 0)
            return false;
        item->headers.append({QString::fromLatin1(l.left(colon).trimmed()), QString::fromUtf8(l.mid(colon + 1).trimmed())});
    }
    return true;
}

// The ws:// or wss:// form of an http(s) URL.
QString wsUrlOf(const QString &url)
{
    if (url.startsWith(QLatin1String("https://"), Qt::CaseInsensitive))
        return QStringLiteral("wss://") + url.mid(8);
    if (url.startsWith(QLatin1String("http://"), Qt::CaseInsensitive))
        return QStringLiteral("ws://") + url.mid(7);
    return url;
}

} // namespace

TrafficStream::TrafficStream(TrafficEditor *editor, const StreamContext &ctx, QObject *parent)
    : QObject(parent), m_editor(editor), m_ctx(ctx)
{
    m_up.dir = CaptureDir::Up;
    m_up.mode = Mode::Detect;
    m_down.dir = CaptureDir::Down;
}

void TrafficStream::feed(CaptureDir from, const QByteArray &data)
{
    if (m_closed || data.isEmpty())
        return;
    Side &s = side(from);
    s.in += data;
    process(s);
}

void TrafficStream::eof(CaptureDir from)
{
    if (m_closed)
        return;
    Side &s = side(from);
    process(s);
    if (s.mode == Mode::Body && s.body == Body::UntilClose) {
        endMessage(s);
        return;
    }
    // Whatever is incomplete goes on as it is.
    if (s.mode == Mode::Body && s.buffering) {
        emitTo(s, s.headOut + s.rawBody);
        resetMessage(s);
    }
    if (s.mode == Mode::Ws && !s.wsRaw.isEmpty()) {
        emitTo(s, s.wsRaw);
        s.wsRaw.clear();
        s.wsPayload.clear();
    }
    emitTo(s, s.in);
    s.in.clear();
}

bool TrafficStream::holding(CaptureDir from) const
{
    for (const auto &slot : side(from).out)
        if (!slot->ready)
            return true;
    return false;
}

void TrafficStream::emitTo(Side &s, const QByteArray &bytes)
{
    if (m_closed || bytes.isEmpty())
        return;
    if (s.out.isEmpty()) {
        if (onOutput)
            onOutput(s.dir, bytes);
        return;
    }
    auto slot = std::make_shared<Slot>();
    slot->bytes = bytes;
    s.out << slot;
}

void TrafficStream::flush(Side &s)
{
    while (!m_closed && !s.out.isEmpty() && s.out.first()->ready) {
        const QByteArray b = s.out.takeFirst()->bytes;
        if (!b.isEmpty() && onOutput)
            onOutput(s.dir, b);
    }
}

void TrafficStream::closeNow()
{
    if (m_closed)
        return;
    m_closed = true;
    if (onClose)
        onClose();
}

void TrafficStream::process(Side &s)
{
    while (!m_closed) {
        switch (s.mode) {
        case Mode::Pass:
            emitTo(s, s.in);
            s.in.clear();
            return;
        case Mode::Detect:
            // Up only: is the client speaking HTTP?
            if (s.in.size() < 16 && !s.in.contains(' ') && !s.in.contains('\n'))
                return;
            if (!looksLikeHttpRequest(s.in)) {
                passAll();
                continue;
            }
            s.mode = Mode::Head;
            continue;
        case Mode::Head:
            if (s.in.isEmpty())
                return;
            if (s.dir == CaptureDir::Down && m_up.mode == Mode::Detect) {
                passAll();   // the server spoke first: not HTTP
                continue;
            }
            if (s.dir == CaptureDir::Down)
                drainSynthetic();
            if (!parseHead(s))
                return;
            continue;
        case Mode::Body:
            if (!consumeBody(s))
                return;
            continue;
        case Mode::Ws:
            if (!processWs(s))
                return;
            continue;
        }
    }
}

void TrafficStream::passAll()
{
    toPass(m_up);
    toPass(m_down);
}

void TrafficStream::toPass(Side &s)
{
    if (s.mode == Mode::Pass)
        return;
    if (s.mode == Mode::Body && s.buffering)
        emitTo(s, s.headOut + s.rawBody);
    if (s.mode == Mode::Ws && !s.wsRaw.isEmpty())
        emitTo(s, s.wsRaw);
    resetMessage(s);
    s.wsRaw.clear();
    s.wsPayload.clear();
    s.mode = Mode::Pass;
    if (!s.in.isEmpty()) {
        emitTo(s, s.in);
        s.in.clear();
    }
}

void TrafficStream::resetMessage(Side &s)
{
    s.mode = s.mode == Mode::Body ? Mode::Head : s.mode;
    s.body = Body::None;
    s.left = 0;
    s.chunk = Chunk::Size;
    s.buffering = false;
    s.headOut.clear();
    s.rawBody.clear();
    s.decoded.clear();
    s.item = EditItem();
    s.rule.reset();
    s.exp.reset();
}

// Reads one head; false when more bytes are needed (or it all passes now).
bool TrafficStream::parseHead(Side &s)
{
    const qsizetype end = s.in.indexOf("\r\n\r\n");
    if (end < 0) {
        if (s.in.size() > 64 * 1024) {
            passAll();
            return true;
        }
        return false;
    }
    const QByteArray headRaw = s.in.left(end + 4);
    const bool request = s.dir == CaptureDir::Up;
    EditItem item;
    if (!parseStartAndHeaders(headRaw.left(end), request, &item)) {
        passAll();
        return true;
    }
    s.in.remove(0, end + 4);
    item.gateway = m_ctx.source == TrafficEditor::Source::Gateway;
    item.app = m_ctx.app;
    item.host = m_ctx.host;
    item.port = m_ctx.port;
    item.connection = m_ctx.connection;
    const TrafficEditor::Source src = m_ctx.source;

    if (request) {
        QString url;
        if (item.target.startsWith(QLatin1String("http://"), Qt::CaseInsensitive)
            || item.target.startsWith(QLatin1String("https://"), Qt::CaseInsensitive)) {
            url = item.target;
        } else {
            QString host = item.header(QStringLiteral("Host"));
            if (host.isEmpty()) {
                host = m_ctx.host.contains(u':') ? u'[' + m_ctx.host + u']' : m_ctx.host;
                if (m_ctx.port != (m_ctx.tls ? 443 : 80))
                    host += u':' + QString::number(m_ctx.port);
            }
            url = (m_ctx.tls ? QStringLiteral("https://") : QStringLiteral("http://")) + host + item.target;
        }
        item.url = url;
        auto exp = std::make_shared<Expect>();
        exp->method = item.method;
        exp->url = url;
        exp->wsUpgrade = headerHas(item, "Upgrade", "websocket");
        if (item.method.compare(QLatin1String("CONNECT"), Qt::CaseInsensitive) == 0) {
            emitTo(s, headRaw);
            passAll();
            return true;
        }
        m_expect << exp;

        bool changed = false;
        // Responses a rule may change are asked for uncompressed, and
        // WebSocket frames without compression, so they can be read.
        if (m_editor->mayAct(src, int(EditStage::Response), m_ctx.app, m_ctx.appPath, url)
            && !item.header(QStringLiteral("Accept-Encoding")).isEmpty()) {
            item.setHeader(QStringLiteral("Accept-Encoding"), QStringLiteral("identity"));
            changed = true;
        }
        if (exp->wsUpgrade && !item.header(QStringLiteral("Sec-WebSocket-Extensions")).isEmpty()
            && (m_editor->mayAct(src, int(EditStage::WsSend) | int(EditStage::WsReceive), m_ctx.app, m_ctx.appPath, url)
                || m_editor->mayAct(src, int(EditStage::WsSend) | int(EditStage::WsReceive), m_ctx.app, m_ctx.appPath, wsUrlOf(url)))) {
            item.removeHeader(QStringLiteral("Sec-WebSocket-Extensions"));
            changed = true;
        }
        s.rule = m_editor->match(src, EditStage::Request, m_ctx.app, m_ctx.appPath, item.method, url);
        s.buffering = s.rule && s.rule->action != EditAction::Pass;

        if (headerHas(item, "Transfer-Encoding", "chunked")) {
            s.body = Body::Chunked;
        } else if (!item.header(QStringLiteral("Content-Length")).isEmpty()) {
            bool ok = false;
            s.left = item.header(QStringLiteral("Content-Length")).toLongLong(&ok);
            if (!ok || s.left < 0) {
                emitTo(s, headRaw);
                passAll();
                return true;
            }
            s.body = s.left > 0 ? Body::Length : Body::None;
        } else {
            s.body = Body::None;
        }
        // A held request's body would wait for a "100 Continue"; answer it
        // here when nothing else is due to the client first.
        if (s.buffering && s.body != Body::None && headerHas(item, "Expect", "100-continue")) {
            item.removeHeader(QStringLiteral("Expect"));
            changed = true;
            if (m_expect.size() == 1 && m_down.mode == Mode::Head && m_down.in.isEmpty())
                emitTo(m_down, "HTTP/1.1 100 Continue\r\n\r\n");
        }
        s.exp = exp;
        s.headOut = changed ? headBytes(item) : headRaw;
    } else {
        // The request this answers.
        std::shared_ptr<Expect> exp = m_expect.isEmpty() ? std::make_shared<Expect>() : m_expect.first();
        item.method = exp->method;
        item.url = exp->url;
        if (item.status >= 100 && item.status < 200) {
            emitTo(s, headRaw);
            if (item.status == 101) {
                if (!m_expect.isEmpty())
                    m_expect.removeFirst();
                if (exp->wsUpgrade && headerHas(item, "Upgrade", "websocket"))
                    startWs(exp->url);
                else
                    passAll();
            }
            return true;   // an interim response: the real one follows
        }
        const bool noBody = item.method.compare(QLatin1String("HEAD"), Qt::CaseInsensitive) == 0
                            || item.status == 204 || item.status == 304;
        item.noBody = noBody;
        if (noBody) {
            s.body = Body::None;
        } else if (headerHas(item, "Transfer-Encoding", "chunked")) {
            s.body = Body::Chunked;
        } else if (!item.header(QStringLiteral("Content-Length")).isEmpty()) {
            bool ok = false;
            s.left = item.header(QStringLiteral("Content-Length")).toLongLong(&ok);
            if (!ok || s.left < 0) {
                emitTo(s, headRaw);
                passAll();
                return true;
            }
            s.body = s.left > 0 ? Body::Length : Body::None;
        } else {
            s.body = Body::UntilClose;
        }
        s.rule = m_editor->match(src, EditStage::Response, m_ctx.app, m_ctx.appPath, item.method, item.url);
        s.buffering = s.rule && s.rule->action != EditAction::Pass;
        s.exp = exp;
        s.headOut = headRaw;
    }
    s.item = item;
    if (!s.buffering)
        emitTo(s, s.headOut);
    if (s.body == Body::None) {
        endMessage(s);
    } else {
        s.mode = Mode::Body;
        s.chunk = Chunk::Size;
    }
    return true;
}

void TrafficStream::takeBody(Side &s, const QByteArray &raw, const QByteArray &decoded)
{
    if (!s.buffering) {
        emitTo(s, raw);
        return;
    }
    s.rawBody += raw;
    s.decoded += decoded;
    if (s.rawBody.size() > kMaxMessage) {
        s.item.ruleName = s.rule ? s.rule->name : QString();
        logAction(s.item, QCoreApplication::translate("TrafficStream", "over %1 MB, passed on unchanged").arg(kMaxMessage / (1024 * 1024)));
        emitTo(s, s.headOut + s.rawBody);
        s.buffering = false;
        s.rawBody.clear();
        s.decoded.clear();
    }
}

// Reads body bytes; false when more are needed.
bool TrafficStream::consumeBody(Side &s)
{
    switch (s.body) {
    case Body::None:
        endMessage(s);
        return true;
    case Body::UntilClose:
        if (s.in.isEmpty())
            return false;
        takeBody(s, s.in, s.in);
        s.in.clear();
        return false;
    case Body::Length: {
        if (s.in.isEmpty())
            return false;
        const qsizetype n = qsizetype(qMin<qint64>(s.left, s.in.size()));
        const QByteArray part = s.in.left(n);
        s.in.remove(0, n);
        s.left -= n;
        takeBody(s, part, part);
        if (s.left == 0)
            endMessage(s);
        return true;
    }
    case Body::Chunked:
        switch (s.chunk) {
        case Chunk::Size: {
            const qsizetype eol = s.in.indexOf("\r\n");
            if (eol < 0) {
                if (s.in.size() > 4096)
                    passAll();
                return s.mode == Mode::Pass;
            }
            QByteArray sizeText = s.in.left(eol);
            const qsizetype semi = sizeText.indexOf(';');
            if (semi >= 0)
                sizeText.truncate(semi);
            bool ok = false;
            const qint64 size = sizeText.trimmed().toLongLong(&ok, 16);
            if (!ok || size < 0) {
                passAll();
                return true;
            }
            takeBody(s, s.in.left(eol + 2), QByteArray());
            s.in.remove(0, eol + 2);
            s.left = size;
            s.chunk = size == 0 ? Chunk::Trailer : Chunk::Data;
            return true;
        }
        case Chunk::Data: {
            if (s.in.isEmpty())
                return false;
            const qsizetype n = qsizetype(qMin<qint64>(s.left, s.in.size()));
            const QByteArray part = s.in.left(n);
            s.in.remove(0, n);
            s.left -= n;
            takeBody(s, part, part);
            if (s.left == 0)
                s.chunk = Chunk::DataEnd;
            return true;
        }
        case Chunk::DataEnd:
            if (s.in.size() < 2)
                return false;
            takeBody(s, s.in.left(2), QByteArray());
            s.in.remove(0, 2);
            s.chunk = Chunk::Size;
            return true;
        case Chunk::Trailer: {
            const qsizetype eol = s.in.indexOf("\r\n");
            if (eol < 0)
                return false;
            takeBody(s, s.in.left(eol + 2), QByteArray());
            s.in.remove(0, eol + 2);
            if (eol == 0)
                endMessage(s);
            return true;
        }
        }
    }
    return false;
}

void TrafficStream::endMessage(Side &s)
{
    if (s.buffering) {
        submit(s);
    } else if (s.dir == CaptureDir::Down) {
        if (!m_expect.isEmpty() && m_expect.first() == s.exp)
            m_expect.removeFirst();
    }
    resetMessage(s);
    s.mode = Mode::Head;
    if (s.dir == CaptureDir::Down)
        drainSynthetic();
}

// Hands a whole message to the editor; its slot in the output keeps its place.
void TrafficStream::submit(Side &s)
{
    auto slot = std::make_shared<Slot>();
    slot->ready = false;
    s.out << slot;
    EditItem item = s.item;
    item.body = s.decoded;
    item.ruleName = s.rule->name;
    const QByteArray original = s.headOut + s.rawBody;
    const std::shared_ptr<const EditRule> rule = s.rule;
    const std::shared_ptr<Expect> exp = s.exp;
    const CaptureDir dir = s.dir;
    if (dir == CaptureDir::Up && exp)
        exp->resolved = false;
    if (dir == CaptureDir::Down && !m_expect.isEmpty() && m_expect.first() == exp)
        m_expect.removeFirst();
    if (rule->action == EditAction::Breakpoint)
        logAction(item, QCoreApplication::translate("TrafficStream", "held at a breakpoint"));
    m_editor->process(*rule, item, this, [this, dir, slot, original, item, rule, exp](const EditResult &r) {
        settle(dir, slot, original, item, *rule, exp, r);
    });
}

void TrafficStream::settle(CaptureDir dir, const std::shared_ptr<Slot> &slot, const QByteArray &original, const EditItem &item,
                           const EditRule &rule, const std::shared_ptr<Expect> &exp, const EditResult &r)
{
    if (m_closed)
        return;
    Side &s = side(dir);
    const bool ws = !item.isHttp();
    switch (r.kind) {
    case EditResult::Pass:
        slot->bytes = original;
        if (rule.action == EditAction::Breakpoint)
            logAction(item, QCoreApplication::translate("TrafficStream", "passed on unchanged"));
        break;
    case EditResult::Replace:
        if (ws) {
            slot->bytes = trafficstream::wsFrame(r.item.wsText ? 1 : 2, r.item.body, dir == CaptureDir::Up);
        } else {
            EditItem out = r.item;
            out.stage = item.stage;
            out.noBody = item.noBody;
            slot->bytes = out.serialize();
            if (exp && dir == CaptureDir::Up)
                exp->method = out.method;
        }
        logAction(item, QCoreApplication::translate("TrafficStream", "modified"));
        break;
    case EditResult::Respond:
        // Not sent to the server: the client gets this response in its turn.
        if (dir == CaptureDir::Up && exp) {
            EditItem resp = r.item;
            resp.stage = EditStage::Response;
            resp.noBody = item.method.compare(QLatin1String("HEAD"), Qt::CaseInsensitive) == 0
                          || resp.status == 204 || resp.status == 304;
            exp->synthetic = true;
            exp->syntheticBytes = resp.serialize();
            logAction(item, QCoreApplication::translate("TrafficStream", "answered with status %1 without the server").arg(resp.status));
        } else {
            slot->bytes = original;
        }
        break;
    case EditResult::Drop:
        if (rule.dropMode == DropMode::Close) {
            if (m_ctx.capture)
                m_ctx.capture->noteEdit(m_ctx.connection, rule.name, EditOutcome::Dropped);
            logAction(item, QCoreApplication::translate("TrafficStream", "dropped, connection closed"));
            closeNow();
            return;
        }
        if (ws) {
            logAction(item, QCoreApplication::translate("TrafficStream", "dropped"));
        } else if (dir == CaptureDir::Up) {
            // The client gets the error response in this request's turn.
            if (exp) {
                exp->synthetic = true;
                exp->syntheticBytes = trafficstream::errorResponse(rule.dropStatus);
            }
            logAction(item, QCoreApplication::translate("TrafficStream", "dropped, answered with status %1").arg(rule.dropStatus));
        } else {
            slot->bytes = trafficstream::errorResponse(rule.dropStatus);
            logAction(item, QCoreApplication::translate("TrafficStream", "replaced with status %1").arg(rule.dropStatus));
        }
        break;
    }
    if (exp && dir == CaptureDir::Up)
        exp->resolved = true;
    if (m_ctx.capture) {
        const EditOutcome outcome = r.kind == EditResult::Replace ? EditOutcome::Modified
                                    : r.kind == EditResult::Drop  ? EditOutcome::Dropped
                                    : r.kind == EditResult::Respond && dir == CaptureDir::Up ? EditOutcome::Answered
                                                                                             : EditOutcome::Passed;
        m_ctx.capture->noteEdit(m_ctx.connection, rule.name, outcome);
    }
    slot->ready = true;
    flush(s);
    if (dir == CaptureDir::Up)
        drainSynthetic();
    if (onResumed && !m_closed)
        onResumed();
}

// Sends the error responses of dropped requests that are next in line.
void TrafficStream::drainSynthetic()
{
    while (!m_expect.isEmpty() && m_down.mode == Mode::Head) {
        const std::shared_ptr<Expect> e = m_expect.first();
        if (!e->resolved || !e->synthetic)
            return;
        m_expect.removeFirst();
        emitTo(m_down, e->syntheticBytes);
    }
}

void TrafficStream::startWs(const QString &url)
{
    m_wsUrl = wsUrlOf(url);
    m_expect.clear();
    for (Side *s : {&m_up, &m_down}) {
        resetMessage(*s);
        const EditStage stage = s->dir == CaptureDir::Up ? EditStage::WsSend : EditStage::WsReceive;
        // Matching rules see the URL with its http(s) scheme as well as ws(s).
        const bool act = m_editor->mayAct(m_ctx.source, int(stage), m_ctx.app, m_ctx.appPath, m_wsUrl)
                         || m_editor->mayAct(m_ctx.source, int(stage), m_ctx.app, m_ctx.appPath, url);
        s->mode = act ? Mode::Ws : Mode::Pass;
    }
    // The client may have sent frames already (it should wait for the 101).
    if (!m_up.in.isEmpty())
        process(m_up);
}

// Reads one WebSocket frame; false when more bytes are needed.
bool TrafficStream::processWs(Side &s)
{
    if (s.in.size() < 2)
        return false;
    const quint8 b0 = quint8(s.in[0]), b1 = quint8(s.in[1]);
    qsizetype hl = 2;
    quint64 len = b1 & 0x7f;
    if (len == 126)
        hl += 2;
    else if (len == 127)
        hl += 8;
    const bool masked = b1 & 0x80;
    if (masked)
        hl += 4;
    if (s.in.size() < hl)
        return false;
    if (len == 126) {
        len = (quint64(quint8(s.in[2])) << 8) | quint8(s.in[3]);
    } else if (len == 127) {
        len = 0;
        for (int i = 0; i < 8; ++i)
            len = (len << 8) | quint8(s.in[2 + i]);
    }
    if (len > quint64(kMaxMessage)) {
        toPass(s);   // a frame this large passes, and so does the rest
        return true;
    }
    if (quint64(s.in.size()) < quint64(hl) + len)
        return false;
    const QByteArray frame = s.in.left(hl + qsizetype(len));
    s.in.remove(0, frame.size());
    const int opcode = b0 & 0x0f;
    const bool fin = b0 & 0x80;
    if (opcode & 0x08) {   // control frames go on at once
        emitTo(s, frame);
        return true;
    }
    QByteArray payload = frame.mid(hl);
    if (masked) {
        const char *key = frame.constData() + hl - 4;
        for (qsizetype i = 0; i < payload.size(); ++i)
            payload[i] = char(payload[i] ^ key[i % 4]);
    }
    if (opcode != 0) {   // a new message
        s.wsOpcode = opcode;
        s.wsRaw.clear();
        s.wsPayload.clear();
        s.wsMsgPass = b0 & 0x40;   // compressed: cannot be read
    } else if (s.wsOpcode == 0) {
        emitTo(s, frame);   // a continuation of nothing
        return true;
    }
    if (s.wsMsgPass) {
        emitTo(s, frame);
        if (fin) {
            s.wsMsgPass = false;
            s.wsOpcode = 0;
        }
        return true;
    }
    s.wsRaw += frame;
    s.wsPayload += payload;
    if (s.wsRaw.size() > kMaxMessage) {
        emitTo(s, s.wsRaw);
        s.wsRaw.clear();
        s.wsPayload.clear();
        s.wsMsgPass = !fin;
        if (fin)
            s.wsOpcode = 0;
        return true;
    }
    if (!fin)
        return true;
    const EditStage stage = s.dir == CaptureDir::Up ? EditStage::WsSend : EditStage::WsReceive;
    auto rule = m_editor->match(m_ctx.source, stage, m_ctx.app, m_ctx.appPath, QString(), m_wsUrl);
    if (rule && rule->action != EditAction::Pass)
        submitWs(s, rule);
    else
        emitTo(s, s.wsRaw);
    s.wsRaw.clear();
    s.wsPayload.clear();
    s.wsOpcode = 0;
    return true;
}

void TrafficStream::submitWs(Side &s, const std::shared_ptr<const EditRule> &rule)
{
    auto slot = std::make_shared<Slot>();
    slot->ready = false;
    s.out << slot;
    EditItem item;
    item.stage = s.dir == CaptureDir::Up ? EditStage::WsSend : EditStage::WsReceive;
    item.gateway = m_ctx.source == TrafficEditor::Source::Gateway;
    item.app = m_ctx.app;
    item.host = m_ctx.host;
    item.port = m_ctx.port;
    item.connection = m_ctx.connection;
    item.url = m_wsUrl;
    item.wsText = s.wsOpcode == 1;
    item.body = s.wsPayload;
    item.ruleName = rule->name;
    const QByteArray original = s.wsRaw;
    const CaptureDir dir = s.dir;
    if (rule->action == EditAction::Breakpoint)
        logAction(item, QCoreApplication::translate("TrafficStream", "held at a breakpoint"));
    m_editor->process(*rule, item, this, [this, dir, slot, original, item, rule](const EditResult &r) {
        settle(dir, slot, original, item, *rule, nullptr, r);
    });
}

QString TrafficStream::describe(const EditItem &item) const
{
    switch (item.stage) {
    case EditStage::Request:
        return QCoreApplication::translate("TrafficStream", "request %1 %2").arg(item.method, item.url);
    case EditStage::Response:
        return QCoreApplication::translate("TrafficStream", "response %1 to %2 %3").arg(item.status).arg(item.method, item.url);
    case EditStage::WsSend:
        return QCoreApplication::translate("TrafficStream", "WebSocket message sent to %1").arg(item.url);
    case EditStage::WsReceive:
        return QCoreApplication::translate("TrafficStream", "WebSocket message received from %1").arg(item.url);
    }
    return QString();
}

void TrafficStream::logAction(const EditItem &item, const QString &what) const
{
    logNormal(QCoreApplication::translate("TrafficStream", "%1 - modify rule %2: %3 %4").arg(m_ctx.app, item.ruleName, describe(item), what));
}
