#pragma once

#include "Capture.h"
#include "TrafficEditor.h"

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QString>

#include <functional>
#include <memory>

// What a TrafficStream knows of its connection.
struct StreamContext {
    TrafficEditor::Source source = TrafficEditor::Source::Local;
    quint64 connection = 0;   // capture id
    QString app;              // program name, or the gateway client
    QString appPath;
    QString host;             // target host name, or address
    quint16 port = 0;
    bool tls = false;         // the bytes are decrypted TLS (https, wss)
    Capture *capture = nullptr;   // told which rules act on the connection
};

// Intercept and modify on one connection. The relay (or the gateway) feeds it
// what each side sends; it splits the bytes into HTTP/1.x messages (and, after
// an upgrade, WebSocket messages), asks the TrafficEditor about the ones a rule
// matches, and hands on what is to be forwarded through onOutput, in order.
//
// Messages no rule acts on are forwarded as they arrive, without being held;
// a matched message is collected whole first. While one is held (a breakpoint,
// a script) what follows it in that direction waits behind it, and holding()
// tells the caller to stop reading that side meanwhile. A request dropped with
// an error response gets that response in its place among the server's, so
// pipelined requests stay paired with their responses. Anything that is not
// HTTP passes through untouched.
class TrafficStream : public QObject {
public:
    TrafficStream(TrafficEditor *editor, const StreamContext &ctx, QObject *parent = nullptr);

    // Bytes from the client (Up) or the server (Down).
    void feed(CaptureDir from, const QByteArray &data);
    // That side has finished sending: a response delimited by the close ends,
    // and whatever is incomplete is passed on as it is.
    void eof(CaptureDir from);
    // A message from that side awaits a decision; stop reading it meanwhile.
    bool holding(CaptureDir from) const;
    // Output still waits behind a held message in that direction.
    bool hasQueued(CaptureDir from) const { return !side(from).out.isEmpty(); }

    // Bytes to forward: Up toward the server, Down toward the client.
    std::function<void(CaptureDir, const QByteArray &)> onOutput;
    // A drop rule closes the connection.
    std::function<void()> onClose;
    // A held message was settled: read again, finish a pending close.
    std::function<void()> onResumed;

    static constexpr int kMaxMessage = 16 * 1024 * 1024;   // larger ones pass unchanged

private:
    struct Slot {
        bool ready = true;
        QByteArray bytes;
    };
    // A request sent (or about to be) that a response will answer.
    struct Expect {
        QString method;
        QString url;
        bool wsUpgrade = false;
        bool resolved = true;      // forwarded or dropped (not held)
        bool synthetic = false;    // dropped: answered with syntheticBytes
        QByteArray syntheticBytes;
    };
    enum class Mode { Detect, Head, Body, Pass, Ws };
    enum class Body { None, Length, Chunked, UntilClose };
    enum class Chunk { Size, Data, DataEnd, Trailer };
    struct Side {
        CaptureDir dir = CaptureDir::Up;
        Mode mode = Mode::Head;
        QByteArray in;
        // The HTTP message in progress.
        Body body = Body::None;
        qint64 left = 0;
        Chunk chunk = Chunk::Size;
        bool buffering = false;
        QByteArray headOut;      // the head as forwarded
        QByteArray rawBody;      // the body as received
        QByteArray decoded;      // the body without its chunked framing
        EditItem item;
        std::shared_ptr<const EditRule> rule;
        std::shared_ptr<Expect> exp;
        // WebSocket.
        int wsOpcode = 0;
        bool wsMsgPass = false;  // this message passes unchanged (compressed, too big)
        QByteArray wsRaw, wsPayload;
        QList<std::shared_ptr<Slot>> out;
    };

    Side &side(CaptureDir d) { return d == CaptureDir::Up ? m_up : m_down; }
    const Side &side(CaptureDir d) const { return d == CaptureDir::Up ? m_up : m_down; }
    void process(Side &s);
    bool parseHead(Side &s);
    bool consumeBody(Side &s);
    void takeBody(Side &s, const QByteArray &raw, const QByteArray &decoded);
    void endMessage(Side &s);
    void resetMessage(Side &s);
    void submit(Side &s);
    void settle(CaptureDir dir, const std::shared_ptr<Slot> &slot, const QByteArray &original, const EditItem &item,
                const EditRule &rule, const std::shared_ptr<Expect> &exp, const EditResult &r);
    bool processWs(Side &s);
    void submitWs(Side &s, const std::shared_ptr<const EditRule> &rule);
    void startWs(const QString &url);
    void passAll();
    void toPass(Side &s);
    void drainSynthetic();
    void emitTo(Side &s, const QByteArray &bytes);
    void flush(Side &s);
    void closeNow();
    void logAction(const EditItem &item, const QString &what) const;
    QString describe(const EditItem &item) const;

    TrafficEditor *m_editor;
    StreamContext m_ctx;
    Side m_up, m_down;
    QList<std::shared_ptr<Expect>> m_expect;
    QString m_wsUrl;
    bool m_closed = false;
};

// Helpers, public for the tests.
namespace trafficstream {
QByteArray wsFrame(int opcode, const QByteArray &payload, bool mask);
QByteArray errorResponse(int status);
} // namespace trafficstream
