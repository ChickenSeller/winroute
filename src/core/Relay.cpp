#include "Relay.h"
#include "ProxyDns.h"
#include "NetInterfaces.h"
#include "Capture.h"
#include "CertAuthority.h"
#include "DnsClient.h"
#include "Logger.h"
#include "TlsMitm.h"
#include "TlsHello.h"
#include "TrafficEditor.h"
#include "TrafficStream.h"
#include "UdpRelaySession.h"
#include "Utils.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QPointer>
#include <QRandomGenerator>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslSocket>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>
#include <QTimer>
#include <QtEndian>

#include <winsock2.h>
#include <ws2tcpip.h>

static constexpr qint64 kMaxBuffered = 4 * 1024 * 1024;
static constexpr int kChunk = 64 * 1024;
static constexpr int kConnectTimeoutMs = 20000;

static QString bytesText(qint64 n)
{
    if (n < 1024)
        return QCoreApplication::translate("Relay", "%1 bytes").arg(n);
    return QCoreApplication::translate("Relay", "%1 bytes (%2)").arg(n).arg(util::formatBytes(n));
}

// A QTcpServer that hands every accepted connection to the relay, which decides
// (before any byte is read) whether to terminate TLS for HTTPS decryption.
class RelayServer : public QTcpServer {
public:
    explicit RelayServer(Relay *relay, QObject *parent = nullptr) : QTcpServer(parent), m_relay(relay) {}

protected:
    void incomingConnection(qintptr socketDescriptor) override { m_relay->incomingConnection(socketDescriptor); }

private:
    Relay *m_relay;
};

// The application's local endpoint for an accepted socket, read straight from
// the OS so no data is consumed from the socket's buffer before we decide how
// to wrap it.
static bool peerEndpoint(qintptr fd, QHostAddress *addr, quint16 *port)
{
    sockaddr_storage ss{};
    int len = int(sizeof(ss));
    if (::getpeername(SOCKET(fd), reinterpret_cast<sockaddr *>(&ss), &len) != 0)
        return false;
    addr->setAddress(reinterpret_cast<sockaddr *>(&ss));
    if (ss.ss_family == AF_INET)
        *port = qFromBigEndian<quint16>(reinterpret_cast<sockaddr_in *>(&ss)->sin_port);
    else if (ss.ss_family == AF_INET6)
        *port = qFromBigEndian<quint16>(reinterpret_cast<sockaddr_in6 *>(&ss)->sin6_port);
    else
        return false;
    return true;
}

// One connection attempt: the hops to go through (empty = direct).
struct Attempt {
    QList<ProxyServer> hops;
    int timeoutMs = kConnectTimeoutMs;
    int redundancyProxyId = 0;   // set for redundancy chain members
    int recheckSec = 0;
};

class RelaySession : public QObject {
public:
    // decryptable: the client socket is a QSslSocket and the connection may be
    // decrypted; editable: its HTTP may be intercepted and modified. Either is
    // decided by the client's first bytes (a TLS handshake or not).
    RelaySession(Relay *relay, quint64 id, QTcpSocket *client, const RedirectInfo &info, bool decryptable = false,
                 bool editable = false)
        : QObject(relay), m_relay(relay), m_id(id), m_client(client), m_info(info), m_sniffing(decryptable || editable),
          m_canDecrypt(decryptable), m_canEdit(editable)
    {
        m_client->setParent(this);
        m_start = QDateTime::currentMSecsSinceEpoch();
        m_target.port = info.dstPort;
        m_target.host = info.hostname;
        if (!info.fakeIp)
            m_target.ip = info.dstAddr;
        // Who resolves the name (the rule's setting, else the profile's).
        const ActionType act = info.match.action.type;
        const bool viaProxy = act == ActionType::Proxy || act == ActionType::Chain;
        switch (info.resolver.kind) {
        case NameResolver::Exit:
            // A rule set to resolve through its proxy always sends the name.
            if (viaProxy && info.match.resolve == DnsResolve::Proxy && !m_target.host.isEmpty())
                m_target.ip = QHostAddress();
            break;
        case NameResolver::Local:
            m_resolveLocally = viaProxy;
            if (!info.fakeIp && viaProxy && info.match.resolve != DnsResolve::Inherit)
                m_target.host.clear();   // the address the application resolved
            break;
        case NameResolver::Proxy:
            if (info.fakeIp && !m_target.host.isEmpty())
                m_resolveVia = info.resolver.proxyId;   // looked up before connecting
            else if (info.match.resolve != DnsResolve::Inherit)
                m_target.host.clear();
            break;
        }
        m_targetText = info.hostname.isEmpty() ? util::formatEndpoint(info.dstAddr, info.dstPort)
                                               : QString("%1:%2").arg(info.hostname).arg(info.dstPort);
        connect(m_client, &QTcpSocket::readyRead, this, [this] { pump(m_client, m_upstream, &m_sent); });
        connect(m_client, &QTcpSocket::bytesWritten, this, [this] { pump(m_upstream, m_client, &m_received); });
        connect(m_client, &QTcpSocket::disconnected, this, [this] { onSideClosed(m_client); });
        connect(m_client, &QTcpSocket::errorOccurred, this, [this] { onSideClosed(m_client); });
    }

    quint64 id() const { return m_id; }
    qint64 sent() const { return m_sent; }
    qint64 received() const { return m_received; }
    bool trafficChanged()
    {
        const bool changed = m_sent != m_lastSent || m_received != m_lastReceived;
        m_lastSent = m_sent;
        m_lastReceived = m_received;
        return changed;
    }

    void start()
    {
        RuleEnginePtr rules = m_relay->rules();
        if (!rules) {
            finishWithError(QCoreApplication::translate("Relay", "no active profile"));
            return;
        }
        const Profile &profile = rules->profile();
        const RuleAction &action = m_info.match.action;
        switch (action.type) {
        case ActionType::Direct:
        case ActionType::Block:
            m_actionText = QCoreApplication::translate("Relay", "Direct");
            m_attempts << Attempt{};
            break;
        case ActionType::Proxy: {
            const ProxyServer *p = profile.proxyById(action.id);
            if (!p) {
                finishWithError(QCoreApplication::translate("Relay", "proxy server #%1 used by rule %2 does not exist").arg(action.id).arg(m_info.match.ruleName));
                return;
            }
            m_actionText = QString("%1:%2 %3").arg(p->address).arg(p->port).arg(proxyTypeToString(p->type));
            m_attempts << Attempt{{*p}};
            break;
        }
        case ActionType::Chain: {
            const ProxyChain *c = profile.chainById(action.id);
            if (!c) {
                finishWithError(QCoreApplication::translate("Relay", "proxy chain #%1 used by rule %2 does not exist").arg(action.id).arg(m_info.match.ruleName));
                return;
            }
            m_actionText = QCoreApplication::translate("Relay", "Chain %1").arg(c->name);
            QList<ProxyServer> members;
            for (const ChainMember &m : c->members)
                if (m.enabled)
                    if (const ProxyServer *p = profile.proxyById(m.proxyId))
                        members << *p;
            if (members.isEmpty()) {
                finishWithError(QCoreApplication::translate("Relay", "proxy chain %1 has no enabled proxy servers").arg(c->name));
                return;
            }
            if (c->type == ChainType::Simple) {
                m_attempts << Attempt{members};
            } else if (c->type == ChainType::Redundancy) {
                QList<Attempt> healthy, failed;
                for (const ProxyServer &p : members) {
                    Attempt a{{p}, qMax(1, c->redundancyTimeout) * 1000, p.id, c->redundancyRecheck ? c->redundancyRecheckSec : 0};
                    (m_relay->proxyFailed(p.id) ? failed : healthy) << a;
                }
                m_attempts << healthy << failed;
                if (c->redundancyDirectFallback)
                    m_attempts << Attempt{};
            } else {
                int index;
                if (c->lbSamePidSameProxy)
                    index = int(m_info.pid % quint32(members.size()));
                else
                    index = int(QRandomGenerator::global()->bounded(members.size()));
                m_attempts << Attempt{{members[index]}};
            }
            break;
        }
        }

        if (!action.interfaceId.isEmpty() && action.type != ActionType::Block)
            m_actionText = QCoreApplication::translate("Relay", "%1 via %2").arg(m_actionText, netif::displayName(action.interfaceId));

        ConnectionEvent ev;
        ev.id = m_id;
        ev.pid = m_info.pid;
        ev.appName = m_info.appName;
        ev.appPath = m_info.appPath;
        ev.target = m_targetText;
        ev.ruleName = m_info.match.ruleName;
        ev.actionText = m_actionText;
        ev.actionType = m_info.match.action.type;
        ev.v6 = m_info.srcAddr.protocol() == QAbstractSocket::IPv6Protocol;
        ev.startMs = m_start;
        emit m_relay->opened(ev);
        m_announced = true;
        noteCapture();
        logVerbose(QCoreApplication::translate("Relay", "%1 - %2 matching %3 rule : using %4").arg(m_info.appName, m_targetText, m_info.match.ruleName,
                                                                       action.type == ActionType::Direct ? QCoreApplication::translate("Relay", "direct connection") : m_actionText));
        // A connection that may be decrypted waits for the client's first
        // bytes (peeked, so the SSL engine still gets them): a TLS handshake is
        // decrypted, anything else passes as it is. The upstream connection is
        // made meanwhile.
        if (m_sniffing)
            startSniffing();
        if (m_finished)
            return;
        if (m_resolveVia)
            resolveThroughProxy(profile);
        else
            nextAttempt();
    }

    void abort()
    {
        if (m_client)
            m_client->abort();
        if (m_upstream)
            m_upstream->abort();
        finish();
    }

private:
    // Looks the target's name up through the resolver proxy, then connects to
    // the address it returned (directly, or with the address to the proxy).
    void resolveThroughProxy(const Profile &profile)
    {
        const QString via = ProxyDns::resolverName(profile, m_resolveVia);
        QPointer<RelaySession> self(this);
        m_relay->proxyDns()->resolve(profile, m_resolveVia, profile.options.dnsProxyServer, m_target.host,
                                     [self, via](const QList<QHostAddress> &addrs, const QString &err) {
            if (!self || self->m_finished)
                return;
            if (addrs.isEmpty()) {
                self->finishWithError(QCoreApplication::translate("Relay", "Could not resolve %1 through %2 - %3")
                                          .arg(self->m_target.host, via, err));
                return;
            }
            logVerbose(QCoreApplication::translate("Relay", "%1 - %2 resolved through %3 as %4")
                           .arg(self->m_info.appName, self->m_targetText, via, addrs.first().toString()));
            self->m_target.ip = addrs.first();
            self->m_target.host.clear();   // the proxy gets the address
            self->nextAttempt();
        });
    }

    void nextAttempt()
    {
        if (m_attemptIndex >= m_attempts.size()) {
            finishWithError(m_lastError);
            return;
        }
        const Attempt a = m_attempts[m_attemptIndex++];
        delete m_upstream;
        // For HTTPS decryption the upstream leg is a TLS client; the proxy
        // handshake still runs in the clear on it until startClientEncryption().
        m_upstream = (m_mitm || (m_sniffing && m_canDecrypt)) ? new QSslSocket(this) : new QTcpSocket(this);
        m_upstream->setSocketOption(QAbstractSocket::LowDelayOption, 1);
        auto *connector = new ProxyConnector(m_upstream, a.hops, m_target, m_relay->dns(), a.timeoutMs, this);
        connector->setInterface(m_info.match.action.interfaceId);
        connector->setResolveTargetLocally(m_resolveLocally && !a.hops.isEmpty());
        QObject::connect(connector, &ProxyConnector::connected, this, [this, connector, a](const QByteArray &leftover) {
            connector->deleteLater();
            const QString &iface = m_info.match.action.interfaceId;
            if (!iface.isEmpty() && connector->boundInterface().isEmpty())
                logNormal(QCoreApplication::translate("Relay", "%1 - %2 network adapter %3 is not available, connected through the system's default adapter")
                              .arg(m_info.appName, m_targetText, netif::displayName(iface)));
            onUpstreamReady(a, leftover);
        });
        QObject::connect(connector, &ProxyConnector::failed, this, [this, connector, a](const QString &err) {
            connector->deleteLater();
            m_lastError = err;
            if (a.redundancyProxyId) {
                m_relay->markProxyFailed(a.redundancyProxyId, a.recheckSec);
                if (m_attemptIndex < m_attempts.size())
                    logNormal(QCoreApplication::translate("Relay", "%1 - %2 %3, trying the next proxy in the chain").arg(m_info.appName, m_targetText, err));
            }
            if (m_client && m_client->state() == QAbstractSocket::ConnectedState)
                nextAttempt();
            else
                finish();
        });
        connector->start();
    }

    void onUpstreamReady(const Attempt &a, const QByteArray &leftover)
    {
        // The adapter the connection actually left through (to the target, or
        // to the first proxy), found from the socket's local address.
        const QString adapter = netif::nameForAddress(m_upstream->localAddress());
        // The rule it matched is named here too, as the "matching" line is
        // only written at the verbose level.
        const QString &rule = m_info.match.ruleName;
        if (a.hops.isEmpty())
            logNormal(QCoreApplication::translate("Relay", "%1 - %2 matching %3 rule : open directly, adapter %4")
                          .arg(m_info.appName, m_targetText, rule, adapter));
        else if (a.hops.size() == 1)
            logNormal(QCoreApplication::translate("Relay", "%1 - %2 matching %3 rule : open through proxy %4:%5 %6, adapter %7")
                          .arg(m_info.appName, m_targetText, rule, a.hops[0].address)
                          .arg(a.hops[0].port)
                          .arg(proxyTypeToString(a.hops[0].type), adapter));
        else
            logNormal(QCoreApplication::translate("Relay", "%1 - %2 matching %3 rule : open through %4, adapter %5")
                          .arg(m_info.appName, m_targetText, rule, m_actionText, adapter));
        if (!a.hops.isEmpty() && a.hops.size() == 1 && m_attempts.size() > 1)
            m_actionText = QString("%1 (%2:%3)").arg(m_actionText, a.hops[0].address).arg(a.hops[0].port);
        m_open = true;
        emit m_relay->statusChanged(m_id, "Open");

        connect(m_upstream, &QTcpSocket::disconnected, this, [this] { onSideClosed(m_upstream); });
        connect(m_upstream, &QTcpSocket::errorOccurred, this, [this] { onSideClosed(m_upstream); });

        if (m_sniffing) {
            if (leftover.isEmpty()) {
                // Still waiting for the client's first bytes. A server that
                // speaks first means this is not TLS from the client.
                m_upstreamWaiting = true;
                connect(m_upstream, &QTcpSocket::readyRead, this, [this] {
                    if (m_sniffing)
                        decide(false);
                });
                return;
            }
            m_sniffing = false;   // the proxy passed on server bytes already
        }
        wireUpstream(leftover);
    }

    // The upstream is open and the kind of connection known: TLS to decrypt,
    // or bytes to pass as they are.
    void wireUpstream(const QByteArray &leftover)
    {
        if (m_mitm) {
            // The TCP/proxy tunnel is up; now do TLS to the real server. Data is
            // pumped only once both the client and upstream handshakes finish.
            startUpstreamTls(leftover);
            return;
        }

        connect(m_upstream, &QTcpSocket::readyRead, this, [this] { pump(m_upstream, m_client, &m_received); });
        connect(m_upstream, &QTcpSocket::bytesWritten, this, [this] { pump(m_client, m_upstream, &m_sent); });
        if (!leftover.isEmpty() && m_client) {
            m_client->write(leftover);
            m_received += leftover.size();
            if (m_relay->m_capture && m_relay->m_capture->isEnabled())
                m_relay->m_capture->append(m_id, CaptureDir::Down, leftover, QDateTime::currentMSecsSinceEpoch());
        }
        pump(m_client, m_upstream, &m_sent);
        pump(m_upstream, m_client, &m_received);
        if (m_upstream->state() != QAbstractSocket::ConnectedState)
            onSideClosed(m_upstream);
    }

    // Watches the client's first bytes to decide whether to decrypt.
    void startSniffing()
    {
        connect(m_client, &QTcpSocket::readyRead, this, [this] { sniff(); });
        sniff();
    }

    void sniff()
    {
        if (!m_sniffing || !m_client)
            return;
        const tlshello::Result r = tlshello::startsWithTls(m_client->peek(2));
        if (r != tlshello::Result::NeedMore)
            decide(r == tlshello::Result::Done);
    }

    void decide(bool tls)
    {
        if (!m_sniffing || m_finished)
            return;
        m_sniffing = false;
        if (tls && m_canDecrypt) {
            m_mitm = true;
            startMitm();
        }
        // Plain HTTP, or HTTPS once decrypted, may be modified.
        if (m_canEdit && (m_mitm || !tls))
            createStream(m_mitm);
        if (m_upstreamWaiting) {
            m_upstreamWaiting = false;
            wireUpstream({});
        }
    }

    // Intercept and modify: the bytes go through a TrafficStream, which hands
    // on what is to be forwarded.
    void createStream(bool tls)
    {
        TrafficEditor *editor = m_relay->m_capture ? m_relay->m_capture->editor() : nullptr;
        if (!editor || !editor->enabled(TrafficEditor::Source::Local))
            return;
        StreamContext c;
        c.source = TrafficEditor::Source::Local;
        c.connection = m_id;
        c.app = m_info.appName;
        c.appPath = m_info.appPath;
        c.host = m_info.hostname.isEmpty() ? m_info.dstAddr.toString() : m_info.hostname;
        c.port = m_info.dstPort;
        c.tls = tls;
        c.capture = m_relay->m_capture;
        m_stream = new TrafficStream(editor, c, this);
        m_stream->onOutput = [this](CaptureDir d, const QByteArray &bytes) { forward(d, bytes); };
        m_stream->onClose = [this] {
            if (m_client)
                m_client->abort();
            if (m_upstream)
                m_upstream->abort();
            finish();
        };
        m_stream->onResumed = [this] {
            pump(m_client, m_upstream, &m_sent);
            pump(m_upstream, m_client, &m_received);
            if (QPointer<QTcpSocket> side = m_closingSide) {
                m_closingSide = nullptr;
                onSideClosed(side);
            }
        };
    }

    // Writes bytes the stream lets through: Up to the server, Down to the client.
    void forward(CaptureDir d, const QByteArray &bytes)
    {
        QTcpSocket *to = d == CaptureDir::Up ? m_upstream.data() : m_client.data();
        if (!to || to->state() != QAbstractSocket::ConnectedState)
            return;
        to->write(bytes);
        (d == CaptureDir::Up ? m_sent : m_received) += bytes.size();
        if (m_relay->m_capture && m_relay->m_capture->isEnabled())
            m_relay->m_capture->append(m_id, d, bytes, QDateTime::currentMSecsSinceEpoch(), m_mitm);
    }

    // HTTPS decryption: the two TLS handshakes (the client's, for a
    // certificate made for the name in its ClientHello, and the server's) run
    // in a TlsMitm; the plaintext pumps start once both are done.
    void startMitm()
    {
        const QString known = m_info.hostname.isEmpty() ? m_info.dstAddr.toString() : m_info.hostname;
        m_tls = new TlsMitm(qobject_cast<QSslSocket *>(m_client.data()), m_relay->m_certAuthority, known, this);
        m_tls->onNameChosen = [this](const QString &name) {
            logVerbose(QCoreApplication::translate("Relay", "%1 - %2 HTTPS decryption: the client asks for %3")
                           .arg(m_info.appName, m_targetText, name));
        };
        m_tls->onReady = [this] { beginTunnel(); };
        m_tls->onFailed = [this](const QString &error) { finishWithError(error); };
        m_tls->startClient();
    }

    // The tunnel to the server is up: the upstream handshake follows.
    void startUpstreamTls(const QByteArray &leftover)
    {
        if (!leftover.isEmpty()) {
            finishWithError(QCoreApplication::translate("Relay", "unexpected data before the TLS handshake"));
            return;
        }
        if (m_tls)
            m_tls->startUpstream(qobject_cast<QSslSocket *>(m_upstream.data()));
    }

    // Both TLS legs are up: wire the plaintext pumps and start moving data. The
    // bytes handed to the capture store are now decrypted.
    void beginTunnel()
    {
        if (m_finished || m_tunnel || !m_tls || !m_tls->isReady())
            return;
        m_tunnel = true;
        connect(m_upstream, &QTcpSocket::readyRead, this, [this] { pump(m_upstream, m_client, &m_received); });
        connect(m_upstream, &QTcpSocket::bytesWritten, this, [this] { pump(m_client, m_upstream, &m_sent); });
        pump(m_client, m_upstream, &m_sent);
        pump(m_upstream, m_client, &m_received);
    }

    void pump(QTcpSocket *from, QTcpSocket *to, qint64 *counter)
    {
        if (!m_open || !from || !to || to->state() != QAbstractSocket::ConnectedState)
            return;
        // Hold off until it is known whether to decrypt, and for a decrypted
        // tunnel until both TLS handshakes are done.
        if (m_sniffing || (m_mitm && !m_tunnel))
            return;
        if (m_stream) {
            // Through the stream, which writes what goes on; a side whose
            // message is held is not read meanwhile.
            const CaptureDir d = from == m_client ? CaptureDir::Up : CaptureDir::Down;
            while (from->bytesAvailable() > 0 && to->bytesToWrite() < kMaxBuffered && !m_stream->holding(d)) {
                const QByteArray chunk = from->read(kChunk);
                if (chunk.isEmpty())
                    break;
                m_stream->feed(d, chunk);
                if (m_finished || !m_stream)
                    return;
            }
            return;
        }
        while (from->bytesAvailable() > 0 && to->bytesToWrite() < kMaxBuffered) {
            const QByteArray chunk = from->read(kChunk);
            if (chunk.isEmpty())
                break;
            to->write(chunk);
            *counter += chunk.size();
            if (m_relay->m_capture && m_relay->m_capture->isEnabled())
                m_relay->m_capture->append(m_id, from == m_client ? CaptureDir::Up : CaptureDir::Down,
                                           chunk, QDateTime::currentMSecsSinceEpoch(), m_mitm);
        }
    }

    // Registers this connection with the capture store (no-op unless capture is
    // on). Called once, right after the "opened" event.
    void noteCapture()
    {
        Capture *cap = m_relay->m_capture;
        if (!cap || !cap->capturing(Capture::Source::Local))
            return;
        const QHostAddress dip = m_info.fakeIp ? QHostAddress() : m_info.dstAddr;
        if (!cap->shouldCapture(m_info.appName, m_info.appPath, m_info.hostname, dip, m_info.dstPort))
            return;
        CaptureMeta cm;
        cm.id = m_id;
        cm.pid = m_info.pid;
        cm.appName = m_info.appName;
        cm.appPath = m_info.appPath;
        cm.target = m_targetText;
        cm.ruleName = m_info.match.ruleName;
        cm.actionText = m_actionText;
        cm.srcAddr = m_info.srcAddr;
        cm.srcPort = m_info.srcPort;
        cm.dstAddr = m_info.dstAddr;   // may be a fake-DNS IP; named via NRB on export
        cm.dstPort = m_info.dstPort;
        cm.hostname = m_info.hostname;
        cm.v6 = m_info.srcAddr.protocol() == QAbstractSocket::IPv6Protocol;
        cm.startMs = m_start;
        cap->note(cm);
    }

    // Qt sockets cannot half-close, so when one side finishes we flush what is
    // pending to the other side and then close it as well.
    void onSideClosed(QTcpSocket *side)
    {
        if (m_finished)
            return;
        QTcpSocket *other = side == m_client ? m_upstream.data() : m_client.data();
        if (!m_open) {
            if (side == m_client) {
                // The application went away while we were still connecting.
                finish();
            }
            return;
        }
        if (other) {
            pump(side, other, side == m_client ? &m_sent : &m_received);
            if (m_finished)
                return;
            if (m_stream) {
                // A held message goes on (or not) before the other side is
                // closed; the stream calls back when it is settled.
                const CaptureDir d = side == m_client ? CaptureDir::Up : CaptureDir::Down;
                if (m_stream->holding(d)) {
                    m_closingSide = side;
                    return;
                }
                if (!m_eof[int(d)]) {
                    m_eof[int(d)] = true;
                    m_stream->eof(d);
                    if (m_finished)
                        return;
                }
                if (m_stream->hasQueued(d)) {
                    m_closingSide = side;
                    return;
                }
            }
            if (other->state() == QAbstractSocket::ConnectedState) {
                other->disconnectFromHost();
                if (other->state() != QAbstractSocket::UnconnectedState)
                    return;   // wait for "disconnected" of the other side
            }
        }
        finish();
    }

    void finishWithError(const QString &err)
    {
        if (m_finished)
            return;
        logError(QCoreApplication::translate("Relay", "%1 - %2 error : %3").arg(m_info.appName, m_targetText, err));
        if (!m_announced) {
            // Errors before the "opened" event (missing proxy etc.)
            ConnectionEvent ev;
            ev.id = m_id;
            ev.pid = m_info.pid;
            ev.appName = m_info.appName;
            ev.appPath = m_info.appPath;
            ev.target = m_targetText;
            ev.ruleName = m_info.match.ruleName;
            ev.actionText = m_actionText;
        ev.actionType = m_info.match.action.type;
            ev.v6 = m_info.srcAddr.protocol() == QAbstractSocket::IPv6Protocol;
            ev.startMs = m_start;
            emit m_relay->opened(ev);
        }
        emit m_relay->statusChanged(m_id, "Error : " + err);
        if (m_client)
            m_client->abort();
        m_failed = true;
        finish();
    }

    void finish()
    {
        if (m_finished)
            return;
        m_finished = true;
        if (m_open) {
            const qint64 life = (QDateTime::currentMSecsSinceEpoch() - m_start) / 1000;
            logNormal(QCoreApplication::translate("Relay", "%1 - %2 close, %3 sent, %4 received, lifetime %5")
                          .arg(m_info.appName, m_targetText, bytesText(m_sent), bytesText(m_received), util::formatDuration(life)));
        } else if (!m_failed) {
            logVerbose(QCoreApplication::translate("Relay", "%1 - %2 closed by the application before the connection was established")
                           .arg(m_info.appName, m_targetText));
        }
        if (m_relay->m_capture)
            m_relay->m_capture->finish(m_id, QDateTime::currentMSecsSinceEpoch());
        m_relay->sessionFinished(m_id);
        emit m_relay->closed(m_id, m_sent, m_received);
        deleteLater();
    }

    Relay *m_relay;
    quint64 m_id;
    QPointer<QTcpSocket> m_client;
    QPointer<QTcpSocket> m_upstream;
    RedirectInfo m_info;
    Endpoint m_target;
    bool m_resolveLocally = false;   // the rule resolves names on this computer
    int m_resolveVia = 0;            // proxy or chain that resolves the name first
    QString m_targetText;
    QString m_actionText;
    QString m_lastError;
    QList<Attempt> m_attempts;
    int m_attemptIndex = 0;
    qint64 m_start = 0;
    qint64 m_sent = 0, m_received = 0;
    qint64 m_lastSent = 0, m_lastReceived = 0;
    bool m_open = false;
    bool m_failed = false;
    bool m_finished = false;
    bool m_announced = false;
    bool m_sniffing = false;    // may be decrypted or modified; waiting for the client's first bytes
    bool m_canDecrypt = false;  // HTTPS decryption applies
    bool m_canEdit = false;     // intercept and modify applies
    QPointer<TrafficStream> m_stream;      // intercept and modify, when on
    QPointer<QTcpSocket> m_closingSide;    // closed while the stream still held its bytes
    bool m_eof[2] = {false, false};        // the stream was told the side ended (by CaptureDir)
    bool m_upstreamWaiting = false;   // the upstream is open, waiting for that decision
    bool m_mitm = false;        // terminate TLS to decrypt this connection
    bool m_tunnel = false;      // both handshakes done; plaintext is flowing
    QPointer<TlsMitm> m_tls;    // the TLS handshakes, when decrypting
};

Relay::Relay(FlowTable *flows, QObject *parent)
    : QObject(parent), m_flows(flows), m_trafficTimer(this), m_expireTimer(this)
{
    // The timers are parented so that moveToThread() takes them to the relay thread.
    qRegisterMetaType<ConnectionEvent>();
    qRegisterMetaType<TrafficSample>();
    qRegisterMetaType<QList<TrafficSample>>();
    qRegisterMetaType<UdpDatagram>();
}

Relay::~Relay()
{
    closeAll();
}

bool Relay::listen(QString *error)
{
    m_dns = new DnsClient(this);
    if (!m_dns->bind(0))
        logError(QCoreApplication::translate("Relay", "Cannot bind the DNS resolver socket"));
    m_proxyDns = new ProxyDns(m_dns, this);

    m_server4 = new RelayServer(this, this);
    m_server4->setMaxPendingConnections(1024);
    if (!m_server4->listen(QHostAddress::AnyIPv4, 0)) {
        *error = QCoreApplication::translate("Relay", "Cannot start the local relay: ") + m_server4->errorString();
        return false;
    }
    m_port = m_server4->serverPort();
    m_server6 = new RelayServer(this, this);
    m_server6->setMaxPendingConnections(1024);
    m_hasV6 = m_server6->listen(QHostAddress::AnyIPv6, m_port);
    if (!m_hasV6)
        logVerbose(QCoreApplication::translate("Relay", "IPv6 relay is not available: ") + m_server6->errorString());

    connect(&m_trafficTimer, &QTimer::timeout, this, &Relay::emitTraffic);
    m_trafficTimer.start(500);
    connect(&m_expireTimer, &QTimer::timeout, this, [this] { m_flows->expire(60000); });
    m_expireTimer.start(10000);
    return true;
}

void Relay::incomingConnection(qintptr fd)
{
    QHostAddress peerAddr;
    quint16 peerPort = 0;
    if (!peerEndpoint(fd, &peerAddr, &peerPort)) {
        ::closesocket(SOCKET(fd));
        return;
    }
    const auto info = m_flows->take(peerPort);
    // Only connections from this machine that the interceptor announced are relayed.
    const QHostAddress peer = util::normalize(peerAddr);
    const QHostAddress src = util::normalize(info ? info->srcAddr : QHostAddress());
    const bool local = peer.isLoopback() || src.isNull() || src.isEqual(QHostAddress::AnyIPv4)
                       || src.isEqual(QHostAddress::AnyIPv6) || src.isEqual(peer);
    if (!info || !local) {
        logDebug(QCoreApplication::translate("Relay", "Relay: unexpected connection from %1 dropped").arg(util::formatEndpoint(peer, peerPort)));
        ::closesocket(SOCKET(fd));
        return;
    }

    // Whether the connection may be decrypted (HTTPS decryption): capture and
    // decryption both on, a CA wired, and the capture filter passed, on any
    // port. It then gets a QSslSocket, which must own the ClientHello, and its
    // first bytes decide: a TLS handshake is decrypted, anything else is not.
    // Intercept and modify applies the same way, when it is on.
    const bool captured = m_capture && m_capture->capturing(Capture::Source::Local)
                          && m_capture->shouldCapture(info->appName, info->appPath, info->hostname,
                                                      info->fakeIp ? QHostAddress() : info->dstAddr, info->dstPort);
    const bool mitm = captured && m_capture->decrypt(Capture::Source::Local) && m_certAuthority;
    const bool editable = captured && m_capture->editor() && m_capture->editor()->enabled(TrafficEditor::Source::Local);

    QTcpSocket *s = mitm ? new QSslSocket : new QTcpSocket;
    if (!s->setSocketDescriptor(fd, QAbstractSocket::ConnectedState)) {
        delete s;
        ::closesocket(SOCKET(fd));
        return;
    }
    s->setSocketOption(QAbstractSocket::LowDelayOption, 1);
    auto *session = new RelaySession(this, m_nextId++, s, *info, mitm, editable);
    m_sessions.insert(session->id(), session);
    session->start();
}

void Relay::sessionFinished(quint64 id)
{
    m_sessions.remove(id);
}

void Relay::udpOut(const UdpDatagram &dg)
{
    if (UdpRelaySession *s = m_udpSessions.value(dg.id)) {
        s->send(dg);
        return;
    }
    // proxyId 0: a direct rule bound to a network adapter, sent from there.
    const bool direct = dg.proxyId == 0;
    RuleEnginePtr rules = this->rules();
    const ProxyServer *p = rules && !direct ? rules->profile().proxyById(dg.proxyId) : nullptr;
    if (!direct && !p) {
        logError(QCoreApplication::translate("Relay", "%1 - UDP proxy #%2 used by rule %3 does not exist")
                     .arg(dg.appName).arg(dg.proxyId).arg(dg.ruleName));
        return;
    }
    // The constructor takes the first datagram, so do not send it again here.
    auto *s = new UdpRelaySession(this, dg, direct ? ProxyServer{} : *p, this);
    // With a backend injector (WinDivert), the session delivers replies and
    // bypassed datagrams through it instead of the NetFilter driver API.
    if (m_udpInjector.deliver) {
        const QByteArray local = dg.localEndpoint;
        const UdpInjector inj = m_udpInjector;
        s->setSinks(
            [inj, local](const QByteArray &appRemote, const QByteArray &payload) { inj.deliver(local, appRemote, payload); },
            [inj](const UdpDatagram &d) { inj.bypass(d); });
    }
    m_udpSessions.insert(dg.id, s);

    ConnectionEvent ev;
    ev.id = dg.id;
    ev.pid = dg.pid;
    ev.appName = dg.appName;
    ev.appPath = dg.appPath;
    ev.target = UdpRelaySession::targetText(dg.remote, dg.hostname);
    ev.ruleName = dg.ruleName;
    ev.actionText = s->actionText();
    ev.actionType = direct ? ActionType::Direct : ActionType::Proxy;
    ev.udp = true;
    ev.v6 = dg.v6;
    ev.startMs = QDateTime::currentMSecsSinceEpoch();
    emit opened(ev);
}

void Relay::closeUdp(quint64 id)
{
    QMetaObject::invokeMethod(this, [this, id] {
        if (UdpRelaySession *s = m_udpSessions.value(id))
            s->close();
    });
}

void Relay::udpSessionFinished(quint64 id, qint64 sent, qint64 received)
{
    m_udpSessions.remove(id);
    emit closed(id, sent, received);
}

void Relay::emitTraffic()
{
    QList<TrafficSample> samples;
    for (RelaySession *s : std::as_const(m_sessions))
        if (s->trafficChanged())
            samples << TrafficSample{s->id(), s->sent(), s->received()};
    for (UdpRelaySession *s : std::as_const(m_udpSessions))
        if (s->trafficChanged())
            samples << TrafficSample{s->id(), s->sent(), s->received()};
    if (!samples.isEmpty())
        emit traffic(samples);
}

void Relay::setRules(RuleEnginePtr rules)
{
    QMutexLocker lock(&m_mutex);
    m_rules = std::move(rules);
}

RuleEnginePtr Relay::rules() const
{
    QMutexLocker lock(&m_mutex);
    return m_rules;
}

void Relay::closeConnection(quint64 id)
{
    QMetaObject::invokeMethod(this, [this, id] {
        if (RelaySession *s = m_sessions.value(id))
            s->abort();
    });
}

void Relay::closeAll()
{
    auto doClose = [this] {
        const auto sessions = m_sessions.values();
        for (RelaySession *s : sessions)
            s->abort();
        const auto udp = m_udpSessions.values();
        for (UdpRelaySession *s : udp)
            s->close();
    };
    if (thread() == QThread::currentThread())
        doClose();
    else
        QMetaObject::invokeMethod(this, doClose, Qt::BlockingQueuedConnection);
}

bool Relay::proxyFailed(int proxyId) const
{
    QMutexLocker lock(&m_mutex);
    return m_failedUntil.value(proxyId, 0) > QDateTime::currentMSecsSinceEpoch();
}

void Relay::markProxyFailed(int proxyId, int recheckSec)
{
    QMutexLocker lock(&m_mutex);
    // Without "recheck" a failed proxy stays failed until the status is reset.
    const qint64 until = recheckSec > 0 ? QDateTime::currentMSecsSinceEpoch() + qint64(recheckSec) * 1000
                                        : std::numeric_limits<qint64>::max();
    m_failedUntil.insert(proxyId, until);
}

void Relay::resetProxyFailures()
{
    QMutexLocker lock(&m_mutex);
    m_failedUntil.clear();
}
