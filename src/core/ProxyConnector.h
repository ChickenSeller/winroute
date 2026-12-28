#pragma once

#include "Profile.h"

#include <QHostAddress>
#include <QObject>
#include <QPointer>
#include <QTimer>

class QTcpSocket;
class DnsClient;

struct Endpoint {
    QString host;         // host name, may be empty
    QHostAddress ip;      // address, may be null when only the name is known
    quint16 port = 0;

    QString toString() const;
};

// Establishes a TCP tunnel to a target through zero or more proxies
// (an empty hop list means a direct connection). Supports SOCKS4/4A,
// SOCKS5 (with username/password) and HTTPS CONNECT (with Basic auth).
class ProxyConnector : public QObject {
    Q_OBJECT
public:
    ProxyConnector(QTcpSocket *socket, const QList<ProxyServer> &hops, const Endpoint &target,
                   DnsClient *dns, int timeoutMs, QObject *parent = nullptr);

    // Send the first connection (to the target, or to the first proxy) out
    // through this network adapter (netif id). Call before start(). When the
    // adapter has no address of the needed protocol, the connection is made
    // normally, through the adapter the system's routes choose.
    void setInterface(const QString &id) { m_iface = id; }
    // Resolve the target's name on this computer and give the last proxy its
    // address, never the name (a rule set to resolve names locally).
    void setResolveTargetLocally(bool on) { m_resolveTarget = on; }
    // The adapter the connection was bound to, empty if none.
    QString boundInterface() const { return m_boundIface; }

    void start();
    int currentHop() const { return m_hop; }

signals:
    // `leftover` holds bytes the last proxy sent after its handshake reply.
    void connected(const QByteArray &leftover);
    void failed(const QString &error);
    void progress(const QString &message);

private:
    enum class Stage { Resolving, Connecting, Greeting, Auth, Request, Done };

    void resolveNext(int index);
    void connectFirst();
    void beginHop();
    void onConnected();
    void onReadyRead();
    void onError();
    void fail(const QString &error);
    void hopDone();
    Endpoint nextEndpoint() const;
    bool hopAcceptsName(int hop) const;

    void sendSocks5Greeting();
    void sendSocks5Auth();
    void sendSocks5Connect();
    void sendSocks4Connect();
    void sendHttpConnect();
    bool handleSocks5();
    bool handleSocks4();
    bool handleHttp();
    QString proxyName(int hop) const;

    QPointer<QTcpSocket> m_socket;
    QList<ProxyServer> m_hops;
    QList<Endpoint> m_endpoints;   // m_endpoints[0] = first proxy (or target), then each next hop
    DnsClient *m_dns;
    QString m_iface;
    bool m_resolveTarget = false;
    QHostAddress m_targetFallback;   // the target's IPv6 address, while an IPv4 one is looked up
    bool m_sentIPv6 = false;         // the last SOCKS5 request named an IPv6 address
    QString m_boundIface;
    int m_hop = 0;
    int m_connectRetries = 0;   // retries so far of a transient route failure to the proxy
    Stage m_stage = Stage::Resolving;
    QByteArray m_buf;
    QTimer m_timer;
    bool m_finished = false;
};
