#pragma once

#include "Capture.h"
#include "Interceptor.h"
#include "NetFilterApi.h"

#include <QHash>
#include <QMetaObject>
#include <QList>
#include <QMutex>
#include <QPair>
#include <QSet>
#include <QString>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

// Interceptor backed by the NetFilter SDK WFP driver (netfilter2.sys).
// Outgoing TCP connect requests are indicated to tcpConnectRequest(), where
// the remote address is rewritten to the local relay for proxied connections.
// UDP port 53 traffic is filtered for the fake DNS responder and to learn
// IP -> host name mappings from DNS responses.
class NetFilterInterceptor : public Interceptor {
public:
    static constexpr const char *kDriverName = "netfilter2";

    NetFilterInterceptor();
    ~NetFilterInterceptor() override;

    QString name() const override { return "NetFilter SDK WFP driver"; }
    bool start(const InterceptorContext &ctx, QString *error) override;
    void stop() override;
    bool isRunning() const override { return m_running; }
    void setRules(RuleEnginePtr rules) override;
    void setLocalDnsAvailable(bool available) override { m_localDnsAvailable = available; }

    // Copies netfilter2.sys next to the executable into System32\drivers and registers
    // the service if needed; removes both again. Used by start() and by the installer
    // through the --install-driver / --uninstall-driver command line switches.
    // With replaceDifferent an installed driver that differs from the bundled one is replaced.
    // source overrides which .sys to install (default: <app>/netfilter2.sys).
    static bool installDriver(QString *error, bool replaceDifferent = false, const QString &source = {});
    static bool uninstallDriver(QString *error);
    // Stops the driver service (does not delete it), so nothing is left running
    // after WinRoute exits; the next start registers/starts it again.
    static bool stopService(QString *error);

    // Driver management (Tools > Network Driver). The installer ships every
    // driver under <app>/drivers/<key>/netfilter2.sys so the user can switch.
    struct DriverChoice {
        QString key;    // "demo", "a", "b", "c"
        QString name;   // display name
        QString path;   // <app>/drivers/<key>/netfilter2.sys
    };
    static QList<DriverChoice> availableDrivers();
    static QString driverDisplayName(const QString &key);
    static QString installedDriverKey();   // which shipped driver the installed file matches, or {}
    static bool driverInstalled();         // the netfilter2 service exists and the file is present
    static bool driverRunning();           // the service is running

    // One Authenticode signature of the driver file.
    struct DriverCert {
        QString name;       // signer common name, for the tab title
        QString subject;    // full signer subject (multi-line)
        QString issuer;     // issuer common name
    };

    // Details of the installed driver file, for the status bar.
    struct DriverInfo {
        bool installed = false;    // the .sys file is present
        bool running = false;      // the service is running
        QString key;               // "demo"/"a"/"b"/"c", or {} if it matches none we ship
        QString name;              // display name
        bool demo = false;         // the SDK demo driver (limited) vs. an unlimited one
        QString version;           // file version, e.g. "1.7.1.8"
        QList<DriverCert> certs;   // every Authenticode signature (primary + nested)
    };
    static DriverInfo installedDriverInfo();

    // NF_EventHandler callbacks, dispatched from nfapi worker threads.
    void onTcpConnectRequest(ENDPOINT_ID id, PNF_TCP_CONN_INFO info);
    void onUdpCreated(ENDPOINT_ID id, PNF_UDP_CONN_INFO info);
    void onUdpClosed(ENDPOINT_ID id);
    void onUdpSend(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len, PNF_UDP_OPTIONS opt);
    void onUdpReceive(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len, PNF_UDP_OPTIONS opt);

private:
    bool installRules(QString *error);
    RuleEnginePtr rules() const;
    bool resolveViaProxy(const ProfileOptions &opt) const;
    bool shouldFakeResolve(const RuleEngine &rules, const QString &name) const;
    QString processPath(quint32 pid, const QString &fallback) const;
    // Resolves host-name proxies to IPs for loop detection, in the background so
    // the caller never blocks on DNS. Re-runs when woken and every 60 seconds.
    void proxyResolveLoop();
    QString dnsClient(ENDPOINT_ID id) const;   // display name of a UDP socket's process, for the DNS log
    // Records a DNS message on a UDP socket in the packet capture (no-op unless
    // capture is on). `server`/`port`: the DNS server the socket talks to.
    void captureDns(ENDPOINT_ID id, const QHostAddress &server, quint16 port, CaptureDir dir,
                    const QByteArray &msg, bool synthesized = false);
    void handleUdpProxy(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len, PNF_UDP_OPTIONS opt,
                        const RuleEnginePtr &engine, const QHostAddress &dst, quint16 dport);
    int decideUdp(const RuleMatch &match, bool skip, const Profile &profile, const ProfileOptions &opt,
                  const QHostAddress &dst, quint16 dport, bool fake, const QString &appName, const QString &target,
                  int *proxyId, QString *interfaceId) const;

    // Per UDP socket state, for the SOCKS5 UDP tunnelling decision.
    enum UdpDecision { UdpBypass, UdpProxy, UdpDrop };
    // A cached decision for one target of a UDP socket. UdpProxy with
    // proxyId 0 sends it directly from interfaceId (a rule bound to an adapter).
    struct UdpChoice {
        int decision = UdpBypass;
        int proxyId = 0;
        QString interfaceId;
    };
    struct UdpSock {
        quint32 pid = 0;
        bool haveProc = false;
        QString appName;
        QString appPath;
        QHostAddress localAddr;   // the socket's local endpoint, for the capture
        quint16 localPort = 0;
        QHash<QString, UdpChoice> decisions;   // remoteKey -> what to do with that target
        int quic = -1;            // its UDP to port 443 is blocked (1) or not (0); -1: not decided
    };
    // Whether this socket's datagram to port 443 is QUIC the capture blocks.
    bool blockQuic(ENDPOINT_ID id, const QHostAddress &dst);
    // Loopback capture (Capture::interceptsLoopback): TCP to 127.0.0.0/8 and
    // ::1 is then indicated too, and the connections the capture takes go
    // through the relay, which connects to the same address directly.
    void setLoopback(bool on);
    bool interceptLoopback(const QString &appName, const QString &appPath, const QHostAddress &dst, quint16 dport) const;
    // Replaces the driver's rules with installRules()'s.
    bool reinstallRules(QString *error);

    const NetFilterApi *m_api = nullptr;
    InterceptorContext m_ctx;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_localDnsAvailable{true};
    quint32 m_selfPid = 0;
    std::atomic<bool> m_loopback{false};   // loopback TCP is indicated (see setLoopback)
    QMetaObject::Connection m_loopbackConn;
    std::mutex m_installMutex;             // serializes reinstallRules()
    quint32 m_selfSession = 0;

    mutable QMutex m_rulesMutex;
    RuleEnginePtr m_rules;
    QSet<QString> m_proxyHosts;        // proxy host names (never faked)
    QSet<QString> m_proxyEndpoints;    // "ip:port" of proxies, literal + resolved (loop detection)
    QSet<QString> m_literalEndpoints;  // "ip:port" of proxies configured by literal IP
    QList<QPair<QString, quint16>> m_proxyHostPorts;   // proxies configured by host name, to resolve
    bool m_loopResolve = true;         // ProfileOptions.loopDetectionResolve (all guarded by m_rulesMutex)
    bool m_udpProxyMode = false;       // ProfileOptions.udpMode == "mode_proxy" (guarded by m_rulesMutex)

    // Background resolver for host-name proxies (loop detection).
    std::thread m_proxyResolver;
    std::mutex m_proxyResolveMutex;
    std::condition_variable m_proxyResolveCv;
    bool m_proxyResolveWake = false;
    std::atomic<bool> m_proxyResolveStop{false};

    mutable QMutex m_udpMutex;
    QHash<quint64, UdpSock> m_udpSocks;   // keyed by ENDPOINT_ID
};
