#include <winsock2.h>
#include <ws2tcpip.h>

#include "WinDivertInterceptor.h"

#include "Capture.h"
#include "DnsMessage.h"
#include "FakeDns.h"      // DnsCache
#include "FlowTable.h"
#include "Logger.h"
#include "LoopGuard.h"
#include "ProcessInfo.h"
#include "ProxyConnector.h"
#include "Relay.h"
#include "Utils.h"
#include "WinDivertApi.h"
#include "WinDivertPacket.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFileInfo>
#include <QHostInfo>
#include <QStringList>

#include <chrono>
#include <cstring>
#include <vector>

namespace {

// WinDivert socket/flow-layer ports are host byte order; packet addresses (the
// NETWORK layer) are network byte order and read as raw bytes by wdpkt, so all
// address handling below is endian-safe. Only the relay redirect's inject
// direction (Outbound/Loopback) is validated at run time (see networkLoop).

QHostAddress hostFromBytes(const quint8 *b, bool v6)
{
    if (v6)
        return util::normalize(QHostAddress(b));
    const quint32 h = (quint32(b[0]) << 24) | (quint32(b[1]) << 16) | (quint32(b[2]) << 8) | b[3];
    return QHostAddress(h);
}

// Packs network-order address bytes + port into sockaddr_in/in6 bytes (the form
// UdpDatagram.remote/localEndpoint and UdpRelaySession::targetText expect).
QByteArray makeSockaddr(const quint8 *addr, bool v6, quint16 port)
{
    if (v6) {
        sockaddr_in6 sa{};
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        std::memcpy(&sa.sin6_addr, addr, 16);
        return QByteArray(reinterpret_cast<const char *>(&sa), sizeof(sa));
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    std::memcpy(&sa.sin_addr, addr, 4);
    return QByteArray(reinterpret_cast<const char *>(&sa), sizeof(sa));
}

bool parseSockaddr(const QByteArray &b, quint8 out[16], bool *v6, quint16 *port)
{
    std::memset(out, 0, 16);
    if (b.size() < int(sizeof(sockaddr)))
        return false;
    const auto *sa = reinterpret_cast<const sockaddr *>(b.constData());
    if (sa->sa_family == AF_INET6 && b.size() >= int(sizeof(sockaddr_in6))) {
        const auto *s6 = reinterpret_cast<const sockaddr_in6 *>(b.constData());
        std::memcpy(out, &s6->sin6_addr, 16);
        *port = ntohs(s6->sin6_port);
        *v6 = true;
        return true;
    }
    if (sa->sa_family == AF_INET && b.size() >= int(sizeof(sockaddr_in))) {
        const auto *s4 = reinterpret_cast<const sockaddr_in *>(b.constData());
        std::memcpy(out, &s4->sin_addr, 4);
        *port = ntohs(s4->sin_port);
        *v6 = false;
        return true;
    }
    return false;
}

// Display name of a process, for the DNS log.
QString procName(quint32 pid)
{
    if (pid == 0)
        return QCoreApplication::translate("Interceptor", "unknown");
    procinfo::Info p = procinfo::lookup(pid);
    const QString nm = p.path.isEmpty() ? p.name : QFileInfo(p.path).fileName();
    return nm.isEmpty() ? QStringLiteral("pid %1").arg(pid) : nm;
}

// Records a DNS message in the packet capture (no-op unless capture is on).
// `owner` is the application socket's process when already known, else 0.
void captureDns(Capture *cap, quint32 selfPid, quint32 owner, const QHostAddress &local, quint16 localPort,
                const QHostAddress &server, quint16 serverPort, CaptureDir dir, const QByteArray &msg,
                bool synthesized = false)
{
    if (!cap || !cap->capturing(Capture::Source::Local))
        return;
    if (owner == 0)
        owner = procinfo::udpOwnerPid(local, localPort);
    if (owner == selfPid)
        return;   // WinRoute's own look-ups (the relay's resolver) are not shown
    CaptureMeta m;
    m.pid = owner;
    if (owner) {
        const procinfo::Info p = procinfo::lookup(owner);
        m.appPath = p.path;
    }
    m.appName = procName(owner);
    m.srcAddr = local;
    m.srcPort = localPort;
    m.dstAddr = server;
    m.dstPort = serverPort;
    m.v6 = server.protocol() == QAbstractSocket::IPv6Protocol;
    cap->dnsMessage(m, dir, msg, QDateTime::currentMSecsSinceEpoch(), synthesized);
}

// Short label for a DNS record type, for the DNS log.
QString dnsTypeName(quint16 t)
{
    switch (t) {
    case dns::TypeA: return QStringLiteral("A");
    case dns::TypeAAAA: return QStringLiteral("AAAA");
    case dns::TypeHTTPS: return QStringLiteral("HTTPS");
    case dns::TypeCNAME: return QStringLiteral("CNAME");
    default: return QStringLiteral("type %1").arg(t);
    }
}

// State of the "WinDivert" kernel service, or 0 if it does not exist.
DWORD winDivertServiceState()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return 0;
    DWORD state = 0;
    if (SC_HANDLE svc = OpenServiceW(scm, L"WinDivert", SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st))
            state = st.dwCurrentState;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return state;
}

} // namespace

WinDivertInterceptor::WinDivertInterceptor()
{
    m_selfPid = GetCurrentProcessId();
    m_selfSession = procinfo::currentSessionId();
    m_proxyResolver = std::thread(&WinDivertInterceptor::proxyResolveLoop, this);
}

WinDivertInterceptor::~WinDivertInterceptor()
{
    stop();
    m_proxyResolveStop.store(true);
    {
        std::lock_guard<std::mutex> lk(m_proxyResolveMutex);
        m_proxyResolveWake = true;
    }
    m_proxyResolveCv.notify_all();
    if (m_proxyResolver.joinable())
        m_proxyResolver.join();
}

// Resolves host-name proxies to IPs so loop detection recognises a connection
// to a proxy's address even when the proxy is configured by name. Mirrors the
// NetFilter backend; runs off the caller's thread so applying a profile never
// blocks on DNS, and refreshes every 60 seconds to pick up an address change.
void WinDivertInterceptor::proxyResolveLoop()
{
    while (!m_proxyResolveStop.load()) {
        QList<QPair<QString, quint16>> hosts;
        QSet<QString> eps;
        bool resolve;
        {
            QMutexLocker lock(&m_rulesMutex);
            hosts = m_proxyHostPorts;
            eps = m_literalEndpoints;
            resolve = m_loopResolve;
        }
        if (resolve) {
            for (const auto &hp : hosts) {
                if (m_proxyResolveStop.load())
                    break;
                const QHostInfo info = QHostInfo::fromName(hp.first);
                for (const QHostAddress &a : info.addresses())
                    eps.insert(util::formatEndpoint(util::normalize(a), hp.second));
            }
        }
        {
            QMutexLocker lock(&m_rulesMutex);
            m_proxyEndpoints = eps;
        }
        std::unique_lock<std::mutex> lk(m_proxyResolveMutex);
        m_proxyResolveCv.wait_for(lk, std::chrono::seconds(60),
                                  [this] { return m_proxyResolveWake || m_proxyResolveStop.load(); });
        m_proxyResolveWake = false;
    }
}

bool WinDivertInterceptor::available()
{
    return WinDivertApi::instance()->loaded() && !WinDivertApi::driverPath().isEmpty();
}

bool WinDivertInterceptor::serviceRunning()
{
    return winDivertServiceState() == SERVICE_RUNNING;
}

WinDivertInterceptor::Info WinDivertInterceptor::info()
{
    Info info;
    info.available = available();
    if (!info.available)
        return info;
    info.running = serviceRunning();
    const QString sys = WinDivertApi::driverPath();
    info.version = codesign::fileVersion(sys);
    info.certs = codesign::fileSigners(sys);
    return info;
}

bool WinDivertInterceptor::uninstall(QString *error)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the service manager (error %1)").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"WinDivert", SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return true;   // nothing to remove
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the WinDivert service (error %1)").arg(err);
        return false;
    }
    SERVICE_STATUS st{};
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED)
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
    const bool deleted = DeleteService(svc) || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE
                         || GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    const DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!deleted && error)
        *error = QCoreApplication::translate("Interceptor", "Cannot delete the WinDivert service (error %1)").arg(err);
    return deleted;
}

bool WinDivertInterceptor::stopService(QString *error)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the service manager (error %1)").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"WinDivert", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return true;   // nothing to stop
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the WinDivert service (error %1)").arg(err);
        return false;
    }
    SERVICE_STATUS st{};
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 100 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; ++i)
            Sleep(100);
    }
    const bool stopped = st.dwCurrentState == SERVICE_STOPPED;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!stopped && error)
        *error = QCoreApplication::translate("Interceptor", "The WinDivert service could not be stopped");
    return stopped;
}

bool WinDivertInterceptor::start(const InterceptorContext &ctx, QString *error)
{
    const WinDivertApi *api = WinDivertApi::instance();
    if (!api->loaded()) {
        if (error)
            *error = QCoreApplication::translate("Interceptor", "WinDivert.dll could not be loaded; is it next to WinRoute.exe?");
        return false;
    }
    m_ctx = ctx;
    m_relayPort = ctx.relayPort;

    // Everything is done at the network layer: WinDivert's socket layer is
    // read-only (it cannot hold a connect), so it cannot be used to classify a
    // connection before its first packet without a race. Instead each outbound
    // SYN is classified in place, taking the owning process from the TCP table.
    const std::string netFilter =
        "tcp and not impostor and ((outbound and not loopback) or (loopback and (tcp.SrcPort == "
        + std::to_string(m_relayPort) + " or tcp.DstPort == " + std::to_string(m_relayPort) + ")))";

    m_networkHandle = api->open(netFilter.c_str(), WINDIVERT_LAYER_NETWORK, -100, 0);
    if (m_networkHandle == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (error)
            *error = QCoreApplication::translate("Interceptor",
                         "WinDivert could not open the network layer (error %1). Administrator rights are required.").arg(err);
        return false;
    }

    // DNS, both directions. Responses are observed to learn IP -> host name
    // mappings (the relay then offers the proxy the host name, which matters for
    // proxies that reject raw addresses); outbound queries are fake-resolved from
    // the 198.18.0.0/15 pool when "Resolve hostnames through proxy" is on, and
    // otherwise reinjected unchanged. Our own injected replies carry the impostor
    // flag so they are not captured again. Non-fatal if it cannot be opened.
    m_dnsHandle = api->open("udp and not impostor and (udp.DstPort == 53 or udp.SrcPort == 53)",
                            WINDIVERT_LAYER_NETWORK, -101, 0);

    // UDP over SOCKS5, when the profile asks for it: capture outbound UDP (except
    // DNS, which the sniff above needs to see) and tunnel the proxied flows. The
    // relay injects replies and bypassed datagrams back through us.
    bool udpProxy;
    { QMutexLocker lock(&m_rulesMutex); udpProxy = m_udpProxyMode; }
    if (udpProxy) {
        m_udpHandle = api->open("outbound and udp and not loopback and not impostor and udp.DstPort != 53",
                                WINDIVERT_LAYER_NETWORK, -102, 0);
        if (m_udpHandle != INVALID_HANDLE_VALUE && m_ctx.relay) {
            UdpInjector inj;
            inj.deliver = [this](const QByteArray &local, const QByteArray &appRemote, const QByteArray &payload) {
                injectUdpReply(local, appRemote, payload);
            };
            inj.bypass = [this](const UdpDatagram &dg) { injectUdpBypass(dg); };
            m_ctx.relay->setUdpInjector(inj);
        }
    }

    {
        QMutexLocker lock(&m_connMutex);
        m_conns.clear();
    }
    { QMutexLocker lock(&m_udpMutex); m_udpConns.clear(); }
    m_running = true;
    m_networkThread = std::thread([this] { networkLoop(); });
    if (m_dnsHandle != INVALID_HANDLE_VALUE)
        m_dnsThread = std::thread([this] { dnsLoop(); });
    if (m_udpHandle != INVALID_HANDLE_VALUE)
        m_udpThread = std::thread([this] { udpLoop(); });
    m_quicWatcher = std::thread([this] { quicWatch(); });
    return true;
}

void WinDivertInterceptor::stop()
{
    if (!m_running.exchange(false))
        return;
    const WinDivertApi *api = WinDivertApi::instance();
    // Shut down the recv side only: new packets then pass through natively while
    // each loop drains and reinjects whatever is already queued, so no in-flight
    // packet is dropped (closing with packets queued would hiccup even direct
    // connections). The DNS handle now reinjects traffic too, so it drains the
    // same way rather than being torn down outright.
    if (m_ctx.relay)
        m_ctx.relay->setUdpInjector(UdpInjector{});
    if (m_networkHandle != INVALID_HANDLE_VALUE)
        api->shutdown(m_networkHandle, WINDIVERT_SHUTDOWN_RECV);
    if (m_udpHandle != INVALID_HANDLE_VALUE)
        api->shutdown(m_udpHandle, WINDIVERT_SHUTDOWN_RECV);
    if (m_dnsHandle != INVALID_HANDLE_VALUE)
        api->shutdown(m_dnsHandle, WINDIVERT_SHUTDOWN_RECV);
    if (m_networkThread.joinable())
        m_networkThread.join();
    if (m_udpThread.joinable())
        m_udpThread.join();
    if (m_dnsThread.joinable())
        m_dnsThread.join();
    if (m_quicWatcher.joinable())
        m_quicWatcher.join();
    closeQuic();
    closeLoop();
    for (HANDLE *h : {&m_networkHandle, &m_udpHandle, &m_dnsHandle}) {
        if (*h != INVALID_HANDLE_VALUE) {
            api->close(*h);
            *h = INVALID_HANDLE_VALUE;
        }
    }
    { QMutexLocker lock(&m_udpMutex); m_udpConns.clear(); }
    QMutexLocker lock(&m_connMutex);
    m_conns.clear();
}

void WinDivertInterceptor::setRules(RuleEnginePtr rules)
{
    QSet<QString> literalEndpoints, hosts;
    QList<QPair<QString, quint16>> hostPorts;
    bool udpProxy = false;
    bool loopResolve = true;
    if (rules) {
        // Filter all outgoing UDP when the global mode tunnels it (those sockets
        // must reach the relay).
        udpProxy = rules->profile().options.udpMode == QLatin1String("mode_proxy");
        loopResolve = rules->profile().options.loopDetectionResolve;
        for (const ProxyServer &p : rules->profile().proxies) {
            const QHostAddress literal(p.address);
            if (literal.isNull()) {
                hosts.insert(p.address.toLower());         // a host name, never fake-resolved
                hostPorts.append({p.address, p.port});     // resolved for loop detection in the background
            } else {
                literalEndpoints.insert(util::formatEndpoint(util::normalize(literal), p.port));
            }
        }
    }
    {
        QMutexLocker lock(&m_rulesMutex);
        m_rules = std::move(rules);
        m_proxyHosts = hosts;
        m_literalEndpoints = literalEndpoints;
        m_proxyHostPorts = hostPorts;
        m_loopResolve = loopResolve;
        // Literal-IP proxies match immediately; host-name proxies are merged in
        // by the background resolver, woken below.
        m_proxyEndpoints = literalEndpoints;
        m_udpProxyMode = udpProxy;   // whether to tunnel UDP; read by start()
    }
    {
        std::lock_guard<std::mutex> lk(m_proxyResolveMutex);
        m_proxyResolveWake = true;
    }
    m_proxyResolveCv.notify_one();
}

RuleEnginePtr WinDivertInterceptor::rules() const
{
    QMutexLocker lock(&m_rulesMutex);
    return m_rules;
}

bool WinDivertInterceptor::resolveViaProxy(const ProfileOptions &opt) const
{
    return opt.dnsAutoDetect ? !m_localDnsAvailable : opt.dnsViaProxy;
}

bool WinDivertInterceptor::shouldFakeResolve(const RuleEngine &engine, const QString &name) const
{
    const ProfileOptions &opt = engine.profile().options;
    if (name.isEmpty())
        return false;
    const QString lower = name.toLower();
    if (lower.endsWith(".arpa") || lower == "localhost" || lower.endsWith(".localhost"))
        return false;
    if (FakeDns::isExempt(lower))   // WinRoute itself connects to it directly
        return false;
    {
        QMutexLocker lock(&m_rulesMutex);
        if (m_proxyHosts.contains(lower))
            return false;
    }
    // Rules may override the profile's setting, either way.
    return engine.resolveNameViaProxy(lower, resolveViaProxy(opt));
}

void WinDivertInterceptor::decide(Conn &c, const QHostAddress &dst, quint16 dport)
{
    const RuleEnginePtr engine = rules();
    if (!engine) {
        c.state = State::Passthrough;
        return;
    }
    const ProfileOptions &opt = engine->profile().options;

    const bool isService = c.pid == 4 || c.sessionId == 0;
    const bool skip = (isService && !opt.processServices)
                      || (!isService && c.sessionId != m_selfSession && !opt.processOtherUsers);
    // Unhandled processes connect directly, except to a fake-DNS address (they
    // share the system's DNS cache), which only the relay can follow.
    if (skip && !(m_ctx.fakeDns && FakeDns::isFake(dst))) {
        c.state = State::Passthrough;
        return;
    }

    // A fake-DNS address stands for a host name we handed the application; the
    // real target is only known by that name (there is no server at the fake
    // address), so a fake connection always goes to the relay - even on a Direct
    // rule, where the relay connects out to the name itself.
    const bool fake = m_ctx.fakeDns && FakeDns::isFake(dst);
    QString host;
    if (fake) {
        host = m_ctx.fakeDns->hostnameFor(dst);
        if (host.isEmpty()) {
            c.state = State::Blocked;
            logError(QCoreApplication::translate("Interceptor", "%1 - %2 error : unknown fake DNS address, the name was resolved before WinRoute started")
                         .arg(c.appName, util::formatEndpoint(dst, dport)));
            return;
        }
    } else {
        host = m_ctx.dnsCache ? m_ctx.dnsCache->lookup(dst) : QString();
    }

    ConnectionRequest req;
    req.appPath = c.appPath;
    req.appName = c.appName;
    req.pid = c.pid;
    req.ip = fake ? QHostAddress() : dst;
    req.hostname = host;
    req.port = dport;
    req.protocol = Protocol::Tcp;
    RuleMatch match;   // unhandled process: Direct, through the relay
    if (!skip) {
        match = engine->match(req);
        // A local proxy program's own connections must not go back into it.
        loopguard::bypass(c.pid, c.appName, engine->profile(), &match);
    }
    const QString target = host.isEmpty() ? util::formatEndpoint(dst, dport) : QString("%1:%2").arg(host).arg(dport);

    switch (match.action.type) {
    case ActionType::Block:
        c.state = State::Blocked;
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : blocked").arg(c.appName, target, match.ruleName));
        return;
    case ActionType::Direct:
        // A direct rule bound to a network adapter goes through the relay,
        // which makes the connection from that adapter.
        if (!fake && !opt.handleDirectConnections && match.action.interfaceId.isEmpty()) {
            c.state = State::Passthrough;
            logVerbose(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : direct connection").arg(c.appName, target, match.ruleName));
            return;
        }
        break;
    case ActionType::Proxy:
    case ActionType::Chain:
        if (!fake && opt.loopDetection) {
            QMutexLocker lock(&m_rulesMutex);
            if (m_proxyEndpoints.contains(util::formatEndpoint(dst, dport))) {
                lock.unlock();
                c.state = State::Passthrough;
                logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 is a proxy server; connecting directly to prevent a connection loop").arg(c.appName, target));
                return;
            }
        }
        // An IPv6 address with no host name, for a proxy that refuses IPv6:
        // refused here, so the program falls back to IPv4.
        {
            QString proxy;
            if (!fake && host.isEmpty() && util::normalize(dst).protocol() == QAbstractSocket::IPv6Protocol
                && ProxyConnector::actionRefusesIPv6(engine->profile(), match.action, &proxy)) {
                c.state = State::Blocked;
                logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 refused: proxy %3 does not support IPv6 target addresses, so the program can use IPv4")
                              .arg(c.appName, target, proxy));
                return;
            }
        }
        break;
    }

    c.state = State::Active;
    c.realPort = dport;
    c.hostname = host;
    c.fakeIp = fake;
    c.match = match;
    c.resolver = engine->resolverFor(match, resolveViaProxy(opt));
}

void WinDivertInterceptor::networkLoop()
{
    const WinDivertApi *api = WinDivertApi::instance();
    std::vector<unsigned char> buf(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr;
    UINT len = 0;

    // Diagnostics (visible at Debug log level).
    qint64 lastStat = QDateTime::currentMSecsSinceEpoch();
    long nCap = 0, nDnat = 0, nRev = 0, nBlock = 0, nSendFail = 0;

    // Runs until the recv side is shut down and the queue drains (stop() uses
    // SHUTDOWN_RECV): remaining packets are still received and reinjected here,
    // and new packets pass through natively, so stopping does not drop in-flight
    // traffic - direct connections keep flowing.
    while (true) {
        if (!api->recv(m_networkHandle, buf.data(), UINT(buf.size()), &len, &addr)) {
            if (!m_running)
                break;
            continue;
        }
        ++nCap;
        wdpkt::Endpoints ep;
        if (!wdpkt::readTcp(buf.data(), len, &ep)) {
            api->send(m_networkHandle, buf.data(), len, nullptr, &addr);   // not TCP we can parse; pass through
            continue;
        }

        bool rewritten = false;
        bool drop = false;

        if (addr.Outbound && !addr.Loopback) {
            // Application -> server. Look up this connection's record (keyed by the
            // application's local port); classify it on its SYN if new.
            State st = State::Passthrough;
            quint8 rdst[16] = {};
            quint16 rport = 0;
            bool have = false;
            {
                QMutexLocker lock(&m_connMutex);
                auto it = m_conns.find(ep.srcPort);
                if (it != m_conns.end()) {
                    st = it->state;
                    std::memcpy(rdst, it->realDst, 16);
                    rport = it->realPort;
                    have = true;
                }
            }
            if (!have && ep.syn) {
                // A new outbound connection: take its owning process from the TCP
                // table (the socket is already in SYN_SENT), then decide. Doing
                // this on the SYN - which WinDivert holds until we reinject - is
                // race-free, and the relay's own upstream connections resolve to
                // our pid and are left alone.
                const QHostAddress src = hostFromBytes(ep.src, ep.v6);
                const QHostAddress dst = hostFromBytes(ep.dst, ep.v6);
                Conn c;
                c.pid = procinfo::tcpOwnerPid(src, ep.srcPort);
                c.v6 = ep.v6;
                std::memcpy(c.realDst, ep.dst, 16);
                c.realPort = ep.dstPort;
                c.createdMs = QDateTime::currentMSecsSinceEpoch();
                if (c.pid == 0 || c.pid == m_selfPid) {
                    c.state = State::Passthrough;   // unknown, or our own traffic
                } else {
                    procinfo::Info pinfo = procinfo::lookup(c.pid);
                    c.appPath = pinfo.path;
                    c.appName = pinfo.path.isEmpty() ? pinfo.name : QFileInfo(pinfo.path).fileName();
                    c.sessionId = pinfo.sessionId;
                    decide(c, dst, ep.dstPort);
                    if (c.state == State::Active) {
                        RedirectInfo info;
                        info.pid = c.pid;
                        info.appPath = c.appPath;
                        info.appName = c.appName;
                        info.srcAddr = src;
                        info.srcPort = ep.srcPort;
                        info.dstAddr = dst;
                        info.dstPort = ep.dstPort;
                        info.hostname = c.hostname;
                        info.fakeIp = c.fakeIp;
                        info.match = c.match;
                        info.resolver = c.resolver;
                        info.createdMs = c.createdMs;
                        if (m_ctx.flows)
                            m_ctx.flows->add(info);
                    }
                }
                QMutexLocker lock(&m_connMutex);
                if (m_conns.size() > 8192) {   // bound growth if some closes are missed
                    const qint64 cutoff = c.createdMs - 120000;
                    for (auto i = m_conns.begin(); i != m_conns.end();) {
                        if (i->createdMs < cutoff)
                            i = m_conns.erase(i);
                        else
                            ++i;
                    }
                }
                st = c.state;
                std::memcpy(rdst, c.realDst, 16);
                rport = c.realPort;
                have = true;
                m_conns.insert(ep.srcPort, c);
            }
            if (have) {
                // Scope the action to this connection's real destination: the
                // source port alone is not unique (the relay's own upstream
                // connections draw from the same ephemeral range).
                const bool toRealDst = ep.dstPort == rport && std::memcmp(ep.dst, rdst, 16) == 0;
                if (st == State::Active && toRealDst) {
                    // Self-redirect: destination becomes the source IP, relay port;
                    // the source port is preserved so the relay recovers the flow.
                    wdpkt::setTcpDst(buf.data(), len, ep.src, m_relayPort);
                    addr.Outbound = 0;   // deliver inbound to the local relay
                    addr.Loopback = 1;
                    rewritten = true;
                    ++nDnat;
                } else if (st == State::Blocked && toRealDst) {
                    drop = true;
                    ++nBlock;
                }
            }
        } else if (addr.Loopback && ep.srcPort == m_relayPort) {
            // Relay -> application. Restore the original server as the source.
            QMutexLocker lock(&m_connMutex);
            auto it = m_conns.find(ep.dstPort);
            if (it != m_conns.end() && it->state == State::Active) {
                quint8 dstCopy[16];
                std::memcpy(dstCopy, it->realDst, 16);
                const quint16 realPort = it->realPort;
                const bool loopback = it->loopback;
                lock.unlock();
                wdpkt::setTcpSrc(buf.data(), len, dstCopy, realPort);
                // A loopback connection stays on loopback; otherwise deliver
                // inbound to the application, as if from the server.
                if (!loopback) {
                    addr.Outbound = 0;
                    addr.Loopback = 0;
                }
                rewritten = true;
                ++nRev;
            }
        }

        if (drop)
            continue;
        (void)rewritten;
        if (!api->send(m_networkHandle, buf.data(), len, nullptr, &addr))
            ++nSendFail;

        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (now - lastStat >= 2000) {
            lastStat = now;
            int conns;
            { QMutexLocker lock(&m_connMutex); conns = m_conns.size(); }
            logDebug(QStringLiteral("WinDivert: cap=%1 dnat=%2 rev=%3 block=%4 sendfail=%5 conns=%6")
                         .arg(nCap).arg(nDnat).arg(nRev).arg(nBlock).arg(nSendFail).arg(conns));
        }
    }
}

void WinDivertInterceptor::dnsLoop()
{
    const WinDivertApi *api = WinDivertApi::instance();
    std::vector<unsigned char> buf(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr;
    UINT len = 0;

    // Drains on stop() the same way as networkLoop (SHUTDOWN_RECV): queued DNS
    // is still reinjected and new DNS passes through natively.
    while (true) {
        if (!api->recv(m_dnsHandle, buf.data(), UINT(buf.size()), &len, &addr)) {
            if (!m_running)
                break;
            continue;
        }
        wdpkt::Endpoints ep;
        const unsigned char *payload = nullptr;
        unsigned plen = 0;
        if (!wdpkt::readUdp(buf.data(), len, &ep, &payload, &plen)) {
            api->send(m_dnsHandle, buf.data(), len, nullptr, &addr);   // not UDP we can parse
            continue;
        }

        const RuleEnginePtr engine = rules();
        const bool logDns = engine && engine->profile().options.logDns;

        // Inbound response: learn IP -> host name, then let it reach the app.
        if (ep.srcPort == 53) {
            captureDns(m_ctx.capture, m_selfPid, 0, hostFromBytes(ep.dst, ep.v6), ep.dstPort,
                       hostFromBytes(ep.src, ep.v6), ep.srcPort, CaptureDir::Down,
                       QByteArray::fromRawData(reinterpret_cast<const char *>(payload), int(plen)));
            dns::Question q;
            QList<dns::Answer> answers;
            if (dns::parseAnswers(QByteArray::fromRawData(reinterpret_cast<const char *>(payload), int(plen)), &q, &answers)) {
                QStringList ips;
                for (const auto &a : answers)
                    if ((a.type == dns::TypeA || a.type == dns::TypeAAAA) && !a.address.isNull()) {
                        if (m_ctx.dnsCache && !FakeDns::isFake(a.address))
                            m_ctx.dnsCache->insert(a.address, q.name);
                        ips << a.address.toString();
                    }
                if (logDns) {
                    const quint32 owner = procinfo::udpOwnerPid(hostFromBytes(ep.dst, ep.v6), ep.dstPort);
                    if (owner != m_selfPid)
                        logNormal(QCoreApplication::translate("Interceptor", "DNS: %2 answered %1: %3 = %4")
                                      .arg(procName(owner), util::formatEndpoint(hostFromBytes(ep.src, ep.v6), 53), q.name,
                                           ips.isEmpty() ? QCoreApplication::translate("Interceptor", "(no records)") : ips.join(QStringLiteral(", "))));
                }
            }
            api->send(m_dnsHandle, buf.data(), len, nullptr, &addr);
            continue;
        }

        // Outbound query (DstPort == 53). Fake-resolve it when the profile asks
        // to resolve names through the proxy; otherwise send it on unchanged.
        const QByteArray query = QByteArray::fromRawData(reinterpret_cast<const char *>(payload), int(plen));
        dns::Question q;
        const bool haveQuery = dns::parseQuestion(query, &q) && !(q.flags & 0x8000) && q.qclass == 1;
        const bool viaProxy = engine && m_ctx.fakeDns
                              && (resolveViaProxy(engine->profile().options) || engine->anyRuleResolvesViaProxy());
        // Never fake-resolve (nor clutter the log with) WinRoute's own look-ups:
        // the relay resolves names for direct connections, and a fake answer there
        // would misdirect it. The owner is only needed when we will act or log.
        const quint32 owner = (viaProxy || logDns) ? procinfo::udpOwnerPid(hostFromBytes(ep.src, ep.v6), ep.srcPort) : 0;
        bool answered = false;
        QString result;   // the fake address, for the log
        if (viaProxy && owner != m_selfPid && haveQuery && shouldFakeResolve(*engine, q.name)) {
            const bool blockOthers = engine->profile().options.dnsBlockNonATypes;
            QByteArray response;
            if (q.qtype == dns::TypeA) {
                const QHostAddress fake = m_ctx.fakeDns->addressFor(q.name);
                response = dns::buildResponse(query, q, {fake}, 10);
                result = fake.toString();
                logDebug(QCoreApplication::translate("Interceptor", "DNS %1 resolved through proxy as %2").arg(q.name, fake.toString()));
            } else if (q.qtype == dns::TypeAAAA || q.qtype == dns::TypeHTTPS || blockOthers) {
                response = dns::buildResponse(query, q, {}, 10);
            }
            if (!response.isEmpty()) {
                std::vector<unsigned char> pkt(size_t(ep.v6 ? 40 : 20) + 8 + response.size());
                const unsigned n = wdpkt::buildUdp(ep.v6, ep.dst, 53, ep.src, ep.srcPort,
                                                   reinterpret_cast<const uint8_t *>(response.constData()),
                                                   unsigned(response.size()), pkt.data(), unsigned(pkt.size()));
                if (n) {
                    WINDIVERT_ADDRESS rep = addr;
                    rep.Outbound = 0;   // inbound: delivered back to the application
                    rep.Impostor = 1;   // so our own reply is not captured again
                    api->send(m_dnsHandle, pkt.data(), n, nullptr, &rep);
                    answered = true;
                    const QHostAddress local = hostFromBytes(ep.src, ep.v6), server = hostFromBytes(ep.dst, ep.v6);
                    captureDns(m_ctx.capture, m_selfPid, owner, local, ep.srcPort, server, ep.dstPort,
                               CaptureDir::Up, query);
                    captureDns(m_ctx.capture, m_selfPid, owner, local, ep.srcPort, server, ep.dstPort,
                               CaptureDir::Down, response, true);
                }
            }
        }
        if (logDns && haveQuery && owner != m_selfPid) {
            const QString app = procName(owner);
            const QString server = util::formatEndpoint(hostFromBytes(ep.dst, ep.v6), 53);
            if (answered && !result.isEmpty())
                logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (A), via proxy as %4")
                              .arg(app, server, q.name, result));
            else if (answered)
                logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (%4), via proxy, no record")
                              .arg(app, server, q.name, dnsTypeName(q.qtype)));
            else
                logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (%4), direct")
                              .arg(app, server, q.name, dnsTypeName(q.qtype)));
        }
        if (!answered) {
            captureDns(m_ctx.capture, m_selfPid, owner, hostFromBytes(ep.src, ep.v6), ep.srcPort,
                       hostFromBytes(ep.dst, ep.v6), ep.dstPort, CaptureDir::Up, query);
            api->send(m_dnsHandle, buf.data(), len, nullptr, &addr);
        }
    }
}

int WinDivertInterceptor::decideUdp(const RuleMatch &match, bool skip, const Profile &profile,
                                    const ProfileOptions &opt, const QHostAddress &dst, quint16 dport,
                                    const QString &appName, const QString &target, int *proxyId, QString *interfaceId) const
{
    *proxyId = 0;
    *interfaceId = match.action.interfaceId;
    if (skip)
        return UdpBypass;
    switch (match.action.type) {
    case ActionType::Block:
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : blocked (UDP)").arg(appName, target, match.ruleName));
        return UdpDrop;
    case ActionType::Direct:
        // Bound to an adapter: the relay sends it from there.
        return match.action.interfaceId.isEmpty() ? UdpBypass : UdpProxy;
    case ActionType::Proxy: {
        // The global UDP setting decides whether a SOCKS5 proxy rule tunnels its
        // UDP; when it does not, the datagram goes straight out.
        if (opt.udpMode != QLatin1String("mode_proxy"))
            return UdpBypass;
        if (opt.loopDetection) {
            QMutexLocker lock(&m_rulesMutex);
            if (m_proxyEndpoints.contains(util::formatEndpoint(dst, dport)))
                return UdpBypass;
        }
        const ProxyServer *p = profile.proxyById(match.action.id);
        if (!p)
            return UdpBypass;
        if (p->type == ProxyType::Socks5) {
            *proxyId = p->id;
            return UdpProxy;
        }
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : %4 does not support UDP, sending directly")
                      .arg(appName, target, match.ruleName, proxyTypeToString(p->type)));
        return UdpBypass;
    }
    case ActionType::Chain:
        if (opt.udpMode == QLatin1String("mode_proxy"))
            logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : proxy chains do not support UDP, sending directly").arg(appName, target, match.ruleName));
        return UdpBypass;
    }
    return UdpBypass;
}

void WinDivertInterceptor::udpLoop()
{
    const WinDivertApi *api = WinDivertApi::instance();
    std::vector<unsigned char> buf(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr;
    UINT len = 0;

    while (true) {
        if (!api->recv(m_udpHandle, buf.data(), UINT(buf.size()), &len, &addr)) {
            if (!m_running)
                break;
            continue;
        }
        wdpkt::Endpoints ep;
        const unsigned char *payload = nullptr;
        unsigned plen = 0;
        if (!wdpkt::readUdp(buf.data(), len, &ep, &payload, &plen)) {
            api->send(m_udpHandle, buf.data(), len, nullptr, &addr);
            continue;
        }
        const QHostAddress src = hostFromBytes(ep.src, ep.v6);
        const QHostAddress dst = hostFromBytes(ep.dst, ep.v6);
        const QString targetKey = util::formatEndpoint(dst, ep.dstPort);

        quint64 sessId = 0;
        bool known = false, skip = false;
        quint32 pid = 0;
        QString appName, appPath;
        int decision = -1, proxyId = 0;
        QString iface;
        {
            QMutexLocker lock(&m_udpMutex);
            UdpConn &c = m_udpConns[ep.srcPort];
            c.lastMs = QDateTime::currentMSecsSinceEpoch();
            known = c.id != 0;
            if (!known) {
                c.id = m_nextUdpId++;
                c.v6 = ep.v6;
                c.ifIdx = addr.Network.IfIdx;
                c.subIfIdx = addr.Network.SubIfIdx;
            } else if (!c.skip) {
                auto it = c.decisions.constFind(targetKey);
                if (it != c.decisions.constEnd()) {
                    decision = it->decision;
                    proxyId = it->proxyId;
                    iface = it->interfaceId;
                }
            }
            sessId = c.id;
            skip = c.skip;
            pid = c.pid;
            appName = c.appName;
            appPath = c.appPath;
        }

        if (!known) {
            // Classify the new socket by its owning process (TCP table analogue).
            const quint32 owner = procinfo::udpOwnerPid(src, ep.srcPort);
            bool s = owner == 0 || owner == m_selfPid;
            QString aName, aPath;
            if (!s) {
                procinfo::Info pinfo = procinfo::lookup(owner);
                aPath = pinfo.path;
                aName = pinfo.path.isEmpty() ? pinfo.name : QFileInfo(pinfo.path).fileName();
                const RuleEnginePtr engine = rules();
                const ProfileOptions opt = engine ? engine->profile().options : ProfileOptions{};
                const bool isService = owner == 4 || pinfo.sessionId == 0;
                const bool otherUser = !isService && pinfo.sessionId != m_selfSession;
                s = (isService && !opt.processServices) || (otherUser && !opt.processOtherUsers);
            }
            QMutexLocker lock(&m_udpMutex);
            UdpConn &c = m_udpConns[ep.srcPort];
            c.pid = owner;
            c.appName = aName;
            c.appPath = aPath;
            c.skip = s;
            skip = s;
            pid = owner;
            appName = aName;
            appPath = aPath;
        }

        // A fake-DNS address stands for a host name; recover it so the datagram is
        // tunnelled to the name (there is no server at the fake address), exactly
        // as the NetFilter backend does.
        const bool fakeDst = m_ctx.fakeDns && FakeDns::isFake(dst);

        if (!skip && decision < 0) {
            const RuleEnginePtr engine = rules();
            if (!engine) {
                decision = UdpBypass;
            } else {
                const QString host = fakeDst ? m_ctx.fakeDns->hostnameFor(dst)
                                             : (m_ctx.dnsCache ? m_ctx.dnsCache->lookup(dst) : QString());
                ConnectionRequest req;
                req.appPath = appPath;
                req.appName = appName;
                req.pid = pid;
                req.ip = fakeDst ? QHostAddress() : dst;
                req.hostname = host;
                req.port = ep.dstPort;
                req.protocol = Protocol::Udp;
                RuleMatch match = engine->match(req);
                loopguard::bypass(pid, appName, engine->profile(), &match);
                const QString target = host.isEmpty() ? targetKey : QString("%1:%2").arg(host).arg(ep.dstPort);
                decision = decideUdp(match, false, engine->profile(), engine->profile().options, dst, ep.dstPort, appName, target, &proxyId, &iface);
                QMutexLocker lock(&m_udpMutex);
                auto it = m_udpConns.find(ep.srcPort);
                if (it != m_udpConns.end())
                    it->decisions.insert(targetKey, {decision, proxyId, iface});
            }
        }
        if (skip)
            decision = UdpBypass;

        if (decision == UdpDrop)
            continue;   // blocked
        if (decision == UdpProxy && m_ctx.relay) {
            UdpDatagram dg;
            dg.id = sessId;
            dg.proxyId = proxyId;
            dg.interfaceId = iface;
            dg.pid = pid;
            dg.appName = appName;
            dg.appPath = appPath;
            dg.remote = makeSockaddr(ep.dst, ep.v6, ep.dstPort);
            dg.localEndpoint = makeSockaddr(ep.src, ep.v6, ep.srcPort);
            dg.v6 = ep.v6;
            dg.hostname = fakeDst ? m_ctx.fakeDns->hostnameFor(dst)
                                  : (m_ctx.dnsCache ? m_ctx.dnsCache->lookup(dst) : QString());
            dg.fakeIp = fakeDst;
            dg.data = QByteArray(reinterpret_cast<const char *>(payload), int(plen));
            Relay *relay = m_ctx.relay;
            QMetaObject::invokeMethod(relay, [relay, dg] { relay->udpOut(dg); }, Qt::QueuedConnection);
            continue;   // consumed: the relay sends it through the proxy
        }
        // Bypass: let the datagram go out unchanged.
        api->send(m_udpHandle, buf.data(), len, nullptr, &addr);
    }
}

void WinDivertInterceptor::injectUdpReply(const QByteArray &localEndpoint, const QByteArray &appRemote,
                                          const QByteArray &payload)
{
    if (m_udpHandle == INVALID_HANDLE_VALUE)
        return;
    quint8 la[16], ra[16];
    bool lv6, rv6;
    quint16 lport, rport;
    if (!parseSockaddr(localEndpoint, la, &lv6, &lport) || !parseSockaddr(appRemote, ra, &rv6, &rport) || lv6 != rv6)
        return;
    std::vector<unsigned char> pkt(size_t(lv6 ? 40 : 20) + 8 + payload.size());
    // Reply appears to come from the address the app sent to (ra), to the app (la).
    const unsigned n = wdpkt::buildUdp(lv6, ra, rport, la, lport,
                                       reinterpret_cast<const uint8_t *>(payload.constData()), unsigned(payload.size()),
                                       pkt.data(), unsigned(pkt.size()));
    if (!n)
        return;
    WINDIVERT_ADDRESS addr{};
    addr.Outbound = 0;   // inbound: delivered to the application
    addr.IPv6 = lv6 ? 1 : 0;
    {
        QMutexLocker lock(&m_udpMutex);
        auto it = m_udpConns.find(lport);
        if (it != m_udpConns.end()) {
            addr.Network.IfIdx = it->ifIdx;
            addr.Network.SubIfIdx = it->subIfIdx;
        }
    }
    WinDivertApi::instance()->send(m_udpHandle, pkt.data(), n, nullptr, &addr);
}

void WinDivertInterceptor::injectUdpBypass(const UdpDatagram &dg)
{
    if (m_udpHandle == INVALID_HANDLE_VALUE)
        return;
    quint8 la[16], ra[16];
    bool lv6, rv6;
    quint16 lport, rport;
    if (!parseSockaddr(dg.localEndpoint, la, &lv6, &lport) || !parseSockaddr(dg.remote, ra, &rv6, &rport) || lv6 != rv6)
        return;
    std::vector<unsigned char> pkt(size_t(lv6 ? 40 : 20) + 8 + dg.data.size());
    const unsigned n = wdpkt::buildUdp(lv6, la, lport, ra, rport,
                                       reinterpret_cast<const uint8_t *>(dg.data.constData()), unsigned(dg.data.size()),
                                       pkt.data(), unsigned(pkt.size()));
    if (!n)
        return;
    WINDIVERT_ADDRESS addr{};
    addr.Outbound = 1;   // outbound: sent directly to the target
    addr.IPv6 = lv6 ? 1 : 0;
    {
        QMutexLocker lock(&m_udpMutex);
        auto it = m_udpConns.find(lport);
        if (it != m_udpConns.end()) {
            addr.Network.IfIdx = it->ifIdx;
            addr.Network.SubIfIdx = it->subIfIdx;
        }
    }
    WinDivertApi::instance()->send(m_udpHandle, pkt.data(), n, nullptr, &addr);
}

// Opens the QUIC handle while the capture blocks QUIC, and closes it when it
// no longer does (or the interceptor stops).
void WinDivertInterceptor::quicWatch()
{
    const WinDivertApi *api = WinDivertApi::instance();
    while (m_running) {
        const bool want = m_ctx.capture && m_ctx.capture->blocksQuic();
        if (want && m_quicHandle == INVALID_HANDLE_VALUE) {
            m_quicHandle = api->open("outbound and udp and udp.DstPort == 443 and not loopback and not impostor",
                                     WINDIVERT_LAYER_NETWORK, -103, 0);
            if (m_quicHandle != INVALID_HANDLE_VALUE) {
                m_quicClosing = false;
                m_quicThread = std::thread([this] { quicLoop(); });
            }
        } else if (!want && m_quicHandle != INVALID_HANDLE_VALUE) {
            closeQuic();
        }
        const bool loop = m_ctx.capture && m_ctx.capture->interceptsLoopback();
        if (loop && m_loopHandle == INVALID_HANDLE_VALUE) {
            const std::string filter = "tcp and loopback and not impostor and tcp.SrcPort != "
                                       + std::to_string(m_relayPort) + " and tcp.DstPort != " + std::to_string(m_relayPort);
            m_loopHandle = api->open(filter.c_str(), WINDIVERT_LAYER_NETWORK, -104, 0);
            if (m_loopHandle != INVALID_HANDLE_VALUE) {
                m_loopClosing = false;
                m_loopThread = std::thread([this] { loopLoop(); });
            } else {
                logError(QCoreApplication::translate("Interceptor", "WinDivert could not divert loopback traffic (error %1)")
                             .arg(GetLastError()));
            }
        } else if (!loop && m_loopHandle != INVALID_HANDLE_VALUE) {
            closeLoop();
        }
        for (int i = 0; i < 5 && m_running; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void WinDivertInterceptor::closeQuic()
{
    if (m_quicHandle == INVALID_HANDLE_VALUE)
        return;
    const WinDivertApi *api = WinDivertApi::instance();
    // As in stop(): stop receiving, let the loop reinject what is queued.
    m_quicClosing = true;
    api->shutdown(m_quicHandle, WINDIVERT_SHUTDOWN_RECV);
    if (m_quicThread.joinable())
        m_quicThread.join();
    api->close(m_quicHandle);
    m_quicHandle = INVALID_HANDLE_VALUE;
}

// Drops the captured programs' QUIC, so browsers fall back to TCP; anything
// else is sent on. The decision is kept per local port for a while.
void WinDivertInterceptor::quicLoop()
{
    const WinDivertApi *api = WinDivertApi::instance();
    std::vector<unsigned char> buf(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr;
    UINT len = 0;
    struct Decision {
        qint64 ms = 0;
        bool block = false;
    };
    QHash<quint16, Decision> decided;   // by local port

    while (true) {
        if (!api->recv(m_quicHandle, buf.data(), UINT(buf.size()), &len, &addr)) {
            if (m_quicClosing || !m_running)
                break;
            continue;
        }
        wdpkt::Endpoints ep;
        const unsigned char *payload = nullptr;
        unsigned plen = 0;
        if (!wdpkt::readUdp(buf.data(), len, &ep, &payload, &plen)) {
            api->send(m_quicHandle, buf.data(), len, nullptr, &addr);
            continue;
        }
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        Decision &d = decided[ep.srcPort];
        if (now - d.ms > 10000) {
            const QHostAddress src = hostFromBytes(ep.src, ep.v6);
            const QHostAddress dst = hostFromBytes(ep.dst, ep.v6);
            const quint32 owner = procinfo::udpOwnerPid(src, ep.srcPort);
            const bool wasBlocked = d.block;
            d.ms = now;
            d.block = false;
            if (owner && owner != m_selfPid && m_ctx.capture) {
                const procinfo::Info p = procinfo::lookup(owner);
                const QString name = p.path.isEmpty() ? p.name : QFileInfo(p.path).fileName();
                const bool fake = m_ctx.fakeDns && FakeDns::isFake(dst);
                const QString host = fake ? m_ctx.fakeDns->hostnameFor(dst)
                                          : (m_ctx.dnsCache ? m_ctx.dnsCache->lookup(dst) : QString());
                d.block = m_ctx.capture->shouldBlockQuic(name, p.path, host, fake ? QHostAddress() : dst);
                if (d.block && !wasBlocked)
                    logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 QUIC blocked while HTTPS is decrypted or modified, so the program uses TCP")
                                  .arg(name, host.isEmpty() ? util::formatEndpoint(dst, 443) : host + QStringLiteral(":443")));
            }
        }
        const bool block = d.block;
        if (decided.size() > 4096)
            decided.clear();   // d is gone from here
        if (block)
            continue;   // dropped
        api->send(m_quicHandle, buf.data(), len, nullptr, &addr);
    }
}

bool WinDivertInterceptor::interceptLoopback(const QString &appName, const QString &appPath, const QHostAddress &dst,
                                             quint16 dport) const
{
    if (!m_ctx.capture || !m_ctx.capture->shouldCaptureLoopback(appName, appPath, dst, dport))
        return false;
    if (dport == m_relayPort)
        return false;
    {
        // A proxy of the profile on this computer is left alone.
        QMutexLocker lock(&m_rulesMutex);
        if (m_proxyEndpoints.contains(util::formatEndpoint(dst, dport)))
            return false;
    }
    // Nothing listening: the connection is refused as usual, not accepted by
    // the relay and then closed. WinRoute's own listeners (proxy gateway) are
    // not captured twice.
    const quint32 listener = procinfo::tcpListenerPid(dst, dport);
    return listener != 0 && listener != m_selfPid;
}

void WinDivertInterceptor::closeLoop()
{
    if (m_loopHandle == INVALID_HANDLE_VALUE)
        return;
    const WinDivertApi *api = WinDivertApi::instance();
    m_loopClosing = true;
    api->shutdown(m_loopHandle, WINDIVERT_SHUTDOWN_RECV);
    if (m_loopThread.joinable())
        m_loopThread.join();
    api->close(m_loopHandle);
    m_loopHandle = INVALID_HANDLE_VALUE;
}

// Loopback TCP, while loopback capture is on. Each connection is decided on
// its SYN (a reused port is decided again); the captured ones have their
// packets pointed at the relay's port, on the same loopback address. Their
// relay's packets back are restored in networkLoop().
void WinDivertInterceptor::loopLoop()
{
    const WinDivertApi *api = WinDivertApi::instance();
    std::vector<unsigned char> buf(WINDIVERT_MTU_MAX);
    WINDIVERT_ADDRESS addr;
    UINT len = 0;
    while (true) {
        if (!api->recv(m_loopHandle, buf.data(), UINT(buf.size()), &len, &addr)) {
            if (m_loopClosing || !m_running)
                break;
            continue;
        }
        wdpkt::Endpoints ep;
        if (!wdpkt::readTcp(buf.data(), len, &ep)) {
            api->send(m_loopHandle, buf.data(), len, nullptr, &addr);
            continue;
        }
        if (ep.syn) {
            const QHostAddress src = hostFromBytes(ep.src, ep.v6);
            const QHostAddress dst = hostFromBytes(ep.dst, ep.v6);
            Conn c;
            c.pid = procinfo::tcpOwnerPid(src, ep.srcPort);
            c.v6 = ep.v6;
            std::memcpy(c.realDst, ep.dst, 16);
            c.realPort = ep.dstPort;
            c.createdMs = QDateTime::currentMSecsSinceEpoch();
            c.loopback = true;
            const RuleEnginePtr engine = rules();
            if (engine && c.pid != 0 && c.pid != m_selfPid) {
                const procinfo::Info pinfo = procinfo::lookup(c.pid);
                c.appPath = pinfo.path;
                c.appName = pinfo.path.isEmpty() ? pinfo.name : QFileInfo(pinfo.path).fileName();
                c.sessionId = pinfo.sessionId;
                const ProfileOptions &opt = engine->profile().options;
                const bool isService = c.pid == 4 || c.sessionId == 0;
                const bool skip = (isService && !opt.processServices)
                                  || (!isService && c.sessionId != m_selfSession && !opt.processOtherUsers);
                if (!skip && interceptLoopback(c.appName, c.appPath, dst, ep.dstPort)) {
                    c.state = State::Active;
                    c.match.ruleName = QCoreApplication::translate("Interceptor", "Loopback");
                    c.resolver = engine->resolverFor(c.match, false);
                    RedirectInfo info;
                    info.pid = c.pid;
                    info.appPath = c.appPath;
                    info.appName = c.appName;
                    info.srcAddr = src;
                    info.srcPort = ep.srcPort;
                    info.dstAddr = dst;
                    info.dstPort = ep.dstPort;
                    info.match = c.match;
                    info.resolver = c.resolver;
                    info.createdMs = c.createdMs;
                    if (m_ctx.flows)
                        m_ctx.flows->add(info);
                    logVerbose(QCoreApplication::translate("Interceptor", "%1 - %2 loopback connection captured")
                                   .arg(c.appName, util::formatEndpoint(dst, ep.dstPort)));
                }
            }
            QMutexLocker lock(&m_connMutex);
            m_conns.insert(ep.srcPort, c);
        }
        bool active = false;
        {
            QMutexLocker lock(&m_connMutex);
            auto it = m_conns.find(ep.srcPort);
            active = it != m_conns.end() && it->loopback && it->state == State::Active && it->realPort == ep.dstPort
                     && std::memcmp(it->realDst, ep.dst, 16) == 0;
        }
        // To the relay, on the same loopback address; the source port is kept
        // so the relay finds the flow.
        if (active)
            wdpkt::setTcpDst(buf.data(), len, ep.dst, m_relayPort);
        api->send(m_loopHandle, buf.data(), len, nullptr, &addr);
    }
}
