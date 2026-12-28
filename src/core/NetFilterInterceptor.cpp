#include "NetFilterInterceptor.h"
#include "Capture.h"
#include "CodeSignature.h"
#include "DnsMessage.h"
#include "FakeDns.h"
#include "FlowTable.h"
#include "Logger.h"
#include "LoopGuard.h"
#include "ProcessInfo.h"
#include "ProxyConnector.h"
#include "Relay.h"
#include "Utils.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QSettings>
#include <QStringList>

#include <chrono>

#include <cstring>

#include <windows.h>

namespace {

NetFilterInterceptor *g_instance = nullptr;

void NFAPI_CC cbThreadStart() {}
void NFAPI_CC cbThreadEnd() {}
void NFAPI_CC cbTcpConnectRequest(ENDPOINT_ID id, PNF_TCP_CONN_INFO info)
{
    if (g_instance)
        g_instance->onTcpConnectRequest(id, info);
}
void NFAPI_CC cbTcpConnected(ENDPOINT_ID, PNF_TCP_CONN_INFO) {}
void NFAPI_CC cbTcpClosed(ENDPOINT_ID, PNF_TCP_CONN_INFO) {}
void NFAPI_CC cbTcpReceive(ENDPOINT_ID, const char *, int) {}
void NFAPI_CC cbTcpSend(ENDPOINT_ID, const char *, int) {}
void NFAPI_CC cbTcpCanReceive(ENDPOINT_ID) {}
void NFAPI_CC cbTcpCanSend(ENDPOINT_ID) {}
void NFAPI_CC cbUdpCreated(ENDPOINT_ID id, PNF_UDP_CONN_INFO info)
{
    if (g_instance)
        g_instance->onUdpCreated(id, info);
}
void NFAPI_CC cbUdpConnectRequest(ENDPOINT_ID, PNF_UDP_CONN_REQUEST) {}
void NFAPI_CC cbUdpClosed(ENDPOINT_ID id, PNF_UDP_CONN_INFO)
{
    if (g_instance)
        g_instance->onUdpClosed(id);
}
void NFAPI_CC cbUdpReceive(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len, PNF_UDP_OPTIONS opt)
{
    if (g_instance)
        g_instance->onUdpReceive(id, remote, buf, len, opt);
}
void NFAPI_CC cbUdpSend(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len, PNF_UDP_OPTIONS opt)
{
    if (g_instance)
        g_instance->onUdpSend(id, remote, buf, len, opt);
}
void NFAPI_CC cbUdpCanReceive(ENDPOINT_ID) {}
void NFAPI_CC cbUdpCanSend(ENDPOINT_ID) {}

NF_EventHandler g_handler = {
    cbThreadStart, cbThreadEnd,
    cbTcpConnectRequest, cbTcpConnected, cbTcpClosed, cbTcpReceive, cbTcpSend, cbTcpCanReceive, cbTcpCanSend,
    cbUdpCreated, cbUdpConnectRequest, cbUdpClosed, cbUdpReceive, cbUdpSend, cbUdpCanReceive, cbUdpCanSend,
};

QHostAddress fromSockaddr(const unsigned char *raw, quint16 *port)
{
    const auto *sa = reinterpret_cast<const sockaddr *>(raw);
    if (sa->sa_family == AF_INET) {
        const auto *in = reinterpret_cast<const sockaddr_in *>(raw);
        *port = ntohs(in->sin_port);
        return QHostAddress(ntohl(in->sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        const auto *in6 = reinterpret_cast<const sockaddr_in6 *>(raw);
        *port = ntohs(in6->sin6_port);
        return util::normalize(QHostAddress(reinterpret_cast<const quint8 *>(&in6->sin6_addr)));
    }
    *port = 0;
    return {};
}

QString endpointKey(const QHostAddress &a, quint16 port)
{
    return util::formatEndpoint(a, port);
}

// DnsFlushResolverCache is exported by dnsapi.dll but not declared in the SDK headers.
void flushSystemDnsCache()
{
    using FlushFn = BOOL(WINAPI *)();
    HMODULE dnsapi = LoadLibraryW(L"dnsapi.dll");
    if (!dnsapi)
        return;
    auto flush = reinterpret_cast<FlushFn>(reinterpret_cast<void *>(GetProcAddress(dnsapi, "DnsFlushResolverCache")));
    if (flush && flush())
        logVerbose(QCoreApplication::translate("Interceptor", "Windows DNS cache flushed"));
    FreeLibrary(dnsapi);
}

} // namespace

NetFilterInterceptor::NetFilterInterceptor()
{
    m_selfPid = GetCurrentProcessId();
    m_selfSession = procinfo::currentSessionId();
    m_proxyResolver = std::thread(&NetFilterInterceptor::proxyResolveLoop, this);
}

NetFilterInterceptor::~NetFilterInterceptor()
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
// to a proxy's address even when the proxy is configured by name. Literal-IP
// proxies are matched immediately in setRules; this merges in the resolved
// addresses and refreshes them so an address change is picked up. Runs off the
// caller's thread so applying a profile never blocks on DNS.
void NetFilterInterceptor::proxyResolveLoop()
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
                    eps.insert(endpointKey(util::normalize(a), hp.second));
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

static QString driverInstallPath()
{
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    return QDir(QString::fromWCharArray(sys)).filePath(QString("drivers/%1.sys").arg(NetFilterInterceptor::kDriverName));
}

// Current state of the driver service (SERVICE_RUNNING etc.), 0 if it does not exist.
static DWORD serviceState()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return 0;
    DWORD state = 0;
    if (SC_HANDLE svc = OpenServiceW(scm, L"netfilter2", SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st))
            state = st.dwCurrentState;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return state;
}

// nf_unRegisterDriver only disables the service, so the driver keeps running
// until reboot. Stop it and delete the service so an uninstall is complete.
static bool stopAndDeleteService(QString *error)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        *error = QCoreApplication::translate("Interceptor", "Cannot open the service manager (error %1)").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"netfilter2", SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return true;
        *error = QCoreApplication::translate("Interceptor", "Cannot open the driver service (error %1)").arg(err);
        return false;
    }
    SERVICE_STATUS st{};
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 100 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; ++i)
            Sleep(100);
    }
    const bool stopped = st.dwCurrentState == SERVICE_STOPPED;
    const bool deleted = DeleteService(svc) || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
    const DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!deleted) {
        *error = QCoreApplication::translate("Interceptor", "Cannot delete the driver service (error %1)").arg(err);
        return false;
    }
    if (!stopped) {
        *error = QCoreApplication::translate("Interceptor", "The driver could not be stopped; it will be removed after a reboot");
        return false;
    }
    return true;
}

// Stops and starts the driver service to clear stale state. After an abnormal
// termination the service keeps running with the previous (now dead) client
// still attached, which makes the next nf_init fail to open the driver; a
// stop/start unloads the driver image and lets a fresh client connect. Returns
// true when the service does not exist (nothing to recover) or is running again.
static bool restartService(QString *error)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        *error = QCoreApplication::translate("Interceptor", "Cannot open the service manager (error %1)").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"netfilter2", SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return true;
        *error = QCoreApplication::translate("Interceptor", "Cannot open the driver service (error %1)").arg(err);
        return false;
    }
    SERVICE_STATUS st{};
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 100 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; ++i)
            Sleep(100);
    }
    bool ok = StartServiceW(svc, 0, nullptr);
    DWORD err = GetLastError();
    if (!ok && err == ERROR_SERVICE_ALREADY_RUNNING)
        ok = true;
    if (ok)
        for (int i = 0; i < 100 && QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_START_PENDING; ++i)
            Sleep(100);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) {
        *error = QCoreApplication::translate("Interceptor", "Cannot restart the driver service (error %1)").arg(err);
        return false;
    }
    return true;
}

static bool sameFile(const QString &a, const QString &b)
{
    QFile fa(a), fb(b);
    if (!fa.open(QIODevice::ReadOnly) || !fb.open(QIODevice::ReadOnly) || fa.size() != fb.size())
        return false;
    return fa.readAll() == fb.readAll();
}

// Deletes the installed driver .sys, retrying for a few seconds. After the
// service reports STOPPED the kernel image can take a moment to finish
// unloading, during which the file stays locked; some drivers (e.g. one that
// registers many WFP callouts) are slower than others. Retrying avoids a
// spurious "reboot required" when the image just needs a little longer.
static bool deleteDriverFile(const QString &nativePath, QString *error)
{
    const auto *wpath = reinterpret_cast<LPCWSTR>(nativePath.utf16());
    for (int i = 0; i < 60; ++i) {   // up to ~15 s
        if (DeleteFileW(wpath))
            return true;
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return true;
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION) {
            *error = QCoreApplication::translate("Interceptor", "Cannot delete %1 (error %2)").arg(nativePath).arg(err);
            return false;
        }
        Sleep(250);
    }
    *error = QCoreApplication::translate("Interceptor", "Cannot delete %1: the driver is still loaded (close WinRoute, or restart Windows)").arg(nativePath);
    return false;
}

// The driver to install when no source is given: the one chosen last (by the
// installer or Tools > Network Driver, remembered in QSettings), else A, else
// the demo, else whatever ships. Drivers live only under drivers/<key>/.
static QString defaultDriverSource()
{
    const auto drivers = NetFilterInterceptor::availableDrivers();
    if (drivers.isEmpty())
        return {};
    const QString saved = util::appSettings().value("driver/active").toString();
    for (const auto &d : drivers)
        if (d.key == saved)
            return d.path;
    for (const char *pref : {"a", "demo"})
        for (const auto &d : drivers)
            if (d.key == QLatin1String(pref))
                return d.path;
    return drivers.first().path;
}

bool NetFilterInterceptor::installDriver(QString *error, bool replaceDifferent, const QString &source)
{
    const NetFilterApi *api = NetFilterApi::load(error);
    if (!api)
        return false;
    const QString installed = driverInstallPath();
    const QString bundled = source.isEmpty() ? defaultDriverSource() : source;
    // The installer may bring a different driver than the installed one (the user
    // can choose between drivers): stop and remove the old one first.
    if (replaceDifferent && QFileInfo::exists(installed) && QFileInfo::exists(bundled) && !sameFile(installed, bundled)) {
        if (serviceState() != 0) {
            // Ask the driver to release first, so its image unloads promptly when
            // the service stops; otherwise the .sys can stay locked for a while
            // (some drivers longer than others) and the switch would seem to need
            // a reboot. uninstallDriver() does the same before stopping.
            api->unRegisterDriver(kDriverName);
            if (!stopAndDeleteService(error))
                return false;
        }
        if (!deleteDriverFile(QDir::toNativeSeparators(installed), error))
            return false;
    }
    // A disabled or stopped service (e.g. left by an earlier uninstall) is registered again.
    if (serviceState() == SERVICE_RUNNING && QFileInfo::exists(installed))
        return true;

    if (!QFileInfo::exists(installed)) {
        if (!QFileInfo::exists(bundled)) {
            *error = QCoreApplication::translate("Interceptor", "Driver file %1 was not found").arg(QDir::toNativeSeparators(bundled));
            return false;
        }
        if (!CopyFileW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(bundled).utf16()),
                       reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(installed).utf16()), FALSE)) {
            *error = QCoreApplication::translate("Interceptor", "Cannot copy the driver to %1 (error %2)").arg(QDir::toNativeSeparators(installed)).arg(GetLastError());
            return false;
        }
    }
    const NF_STATUS st = api->registerDriver(kDriverName);
    if (st != NF_STATUS_SUCCESS) {
        *error = QCoreApplication::translate("Interceptor", "Cannot register the driver: %1").arg(nfStatusString(st));
        return false;
    }
    // Remember which driver this is, so a later reinstall without an explicit
    // source (e.g. on startup) picks the same one.
    for (const DriverChoice &d : availableDrivers())
        if (sameFile(bundled, d.path)) {
            util::appSettings().setValue("driver/active", d.key);
            break;
        }
    logNormal(QCoreApplication::translate("Interceptor", "Network driver %1 installed").arg(kDriverName));
    return true;
}

bool NetFilterInterceptor::uninstallDriver(QString *error)
{
    const NetFilterApi *api = NetFilterApi::load(error);
    if (!api)
        return false;
    if (serviceState() != 0) {
        const NF_STATUS st = api->unRegisterDriver(kDriverName);
        if (st != NF_STATUS_SUCCESS) {
            *error = nfStatusString(st);
            return false;
        }
        if (!stopAndDeleteService(error))
            return false;
    }
    const QString file = QDir::toNativeSeparators(driverInstallPath());
    if (QFileInfo::exists(file) && !deleteDriverFile(file, error))
        return false;
    return true;
}

bool NetFilterInterceptor::stopService(QString *error)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the service manager (error %1)").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"netfilter2", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return true;   // nothing to stop
        if (error)
            *error = QCoreApplication::translate("Interceptor", "Cannot open the driver service (error %1)").arg(err);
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
        *error = QCoreApplication::translate("Interceptor", "The driver service could not be stopped");
    return stopped;
}

QString NetFilterInterceptor::driverDisplayName(const QString &key)
{
    if (key == "demo")
        return QCoreApplication::translate("Interceptor", "NetFilter SDK demo driver");
    return QCoreApplication::translate("Interceptor", "Driver %1").arg(key.toUpper());
}

QList<NetFilterInterceptor::DriverChoice> NetFilterInterceptor::availableDrivers()
{
    QList<DriverChoice> out;
    const QDir base(QDir(QCoreApplication::applicationDirPath()).filePath("drivers"));
    for (const char *key : {"demo", "a", "b"}) {
        const QString path = base.filePath(QString("%1/%2.sys").arg(key, kDriverName));
        if (QFileInfo::exists(path))
            out.append({QString::fromLatin1(key), driverDisplayName(QString::fromLatin1(key)), path});
    }
    return out;
}

QString NetFilterInterceptor::installedDriverKey()
{
    const QString installed = driverInstallPath();
    if (!QFileInfo::exists(installed))
        return {};
    for (const DriverChoice &d : availableDrivers())
        if (sameFile(installed, d.path))
            return d.key;
    return {};
}

bool NetFilterInterceptor::driverInstalled()
{
    return serviceState() != 0 && QFileInfo::exists(driverInstallPath());
}

bool NetFilterInterceptor::driverRunning()
{
    return serviceState() == SERVICE_RUNNING;
}

// ---- installed driver details (status bar) ---------------------------------

NetFilterInterceptor::DriverInfo NetFilterInterceptor::installedDriverInfo()
{
    DriverInfo info;
    const QString path = driverInstallPath();
    info.installed = QFileInfo::exists(path);
    if (!info.installed)
        return info;
    info.running = driverRunning();
    info.key = installedDriverKey();
    info.demo = info.key == "demo";
    info.name = info.key.isEmpty() ? QCoreApplication::translate("Interceptor", "Unrecognized driver")
                                   : driverDisplayName(info.key);
    info.version = codesign::fileVersion(path);
    for (const auto &c : codesign::fileSigners(path))
        info.certs.append(DriverCert{c.name, c.subject, c.issuer});
    return info;
}

bool NetFilterInterceptor::installRules(QString *error)
{
    NF_RULE rule;
    auto add = [&](const char *what) {
        const NF_STATUS st = m_api->addRule(&rule, FALSE);
        if (st != NF_STATUS_SUCCESS && error)
            *error = QCoreApplication::translate("Interceptor", "Cannot add driver rule (%1): %2").arg(what, nfStatusString(st));
        return st == NF_STATUS_SUCCESS;
    };

    // 1. Our own traffic (relay upstream connections, resolver) is never touched.
    memset(&rule, 0, sizeof(rule));
    rule.processId = m_selfPid;
    rule.filteringFlag = NF_ALLOW;
    if (!add("self"))
        return false;

    // 2. Loopback traffic stays local. While loopback is captured, its TCP
    // goes on to the connect-request rule below.
    const int loopbackProtocol = m_loopback ? IPPROTO_UDP : 0;
    memset(&rule, 0, sizeof(rule));
    rule.protocol = loopbackProtocol;
    rule.ip_family = AF_INET;
    rule.remoteIpAddress[0] = 127;
    rule.remoteIpAddressMask[0] = 255;
    rule.filteringFlag = NF_ALLOW;
    if (!add("loopback"))
        return false;
    memset(&rule, 0, sizeof(rule));
    rule.protocol = loopbackProtocol;
    rule.ip_family = AF_INET6;
    rule.remoteIpAddress[15] = 1;
    memset(rule.remoteIpAddressMask, 0xFF, sizeof(rule.remoteIpAddressMask));
    rule.filteringFlag = NF_ALLOW;
    if (!add("loopback6"))
        return false;

    // 3. UDP datagrams. In proxy mode all outgoing UDP is filtered so it can be
    // tunnelled through SOCKS5; otherwise only DNS (for the fake resolver and to
    // learn IP -> host name mappings).
    bool udpProxy;
    {
        QMutexLocker lock(&m_rulesMutex);
        udpProxy = m_udpProxyMode;
    }
    memset(&rule, 0, sizeof(rule));
    rule.protocol = IPPROTO_UDP;
    rule.direction = NF_D_BOTH;
    if (!udpProxy)
        rule.remotePort = htons(53);
    rule.filteringFlag = NF_FILTER;
    if (!add("udp"))
        return false;

    // 4. Outgoing TCP connect requests are indicated to tcpConnectRequest().
    memset(&rule, 0, sizeof(rule));
    rule.protocol = IPPROTO_TCP;
    rule.direction = NF_D_OUT;
    rule.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
    return add("tcp");
}

bool NetFilterInterceptor::start(const InterceptorContext &ctx, QString *error)
{
    if (m_running)
        return true;
    m_api = NetFilterApi::load(error);
    if (!m_api)
        return false;
    if (!procinfo::isElevated()) {
        *error = QCoreApplication::translate("Interceptor", "Administrator rights are required to control the network driver");
        return false;
    }
    if (!installDriver(error))
        return false;

    m_ctx = ctx;
    g_instance = this;
    m_api->adjustProcessPriviledges();
    m_api->setOptions(4, 0);
    NF_STATUS st = m_api->init(kDriverName, &g_handler);
    if (st != NF_STATUS_SUCCESS) {
        // A previous abnormal exit can leave the running driver with the dead
        // client still attached, so nf_init fails. Restart the service to clear
        // that stale state and try once more before giving up.
        QString recoverError;
        if (restartService(&recoverError)) {
            logNormal(QCoreApplication::translate("Interceptor", "Restarting the network driver to recover from an unclean shutdown"));
            m_api->setOptions(4, 0);
            st = m_api->init(kDriverName, &g_handler);
        }
    }
    if (st != NF_STATUS_SUCCESS) {
        g_instance = nullptr;
        *error = QCoreApplication::translate("Interceptor", "Cannot connect to the network driver %1: %2").arg(kDriverName, nfStatusString(st));
        return false;
    }
    m_loopback = ctx.capture && ctx.capture->interceptsLoopback();
    if (!installRules(error)) {
        m_api->free();
        g_instance = nullptr;
        return false;
    }
    m_running = true;
    if (ctx.capture)
        m_loopbackConn = QObject::connect(ctx.capture, &Capture::loopbackChanged, [this](bool on) { setLoopback(on); });
    // Names already in the Windows DNS client cache would be answered without a
    // DNS packet, so their IP -> host name mapping would never be learned.
    flushSystemDnsCache();
    return true;
}

void NetFilterInterceptor::stop()
{
    if (!m_running)
        return;
    QObject::disconnect(m_loopbackConn);
    m_running = false;
    m_api->deleteRules();
    m_api->free();
    g_instance = nullptr;
    QMutexLocker lock(&m_udpMutex);
    m_udpSocks.clear();
}

void NetFilterInterceptor::setRules(RuleEnginePtr rules)
{
    QSet<QString> hosts, literalEndpoints;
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
                hosts.insert(p.address.toLower());
                hostPorts.append({p.address, p.port});   // resolved for loop detection in the background
            } else {
                literalEndpoints.insert(endpointKey(util::normalize(literal), p.port));
            }
        }
    }
    bool modeChanged;
    {
        QMutexLocker lock(&m_rulesMutex);
        modeChanged = udpProxy != m_udpProxyMode;
        m_rules = std::move(rules);
        m_proxyHosts = hosts;
        m_literalEndpoints = literalEndpoints;
        m_proxyHostPorts = hostPorts;
        m_loopResolve = loopResolve;
        // Literal-IP proxies match immediately; host-name proxies are merged in
        // by the background resolver, woken below. Until then, at least the
        // literal endpoints are in effect.
        m_proxyEndpoints = literalEndpoints;
        m_udpProxyMode = udpProxy;
    }
    {
        std::lock_guard<std::mutex> lk(m_proxyResolveMutex);
        m_proxyResolveWake = true;
    }
    m_proxyResolveCv.notify_one();
    // The set of filtered UDP depends on the mode, so re-apply the driver rules.
    if (modeChanged && m_running && m_api) {
        QString error;
        if (!reinstallRules(&error))
            logError(QCoreApplication::translate("Interceptor", "Cannot update UDP filtering: %1").arg(error));
        {
            QMutexLocker lock(&m_udpMutex);
            m_udpSocks.clear();
        }
    }
}

bool NetFilterInterceptor::reinstallRules(QString *error)
{
    std::lock_guard<std::mutex> lock(m_installMutex);
    m_api->deleteRules();
    return installRules(error);
}

void NetFilterInterceptor::setLoopback(bool on)
{
    if (m_loopback.exchange(on) == on || !m_running || !m_api)
        return;
    QString error;
    if (!reinstallRules(&error))
        logError(QCoreApplication::translate("Interceptor", "Cannot update loopback capture: %1").arg(error));
}

bool NetFilterInterceptor::interceptLoopback(const QString &appName, const QString &appPath, const QHostAddress &dst,
                                             quint16 dport) const
{
    if (!m_ctx.capture || !m_ctx.capture->shouldCaptureLoopback(appName, appPath, dst, dport))
        return false;
    if (dport == m_ctx.relayPort)
        return false;
    {
        // A proxy of the profile on this computer is left alone.
        QMutexLocker lock(&m_rulesMutex);
        if (m_proxyEndpoints.contains(endpointKey(dst, dport)))
            return false;
    }
    // Nothing listening: the connection is refused as usual, not accepted by
    // the relay and then closed. WinRoute's own listeners (proxy gateway) are
    // not captured twice.
    const quint32 listener = procinfo::tcpListenerPid(dst, dport);
    return listener != 0 && listener != m_selfPid;
}

RuleEnginePtr NetFilterInterceptor::rules() const
{
    QMutexLocker lock(&m_rulesMutex);
    return m_rules;
}

QString NetFilterInterceptor::processPath(quint32 pid, const QString &fallback) const
{
    if (!fallback.isEmpty() || !m_api)
        return fallback;
    wchar_t buf[1024];
    if (m_api->getProcessNameFromKernel(pid, buf, DWORD(std::size(buf)))) {
        wchar_t longBuf[1024];
        if (GetLongPathNameW(buf, longBuf, DWORD(std::size(longBuf))))
            return QString::fromWCharArray(longBuf);
        return QString::fromWCharArray(buf);
    }
    return {};
}

// Display name of the process that owns a UDP socket, for the DNS log.
QString NetFilterInterceptor::dnsClient(ENDPOINT_ID id) const
{
    quint32 pid = 0;
    {
        QMutexLocker lock(&m_udpMutex);
        auto it = m_udpSocks.constFind(id);
        if (it != m_udpSocks.constEnd())
            pid = it->pid;
    }
    if (pid == 0 && m_api && m_api->getUDPConnInfo) {
        NF_UDP_CONN_INFO ci{};
        if (m_api->getUDPConnInfo(id, &ci) == NF_STATUS_SUCCESS)
            pid = ci.processId;
    }
    if (pid == 0)
        return QCoreApplication::translate("Interceptor", "unknown");
    procinfo::Info pinfo = procinfo::lookup(pid);
    const QString path = processPath(pid, pinfo.path);
    const QString nm = path.isEmpty() ? pinfo.name : QFileInfo(path).fileName();
    return nm.isEmpty() ? QStringLiteral("pid %1").arg(pid) : nm;
}

void NetFilterInterceptor::captureDns(ENDPOINT_ID id, const QHostAddress &server, quint16 port, CaptureDir dir,
                                      const QByteArray &msg, bool synthesized)
{
    Capture *cap = m_ctx.capture;
    if (!cap || !cap->capturing(Capture::Source::Local))
        return;
    CaptureMeta m;
    bool haveProc = false;
    {
        QMutexLocker lock(&m_udpMutex);
        auto it = m_udpSocks.constFind(id);
        if (it != m_udpSocks.constEnd()) {
            m.pid = it->pid;
            haveProc = it->haveProc;
            m.appName = it->appName;
            m.appPath = it->appPath;
            m.srcAddr = it->localAddr;
            m.srcPort = it->localPort;
        }
    }
    if (m.pid == 0 && m_api && m_api->getUDPConnInfo) {
        NF_UDP_CONN_INFO ci{};
        if (m_api->getUDPConnInfo(id, &ci) == NF_STATUS_SUCCESS) {
            m.pid = ci.processId;
            m.srcAddr = fromSockaddr(ci.localAddress, &m.srcPort);
        }
    }
    if (m.pid == m_selfPid)
        return;   // WinRoute's own look-ups (the relay's resolver) are not shown
    if (!haveProc && m.pid) {
        procinfo::Info pinfo = procinfo::lookup(m.pid);
        m.appPath = processPath(m.pid, pinfo.path);
        m.appName = m.appPath.isEmpty() ? pinfo.name : QFileInfo(m.appPath).fileName();
        QMutexLocker lock(&m_udpMutex);
        UdpSock &sock = m_udpSocks[id];
        sock.pid = m.pid;
        sock.appName = m.appName;
        sock.appPath = m.appPath;
        sock.haveProc = true;
    }
    if (m.appName.isEmpty())
        m.appName = m.pid ? QStringLiteral("pid %1").arg(m.pid) : QCoreApplication::translate("Interceptor", "unknown");
    m.dstAddr = server;
    m.dstPort = port;
    m.v6 = server.protocol() == QAbstractSocket::IPv6Protocol;
    cap->dnsMessage(m, dir, msg, QDateTime::currentMSecsSinceEpoch(), synthesized);
}

// Short label for a DNS record type, for the DNS log.
static QString dnsTypeName(quint16 t)
{
    switch (t) {
    case dns::TypeA: return QStringLiteral("A");
    case dns::TypeAAAA: return QStringLiteral("AAAA");
    case dns::TypeHTTPS: return QStringLiteral("HTTPS");
    case dns::TypeCNAME: return QStringLiteral("CNAME");
    default: return QStringLiteral("type %1").arg(t);
    }
}

void NetFilterInterceptor::onTcpConnectRequest(ENDPOINT_ID id, PNF_TCP_CONN_INFO ci)
{
    if (!m_running)
        return;
    quint16 dport = 0, sport = 0;
    const QHostAddress dst = fromSockaddr(ci->remoteAddress, &dport);
    const QHostAddress src = fromSockaddr(ci->localAddress, &sport);
    const quint32 pid = ci->processId;
    const bool loopback = dst.isLoopback();
    if (pid == m_selfPid || dst.isNull() || (loopback && !m_loopback))
        return;

    const RuleEnginePtr engine = rules();
    if (!engine)
        return;
    const ProfileOptions &opt = engine->profile().options;

    procinfo::Info pinfo = procinfo::lookup(pid);
    pinfo.path = processPath(pid, pinfo.path);
    if (!pinfo.path.isEmpty())
        pinfo.name = QFileInfo(pinfo.path).fileName();
    const bool isService = pid == 4 || pinfo.sessionId == 0;
    const bool skip = (isService && !opt.processServices)
                      || (!isService && pinfo.sessionId != m_selfSession && !opt.processOtherUsers);
    if (loopback && (skip || !interceptLoopback(pinfo.name, pinfo.path, dst, dport)))
        return;
    const bool fake = !loopback && FakeDns::isFake(dst);
    // Unhandled processes connect directly, except to a fake-DNS address (they
    // share the system's DNS cache): that has no server behind it, so the relay
    // connects directly to the name instead.
    if (skip && !fake)
        return;

    QString host;
    if (fake) {
        host = m_ctx.fakeDns->hostnameFor(dst);
        if (host.isEmpty()) {
            ci->filteringFlag = NF_BLOCK;
            logError(QCoreApplication::translate("Interceptor", "%1 - %2 error : unknown fake DNS address, the name was resolved before WinRoute started")
                         .arg(pinfo.name, util::formatEndpoint(dst, dport)));
            return;
        }
    } else if (!loopback) {
        host = m_ctx.dnsCache->lookup(dst);
    }

    ConnectionRequest req;
    req.appPath = pinfo.path;
    req.appName = pinfo.name;
    req.pid = pid;
    req.ip = fake ? QHostAddress() : dst;
    req.hostname = host;
    req.port = dport;
    req.protocol = Protocol::Tcp;
    RuleMatch match;
    if (loopback) {
        // Captured loopback: through the relay, which connects to the same
        // address directly, whatever the rules say.
        match.ruleName = QCoreApplication::translate("Interceptor", "Loopback");
    } else if (!skip) {
        match = engine->match(req);
        // A local proxy program's own connections must not go back into it.
        loopguard::bypass(pid, pinfo.name, engine->profile(), &match);
    }
    const QString target = host.isEmpty() ? util::formatEndpoint(dst, dport) : QString("%1:%2").arg(host).arg(dport);

    if (loopback)
        logVerbose(QCoreApplication::translate("Interceptor", "%1 - %2 loopback connection captured").arg(pinfo.name, target));
    else switch (match.action.type) {
    case ActionType::Block:
        ci->filteringFlag = NF_BLOCK;
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : blocked").arg(pinfo.name, target, match.ruleName));
        return;
    case ActionType::Direct:
        // A direct rule bound to a network adapter goes through the relay,
        // which makes the connection from that adapter.
        if (!fake && !opt.handleDirectConnections && match.action.interfaceId.isEmpty()) {
            logVerbose(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : direct connection").arg(pinfo.name, target, match.ruleName));
            return;
        }
        break;
    case ActionType::Proxy:
    case ActionType::Chain: {
        if (!fake && opt.loopDetection) {
            QMutexLocker lock(&m_rulesMutex);
            if (m_proxyEndpoints.contains(endpointKey(dst, dport))) {
                lock.unlock();
                logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 is a proxy server; connecting directly to prevent a connection loop")
                              .arg(pinfo.name, target));
                return;
            }
        }
        // An IPv6 address with no host name, for a proxy that refuses IPv6:
        // refused here, so the program falls back to IPv4 at once.
        QString proxy;
        if (!fake && host.isEmpty() && util::normalize(dst).protocol() == QAbstractSocket::IPv6Protocol
            && ProxyConnector::actionRefusesIPv6(engine->profile(), match.action, &proxy)) {
            ci->filteringFlag = NF_BLOCK;
            logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 refused: proxy %3 does not support IPv6 target addresses, so the program can use IPv4")
                          .arg(pinfo.name, target, proxy));
            return;
        }
        break;
    }
    }

    const bool v6 = reinterpret_cast<const sockaddr *>(ci->remoteAddress)->sa_family == AF_INET6;
    if (v6 && !m_ctx.relayIPv6) {
        logError(QCoreApplication::translate("Interceptor", "%1 - %2 error : IPv6 relay is not available, connecting directly").arg(pinfo.name, target));
        return;
    }

    RedirectInfo info;
    info.connId = id;
    info.pid = pid;
    info.appPath = pinfo.path;
    info.appName = pinfo.name;
    info.srcAddr = src;
    info.srcPort = sport;
    info.dstAddr = dst;
    info.dstPort = dport;
    info.hostname = host;
    info.fakeIp = fake;
    info.match = match;
    info.resolver = engine->resolverFor(match, resolveViaProxy(opt));
    info.createdMs = QDateTime::currentMSecsSinceEpoch();
    m_ctx.flows->add(info);

    // Point the connection at the relay, on the same local address when known.
    if (!v6) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(m_ctx.relayPort);
        const auto *local = reinterpret_cast<const sockaddr_in *>(ci->localAddress);
        addr.sin_addr.s_addr = local->sin_addr.s_addr ? local->sin_addr.s_addr : htonl(INADDR_LOOPBACK);
        memcpy(ci->remoteAddress, &addr, sizeof(addr));
    } else {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(m_ctx.relayPort);
        const auto *local = reinterpret_cast<const sockaddr_in6 *>(ci->localAddress);
        static const unsigned char zero[16] = {};
        if (memcmp(&local->sin6_addr, zero, 16) != 0)
            addr.sin6_addr = local->sin6_addr;
        else
            addr.sin6_addr.s6_addr[15] = 1;
        memcpy(ci->remoteAddress, &addr, sizeof(addr));
    }
    // Lets the driver accept a connection redirected to a local proxy.
    ci->processId = m_selfPid;
}

bool NetFilterInterceptor::resolveViaProxy(const ProfileOptions &opt) const
{
    return opt.dnsAutoDetect ? !m_localDnsAvailable : opt.dnsViaProxy;
}

bool NetFilterInterceptor::shouldFakeResolve(const RuleEngine &engine, const QString &name) const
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

void NetFilterInterceptor::onUdpCreated(ENDPOINT_ID id, PNF_UDP_CONN_INFO info)
{
    if (!info)
        return;
    QMutexLocker lock(&m_udpMutex);
    UdpSock &sock = m_udpSocks[id];
    sock.pid = info->processId;
    sock.localAddr = fromSockaddr(info->localAddress, &sock.localPort);
}

void NetFilterInterceptor::onUdpClosed(ENDPOINT_ID id)
{
    bool had;
    {
        QMutexLocker lock(&m_udpMutex);
        had = m_udpSocks.remove(id) > 0;
    }
    if (had && m_ctx.relay)
        m_ctx.relay->closeUdp(id);
}

void NetFilterInterceptor::onUdpSend(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len,
                                     PNF_UDP_OPTIONS opt)
{
    if (!m_running) {
        m_api->udpPostSend(id, remote, buf, len, opt);
        return;
    }
    quint16 dport = 0;
    const QHostAddress dst = fromSockaddr(remote, &dport);
    const RuleEnginePtr engine = rules();

    // DNS (port 53): fake-resolve queries and let everything else pass, as before.
    if (dport == 53) {
        const bool logDns = engine && engine->profile().options.logDns;
        const QByteArray query = QByteArray::fromRawData(buf, len);
        dns::Question q;
        const bool haveQuery = engine && dns::parseQuestion(query, &q) && !(q.flags & 0x8000) && q.qclass == 1;
        if (engine && haveQuery && shouldFakeResolve(*engine, q.name)) {
            const bool blockOthers = engine->profile().options.dnsBlockNonATypes;
            QByteArray response;
            QString result;
            if (q.qtype == dns::TypeA) {
                const QHostAddress fake = m_ctx.fakeDns->addressFor(q.name);
                response = dns::buildResponse(query, q, {fake}, 10);
                result = fake.toString();
                logDebug(QCoreApplication::translate("Interceptor", "DNS %1 resolved through proxy as %2").arg(q.name, fake.toString()));
            } else if (q.qtype == dns::TypeAAAA || q.qtype == dns::TypeHTTPS || blockOthers) {
                response = dns::buildResponse(query, q, {}, 10);
            }
            if (!response.isEmpty()) {
                if (logDns) {
                    if (!result.isEmpty())
                        logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (A), via proxy as %4")
                                      .arg(dnsClient(id), util::formatEndpoint(dst, dport), q.name, result));
                    else
                        logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (%4), via proxy, no record")
                                      .arg(dnsClient(id), util::formatEndpoint(dst, dport), q.name, dnsTypeName(q.qtype)));
                }
                captureDns(id, dst, dport, CaptureDir::Up, query);
                captureDns(id, dst, dport, CaptureDir::Down, response, true);
                m_api->udpPostReceive(id, remote, response.constData(), int(response.size()), opt);
                return;
            }
        }
        if (logDns && haveQuery)
            logNormal(QCoreApplication::translate("Interceptor", "DNS: %1 asked %2 for %3 (%4), direct")
                          .arg(dnsClient(id), util::formatEndpoint(dst, dport), q.name, dnsTypeName(q.qtype)));
        captureDns(id, dst, dport, CaptureDir::Up, query);
        m_api->udpPostSend(id, remote, buf, len, opt);
        return;
    }

    // QUIC of the captured programs is blocked while HTTPS is decrypted or
    // modified, so browsers fall back to TCP, which can be.
    if (dport == 443 && m_ctx.capture && m_ctx.capture->blocksQuic() && blockQuic(id, dst))
        return;

    // Other UDP: tunnel through SOCKS5 when the mode is on, otherwise pass through.
    bool proxyMode;
    {
        QMutexLocker lock(&m_rulesMutex);
        proxyMode = m_udpProxyMode;
    }
    if (!engine || !proxyMode || dst.isNull() || dst.isLoopback()) {
        m_api->udpPostSend(id, remote, buf, len, opt);
        return;
    }
    handleUdpProxy(id, remote, buf, len, opt, engine, dst, dport);
}

bool NetFilterInterceptor::blockQuic(ENDPOINT_ID id, const QHostAddress &dst)
{
    quint32 pid = 0;
    {
        QMutexLocker lock(&m_udpMutex);
        UdpSock &sock = m_udpSocks[id];
        if (sock.quic >= 0)
            return sock.quic == 1;
        if (sock.pid == 0) {
            NF_UDP_CONN_INFO ci{};
            if (m_api->getUDPConnInfo && m_api->getUDPConnInfo(id, &ci) == NF_STATUS_SUCCESS)
                sock.pid = ci.processId;
        }
        pid = sock.pid;
    }
    bool block = false;
    QString name, host;
    if (pid && pid != m_selfPid) {
        procinfo::Info pinfo = procinfo::lookup(pid);
        pinfo.path = processPath(pid, pinfo.path);
        name = pinfo.path.isEmpty() ? pinfo.name : QFileInfo(pinfo.path).fileName();
        const bool fake = FakeDns::isFake(dst);
        host = fake ? m_ctx.fakeDns->hostnameFor(dst) : m_ctx.dnsCache->lookup(dst);
        block = m_ctx.capture->shouldBlockQuic(name, pinfo.path, host, fake ? QHostAddress() : dst);
    }
    {
        QMutexLocker lock(&m_udpMutex);
        m_udpSocks[id].quic = block ? 1 : 0;
    }
    if (block)
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 QUIC blocked while HTTPS is decrypted or modified, so the program uses TCP")
                      .arg(name, host.isEmpty() ? util::formatEndpoint(dst, 443) : host + QStringLiteral(":443")));
    return block;
}

void NetFilterInterceptor::handleUdpProxy(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len,
                                          PNF_UDP_OPTIONS opt, const RuleEnginePtr &engine, const QHostAddress &dst,
                                          quint16 dport)
{
    const ProfileOptions &optns = engine->profile().options;
    const bool fake = FakeDns::isFake(dst);
    const QString host = fake ? m_ctx.fakeDns->hostnameFor(dst) : m_ctx.dnsCache->lookup(dst);
    const QString remoteKey = fake ? QStringLiteral("fake:") + dst.toString() : endpointKey(dst, dport);

    // Resolve the per-socket process info and the per-target decision, caching both.
    quint32 pid = 0;
    QString appName, appPath;
    bool haveProc = false;
    int decision = UdpBypass, proxyId = 0;
    QString iface;
    bool decided = false;
    {
        QMutexLocker lock(&m_udpMutex);
        UdpSock &sock = m_udpSocks[id];
        if (sock.pid == 0) {
            NF_UDP_CONN_INFO ci{};
            if (m_api->getUDPConnInfo && m_api->getUDPConnInfo(id, &ci) == NF_STATUS_SUCCESS)
                sock.pid = ci.processId;
        }
        pid = sock.pid;
        haveProc = sock.haveProc;
        appName = sock.appName;
        appPath = sock.appPath;
        const auto it = sock.decisions.constFind(remoteKey);
        if (it != sock.decisions.constEnd()) {
            decision = it->decision;
            proxyId = it->proxyId;
            iface = it->interfaceId;
            decided = true;
        }
    }

    if (pid == m_selfPid) {
        m_api->udpPostSend(id, remote, buf, len, opt);
        return;
    }

    bool release = false;   // hand the whole socket back to the kernel
    if (!decided) {
        bool skip = false;
        if (!haveProc) {
            procinfo::Info pinfo = procinfo::lookup(pid);
            pinfo.path = processPath(pid, pinfo.path);
            if (!pinfo.path.isEmpty())
                pinfo.name = QFileInfo(pinfo.path).fileName();
            appName = pinfo.name;
            appPath = pinfo.path;
            const bool isService = pid == 4 || pinfo.sessionId == 0;
            const bool otherUser = !isService && pinfo.sessionId != m_selfSession;
            skip = (isService && !optns.processServices) || (otherUser && !optns.processOtherUsers);
            QMutexLocker lock(&m_udpMutex);
            UdpSock &sock = m_udpSocks[id];
            sock.pid = pid;
            sock.appName = appName;
            sock.appPath = appPath;
            sock.haveProc = true;
            // Sockets that are never tunnelled (services, other users, apps
            // whose rules are all direct) are released from filtering. Passing
            // every datagram of a long-lived tunnel (ZeroTier, WireGuard,
            // OpenVPN) through user mode and re-injecting it breaks its
            // established path when WinRoute starts. Never release on a datagram
            // bound for a fake-DNS address: that one has to reach the relay to be
            // translated, so a socket using fake addresses stays filtered. A
            // tunnel's transport talks to real peer IPs, so it is still released.
            release = !fake && (skip || !engine->mayDivertUdp(appPath, appName));
        }
        RuleMatch match;
        if (!skip) {
            ConnectionRequest req;
            req.appPath = appPath;
            req.appName = appName;
            req.pid = pid;
            req.ip = fake ? QHostAddress() : dst;
            req.hostname = host;
            req.port = dport;
            req.protocol = Protocol::Udp;
            match = engine->match(req);
            loopguard::bypass(pid, appName, engine->profile(), &match);
        }
        const QString target = host.isEmpty() ? util::formatEndpoint(dst, dport) : QString("%1:%2").arg(host).arg(dport);
        decision = decideUdp(match, skip, engine->profile(), optns, dst, dport, fake, appName, target, &proxyId, &iface);
        QMutexLocker lock(&m_udpMutex);
        m_udpSocks[id].decisions.insert(remoteKey, {decision, proxyId, iface});
    }

    switch (decision) {
    case UdpDrop:
        return;
    case UdpProxy: {
        if (!m_ctx.relay)
            break;
        UdpDatagram dg;
        dg.id = id;
        dg.proxyId = proxyId;
        dg.interfaceId = iface;
        dg.pid = pid;
        dg.appName = appName;
        dg.appPath = appPath;
        // The rule name is not cached; re-match cheaply only for display is avoided,
        // so leave it empty (the relay logs the proxy, not the rule, for UDP).
        const auto *sa = reinterpret_cast<const sockaddr *>(remote);
        int salen = sizeof(sockaddr_in);
        if (sa->sa_family == AF_INET6)
            salen = sizeof(sockaddr_in6);
        dg.v6 = sa->sa_family == AF_INET6;
        dg.remote = QByteArray(reinterpret_cast<const char *>(remote), salen);
        dg.hostname = host;
        dg.fakeIp = fake;
        dg.data = QByteArray(buf, len);
        if (opt)
            dg.opts = QByteArray(reinterpret_cast<const char *>(opt), int(sizeof(NF_UDP_OPTIONS) - 1 + qMax<long>(0, opt->optionsLength)));
        Relay *relay = m_ctx.relay;
        QMetaObject::invokeMethod(relay, [relay, dg] { relay->udpOut(dg); }, Qt::QueuedConnection);
        return;
    }
    case UdpBypass:
    default:
        break;
    }
    m_api->udpPostSend(id, remote, buf, len, opt);
    if (release && m_api->udpDisableFiltering) {
        const NF_STATUS st = m_api->udpDisableFiltering(id);
        if (st == NF_STATUS_SUCCESS)
            logDebug(QCoreApplication::translate("Interceptor", "%1 - UDP socket is not tunnelled, filtering disabled").arg(appName));
    }
}

// Decides what to do with a UDP flow (one target of one socket). Logs the
// reason once, since the result is cached per (socket, target).
int NetFilterInterceptor::decideUdp(const RuleMatch &match, bool skip, const Profile &profile, const ProfileOptions &opt,
                                    const QHostAddress &dst, quint16 dport, bool fake, const QString &appName,
                                    const QString &target, int *proxyId, QString *interfaceId) const
{
    *proxyId = 0;
    *interfaceId = match.action.interfaceId;
    // A fake-DNS address has no server behind it: a datagram that would go
    // straight out goes through the relay, which sends it to the name's address.
    const int bypass = fake ? UdpProxy : UdpBypass;
    if (skip)
        return bypass;   // services / other users, when not handled
    switch (match.action.type) {
    case ActionType::Block:
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : blocked (UDP)").arg(appName, target, match.ruleName));
        return UdpDrop;
    case ActionType::Direct:
        // Bound to an adapter: the relay sends it from there.
        return match.action.interfaceId.isEmpty() ? bypass : UdpProxy;
    case ActionType::Proxy: {
        // The global UDP setting decides whether a SOCKS5 proxy rule tunnels its
        // UDP; when it does not, the datagram goes straight out.
        if (opt.udpMode != QLatin1String("mode_proxy"))
            return bypass;
        if (!fake && opt.loopDetection) {
            QMutexLocker lock(&m_rulesMutex);
            if (m_proxyEndpoints.contains(endpointKey(dst, dport)))
                return bypass;
        }
        const ProxyServer *p = profile.proxyById(match.action.id);
        if (!p)
            return bypass;
        if (p->type == ProxyType::Socks5) {
            *proxyId = p->id;
            return UdpProxy;
        }
        logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : %4 does not support UDP, sending directly")
                      .arg(appName, target, match.ruleName, proxyTypeToString(p->type)));
        return bypass;
    }
    case ActionType::Chain:
        if (opt.udpMode == QLatin1String("mode_proxy"))
            logNormal(QCoreApplication::translate("Interceptor", "%1 - %2 matching %3 rule : proxy chains do not support UDP, sending directly").arg(appName, target, match.ruleName));
        return bypass;
    }
    return bypass;
}

void NetFilterInterceptor::onUdpReceive(ENDPOINT_ID id, const unsigned char *remote, const char *buf, int len,
                                        PNF_UDP_OPTIONS opt)
{
    {
        quint16 sport = 0;
        const QHostAddress server = fromSockaddr(remote, &sport);
        if (sport == 53)
            captureDns(id, server, sport, CaptureDir::Down, QByteArray(buf, len));
    }
    dns::Question q;
    QList<dns::Answer> answers;
    if (dns::parseAnswers(QByteArray::fromRawData(buf, len), &q, &answers)) {
        QStringList ips;
        for (const auto &a : answers) {
            if ((a.type == dns::TypeA || a.type == dns::TypeAAAA) && !a.address.isNull()) {
                if (!FakeDns::isFake(a.address))
                    m_ctx.dnsCache->insert(a.address, q.name);
                ips << a.address.toString();
            }
        }
        const RuleEnginePtr engine = rules();
        if (engine && engine->profile().options.logDns) {
            quint16 sport = 0;
            const QHostAddress server = fromSockaddr(remote, &sport);
            if (sport == 53)
                logNormal(QCoreApplication::translate("Interceptor", "DNS: %2 answered %1: %3 = %4")
                              .arg(dnsClient(id), util::formatEndpoint(server, sport), q.name,
                                   ips.isEmpty() ? QCoreApplication::translate("Interceptor", "(no records)") : ips.join(QStringLiteral(", "))));
        }
    }
    m_api->udpPostReceive(id, remote, buf, len, opt);
}
