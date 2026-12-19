#include "ProcessInfo.h"

#include <QDateTime>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QSet>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <vector>

namespace procinfo {

namespace {
struct CacheEntry {
    Info info;
    qint64 expires;
};
QMutex g_mutex;
QHash<quint32, CacheEntry> g_cache;
} // namespace

static Info query(quint32 pid)
{
    Info info;
    info.pid = pid;
    if (pid == 0) {
        info.name = "Idle";
        return info;
    }
    if (pid == 4) {
        info.name = "System";
        return info;
    }
    DWORD session = 0;
    if (ProcessIdToSessionId(pid, &session))
        info.sessionId = session;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) {
        wchar_t buf[MAX_PATH * 2];
        DWORD len = DWORD(std::size(buf));
        if (QueryFullProcessImageNameW(h, 0, buf, &len))
            info.path = QString::fromWCharArray(buf, int(len));
        BOOL wow = FALSE;
        if (IsWow64Process(h, &wow))
            info.is64 = !wow;
        CloseHandle(h);
    }
    info.name = info.path.isEmpty() ? QString("<pid %1>").arg(pid) : QFileInfo(info.path).fileName();
    return info;
}

Info lookup(quint32 pid)
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    {
        QMutexLocker lock(&g_mutex);
        auto it = g_cache.constFind(pid);
        if (it != g_cache.cend() && it->expires > now)
            return it->info;
    }
    // Pids get reused, so entries expire quickly; the lookup itself is cheap.
    Info info = query(pid);
    QMutexLocker lock(&g_mutex);
    if (g_cache.size() > 4096)
        g_cache.clear();
    g_cache.insert(pid, {info, now + 5000});
    return info;
}

static quint32 tcpTablePid(const QHostAddress &localAddr, quint16 localPort, bool listener)
{
    const bool v6 = localAddr.protocol() == QAbstractSocket::IPv6Protocol;
    const ULONG af = v6 ? AF_INET6 : AF_INET;
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<char> buf;
    DWORD rc;
    do {
        buf.resize(size + 4096);
        size = ULONG(buf.size());
        rc = GetExtendedTcpTable(buf.data(), &size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0);
    } while (rc == ERROR_INSUFFICIENT_BUFFER);
    if (rc != NO_ERROR)
        return 0;

    const u_short portN = htons(localPort);
    quint32 wildcardMatch = 0;
    if (!v6) {
        auto *t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID *>(buf.data());
        const DWORD addrN = htonl(localAddr.toIPv4Address());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            if (u_short(r.dwLocalPort) != portN || (r.dwState == MIB_TCP_STATE_LISTEN) != listener)
                continue;
            if (r.dwLocalAddr == addrN)
                return r.dwOwningPid;
            if (r.dwLocalAddr == 0)
                wildcardMatch = r.dwOwningPid;
        }
    } else {
        auto *t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID *>(buf.data());
        const Q_IPV6ADDR a = localAddr.toIPv6Address();
        static const UCHAR zero[16] = {};
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            if (u_short(r.dwLocalPort) != portN || (r.dwState == MIB_TCP_STATE_LISTEN) != listener)
                continue;
            if (memcmp(r.ucLocalAddr, &a, 16) == 0)
                return r.dwOwningPid;
            if (memcmp(r.ucLocalAddr, zero, 16) == 0)
                wildcardMatch = r.dwOwningPid;
        }
    }
    return wildcardMatch;
}

quint32 tcpOwnerPid(const QHostAddress &localAddr, quint16 localPort)
{
    return tcpTablePid(localAddr, localPort, false);
}

quint32 tcpListenerPid(const QHostAddress &localAddr, quint16 localPort)
{
    return tcpTablePid(localAddr, localPort, true);
}

quint32 udpOwnerPid(const QHostAddress &localAddr, quint16 localPort)
{
    const bool v6 = localAddr.protocol() == QAbstractSocket::IPv6Protocol;
    const ULONG af = v6 ? AF_INET6 : AF_INET;
    ULONG size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, af, UDP_TABLE_OWNER_PID, 0);
    std::vector<char> buf;
    DWORD rc;
    do {
        buf.resize(size + 4096);
        size = ULONG(buf.size());
        rc = GetExtendedUdpTable(buf.data(), &size, FALSE, af, UDP_TABLE_OWNER_PID, 0);
    } while (rc == ERROR_INSUFFICIENT_BUFFER);
    if (rc != NO_ERROR)
        return 0;

    const u_short portN = htons(localPort);
    quint32 wildcardMatch = 0;
    if (!v6) {
        auto *t = reinterpret_cast<MIB_UDPTABLE_OWNER_PID *>(buf.data());
        const DWORD addrN = htonl(localAddr.toIPv4Address());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            if (u_short(r.dwLocalPort) != portN)
                continue;
            if (r.dwLocalAddr == addrN)
                return r.dwOwningPid;
            if (r.dwLocalAddr == 0)
                wildcardMatch = r.dwOwningPid;
        }
    } else {
        auto *t = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID *>(buf.data());
        const Q_IPV6ADDR a = localAddr.toIPv6Address();
        static const UCHAR zero[16] = {};
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto &r = t->table[i];
            if (u_short(r.dwLocalPort) != portN)
                continue;
            if (memcmp(r.ucLocalAddr, &a, 16) == 0)
                return r.dwOwningPid;
            if (memcmp(r.ucLocalAddr, zero, 16) == 0)
                wildcardMatch = r.dwOwningPid;
        }
    }
    return wildcardMatch;
}

quint32 currentSessionId()
{
    DWORD s = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &s);
    return s;
}

bool isElevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION e{};
    DWORD len = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &len) && e.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

static quint32 sessionOf(quint32 pid)
{
    DWORD s = 0;
    return ProcessIdToSessionId(pid, &s) ? s : DWORD(-1);
}

// Process creation time (100-ns ticks), or -1. For the pid-reuse guard: a real
// parent is created no later than its child.
static qint64 createTime(quint32 pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return -1;
    FILETIME c{}, x{}, k{}, u{};
    qint64 t = -1;
    if (GetProcessTimes(h, &c, &x, &k, &u))
        t = (qint64(c.dwHighDateTime) << 32) | c.dwLowDateTime;
    CloseHandle(h);
    return t;
}

QList<quint32> processTree(quint32 pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return {pid};
    // From one consistent snapshot: parent of each pid, children of each pid,
    // and the (lower-case) image name.
    QHash<quint32, quint32> parent;
    QHash<quint32, QList<quint32>> children;
    QHash<quint32, QString> name;
    PROCESSENTRY32W e{};
    e.dwSize = sizeof(e);
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        name[e.th32ProcessID] = QString::fromWCharArray(e.szExeFile).toLower();
        if (e.th32ProcessID != e.th32ParentProcessID) {   // pid 0 is its own parent
            parent[e.th32ProcessID] = e.th32ParentProcessID;
            children[e.th32ParentProcessID] << e.th32ProcessID;
        }
    }
    CloseHandle(snap);

    // Climb to the top ancestor, stopping before a system process, a different
    // session, the desktop shell or logon chain, or a reused parent pid.
    static const QSet<QString> stop = {QStringLiteral("explorer.exe"), QStringLiteral("userinit.exe"),
                                       QStringLiteral("winlogon.exe"), QStringLiteral("wininit.exe"),
                                       QStringLiteral("services.exe"), QStringLiteral("svchost.exe")};
    const quint32 session = sessionOf(pid);
    quint32 root = pid;
    QSet<quint32> climbed{pid};
    while (session != 0 && session != DWORD(-1)) {
        const auto it = parent.constFind(root);
        if (it == parent.constEnd())
            break;
        const quint32 par = it.value();
        if (par <= 4 || !name.contains(par) || climbed.contains(par))
            break;
        if (stop.contains(name.value(par)) || sessionOf(par) != session)
            break;
        if (createTime(par) > createTime(root))   // par younger than its "child": reused pid
            break;
        climbed.insert(par);
        root = par;
    }

    // The whole subtree under that root, the root first.
    QList<quint32> out;
    QList<quint32> queue{root};
    QSet<quint32> seen{root};
    for (int i = 0; i < queue.size(); ++i) {
        const quint32 cur = queue[i];
        out << cur;
        for (quint32 child : children.value(cur))
            if (!seen.contains(child)) {   // guard against a parent-pid cycle
                seen.insert(child);
                queue << child;
            }
    }
    return out;
}

bool requestClose(quint32 pid)
{
    struct Ctx { DWORD pid; bool sent; } ctx{pid, false};
    EnumWindows([](HWND w, LPARAM p) -> BOOL {
        auto *c = reinterpret_cast<Ctx *>(p);
        DWORD owner = 0;
        GetWindowThreadProcessId(w, &owner);
        // Visible, unowned top-level windows: the ones a user would close.
        if (owner == c->pid && IsWindowVisible(w) && !GetWindow(w, GW_OWNER)) {
            PostMessageW(w, WM_CLOSE, 0, 0);
            c->sent = true;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    return ctx.sent;
}

bool isRunning(quint32 pid)
{
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h)
        return false;
    const bool running = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    CloseHandle(h);
    return running;
}

// Enables SeDebugPrivilege on our own token, so OpenProcess can reach
// processes whose handle it otherwise could not (e.g. a process that stripped
// PROCESS_TERMINATE from its DACL). Runs once; needs the elevated token to
// hold the privilege, which it does when WinRoute runs as administrator.
static void enableDebugPrivilege()
{
    static bool done = false;
    if (done)
        return;
    done = true;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
        return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(token);
}

bool terminate(quint32 pid, QString *error)
{
    enableDebugPrivilege();
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h || !TerminateProcess(h, 1)) {
        if (error)
            *error = QString("error %1").arg(GetLastError());
        if (h)
            CloseHandle(h);
        return false;
    }
    CloseHandle(h);
    return true;
}

} // namespace procinfo
