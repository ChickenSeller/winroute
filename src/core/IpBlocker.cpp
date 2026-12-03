#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include "IpBlocker.h"
#include "Logger.h"
#include "Utils.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QMutex>

#include <cstring>

// Values from the Windows SDK's fwpmtypes.h, which MinGW's lacks.
#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001
#endif
#ifndef FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
#define FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET 0x00000001
#define FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET 0x00000002
#define FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET 0x00000004
#define FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET 0x00000008
#define FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET 0x00000010
#define FWPM_NET_EVENT_FLAG_APP_ID_SET 0x00000020
#define FWPM_NET_EVENT_FLAG_IP_VERSION_SET 0x00000100
#endif

namespace {

// MinGW's headers declare the WFP API but not these keys; the values are the
// Windows SDK's (fwpmu.h).
const GUID kLayerConnectV4 = {0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
const GUID kLayerConnectV6 = {0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
const GUID kLayerAcceptV4 = {0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
const GUID kLayerAcceptV6 = {0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}};
const GUID kConditionRemoteAddress = {0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
const GUID kConditionRemotePort = {0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
const GUID kConditionLocalPort = {0x0c1ba1af, 0x5765, 0x453f, {0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}};
const GUID kConditionProtocol = {0x3971ef2b, 0x623e, 0x4f9a, {0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}};

wchar_t kName[] = L"WinRoute IP filter";

QMutex g_mutex;
QList<IpFilterRule> g_active;   // the rules in force, for blocksOutbound()

QString hex(DWORD rc)
{
    return QStringLiteral("0x%1").arg(quint32(rc), 8, 16, QLatin1Char('0'));
}

void CALLBACK onNetEvent(void *context, const FWPM_NET_EVENT1 *event)
{
    static_cast<IpBlocker *>(context)->handleNetEvent(event);
}

// The same program, remote address, protocol and direction are logged once per
// this many milliseconds; the drops in between are counted into the next line.
constexpr qint64 kLogIntervalMs = 10000;

} // namespace

IpBlocker::~IpBlocker()
{
    // Unsubscribing waits for a running callback. Closing a dynamic session
    // then deletes every filter added through it.
    if (m_events)
        FwpmNetEventUnsubscribe0(static_cast<HANDLE>(m_engine), static_cast<HANDLE>(m_events));
    if (m_engine)
        FwpmEngineClose0(static_cast<HANDLE>(m_engine));
    QMutexLocker lock(&g_mutex);
    g_active.clear();
}

bool IpBlocker::openEngine(QString *error)
{
    if (m_engine)
        return true;
    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = kName;
    HANDLE engine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (rc != ERROR_SUCCESS) {
        if (error)
            *error = QCoreApplication::translate("IpBlocker", "cannot open the Windows Filtering Platform (error %1)").arg(hex(rc));
        return false;
    }
    // WinRoute's own sublayer, at the highest weight, so its blocks are decided
    // before any other sublayer's permits.
    m_subLayer = QUuid::createUuid();
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = static_cast<GUID>(m_subLayer);
    sub.displayData.name = kName;
    sub.weight = 0xFFFF;
    rc = FwpmSubLayerAdd0(engine, &sub, nullptr);
    if (rc != ERROR_SUCCESS && rc != DWORD(FWP_E_ALREADY_EXISTS)) {
        FwpmEngineClose0(engine);
        if (error)
            *error = QCoreApplication::translate("IpBlocker", "cannot add the filtering sublayer (error %1)").arg(hex(rc));
        return false;
    }
    m_engine = engine;

    // Drops by our filters come back as net events, for the log. They exist
    // only while Windows collects net events (the default); that system-wide
    // setting is left as it is.
    bool collecting = false;
    FWP_VALUE0 *value = nullptr;
    if (FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &value) == ERROR_SUCCESS && value) {
        collecting = value->type == FWP_UINT32 && value->uint32 != 0;
        FwpmFreeMemory0(reinterpret_cast<void **>(&value));
    }
    FWPM_NET_EVENT_SUBSCRIPTION0 subscription{};
    HANDLE events = nullptr;
    if (collecting && FwpmNetEventSubscribe0(engine, &subscription, onNetEvent, this, &events) == ERROR_SUCCESS) {
        m_events = events;
        m_logging = true;
    }
    return true;
}

void IpBlocker::handleNetEvent(const void *event0)
{
    const auto *event = static_cast<const FWPM_NET_EVENT1 *>(event0);
    if (!event || event->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !event->classifyDrop)
        return;
    const FWPM_NET_EVENT_HEADER1 &h = event->header;

    QMutexLocker lock(&m_infoMutex);
    const auto it = m_info.constFind(event->classifyDrop->filterId);
    if (it == m_info.cend())
        return;   // a drop by someone else's filter
    const FilterInfo info = it.value();

    // The program: Windows gives its device path, "\device\harddiskvolume3\...".
    QString app;
    if ((h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) && h.appId.data && h.appId.size >= 2) {
        app = QString::fromWCharArray(reinterpret_cast<const wchar_t *>(h.appId.data), int(h.appId.size / 2));
        while (app.endsWith(QChar(0)))
            app.chop(1);
        app = app.section(u'\\', -1);
    }
    if (app.isEmpty())
        app = QCoreApplication::translate("IpBlocker", "(system)");

    QHostAddress remote;
    if (h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
        if (h.ipVersion == FWP_IP_VERSION_V6) {
            Q_IPV6ADDR v;
            std::memcpy(v.c, h.remoteAddrV6.byteArray16, 16);
            remote = QHostAddress(v);
        } else {
            remote = QHostAddress(quint32(h.remoteAddrV4));
        }
    }
    const int proto = (h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) ? h.ipProtocol : -1;
    const QString protocol = proto == 6    ? QStringLiteral("TCP")
                             : proto == 17 ? QStringLiteral("UDP")
                             : proto == 1  ? QStringLiteral("ICMP")
                             : proto == 58 ? QStringLiteral("ICMPv6")
                             : proto >= 0  ? QStringLiteral("IP %1").arg(proto)
                                           : QStringLiteral("IP");
    // Outbound: the remote endpoint. Inbound: the remote address and the port
    // of this computer it tried to reach (the remote port is a passing one).
    const bool tcpUdp = proto == 6 || proto == 17;
    const bool remotePort = info.outbound && tcpUdp && (h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET);
    const bool localPort = !info.outbound && tcpUdp && (h.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET);
    const QString endpoint = remote.isNull() ? QStringLiteral("?")
                             : remotePort    ? util::formatEndpoint(remote, h.remotePort)
                                             : remote.toString();

    // One line per program, remote address, protocol and direction at most
    // every kLogIntervalMs; the port is left out, as a scan or a retrying
    // client varies it. At the Verbose and Debug levels every drop is logged.
    const bool everyDrop = Logger::instance().detailLevel() >= int(LogLevel::Verbose);
    const QString key = info.rule + u'|' + QString::number(info.outbound) + u'|' + app + u'|' + protocol + u'|'
                        + remote.toString();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (m_throttle.size() > 4096)
        m_throttle.clear();
    Throttle &t = m_throttle[key];
    if (!everyDrop && t.lastLogged && now - t.lastLogged < kLogIntervalMs) {
        ++t.suppressed;
        return;
    }
    const int suppressed = t.suppressed;
    t.lastLogged = now;
    t.suppressed = 0;
    lock.unlock();

    QString line = info.outbound
                       ? QCoreApplication::translate("IpBlocker", "%1 - %2 matching IP filter rule %3 : blocked outbound %4")
                       : QCoreApplication::translate("IpBlocker", "%1 - %2 matching IP filter rule %3 : blocked inbound %4");
    line = line.arg(app, endpoint, info.rule, protocol);
    if (localPort)
        line += QCoreApplication::translate("IpBlocker", " to local port %1").arg(h.localPort);
    if (suppressed > 0)
        line += QCoreApplication::translate("IpBlocker", " (%1 more identical blocks since the previous line, not logged separately)")
                    .arg(suppressed);
    logNormal(line);
}

bool IpBlocker::apply(const QList<IpFilterRule> &rules, QString *error)
{
    {
        QMutexLocker lock(&g_mutex);
        g_active = rules;
    }
    if (rules.isEmpty() && m_filterIds.empty())
        return true;
    if (!openEngine(error))
        return false;
    const HANDLE engine = static_cast<HANDLE>(m_engine);

    // Old filters out, new ones in, committed together.
    DWORD rc = FwpmTransactionBegin0(engine, 0);
    if (rc != ERROR_SUCCESS) {
        if (error)
            *error = QCoreApplication::translate("IpBlocker", "cannot start a filtering transaction (error %1)").arg(hex(rc));
        return false;
    }
    const auto fail = [&](const QString &message) {
        FwpmTransactionAbort0(engine);
        if (error)
            *error = message;
        return false;
    };
    for (std::uint64_t id : m_filterIds) {
        rc = FwpmFilterDeleteById0(engine, id);
        if (rc != ERROR_SUCCESS && rc != DWORD(FWP_E_FILTER_NOT_FOUND))
            return fail(QCoreApplication::translate("IpBlocker", "cannot remove a filter (error %1)").arg(hex(rc)));
    }

    std::vector<std::uint64_t> added;
    QHash<std::uint64_t, FilterInfo> addedInfo;
    // Rules are matched from the top and the first match decides. Within our
    // sublayer WFP takes the matching filter of the highest weight, so each
    // rule's filters get a weight that falls with its position: an Allow
    // (permit) above a Block keeps the Block below from applying.
    UINT64 weight = UINT64(rules.size()) + 1;
    for (const IpFilterRule &r : rules) {
        --weight;
        for (const IpFilterEntry &e : r.entries) {
          for (const bool v6 : {false, true}) {
            // One filter per family: its addresses are this family's.
            QList<AddressRange> addresses;
            for (const AddressRange &ar : e.addresses)
                if ((ar.first.protocol() == QAbstractSocket::IPv6Protocol) == v6)
                    addresses << ar;
            if (addresses.isEmpty())
                continue;
            for (const bool outbound : {true, false}) {
                if (r.direction == (outbound ? BlockDirection::Inbound : BlockDirection::Outbound))
                    continue;
                // Connect: traffic this computer starts. Receive/accept: traffic
                // started from outside. Each covers every protocol.
                const GUID &layer = outbound ? (v6 ? kLayerConnectV6 : kLayerConnectV4)
                                             : (v6 ? kLayerAcceptV6 : kLayerAcceptV4);

                // WFP ORs conditions on the same field and ANDs different
                // fields: any of the addresses, any of the ports, the protocol.
                // The values the conditions point at are reserved up front, so
                // no pointer moves while they are built.
                std::vector<FWP_BYTE_ARRAY16> bytes;
                std::vector<FWP_RANGE0> ranges;
                std::vector<FWPM_FILTER_CONDITION0> conds;
                bytes.reserve(size_t(addresses.size()) * 2);
                ranges.reserve(size_t(addresses.size() + e.ports.size()));
                conds.reserve(size_t(addresses.size() + e.ports.size()) + 2);

                // The remote address: equal to one address, or within a range.
                // IPv4 values are host-order integers, IPv6 ones network-order
                // bytes.
                for (const AddressRange &ar : addresses) {
                    FWPM_FILTER_CONDITION0 cond{};
                    cond.fieldKey = kConditionRemoteAddress;
                    FWP_VALUE0 lo{}, hi{};
                    if (v6) {
                        FWP_BYTE_ARRAY16 b1{}, b2{};
                        const Q_IPV6ADDR x = ar.first.toIPv6Address(), y = ar.second.toIPv6Address();
                        std::memcpy(b1.byteArray16, x.c, 16);
                        std::memcpy(b2.byteArray16, y.c, 16);
                        bytes.push_back(b1);
                        lo.type = FWP_BYTE_ARRAY16_TYPE;
                        lo.byteArray16 = &bytes.back();
                        bytes.push_back(b2);
                        hi.type = FWP_BYTE_ARRAY16_TYPE;
                        hi.byteArray16 = &bytes.back();
                    } else {
                        lo.type = hi.type = FWP_UINT32;
                        lo.uint32 = ar.first.toIPv4Address();
                        hi.uint32 = ar.second.toIPv4Address();
                    }
                    if (ar.first == ar.second) {
                        cond.matchType = FWP_MATCH_EQUAL;
                        cond.conditionValue.type = lo.type;
                        if (v6)
                            cond.conditionValue.byteArray16 = lo.byteArray16;
                        else
                            cond.conditionValue.uint32 = lo.uint32;
                    } else {
                        ranges.push_back(FWP_RANGE0{lo, hi});
                        cond.matchType = FWP_MATCH_RANGE;
                        cond.conditionValue.type = FWP_RANGE_TYPE;
                        cond.conditionValue.rangeValue = &ranges.back();
                    }
                    conds.push_back(cond);
                }

                // The port of the side being connected to: the remote port when
                // this computer starts the traffic, the local port otherwise.
                for (const PortRange &pr : e.ports) {
                    FWPM_FILTER_CONDITION0 cond{};
                    cond.fieldKey = outbound ? kConditionRemotePort : kConditionLocalPort;
                    if (pr.first == pr.second) {
                        cond.matchType = FWP_MATCH_EQUAL;
                        cond.conditionValue.type = FWP_UINT16;
                        cond.conditionValue.uint16 = pr.first;
                    } else {
                        FWP_RANGE0 range{};
                        range.valueLow.type = range.valueHigh.type = FWP_UINT16;
                        range.valueLow.uint16 = pr.first;
                        range.valueHigh.uint16 = pr.second;
                        ranges.push_back(range);
                        cond.matchType = FWP_MATCH_RANGE;
                        cond.conditionValue.type = FWP_RANGE_TYPE;
                        cond.conditionValue.rangeValue = &ranges.back();
                    }
                    conds.push_back(cond);
                }

                // The protocol. All with ports means TCP or UDP; at the ALE
                // layers ICMP's type and code sit in the port fields, so ports
                // alone would not do.
                const auto addProtocol = [&](UINT8 proto) {
                    FWPM_FILTER_CONDITION0 cond{};
                    cond.fieldKey = kConditionProtocol;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.type = FWP_UINT8;
                    cond.conditionValue.uint8 = proto;
                    conds.push_back(cond);
                };
                if (e.protocol == IpProtocol::Tcp)
                    addProtocol(6);
                else if (e.protocol == IpProtocol::Udp)
                    addProtocol(17);
                else if (e.hasPorts()) {
                    addProtocol(6);
                    addProtocol(17);
                }

                FWPM_FILTER0 filter{};
                filter.displayData.name = kName;
                filter.layerKey = layer;
                filter.subLayerKey = static_cast<GUID>(m_subLayer);
                filter.weight.type = FWP_UINT64;
                filter.weight.uint64 = &weight;
                filter.numFilterConditions = UINT32(conds.size());
                filter.filterCondition = conds.data();
                filter.action.type = r.action == IpRuleAction::Allow ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
                UINT64 id = 0;
                rc = FwpmFilterAdd0(engine, &filter, nullptr, &id);
                if (rc != ERROR_SUCCESS)
                    return fail(QCoreApplication::translate("IpBlocker", "cannot add the filter for rule %1 (error %2)").arg(r.name, hex(rc)));
                added.push_back(id);
                if (r.action == IpRuleAction::Block) {   // only blocks drop traffic
                    FilterInfo fi;
                    fi.rule = r.name;
                    fi.outbound = outbound;
                    addedInfo.insert(id, fi);
                }
            }
          }
        }
    }

    rc = FwpmTransactionCommit0(engine);
    if (rc != ERROR_SUCCESS)
        return fail(QCoreApplication::translate("IpBlocker", "cannot commit the filters (error %1)").arg(hex(rc)));
    m_filterIds = std::move(added);
    {
        QMutexLocker lock(&m_infoMutex);
        m_info = std::move(addedInfo);
        m_throttle.clear();
    }
    return true;
}

bool IpBlocker::blocksOutbound(const QHostAddress &addr, quint16 port, IpProtocol protocol)
{
    QMutexLocker lock(&g_mutex);
    return ipblock::blocks(g_active, addr, port, protocol, true);
}
