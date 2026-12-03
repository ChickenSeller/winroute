#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include "IpBlocker.h"

#include <QCoreApplication>
#include <QMutex>

#include <cstring>

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001
#endif

namespace {

// MinGW's headers declare the WFP API but not these keys; the values are the
// Windows SDK's (fwpmu.h).
const GUID kLayerConnectV4 = {0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
const GUID kLayerConnectV6 = {0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
const GUID kLayerAcceptV4 = {0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
const GUID kLayerAcceptV6 = {0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}};
const GUID kConditionRemoteAddress = {0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};

// WinRoute's own sublayer, at the highest weight, so its blocks are decided
// before any other sublayer's permits.
const GUID kSubLayer = {0x7d1c3b52, 0x9a4e, 0x4f6b, {0x8c, 0x21, 0x5e, 0x0a, 0x4b, 0x9d, 0x3f, 0x17}};

wchar_t kName[] = L"WinRoute IP blacklist";

QMutex g_mutex;
QList<IpBlockRange> g_active;   // the ranges in force, for blocksOutbound()

QString hex(DWORD rc)
{
    return QStringLiteral("0x%1").arg(quint32(rc), 8, 16, QLatin1Char('0'));
}

} // namespace

IpBlocker::~IpBlocker()
{
    // Closing a dynamic session deletes every filter added through it.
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
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = kSubLayer;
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
    return true;
}

bool IpBlocker::apply(const QList<IpBlockRange> &ranges, QString *error)
{
    {
        QMutexLocker lock(&g_mutex);
        g_active = ranges;
    }
    if (ranges.isEmpty() && m_filterIds.empty())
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
    for (const IpBlockRange &r : ranges) {
        const bool v6 = r.first.protocol() == QAbstractSocket::IPv6Protocol;
        // Connect: traffic this computer starts. Receive/accept: traffic started
        // from outside. Each covers every protocol.
        const GUID *layers[2];
        int nLayers = 0;
        if (r.direction != BlockDirection::Inbound)
            layers[nLayers++] = v6 ? &kLayerConnectV6 : &kLayerConnectV4;
        if (r.direction != BlockDirection::Outbound)
            layers[nLayers++] = v6 ? &kLayerAcceptV6 : &kLayerAcceptV4;

        // The remote address: equal to one address, or within a range. IPv4
        // values are host-order integers, IPv6 ones network-order bytes.
        FWP_BYTE_ARRAY16 lo16{}, hi16{};
        if (v6) {
            const Q_IPV6ADDR a = r.first.toIPv6Address(), b = r.last.toIPv6Address();
            std::memcpy(lo16.byteArray16, a.c, 16);
            std::memcpy(hi16.byteArray16, b.c, 16);
        }
        FWP_RANGE0 range{};
        FWPM_FILTER_CONDITION0 cond{};
        cond.fieldKey = kConditionRemoteAddress;
        if (r.first == r.last) {
            cond.matchType = FWP_MATCH_EQUAL;
            if (v6) {
                cond.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
                cond.conditionValue.byteArray16 = &lo16;
            } else {
                cond.conditionValue.type = FWP_UINT32;
                cond.conditionValue.uint32 = r.first.toIPv4Address();
            }
        } else {
            cond.matchType = FWP_MATCH_RANGE;
            cond.conditionValue.type = FWP_RANGE_TYPE;
            cond.conditionValue.rangeValue = &range;
            if (v6) {
                range.valueLow.type = range.valueHigh.type = FWP_BYTE_ARRAY16_TYPE;
                range.valueLow.byteArray16 = &lo16;
                range.valueHigh.byteArray16 = &hi16;
            } else {
                range.valueLow.type = range.valueHigh.type = FWP_UINT32;
                range.valueLow.uint32 = r.first.toIPv4Address();
                range.valueHigh.uint32 = r.last.toIPv4Address();
            }
        }

        for (int i = 0; i < nLayers; ++i) {
            FWPM_FILTER0 filter{};
            filter.displayData.name = kName;
            filter.layerKey = *layers[i];
            filter.subLayerKey = kSubLayer;
            filter.weight.type = FWP_EMPTY;   // ordered by the platform within our sublayer
            filter.numFilterConditions = 1;
            filter.filterCondition = &cond;
            filter.action.type = FWP_ACTION_BLOCK;
            UINT64 id = 0;
            rc = FwpmFilterAdd0(engine, &filter, nullptr, &id);
            if (rc != ERROR_SUCCESS) {
                const QString what = r.first == r.last ? r.first.toString()
                                                       : r.first.toString() + u'-' + r.last.toString();
                return fail(QCoreApplication::translate("IpBlocker", "cannot add the filter for %1 (error %2)").arg(what, hex(rc)));
            }
            added.push_back(id);
        }
    }

    rc = FwpmTransactionCommit0(engine);
    if (rc != ERROR_SUCCESS)
        return fail(QCoreApplication::translate("IpBlocker", "cannot commit the filters (error %1)").arg(hex(rc)));
    m_filterIds = std::move(added);
    return true;
}

bool IpBlocker::blocksOutbound(const QHostAddress &addr)
{
    if (addr.isNull())
        return false;
    QMutexLocker lock(&g_mutex);
    for (const IpBlockRange &r : g_active)
        if (r.direction != BlockDirection::Inbound && ipblock::contains(r.first, r.last, addr))
            return true;
    return false;
}
