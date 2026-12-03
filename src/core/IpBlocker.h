#pragma once

#include "IpBlacklist.h"

#include <QHostAddress>
#include <QList>
#include <QString>

#include <cstdint>
#include <vector>

// Enforces the IP blacklist with the Windows Filtering Platform, the engine
// under Windows Firewall, independently of the capture backend (NetFilter or
// WinDivert) and of whether capture is running.
//
// Each range becomes block filters at the ALE authorization layers, which
// every protocol passes (TCP, UDP, ICMP and others): connect for traffic this
// computer starts, receive/accept for traffic started from outside. Filters
// live in a dynamic session, so Windows removes them when WinRoute exits or
// crashes and none is ever left behind. A changed policy makes Windows
// re-authorize existing connections, so those to a newly listed address stop
// too.
//
// Traffic that WinRoute relays through a proxy never reaches the system with
// its real remote address, so the relay, the gateway and the UDP tunnel also
// ask blocksOutbound() before they connect.
class IpBlocker {
public:
    IpBlocker() = default;
    ~IpBlocker();
    IpBlocker(const IpBlocker &) = delete;
    IpBlocker &operator=(const IpBlocker &) = delete;

    // Installs the ranges, replacing those installed before in one transaction
    // (no moment without them); an empty list removes them all. Returns false
    // with *error set when the filtering platform refuses; the user-mode check
    // follows the ranges either way.
    bool apply(const QList<IpBlockRange> &ranges, QString *error);

    // The number of filters in force.
    int filterCount() const { return int(m_filterIds.size()); }

    // Whether WinRoute itself must not connect to this address: it lies in a
    // range of the blacklist in force that blocks outbound traffic.
    static bool blocksOutbound(const QHostAddress &addr);

private:
    bool openEngine(QString *error);

    void *m_engine = nullptr;   // the WFP engine handle (dynamic session)
    std::vector<std::uint64_t> m_filterIds;
};
