#pragma once

#include "IpBlacklist.h"

#include <QHash>
#include <QHostAddress>
#include <QList>
#include <QMutex>
#include <QString>
#include <QUuid>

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
    bool apply(const QList<IpFilterRule> &rules, QString *error);

    // The number of filters in force.
    int filterCount() const { return int(m_filterIds.size()); }

    // Whether blocked traffic is logged. Windows reports each drop by one of our
    // filters as a net event, which we subscribe to; that needs Windows' net
    // event collection, on by default ("netsh wfp set options netevents=on").
    // WinRoute never changes that system-wide setting itself.
    bool logsBlockedTraffic() const { return m_logging; }

    // Whether WinRoute itself must not send this traffic: the first rule in
    // force that matches it outbound (address, port, protocol: Tcp or Udp) is a
    // Block rule.
    static bool blocksOutbound(const QHostAddress &addr, quint16 port, IpProtocol protocol);

    // Internal: a net event from Windows (FWPM_NET_EVENT1), on its own thread.
    void handleNetEvent(const void *event);

private:
    bool openEngine(QString *error);

    void *m_engine = nullptr;   // the WFP engine handle (dynamic session)
    void *m_events = nullptr;   // the net event subscription
    // Our sublayer, new for every session: a fixed key would clash with the
    // sublayer of another session still open (a WinRoute being restarted, or
    // a second copy), whose filters we could neither add to nor remove.
    QUuid m_subLayer;
    bool m_logging = false;
    std::vector<std::uint64_t> m_filterIds;

    // What each filter of ours stands for, to log its drops; and the drops
    // already logged, so a retrying program does not flood the log.
    struct FilterInfo {
        QString rule;
        bool outbound = true;
    };
    struct Throttle {
        qint64 lastLogged = 0;   // ms since epoch
        int suppressed = 0;
    };
    QMutex m_infoMutex;
    QHash<std::uint64_t, FilterInfo> m_info;
    QHash<QString, Throttle> m_throttle;
};
