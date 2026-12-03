#pragma once

#include <QHostAddress>
#include <QList>
#include <QPair>
#include <QString>

// The IP blacklist: address ranges whose traffic the driver drops, inbound,
// outbound or both, before any proxification rule or proxy is consulted. It
// matches the remote end of a connection or datagram (the destination of
// outgoing traffic, the source of incoming traffic), so a local address inside a
// listed range does not cut this computer off. Like the proxy gateway it is a
// global setting kept in WinRoute.ini, not part of a profile.

enum class BlockDirection { Both, Outbound, Inbound };

struct IpBlockEntry {
    bool enabled = true;
    QString address;   // "1.2.3.4", "10.0.0.0/8" or "1.2.3.4-1.2.3.200"; IPv6 alike
    BlockDirection direction = BlockDirection::Both;
    QString note;
};

// One entry as an inclusive range of addresses of one family.
struct IpBlockRange {
    QHostAddress first;
    QHostAddress last;
    BlockDirection direction = BlockDirection::Both;
};

struct IpBlacklist {
    bool enabled = false;   // the master switch
    QList<IpBlockEntry> entries;

    static IpBlacklist load();
    void save() const;

    // What the driver enforces: the enabled, valid entries while the master
    // switch is on, nothing otherwise.
    QList<IpBlockRange> activeRanges() const;
};

namespace ipblock {

// Parses one address entry: a single address, a CIDR block ("a/n") or a range
// ("a-b", both ends of one family, a <= b). False when it is none of these.
bool parse(const QString &text, QHostAddress *first, QHostAddress *last);

// Splits an inclusive range into the fewest CIDR blocks, as (network, prefix
// length), in ascending order. Both ends must be of one family.
QList<QPair<QHostAddress, int>> toCidrs(const QHostAddress &first, const QHostAddress &last);

QString directionToString(BlockDirection d);         // "both", "out", "in" (storage)
BlockDirection directionFromString(const QString &s);

} // namespace ipblock
