#pragma once

#include <QHostAddress>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

// The IP blacklist: rules naming addresses, CIDR blocks and ranges whose
// traffic is refused, inbound, outbound or both. It is enforced by Windows'
// own filtering platform (see IpBlocker), independently of the capture
// backend, and matches the remote end of the traffic, so a local address
// inside a listed range does not cut this computer off. Like the proxy gateway
// it is a global setting kept in WinRoute.ini, not part of a profile.

enum class BlockDirection {
    Both,       // either side may start the traffic
    Outbound,   // traffic this computer starts (connections, datagrams sent)
    Inbound,    // traffic started from outside (connections, datagrams received)
};

// One rule: a name and any number of items, not necessarily contiguous.
struct IpBlockRule {
    bool enabled = true;
    QString name;
    QString addresses;   // "1.2.3.4; 10.0.0.0/8; 5.6.7.1-5.6.7.9"
    BlockDirection direction = BlockDirection::Both;
};

// One item of a rule as an inclusive range of addresses of one family.
struct IpBlockRange {
    QHostAddress first;
    QHostAddress last;
    BlockDirection direction = BlockDirection::Both;
    QString rule;   // the name of the rule it comes from, for the log
};

struct IpBlacklist {
    bool enabled = false;   // the master switch
    QList<IpBlockRule> rules;

    static IpBlacklist load();
    void save() const;

    // What is enforced: the valid items of the enabled rules while the master
    // switch is on, nothing otherwise.
    QList<IpBlockRange> activeRanges() const;
};

namespace ipblock {

// Parses one item: a single address, a CIDR block ("a/n") or a range ("a-b",
// both ends of one family, a <= b). False when it is none of these.
bool parse(const QString &item, QHostAddress *first, QHostAddress *last);

// Splits an address list into its items. Items are separated by ";", ",",
// white space or new lines; anything after "#" on a line is a comment.
QStringList splitList(const QString &text);

// The stored form of a list: its items joined by "; ".
QString joinList(const QStringList &items);

// Whether the address lies in [first, last] (same family).
bool contains(const QHostAddress &first, const QHostAddress &last, const QHostAddress &addr);

QString directionToString(BlockDirection d);         // "both", "out", "in" (storage)
BlockDirection directionFromString(const QString &s);

} // namespace ipblock
