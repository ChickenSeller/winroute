#pragma once

#include <QHostAddress>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

// The IP filter: an ordered list of Block and Allow rules, each listing
// records of addresses (CIDR blocks, ranges), optionally with ports (port
// ranges) and a protocol: "1.2.3.4, 5.6.7.0/24 : 80, 443, 8000-9000 : tcp".
// Records are separated by ";" or new lines, the addresses and ports of a
// record by ",". It is enforced by Windows' own filtering platform (see IpBlocker),
// independently of the capture backend, and matches the remote end of the
// traffic, so a local address inside a listed range does not cut this
// computer off. Like the proxy gateway it is a global setting kept in
// WinRoute.ini, not part of a profile. (Its code keeps the original
// "blacklist" names.)

enum class BlockDirection {
    Both,       // either side may start the traffic
    Outbound,   // traffic this computer starts (connections, datagrams sent)
    Inbound,    // traffic started from outside (connections, datagrams received)
};

// What a rule does with the traffic it matches. Rules are matched from the
// top; the first one that matches decides, and traffic no rule matches is
// allowed. An Allow rule therefore exempts its traffic from the Block rules
// below it (it never overrides Windows Firewall).
enum class IpRuleAction { Block, Allow };

// The protocol an entry matches. Any without a port is every protocol (ICMP
// and others included); Any with a port is TCP and UDP on that port.
enum class IpProtocol { Any, Tcp, Udp };

// One rule as configured.
struct IpBlockRule {
    bool enabled = true;
    QString name;
    QString addresses;   // records: "1.2.3.4; 10.0.0.0/8, 5.6.7.8:80,443:tcp\n[2001:db8::1]:53"
    BlockDirection direction = BlockDirection::Both;
    IpRuleAction action = IpRuleAction::Block;
};

using AddressRange = QPair<QHostAddress, QHostAddress>;   // inclusive, one family
using PortRange = QPair<quint16, quint16>;               // inclusive

// One record: addresses, ports (none: every port) and a protocol. It matches
// traffic with any of its addresses, on any of its ports, of its protocol.
// The port is the one of the side being connected to: the remote port of
// outbound traffic, the local port of inbound traffic.
struct IpFilterEntry {
    QList<AddressRange> addresses;
    QList<PortRange> ports;
    IpProtocol protocol = IpProtocol::Any;
    bool hasPorts() const { return !ports.isEmpty(); }
};

// One rule as enforced: its valid entries parsed.
struct IpFilterRule {
    QString name;
    IpRuleAction action = IpRuleAction::Block;
    BlockDirection direction = BlockDirection::Both;
    QList<IpFilterEntry> entries;
};

struct IpBlacklist {
    bool enabled = false;   // the master switch
    QList<IpBlockRule> rules;

    static IpBlacklist load();
    void save() const;

    // What is enforced: the enabled rules with at least one valid entry, in
    // order (the first match decides), while the master switch is on; nothing
    // otherwise.
    QList<IpFilterRule> activeRules() const;
};

namespace ipblock {

// Parses one address item: a single address, a CIDR block ("a/n") or a range
// ("a-b", both ends of one family, a <= b). False when it is none of these.
bool parse(const QString &item, QHostAddress *first, QHostAddress *last);

// Parses one port item: "80" or "8000-9000" (1-65535, low <= high).
bool parsePort(const QString &item, PortRange *range);

// Parses one record: "addresses[:ports[:protocol]]". Addresses and ports are
// lists separated by ","; each address as parse() takes it, each port as
// parsePort() does. The addresses go in brackets when one is IPv6 and ports
// or a protocol follow. Ports may be empty or "*" (every port); the protocol
// is tcp, udp or all. White space is ignored.
bool parseEntry(const QString &record, IpFilterEntry *entry);

// Splits a rule's text into its records: separated by ";" or new lines, with
// anything after "#" on a line a comment, and white space removed.
QStringList splitList(const QString &text);

// Rewrites a list saved by 0.18.x, whose items could also be separated by
// white space, one item per line, keeping its comments.
QString upgradeLegacyList(const QString &text);

// The displayed form of a list of records: joined by "; ".
QString joinList(const QStringList &items);

// Whether the address lies in [first, last] (same family).
bool contains(const QHostAddress &first, const QHostAddress &last, const QHostAddress &addr);

// Whether the first rule that matches this traffic is a Block rule. The
// protocol is the traffic's: Tcp or Udp with its port, or Any for another
// protocol (port ignored); outbound is the direction.
bool blocks(const QList<IpFilterRule> &rules, const QHostAddress &addr, quint16 port, IpProtocol protocol,
            bool outbound);

QString directionToString(BlockDirection d);         // "both", "out", "in" (storage)
BlockDirection directionFromString(const QString &s);
QString actionToString(IpRuleAction a);              // "block", "allow"
IpRuleAction actionFromString(const QString &s);
QString protocolToString(IpProtocol p);              // "all", "tcp", "udp"
IpProtocol protocolFromString(const QString &s);

} // namespace ipblock
