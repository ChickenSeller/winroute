#pragma once

#include <QHostAddress>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

// The IP filter: an ordered list of Block and Allow rules, each listing
// entries of an address, CIDR block or range, optionally with a port or port
// range and a protocol: "1.2.3.4", "10.0.0.0/8:8000-9000:udp",
// "[2001:db8::/32]:443:tcp". It is enforced by Windows' own filtering platform (see IpBlocker),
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
    QString addresses;   // entries: "1.2.3.4; 10.0.0.0/8:443:tcp; [2001:db8::1]:53"
    BlockDirection direction = BlockDirection::Both;
    IpRuleAction action = IpRuleAction::Block;
};

using AddressRange = QPair<QHostAddress, QHostAddress>;   // inclusive, one family
using PortRange = QPair<quint16, quint16>;               // inclusive

// One entry: addresses, a port range (0-0: every port) and a protocol. The
// port is the one of the side being connected to: the remote port of
// outbound traffic, the local port of inbound traffic.
struct IpFilterEntry {
    AddressRange address;
    PortRange ports{0, 0};
    IpProtocol protocol = IpProtocol::Any;
    bool hasPorts() const { return ports.first != 0; }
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

// Parses one entry: "address[:port[:protocol]]", the address part as parse()
// takes it, in brackets when it is IPv6 and a port or protocol follows. The
// port may be empty or "*" (every port); the protocol is tcp, udp or all.
bool parseEntry(const QString &item, IpFilterEntry *entry);

// Splits a list into its items. Items are separated by ";",
// ",", white space or new lines; anything after "#" on a line is a comment.
QStringList splitList(const QString &text);

// The stored form of a list: its items joined by "; ".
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
