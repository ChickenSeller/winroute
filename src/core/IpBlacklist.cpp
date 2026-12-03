#include "IpBlacklist.h"
#include "Utils.h"

#include <QRegularExpression>
#include <QSettings>

#include <array>

namespace {

// An address as big-endian bytes: 4 of them for IPv4, 16 for IPv6.
struct Bits {
    std::array<quint8, 16> b{};
    int bits = 32;
    int bytes() const { return bits / 8; }
};

// Only a true IPv4-mapped address (::ffff:a.b.c.d) is folded into IPv4; Qt's
// toIPv4Address() (and so util::normalize) also folds "::" into 0.0.0.0, which
// would put the two ends of "::-::1" in different families.
QHostAddress unmap(const QHostAddress &a)
{
    if (a.protocol() != QAbstractSocket::IPv6Protocol)
        return a;
    const Q_IPV6ADDR v = a.toIPv6Address();
    for (int i = 0; i < 10; ++i)
        if (v[i] != 0)
            return a;
    if (v[10] != 0xFF || v[11] != 0xFF)
        return a;
    return QHostAddress((quint32(v[12]) << 24) | (quint32(v[13]) << 16) | (quint32(v[14]) << 8) | quint32(v[15]));
}

bool toBits(const QHostAddress &a0, Bits *out)
{
    const QHostAddress a = unmap(a0);
    if (a.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 v = a.toIPv4Address();
        out->bits = 32;
        out->b = {};
        out->b[0] = quint8(v >> 24);
        out->b[1] = quint8(v >> 16);
        out->b[2] = quint8(v >> 8);
        out->b[3] = quint8(v);
        return true;
    }
    if (a.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR v = a.toIPv6Address();
        out->bits = 128;
        for (int i = 0; i < 16; ++i)
            out->b[i] = v[i];
        return true;
    }
    return false;
}

QHostAddress fromBits(const Bits &x)
{
    if (x.bits == 32)
        return QHostAddress((quint32(x.b[0]) << 24) | (quint32(x.b[1]) << 16) | (quint32(x.b[2]) << 8) | quint32(x.b[3]));
    Q_IPV6ADDR v;
    for (int i = 0; i < 16; ++i)
        v[i] = x.b[i];
    return QHostAddress(v);
}

int compare(const Bits &x, const Bits &y)
{
    for (int i = 0; i < x.bytes(); ++i)
        if (x.b[i] != y.b[i])
            return x.b[i] < y.b[i] ? -1 : 1;
    return 0;
}

// x with its k low-order bits set or cleared (k = 0 leaves it unchanged).
Bits withLowBits(Bits x, int k, bool set)
{
    for (int i = x.bytes() - 1; i >= 0 && k > 0; --i, k -= 8) {
        const quint8 mask = k >= 8 ? 0xFF : quint8((1u << k) - 1);
        x.b[i] = set ? quint8(x.b[i] | mask) : quint8(x.b[i] & ~mask);
    }
    return x;
}

bool parseAddress(const QString &s0, QHostAddress *out)
{
    const QString s = s0.trimmed();
    if (s.isEmpty())
        return false;
    // QHostAddress also takes shorthand such as "10.1" (10.0.0.1); only the
    // full dotted-quad form is accepted for IPv4.
    if (!s.contains(u':')) {
        static const QRegularExpression quad(QStringLiteral("^\\d{1,3}(\\.\\d{1,3}){3}$"));
        if (!quad.match(s).hasMatch())
            return false;
    }
    const QHostAddress a(s);
    if (a.isNull())
        return false;
    *out = unmap(a);
    return true;
}

} // namespace

namespace ipblock {

bool parse(const QString &item, QHostAddress *first, QHostAddress *last)
{
    const QString t = item.trimmed();
    if (t.isEmpty())
        return false;
    const qsizetype slash = t.indexOf(u'/');
    if (slash >= 0) {
        QHostAddress a;
        bool ok = false;
        const int prefix = t.mid(slash + 1).trimmed().toInt(&ok);
        Bits x;
        if (!parseAddress(t.left(slash), &a) || !ok || !toBits(a, &x) || prefix < 0 || prefix > x.bits)
            return false;
        // A host address with a prefix ("192.168.1.5/24") means its network.
        *first = fromBits(withLowBits(x, x.bits - prefix, false));
        *last = fromBits(withLowBits(x, x.bits - prefix, true));
        return true;
    }
    const qsizetype dash = t.indexOf(u'-');
    if (dash >= 0) {
        QHostAddress a, b;
        Bits x, y;
        if (!parseAddress(t.left(dash), &a) || !parseAddress(t.mid(dash + 1), &b) || !toBits(a, &x) || !toBits(b, &y)
            || x.bits != y.bits || compare(x, y) > 0)
            return false;
        *first = a;
        *last = b;
        return true;
    }
    QHostAddress a;
    if (!parseAddress(t, &a))
        return false;
    *first = *last = a;
    return true;
}

QString upgradeLegacyList(const QString &text)
{
    // 0.18.x: items separated by ";", ",", white space or new lines, a range
    // possibly with spaces around its dash, "#" starting a comment.
    static const QRegularExpression sep(QStringLiteral("[;,\\s]+"));
    static const QRegularExpression dash(QStringLiteral("\\s*-\\s*"));
    QStringList lines;
    for (const QString &line : text.split(u'\n')) {
        QString code = line, comment;
        const qsizetype hash = line.indexOf(u'#');
        if (hash >= 0) {
            code = line.left(hash);
            comment = line.mid(hash).trimmed();
        }
        code.replace(dash, QStringLiteral("-"));
        QStringList items = code.split(sep, Qt::SkipEmptyParts);
        if (items.isEmpty()) {
            if (!comment.isEmpty())
                lines << comment;
            continue;
        }
        if (!comment.isEmpty())
            items.last() += u"   " + comment;
        lines << items;
    }
    return lines.join(u'\n');
}

QStringList splitList(const QString &text)
{
    static const QRegularExpression space(QStringLiteral("\\s+"));
    QStringList records;
    for (QString line : text.split(u'\n')) {
        const qsizetype hash = line.indexOf(u'#');
        if (hash >= 0)
            line.truncate(hash);
        line.remove(space);
        records += line.split(u';', Qt::SkipEmptyParts);
    }
    return records;
}

QString joinList(const QStringList &items)
{
    return items.join(QStringLiteral("; "));
}

bool parsePort(const QString &item, PortRange *range)
{
    const QString t = item.trimmed();
    const qsizetype dash = t.indexOf(u'-');
    bool okLo = false, okHi = false;
    const uint lo = (dash < 0 ? t : t.left(dash)).trimmed().toUInt(&okLo);
    const uint hi = dash < 0 ? lo : t.mid(dash + 1).trimmed().toUInt(&okHi);
    if (dash < 0)
        okHi = okLo;
    if (!okLo || !okHi || lo < 1 || hi > 65535 || lo > hi)
        return false;
    *range = {quint16(lo), quint16(hi)};
    return true;
}

// Parses "a,b,c" into address ranges; false if any is invalid or none given.
static bool parseAddressList(const QString &text, QList<AddressRange> *out)
{
    const QStringList items = text.split(u',');
    for (const QString &item : items) {
        AddressRange a;
        if (!parse(item, &a.first, &a.second))
            return false;
        out->append(a);
    }
    return !out->isEmpty();
}

bool parseEntry(const QString &record0, IpFilterEntry *entry)
{
    QString record = record0;
    static const QRegularExpression space(QStringLiteral("\\s+"));
    record.remove(space);
    IpFilterEntry e;
    QString rest;
    bool hasRest = false;
    if (record.startsWith(u'[')) {   // "[addresses]:ports:protocol"
        const qsizetype close = record.indexOf(u']');
        if (close < 0 || !parseAddressList(record.mid(1, close - 1), &e.addresses))
            return false;
        const QString after = record.mid(close + 1);
        if (!after.isEmpty()) {
            if (!after.startsWith(u':'))
                return false;
            rest = after.mid(1);
            hasRest = true;
        }
    } else if (parseAddressList(record, &e.addresses)) {
        // Addresses alone: IPv4, or IPv6 without brackets.
        *entry = e;
        return true;
    } else {   // "IPv4 addresses:ports:protocol"
        e.addresses.clear();
        const qsizetype colon = record.indexOf(u':');
        if (colon < 0 || !parseAddressList(record.left(colon), &e.addresses))
            return false;
        rest = record.mid(colon + 1);
        hasRest = true;
    }
    if (hasRest) {
        const QStringList parts = rest.split(u':');
        if (parts.size() > 2)
            return false;
        const QString ports = parts.value(0);
        if (!ports.isEmpty() && ports != QLatin1String("*")) {
            for (const QString &item : ports.split(u',')) {
                PortRange p;
                if (!parsePort(item, &p))
                    return false;
                e.ports.append(p);
            }
        }
        const QString proto = parts.value(1).toLower();
        if (proto == QLatin1String("tcp"))
            e.protocol = IpProtocol::Tcp;
        else if (proto == QLatin1String("udp"))
            e.protocol = IpProtocol::Udp;
        else if (!proto.isEmpty() && proto != QLatin1String("all"))
            return false;
    }
    *entry = e;
    return true;
}

bool contains(const QHostAddress &first, const QHostAddress &last, const QHostAddress &addr)
{
    Bits lo, hi, x;
    return toBits(first, &lo) && toBits(last, &hi) && toBits(addr, &x) && lo.bits == x.bits && hi.bits == x.bits
           && compare(lo, x) <= 0 && compare(x, hi) <= 0;
}

bool blocks(const QList<IpFilterRule> &rules, const QHostAddress &addr, quint16 port, IpProtocol protocol, bool outbound)
{
    if (addr.isNull())
        return false;
    for (const IpFilterRule &r : rules) {
        if (r.direction == (outbound ? BlockDirection::Inbound : BlockDirection::Outbound))
            continue;   // not this direction
        for (const IpFilterEntry &e : r.entries) {
            // A record with ports is TCP and/or UDP; one without is every
            // protocol unless it names one.
            if (e.protocol != IpProtocol::Any ? e.protocol != protocol : (e.hasPorts() && protocol == IpProtocol::Any))
                continue;
            if (e.hasPorts()) {
                bool inPorts = false;
                for (const PortRange &p : e.ports)
                    inPorts = inPorts || (port >= p.first && port <= p.second);
                if (!inPorts)
                    continue;
            }
            for (const AddressRange &a : e.addresses)
                if (contains(a.first, a.second, addr))
                    return r.action == IpRuleAction::Block;
        }
    }
    return false;
}

QString directionToString(BlockDirection d)
{
    switch (d) {
    case BlockDirection::Outbound: return QStringLiteral("out");
    case BlockDirection::Inbound: return QStringLiteral("in");
    case BlockDirection::Both: break;
    }
    return QStringLiteral("both");
}

BlockDirection directionFromString(const QString &s)
{
    if (s == QLatin1String("out"))
        return BlockDirection::Outbound;
    if (s == QLatin1String("in"))
        return BlockDirection::Inbound;
    return BlockDirection::Both;
}

QString actionToString(IpRuleAction a)
{
    return a == IpRuleAction::Allow ? QStringLiteral("allow") : QStringLiteral("block");
}

IpRuleAction actionFromString(const QString &s)
{
    return s == QLatin1String("allow") ? IpRuleAction::Allow : IpRuleAction::Block;
}

QString protocolToString(IpProtocol p)
{
    switch (p) {
    case IpProtocol::Tcp: return QStringLiteral("tcp");
    case IpProtocol::Udp: return QStringLiteral("udp");
    case IpProtocol::Any: break;
    }
    return QStringLiteral("all");
}

IpProtocol protocolFromString(const QString &s)
{
    const QString v = s.toLower();
    if (v == QLatin1String("tcp"))
        return IpProtocol::Tcp;
    if (v == QLatin1String("udp"))
        return IpProtocol::Udp;
    return IpProtocol::Any;
}

} // namespace ipblock

IpBlacklist IpBlacklist::load()
{
    QSettings s = util::appSettings();
    IpBlacklist bl;
    s.beginGroup(QStringLiteral("ipBlacklist"));
    bl.enabled = s.value(QStringLiteral("enabled"), false).toBool();
    // Lists saved before format 2 (0.18.x) separated addresses with spaces as
    // well; rewrite them one address per line.
    const bool legacy = s.value(QStringLiteral("format"), 1).toInt() < 2;
    const int n = s.beginReadArray(QStringLiteral("rules"));
    for (int i = 0; i < n; ++i) {
        s.setArrayIndex(i);
        IpBlockRule r;
        r.enabled = s.value(QStringLiteral("enabled"), true).toBool();
        r.name = s.value(QStringLiteral("name")).toString();
        r.addresses = s.value(QStringLiteral("addresses")).toString().trimmed();
        if (legacy)
            r.addresses = ipblock::upgradeLegacyList(r.addresses);
        r.direction = ipblock::directionFromString(s.value(QStringLiteral("direction")).toString());
        r.action = ipblock::actionFromString(s.value(QStringLiteral("action")).toString());
        bl.rules.append(r);
    }
    s.endArray();
    s.endGroup();
    return bl;
}

void IpBlacklist::save() const
{
    QSettings s = util::appSettings();
    s.beginGroup(QStringLiteral("ipBlacklist"));
    s.remove(QStringLiteral("rules"));   // drop rows past the new end
    s.setValue(QStringLiteral("enabled"), enabled);
    s.setValue(QStringLiteral("format"), 2);
    s.beginWriteArray(QStringLiteral("rules"), int(rules.size()));
    for (int i = 0; i < rules.size(); ++i) {
        const IpBlockRule &r = rules[i];
        s.setArrayIndex(i);
        s.setValue(QStringLiteral("enabled"), r.enabled);
        s.setValue(QStringLiteral("name"), r.name);
        s.setValue(QStringLiteral("addresses"), r.addresses);
        s.setValue(QStringLiteral("direction"), ipblock::directionToString(r.direction));
        s.setValue(QStringLiteral("action"), ipblock::actionToString(r.action));
    }
    s.endArray();
    s.endGroup();
}

QList<IpFilterRule> IpBlacklist::activeRules() const
{
    QList<IpFilterRule> out;
    if (!enabled)
        return out;
    for (const IpBlockRule &r : rules) {
        if (!r.enabled)
            continue;
        IpFilterRule f;
        f.name = r.name;
        f.action = r.action;
        f.direction = r.direction;
        for (const QString &item : ipblock::splitList(r.addresses)) {
            IpFilterEntry e;
            if (ipblock::parseEntry(item, &e))   // invalid ones only from a hand-edited WinRoute.ini
                f.entries.append(e);
        }
        if (!f.entries.isEmpty())
            out.append(f);
    }
    return out;
}
