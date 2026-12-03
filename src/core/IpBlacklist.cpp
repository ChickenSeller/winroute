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

// The number of low-order zero bits (all of them for an all-zero address).
int trailingZeros(const Bits &x)
{
    int n = 0;
    for (int i = x.bytes() - 1; i >= 0; --i) {
        if (x.b[i] == 0) {
            n += 8;
            continue;
        }
        for (quint8 v = x.b[i]; !(v & 1); v >>= 1)
            ++n;
        break;
    }
    return n;
}

// x with its k low-order bits set (k = 0 leaves it unchanged) or cleared.
Bits withLowBits(Bits x, int k, bool set)
{
    for (int i = x.bytes() - 1; i >= 0 && k > 0; --i, k -= 8) {
        const quint8 mask = k >= 8 ? 0xFF : quint8((1u << k) - 1);
        x.b[i] = set ? quint8(x.b[i] | mask) : quint8(x.b[i] & ~mask);
    }
    return x;
}

// Adds one; true when it wraps around past the largest address.
bool increment(Bits &x)
{
    for (int i = x.bytes() - 1; i >= 0; --i)
        if (++x.b[i] != 0)
            return false;
    return true;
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

bool parse(const QString &text, QHostAddress *first, QHostAddress *last)
{
    const QString t = text.trimmed();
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

QList<QPair<QHostAddress, int>> toCidrs(const QHostAddress &first, const QHostAddress &last)
{
    QList<QPair<QHostAddress, int>> out;
    Bits cur, end;
    if (!toBits(first, &cur) || !toBits(last, &end) || cur.bits != end.bits || compare(cur, end) > 0)
        return out;
    for (;;) {
        // The largest aligned block that starts here and does not pass the end.
        int k = qMin(trailingZeros(cur), cur.bits);
        while (k > 0 && compare(withLowBits(cur, k, true), end) > 0)
            --k;
        out.append({fromBits(cur), cur.bits - k});
        Bits blockLast = withLowBits(cur, k, true);
        if (compare(blockLast, end) >= 0 || increment(blockLast))
            break;
        cur = blockLast;
    }
    return out;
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

} // namespace ipblock

IpBlacklist IpBlacklist::load()
{
    QSettings s = util::appSettings();
    IpBlacklist bl;
    s.beginGroup(QStringLiteral("ipBlacklist"));
    bl.enabled = s.value(QStringLiteral("enabled"), false).toBool();
    const int n = s.beginReadArray(QStringLiteral("entries"));
    for (int i = 0; i < n; ++i) {
        s.setArrayIndex(i);
        IpBlockEntry e;
        e.enabled = s.value(QStringLiteral("enabled"), true).toBool();
        e.address = s.value(QStringLiteral("address")).toString().trimmed();
        e.direction = ipblock::directionFromString(s.value(QStringLiteral("direction")).toString());
        e.note = s.value(QStringLiteral("note")).toString();
        if (!e.address.isEmpty())
            bl.entries.append(e);
    }
    s.endArray();
    s.endGroup();
    return bl;
}

void IpBlacklist::save() const
{
    QSettings s = util::appSettings();
    s.beginGroup(QStringLiteral("ipBlacklist"));
    s.remove(QStringLiteral("entries"));   // drop rows past the new end
    s.setValue(QStringLiteral("enabled"), enabled);
    s.beginWriteArray(QStringLiteral("entries"), int(entries.size()));
    for (int i = 0; i < entries.size(); ++i) {
        const IpBlockEntry &e = entries[i];
        s.setArrayIndex(i);
        s.setValue(QStringLiteral("enabled"), e.enabled);
        s.setValue(QStringLiteral("address"), e.address);
        s.setValue(QStringLiteral("direction"), ipblock::directionToString(e.direction));
        s.setValue(QStringLiteral("note"), e.note);
    }
    s.endArray();
    s.endGroup();
}

QList<IpBlockRange> IpBlacklist::activeRanges() const
{
    QList<IpBlockRange> out;
    if (!enabled)
        return out;
    for (const IpBlockEntry &e : entries) {
        IpBlockRange r;
        if (e.enabled && ipblock::parse(e.address, &r.first, &r.last)) {
            r.direction = e.direction;
            out.append(r);
        }
    }
    return out;
}
