#include "Icons.h"

#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <cmath>
#include <functional>

namespace icons {

namespace {

using Painter = std::function<void(QPainter &, double s)>;

// Renders the drawing at several sizes; `s` is the edge length in pixels.
QIcon render(const Painter &draw)
{
    QIcon icon;
    for (int size : {16, 20, 24, 32, 40, 48, 64, 128, 256}) {
        QPixmap pm(size, size);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing);
        draw(p, size);
        p.end();
        icon.addPixmap(pm);
    }
    return icon;
}

void drawGlobe(QPainter &p, const QRectF &r, const QColor &base)
{
    QRadialGradient g(r.center() - QPointF(r.width() * 0.2, r.height() * 0.2), r.width() * 0.7);
    g.setColorAt(0, base.lighter(150));
    g.setColorAt(1, base.darker(120));
    p.setPen(QPen(base.darker(160), qMax(1.0, r.width() / 24)));
    p.setBrush(g);
    p.drawEllipse(r);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor(255, 255, 255, 150), qMax(1.0, r.width() / 28)));
    p.drawEllipse(r.adjusted(r.width() * 0.3, 0, -r.width() * 0.3, 0));
    p.drawLine(QPointF(r.left(), r.center().y()), QPointF(r.right(), r.center().y()));
    p.drawLine(QPointF(r.center().x(), r.top()), QPointF(r.center().x(), r.bottom()));
}

void drawArrow(QPainter &p, QPointF from, QPointF to, double width, const QColor &c)
{
    const QLineF line(from, to);
    const double head = width * 2.2;
    QLineF shaft = line;
    shaft.setLength(line.length() - head * 0.8);
    p.setPen(QPen(c, width, Qt::SolidLine, Qt::RoundCap));
    p.drawLine(shaft);
    QLineF n = line.normalVector();
    n.setLength(head * 0.75);
    QLineF back(to, from);
    back.setLength(head);
    const QPointF base = back.p2();
    const QPointF off = n.p2() - n.p1();
    QPainterPath tri;
    tri.moveTo(to);
    tri.lineTo(base + off);
    tri.lineTo(base - off);
    tri.closeSubpath();
    p.setPen(Qt::NoPen);
    p.setBrush(c);
    p.drawPath(tri);
}

void drawServer(QPainter &p, const QRectF &r, const QColor &c)
{
    const double h = r.height() / 3.2;
    for (int i = 0; i < 3; ++i) {
        QRectF unit(r.left(), r.top() + i * (h * 1.1), r.width(), h);
        QLinearGradient g(unit.topLeft(), unit.bottomLeft());
        g.setColorAt(0, c.lighter(140));
        g.setColorAt(1, c.darker(110));
        p.setPen(QPen(c.darker(170), qMax(1.0, r.width() / 30)));
        p.setBrush(g);
        p.drawRoundedRect(unit, h * 0.2, h * 0.2);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(80, 220, 90));
        p.drawEllipse(QPointF(unit.right() - h * 0.5, unit.center().y()), h * 0.15, h * 0.15);
    }
}

} // namespace

QIcon app(bool active)
{
    return render([active](QPainter &p, double s) {
        const QColor base = active ? QColor(30, 120, 220) : QColor(140, 140, 140);
        drawGlobe(p, QRectF(s * 0.06, s * 0.06, s * 0.88, s * 0.88), base);
        drawArrow(p, QPointF(s * 0.22, s * 0.72), QPointF(s * 0.80, s * 0.28), s * 0.11, active ? QColor(255, 170, 30) : QColor(230, 230, 230));
    });
}

QIcon proxyServers()
{
    return render([](QPainter &p, double s) {
        drawServer(p, QRectF(s * 0.12, s * 0.08, s * 0.76, s * 0.84), QColor(110, 130, 160));
    });
}

QIcon rules()
{
    return render([](QPainter &p, double s) {
        QRectF page(s * 0.14, s * 0.06, s * 0.62, s * 0.86);
        p.setPen(QPen(QColor(120, 120, 120), qMax(1.0, s / 32)));
        p.setBrush(QColor(250, 250, 245));
        p.drawRoundedRect(page, s * 0.05, s * 0.05);
        for (int i = 0; i < 4; ++i) {
            const double y = page.top() + page.height() * (0.2 + i * 0.2);
            p.setPen(Qt::NoPen);
            p.setBrush(i == 1 ? QColor(220, 60, 50) : QColor(60, 170, 70));
            p.drawEllipse(QPointF(page.left() + page.width() * 0.18, y), s * 0.045, s * 0.045);
            p.setPen(QPen(QColor(100, 100, 110), qMax(1.0, s / 22)));
            p.drawLine(QPointF(page.left() + page.width() * 0.33, y), QPointF(page.right() - page.width() * 0.12, y));
        }
        drawArrow(p, QPointF(s * 0.70, s * 0.88), QPointF(s * 0.94, s * 0.56), s * 0.09, QColor(30, 120, 220));
    });
}

QIcon nameResolution()
{
    return render([](QPainter &p, double s) {
        drawGlobe(p, QRectF(s * 0.06, s * 0.06, s * 0.70, s * 0.70), QColor(40, 160, 90));
        QFont f;
        f.setBold(true);
        f.setPixelSize(int(s * 0.34));
        p.setFont(f);
        QRectF tag(s * 0.36, s * 0.58, s * 0.62, s * 0.38);
        p.setPen(QPen(QColor(60, 60, 60), qMax(1.0, s / 40)));
        p.setBrush(QColor(255, 236, 140));
        p.drawRoundedRect(tag, s * 0.06, s * 0.06);
        p.setPen(QColor(60, 60, 60));
        p.drawText(tag, Qt::AlignCenter, "IP");
    });
}

QIcon checker()
{
    return render([](QPainter &p, double s) {
        drawServer(p, QRectF(s * 0.06, s * 0.06, s * 0.56, s * 0.64), QColor(110, 130, 160));
        p.setPen(QPen(QColor(50, 50, 60), s * 0.09, Qt::SolidLine, Qt::RoundCap));
        p.drawLine(QPointF(s * 0.72, s * 0.72), QPointF(s * 0.92, s * 0.92));
        p.setPen(QPen(QColor(50, 50, 60), s * 0.06));
        p.setBrush(QColor(200, 230, 255, 200));
        p.drawEllipse(QPointF(s * 0.6, s * 0.6), s * 0.2, s * 0.2);
    });
}

QIcon capture()
{
    return render([](QPainter &p, double s) {
        // Stacked "packets" of traffic.
        p.setPen(Qt::NoPen);
        const QColor bars[3] = {QColor(90, 160, 240), QColor(120, 200, 140), QColor(240, 180, 80)};
        for (int i = 0; i < 3; ++i) {
            p.setBrush(bars[i]);
            p.drawRoundedRect(QRectF(s * 0.12, s * 0.17 + i * s * 0.18, s * 0.52 - i * s * 0.08, s * 0.11),
                              s * 0.03, s * 0.03);
        }
        // A magnifier inspecting them.
        p.setPen(QPen(QColor(50, 50, 60), s * 0.07, Qt::SolidLine, Qt::RoundCap));
        p.setBrush(QColor(200, 230, 255, 180));
        p.drawEllipse(QPointF(s * 0.62, s * 0.6), s * 0.2, s * 0.2);
        p.setPen(QPen(QColor(50, 50, 60), s * 0.1, Qt::SolidLine, Qt::RoundCap));
        p.drawLine(QPointF(s * 0.77, s * 0.75), QPointF(s * 0.93, s * 0.91));
    });
}

QIcon play()
{
    return render([](QPainter &p, double s) {
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(70, 165, 90));
        QPainterPath tri;
        tri.moveTo(s * 0.34, s * 0.24);
        tri.lineTo(s * 0.34, s * 0.76);
        tri.lineTo(s * 0.76, s * 0.50);
        tri.closeSubpath();
        p.drawPath(tri);
    });
}

QIcon pause()
{
    return render([](QPainter &p, double s) {
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(200, 120, 50));
        const double w = s * 0.13, h = s * 0.52, y = s * 0.24;
        p.drawRoundedRect(QRectF(s * 0.33, y, w, h), w * 0.35, w * 0.35);
        p.drawRoundedRect(QRectF(s * 0.54, y, w, h), w * 0.35, w * 0.35);
    });
}

QIcon lock()
{
    // An open padlock, marking a capture row whose TLS was decrypted.
    return render([](QPainter &p, double s) {
        const QColor c(80, 150, 105);
        p.setPen(QPen(c, qMax(1.0, s * 0.085), Qt::SolidLine, Qt::RoundCap));
        p.setBrush(Qt::NoBrush);
        // Shackle, hinged on the left and swung open to the right.
        p.drawArc(QRectF(s * 0.30, s * 0.15, s * 0.32, s * 0.36), 30 * 16, 210 * 16);
        // Body.
        p.setPen(Qt::NoPen);
        p.setBrush(c);
        p.drawRoundedRect(QRectF(s * 0.25, s * 0.45, s * 0.50, s * 0.38), s * 0.08, s * 0.08);
        // Keyhole.
        p.setBrush(QColor(255, 255, 255, 220));
        p.drawEllipse(QRectF(s * 0.45, s * 0.56, s * 0.10, s * 0.10));
    });
}

QIcon disconnect()
{
    return render([](QPainter &p, double s) {
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(210, 50, 45));
        p.drawEllipse(QRectF(s * 0.1, s * 0.1, s * 0.8, s * 0.8));
        p.setPen(QPen(Qt::white, s * 0.12, Qt::SolidLine, Qt::RoundCap));
        p.drawLine(QPointF(s * 0.34, s * 0.34), QPointF(s * 0.66, s * 0.66));
        p.drawLine(QPointF(s * 0.66, s * 0.34), QPointF(s * 0.34, s * 0.66));
    });
}

QIcon endProcess()
{
    return render([](QPainter &p, double s) {
        QPolygonF oct;
        for (int i = 0; i < 8; ++i) {
            const double a = (22.5 + i * 45) * M_PI / 180;
            oct << QPointF(s * 0.5 + std::cos(a) * s * 0.42, s * 0.5 + std::sin(a) * s * 0.42);
        }
        p.setPen(QPen(QColor(120, 20, 20), qMax(1.0, s / 32)));
        p.setBrush(QColor(200, 40, 40));
        p.drawPolygon(oct);
        p.setPen(QPen(Qt::white, s * 0.1));
        p.drawLine(QPointF(s * 0.3, s * 0.5), QPointF(s * 0.7, s * 0.5));
    });
}

QIcon copy()
{
    return render([](QPainter &p, double s) {
        const double u = qMax(1.0, s / 20);
        p.setPen(QPen(QColor(90, 100, 115), u));
        p.setBrush(QColor(245, 247, 250));
        // Back sheet, then the front sheet overlapping it.
        p.drawRoundedRect(QRectF(s * 0.26, s * 0.18, s * 0.42, s * 0.52), u, u);
        p.setBrush(QColor(255, 255, 255));
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.30, s * 0.42, s * 0.52), u, u);
    });
}

QIcon reset()
{
    return render([](QPainter &p, double s) {
        const double u = qMax(1.2, s / 12);
        QRectF r(s * 0.24, s * 0.24, s * 0.52, s * 0.52);
        p.setPen(QPen(QColor(70, 120, 200), u, Qt::SolidLine, Qt::RoundCap));
        p.setBrush(Qt::NoBrush);
        // A circular arrow: an arc with an arrowhead at its start.
        p.drawArc(r, 70 * 16, 250 * 16);
        const double a = 70 * M_PI / 180;
        const QPointF tip(r.center().x() + r.width() / 2 * std::cos(a),
                          r.center().y() - r.height() / 2 * std::sin(a));
        p.setBrush(QColor(70, 120, 200));
        p.setPen(Qt::NoPen);
        QPolygonF head;
        head << tip << tip + QPointF(-s * 0.02, -s * 0.16) << tip + QPointF(s * 0.17, -s * 0.06);
        p.drawPolygon(head);
    });
}

QIcon endProcessTree()
{
    return render([](QPainter &p, double s) {
        QPolygonF oct;
        for (int i = 0; i < 8; ++i) {
            const double a = (22.5 + i * 45) * M_PI / 180;
            oct << QPointF(s * 0.5 + std::cos(a) * s * 0.42, s * 0.5 + std::sin(a) * s * 0.42);
        }
        p.setPen(QPen(QColor(120, 20, 20), qMax(1.0, s / 32)));
        p.setBrush(QColor(200, 40, 40));
        p.drawPolygon(oct);
        // A small tree: a parent node branching to two children, in white.
        p.setPen(QPen(Qt::white, qMax(1.0, s * 0.07)));
        const QPointF top(s * 0.5, s * 0.3);
        const QPointF left(s * 0.34, s * 0.64), right(s * 0.66, s * 0.64);
        p.drawLine(top, QPointF(s * 0.5, s * 0.47));
        p.drawLine(QPointF(s * 0.34, s * 0.47), QPointF(s * 0.66, s * 0.47));
        p.drawLine(QPointF(s * 0.34, s * 0.47), left);
        p.drawLine(QPointF(s * 0.66, s * 0.47), right);
        p.setPen(Qt::NoPen);
        p.setBrush(Qt::white);
        const double r = s * 0.075;
        for (const QPointF &c : {top, left, right})
            p.drawEllipse(c, r, r);
    });
}

QIcon chain()
{
    return render([](QPainter &p, double s) {
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(QColor(90, 100, 120), s * 0.1));
        p.drawRoundedRect(QRectF(s * 0.08, s * 0.32, s * 0.48, s * 0.36), s * 0.18, s * 0.18);
        p.setPen(QPen(QColor(30, 120, 220), s * 0.1));
        p.drawRoundedRect(QRectF(s * 0.44, s * 0.32, s * 0.48, s * 0.36), s * 0.18, s * 0.18);
    });
}

QIcon proxy()
{
    return render([](QPainter &p, double s) {
        drawServer(p, QRectF(s * 0.14, s * 0.1, s * 0.72, s * 0.8), QColor(30, 120, 220));
    });
}

// A hub-and-spoke glyph: a central host with other machines linked to it,
// for the proxy service that lets other machines reach the network through
// this one. Deliberately unlike the server stack of proxyServers()/proxy().
QIcon proxyService()
{
    return render([](QPainter &p, double s) {
        const QPointF hub(s * 0.5, s * 0.5);
        const double hr = s * 0.15;
        const QPointF nodes[3] = {QPointF(s * 0.5, s * 0.15), QPointF(s * 0.17, s * 0.83), QPointF(s * 0.83, s * 0.83)};
        const double nr = s * 0.095;
        // links from each outer machine to the hub
        p.setPen(QPen(QColor(110, 130, 160), qMax(1.0, s * 0.06)));
        for (const QPointF &n : nodes)
            p.drawLine(hub, n);
        // outer machines
        p.setPen(QPen(QColor(90, 100, 120), qMax(1.0, s / 28)));
        p.setBrush(QColor(175, 190, 210));
        for (const QPointF &n : nodes)
            p.drawEllipse(n, nr, nr);
        // the hub (this machine)
        QRadialGradient g(hub - QPointF(hr * 0.3, hr * 0.3), hr * 1.5);
        g.setColorAt(0, QColor(80, 160, 240));
        g.setColorAt(1, QColor(20, 100, 190));
        p.setPen(QPen(QColor(20, 80, 150), qMax(1.0, s / 26)));
        p.setBrush(g);
        p.drawEllipse(hub, hr, hr);
    });
}

QIcon ipFilter()
{
    return render([](QPainter &p, double s) {
        // A shield (this computer's boundary), its left half green with a
        // check (Allow) and its right half red with a cross (Block).
        QPainterPath shield;
        shield.moveTo(s * 0.50, s * 0.04);
        shield.cubicTo(s * 0.36, s * 0.13, s * 0.22, s * 0.15, s * 0.08, s * 0.15);
        shield.lineTo(s * 0.08, s * 0.46);
        shield.cubicTo(s * 0.08, s * 0.71, s * 0.27, s * 0.88, s * 0.50, s * 0.97);
        shield.cubicTo(s * 0.73, s * 0.88, s * 0.92, s * 0.71, s * 0.92, s * 0.46);
        shield.lineTo(s * 0.92, s * 0.15);
        shield.cubicTo(s * 0.78, s * 0.15, s * 0.64, s * 0.13, s * 0.50, s * 0.04);
        p.save();
        p.setClipPath(shield);
        QLinearGradient green(0, 0, 0, s);
        green.setColorAt(0, QColor(90, 190, 100));
        green.setColorAt(1, QColor(35, 130, 55));
        p.fillRect(QRectF(0, 0, s * 0.5, s), green);
        QLinearGradient red(0, 0, 0, s);
        red.setColorAt(0, QColor(235, 95, 85));
        red.setColorAt(1, QColor(180, 40, 35));
        p.fillRect(QRectF(s * 0.5, 0, s * 0.5, s), red);
        p.restore();
        p.setPen(QPen(QColor(60, 60, 70), qMax(1.0, s / 24)));
        p.setBrush(Qt::NoBrush);
        p.drawPath(shield);
        p.drawLine(QPointF(s * 0.5, s * 0.06), QPointF(s * 0.5, s * 0.95));

        QPen mark(Qt::white, qMax(1.5, s * 0.085), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(mark);
        // The check on the green half...
        QPainterPath check;
        check.moveTo(s * 0.16, s * 0.47);
        check.lineTo(s * 0.27, s * 0.59);
        check.lineTo(s * 0.42, s * 0.36);
        p.drawPath(check);
        // ...and the cross on the red half.
        p.drawLine(QPointF(s * 0.60, s * 0.36), QPointF(s * 0.80, s * 0.58));
        p.drawLine(QPointF(s * 0.80, s * 0.36), QPointF(s * 0.60, s * 0.58));
    });
}

QIcon direct()
{
    return render([](QPainter &p, double s) {
        drawArrow(p, QPointF(s * 0.1, s * 0.5), QPointF(s * 0.92, s * 0.5), s * 0.16, QColor(60, 170, 70));
    });
}

QIcon block()
{
    return render([](QPainter &p, double s) {
        p.setPen(QPen(QColor(210, 50, 45), s * 0.12));
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(QRectF(s * 0.14, s * 0.14, s * 0.72, s * 0.72));
        p.drawLine(QPointF(s * 0.26, s * 0.74), QPointF(s * 0.74, s * 0.26));
    });
}

QIcon profile()
{
    return render([](QPainter &p, double s) {
        QRectF page(s * 0.18, s * 0.08, s * 0.64, s * 0.84);
        p.setPen(QPen(QColor(120, 120, 120), qMax(1.0, s / 32)));
        p.setBrush(QColor(255, 250, 225));
        p.drawRoundedRect(page, s * 0.05, s * 0.05);
        p.setPen(QPen(QColor(140, 140, 150), qMax(1.0, s / 24)));
        for (int i = 0; i < 4; ++i) {
            const double y = page.top() + page.height() * (0.25 + i * 0.17);
            p.drawLine(QPointF(page.left() + page.width() * 0.15, y), QPointF(page.right() - page.width() * 0.15, y));
        }
    });
}

QIcon arrowUp()
{
    return render([](QPainter &p, double s) {
        QPolygonF tri{QPointF(s * 0.5, s * 0.2), QPointF(s * 0.85, s * 0.75), QPointF(s * 0.15, s * 0.75)};
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(70, 90, 120));
        p.drawPolygon(tri);
    });
}

QIcon arrowDown()
{
    return render([](QPainter &p, double s) {
        QPolygonF tri{QPointF(s * 0.5, s * 0.8), QPointF(s * 0.85, s * 0.25), QPointF(s * 0.15, s * 0.25)};
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(70, 90, 120));
        p.drawPolygon(tri);
    });
}

// A signing seal: a medal disc with two ribbon tails.
QIcon certificate()
{
    return render([](QPainter &p, double s) {
        const QPointF c(s * 0.5, s * 0.42);
        const double r = s * 0.30;
        // ribbon tails
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(190, 70, 70));
        QPolygonF left{QPointF(c.x() - r * 0.55, c.y() + r * 0.4), QPointF(c.x() - r * 0.05, c.y() + r * 0.4),
                       QPointF(c.x() - r * 0.3, s * 0.95), QPointF(c.x() - r * 0.9, s * 0.78)};
        QPolygonF right{QPointF(c.x() + r * 0.05, c.y() + r * 0.4), QPointF(c.x() + r * 0.55, c.y() + r * 0.4),
                        QPointF(c.x() + r * 0.9, s * 0.78), QPointF(c.x() + r * 0.3, s * 0.95)};
        p.drawPolygon(left);
        p.drawPolygon(right);
        // disc
        QRadialGradient g(c - QPointF(r * 0.25, r * 0.25), r * 1.3);
        g.setColorAt(0, QColor(255, 216, 120));
        g.setColorAt(1, QColor(214, 162, 48));
        p.setBrush(g);
        p.setPen(QPen(QColor(170, 120, 30), qMax(1.0, s / 24)));
        p.drawEllipse(c, r, r);
        p.setPen(QPen(QColor(255, 255, 255, 160), qMax(1.0, s / 32)));
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(c, r * 0.68, r * 0.68);
    });
}

} // namespace icons
