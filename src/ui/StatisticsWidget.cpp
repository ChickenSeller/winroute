#include "StatisticsWidget.h"
#include "Icons.h"
#include "core/ProcessInfo.h"
#include "core/Utils.h"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QHeaderView>
#include <QMenu>
#include <QTimer>

enum { ColName, ColConnections, ColActive, ColStatus, ColSent, ColReceived, ColLast };

StatisticsWidget::StatisticsWidget(IconFn iconFn, QWidget *parent)
    : QTreeWidget(parent), m_iconFn(std::move(iconFn))
{
    setHeaderLabels({tr("Application / Target"), tr("Connections"), tr("Active"), tr("Status"),
                     tr("Sent"), tr("Received"), tr("Last Activity")});
    setRootIsDecorated(true);
    setUniformRowHeights(true);
    setSelectionMode(QAbstractItemView::ExtendedSelection);   // multi-select target rows
    setSortingEnabled(true);
    sortByColumn(ColName, Qt::AscendingOrder);
    header()->setSectionResizeMode(ColName, QHeaderView::Stretch);
    header()->setStretchLastSection(false);
    for (int c = ColConnections; c <= ColLast; ++c)
        header()->resizeSection(c, c == ColLast ? 130 : c == ColStatus ? 80 : 95);
    setContextMenuPolicy(Qt::CustomContextMenu);
    connect(this, &QWidget::customContextMenuRequested, this, [this](const QPoint &pos) {
        QTreeWidgetItem *item = itemAt(pos);
        // Right-clicking a row that is not part of the current selection selects
        // just it; right-clicking inside a multi-selection keeps it.
        if (item && !item->isSelected()) {
            clearSelection();
            item->setSelected(true);
            setCurrentItem(item);
        }
        QMenu menu;
        QTreeWidgetItem *app = item && !item->parent() ? item : nullptr;

        // Create a proxification rule, pre-filled with the clicked application
        // row(s) or target host row(s) under one application; a click on empty
        // space opens the editor for a blank rule. Application names with spaces
        // are quoted, as Proxifier's application list requires.
        const auto quoteApp = [](const QString &s) { return s.contains(' ') ? '"' + s + '"' : s; };
        QString ruleApp, ruleTarget, ruleLabel = tr("Create &Rule...");
        if (app) {
            QStringList apps;
            for (QTreeWidgetItem *s : selectedItems())
                if (!s->parent())
                    apps << quoteApp(s->text(ColName));
            if (apps.isEmpty())
                apps << quoteApp(app->text(ColName));
            apps.removeDuplicates();
            ruleApp = apps.join("; ");
            ruleLabel = apps.size() > 1 ? tr("Create &Rule for these Applications...") : tr("Create &Rule for this Application...");
        } else if (item && item->parent()) {
            ruleApp = quoteApp(item->parent()->text(ColName));
            QStringList targets;
            for (QTreeWidgetItem *s : selectedItems())
                if (s->parent() == item->parent())
                    targets << s->text(ColName);
            if (targets.isEmpty())
                targets << item->text(ColName);
            targets.removeDuplicates();
            ruleTarget = targets.join("; ");
            ruleLabel = targets.size() > 1 ? tr("Create &Rule for these Targets...") : tr("Create &Rule for this Target...");
        }
        menu.addAction(icons::rules(), ruleLabel, this,
                       [this, ruleApp, ruleTarget] { emit createRuleRequested(ruleApp, ruleTarget); });
        menu.addSeparator();

        // An application row whose process is still running can be ended here.
        const QSet<quint32> pids = app ? runningPids(app) : QSet<quint32>();
        if (!pids.isEmpty()) {
            menu.addAction(icons::endProcess(), tr("&End Process"), this, [this, pids] { emit endProcessesRequested(pids, false); });
            menu.addAction(icons::endProcessTree(), tr("End Process &Tree"), this, [this, pids] { emit endProcessesRequested(pids, true); });
            menu.addSeparator();
        }
        // Copy the selected rows; Copy All dumps the whole table.
        const QList<QTreeWidgetItem *> sel = selectedItems();
        if (!sel.isEmpty())
            menu.addAction(icons::copy(), tr("&Copy"), this, [this, sel] { copyItems(sel); });
        menu.addAction(icons::copy(), tr("Copy &All"), this, &StatisticsWidget::copyAll);
        menu.addSeparator();
        menu.addAction(icons::reset(), tr("&Reset Statistics"), this, &StatisticsWidget::resetStatistics);
        menu.exec(viewport()->mapToGlobal(pos));
    });
    // A process can exit without any traffic, so poll the statuses too.
    auto *timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &StatisticsWidget::updateStatuses);
    timer->start(2000);
}

QSet<quint32> StatisticsWidget::runningPids(QTreeWidgetItem *app) const
{
    QSet<quint32> running;
    for (quint32 pid : m_appPids.value(app))
        if (pid && procinfo::isRunning(pid))
            running.insert(pid);
    return running;
}

void StatisticsWidget::updateStatuses()
{
    for (auto it = m_apps.constBegin(); it != m_apps.constEnd(); ++it) {
        QTreeWidgetItem *app = it.value();
        const bool running = !runningPids(app).isEmpty();
        app->setText(ColStatus, running ? tr("Running") : tr("Ended"));
        app->setForeground(ColStatus, running ? QColor(30, 140, 60) : QColor(150, 150, 150));
    }
}

QTreeWidgetItem *StatisticsWidget::appItem(const ConnectionEvent &ev)
{
    const QString key = ev.appPath.isEmpty() ? ev.appName : ev.appPath.toLower();
    if (auto *item = m_apps.value(key))
        return item;
    auto *item = new QTreeWidgetItem(this);
    item->setText(ColName, ev.appName);
    item->setToolTip(ColName, ev.appPath);
    item->setIcon(ColName, m_iconFn(ev.appPath));
    m_apps.insert(key, item);
    return item;
}

QTreeWidgetItem *StatisticsWidget::targetItem(QTreeWidgetItem *app, const QString &target)
{
    for (int i = 0; i < app->childCount(); ++i)
        if (app->child(i)->text(ColName) == target)
            return app->child(i);
    auto *item = new QTreeWidgetItem(app);
    item->setText(ColName, target);
    return item;
}

void StatisticsWidget::refresh(QTreeWidgetItem *item)
{
    const Stat &s = m_stats[item];
    item->setText(ColConnections, QString::number(s.connections));
    item->setText(ColActive, QString::number(s.active));
    item->setText(ColSent, util::formatBytes(s.sent));
    item->setText(ColReceived, util::formatBytes(s.received));
    item->setText(ColLast, QDateTime::currentDateTime().toString("MM.dd HH:mm:ss"));
    for (int c : {ColConnections, ColActive, ColSent, ColReceived})
        item->setTextAlignment(c, Qt::AlignRight | Qt::AlignVCenter);
    item->setTextAlignment(ColStatus, Qt::AlignCenter);
}

void StatisticsWidget::opened(const ConnectionEvent &ev)
{
    QTreeWidgetItem *app = appItem(ev);
    // Group targets by host; the port rarely matters for statistics.
    QString host = ev.target;
    const qsizetype colon = host.lastIndexOf(':');
    if (colon > 0 && !host.endsWith(']'))
        host = host.left(colon);
    if (host.startsWith('['))
        host = host.mid(1).chopped(1);
    QTreeWidgetItem *target = targetItem(app, host);
    for (QTreeWidgetItem *it : {app, target}) {
        Stat &s = m_stats[it];
        ++s.connections;
        ++s.active;
        refresh(it);
    }
    if (ev.pid)
        m_appPids[app].insert(ev.pid);
    app->setText(ColStatus, tr("Running"));
    app->setForeground(ColStatus, QColor(30, 140, 60));
    m_conns.insert(ev.id, Conn{app, target});
}

void StatisticsWidget::addBytes(Conn &c, qint64 sent, qint64 received)
{
    const qint64 ds = sent - c.sent, dr = received - c.received;
    c.sent = sent;
    c.received = received;
    if (ds == 0 && dr == 0)
        return;
    for (QTreeWidgetItem *it : {c.app, c.target}) {
        Stat &s = m_stats[it];
        s.sent += ds;
        s.received += dr;
        refresh(it);
    }
}

void StatisticsWidget::traffic(const QList<TrafficSample> &samples)
{
    for (const auto &smp : samples) {
        auto it = m_conns.find(smp.id);
        if (it != m_conns.end())
            addBytes(*it, smp.sent, smp.received);
    }
}

void StatisticsWidget::closed(quint64 id, qint64 sent, qint64 received)
{
    auto it = m_conns.find(id);
    if (it == m_conns.end())
        return;
    addBytes(*it, sent, received);
    for (QTreeWidgetItem *item : {it->app, it->target}) {
        Stat &s = m_stats[item];
        s.active = qMax(0, s.active - 1);
        refresh(item);
    }
    m_conns.erase(it);
}

void StatisticsWidget::resetStatistics()
{
    clear();
    m_apps.clear();
    m_stats.clear();
    m_appPids.clear();
    m_conns.clear();
}

void StatisticsWidget::copyItems(const QList<QTreeWidgetItem *> &items)
{
    const QSet<QTreeWidgetItem *> set(items.cbegin(), items.cend());
    const auto rowText = [this](QTreeWidgetItem *it, bool indent) {
        QStringList cols;
        for (int c = 0; c < columnCount(); ++c)
            cols << (indent && c == 0 ? QStringLiteral("    ") : QString()) + it->text(c);
        return cols.join('\t');
    };
    QStringList lines, head;
    for (int c = 0; c < columnCount(); ++c)
        head << headerItem()->text(c);
    lines << head.join('\t');
    // Keep the tree order; a selected application row carries its target rows,
    // and a target is listed once even if its application is also selected.
    for (int i = 0; i < topLevelItemCount(); ++i) {
        QTreeWidgetItem *app = topLevelItem(i);
        const bool appSel = set.contains(app);
        if (appSel)
            lines << rowText(app, false);
        for (int j = 0; j < app->childCount(); ++j) {
            QTreeWidgetItem *t = app->child(j);
            if (appSel || set.contains(t))
                lines << rowText(t, true);
        }
    }
    QApplication::clipboard()->setText(lines.join('\n'));
}

void StatisticsWidget::copyAll()
{
    QList<QTreeWidgetItem *> all;
    for (int i = 0; i < topLevelItemCount(); ++i)
        all << topLevelItem(i);
    copyItems(all);
}
