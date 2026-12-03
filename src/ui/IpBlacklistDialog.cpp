#include "IpBlacklistDialog.h"
#include "Icons.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

enum { ColName, ColAction, ColAddresses, ColDirection };

QString IpBlacklistDialog::directionText(BlockDirection d)
{
    switch (d) {
    case BlockDirection::Outbound: return tr("Outbound only");
    case BlockDirection::Inbound: return tr("Inbound only");
    case BlockDirection::Both: break;
    }
    return tr("Inbound and outbound");
}

QString IpBlacklistDialog::actionText(IpRuleAction a)
{
    return a == IpRuleAction::Allow ? tr("Allow") : tr("Block");
}

IpBlacklistDialog::IpBlacklistDialog(const IpBlacklist &blacklist, QWidget *parent)
    : QDialog(parent), m_rules(blacklist.rules)
{
    setWindowTitle(tr("IP Filter"));
    setWindowIcon(icons::ipBlacklist());
    auto *layout = new QVBoxLayout(this);

    // The master switch. The rules stay editable while it is off.
    m_enabled = new QCheckBox(tr("Enable the IP &filter"), this);
    QFont bold = m_enabled->font();
    bold.setBold(true);
    m_enabled->setFont(bold);
    m_enabled->setChecked(blacklist.enabled);
    layout->addWidget(m_enabled);

    auto *intro = new QLabel(tr("Rules are matched from the top, and the first rule that matches decides: Block refuses "
                                "the traffic, Allow lets it through, exempting it from the Block rules below. Traffic no "
                                "rule matches is allowed. A rule lists any number of addresses, CIDR blocks (10.0.0.0/8) "
                                "and ranges (1.2.3.4-1.2.3.200), IPv4 or IPv6, each optionally narrowed to a port and a "
                                "protocol, and matches the remote end of the traffic. "
                                "Windows' own filtering platform enforces them, whichever capture driver is in use, "
                                "WinRoute's own connections and the proxy gateway included."),
                             this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto *row = new QHBoxLayout;
    m_list = new QTreeWidget(this);
    m_list->setColumnCount(4);
    m_list->setHeaderLabels({tr("Name"), tr("Action"), tr("Addresses"), tr("Direction")});
    m_list->setRootIsDecorated(false);
    m_list->setAllColumnsShowFocus(true);
    m_list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_list->header()->resizeSection(ColName, 150);
    m_list->header()->resizeSection(ColAction, 80);
    m_list->header()->resizeSection(ColAddresses, 280);
    row->addWidget(m_list, 1);

    auto *side = new QVBoxLayout;
    auto *addButton = new QPushButton(tr("&Add..."), this);
    m_editButton = new QPushButton(tr("&Edit..."), this);
    m_cloneButton = new QPushButton(tr("C&lone"), this);
    m_removeButton = new QPushButton(tr("&Remove"), this);
    // The order matters: the first rule that matches decides.
    m_upButton = new QPushButton(icons::arrowUp(), QString(), this);
    m_downButton = new QPushButton(icons::arrowDown(), QString(), this);
    m_upButton->setToolTip(tr("Move up"));
    m_downButton->setToolTip(tr("Move down"));
    side->addWidget(addButton);
    side->addWidget(m_editButton);
    side->addWidget(m_cloneButton);
    side->addWidget(m_removeButton);
    side->addSpacing(12);
    side->addWidget(m_upButton);
    side->addWidget(m_downButton);
    side->addStretch(1);
    row->addLayout(side);
    layout->addLayout(row, 1);

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);

    connect(addButton, &QPushButton::clicked, this, &IpBlacklistDialog::add);
    connect(m_editButton, &QPushButton::clicked, this, &IpBlacklistDialog::edit);
    connect(m_cloneButton, &QPushButton::clicked, this, &IpBlacklistDialog::clone);
    connect(m_removeButton, &QPushButton::clicked, this, &IpBlacklistDialog::remove);
    connect(m_upButton, &QPushButton::clicked, this, [this] { move(-1); });
    connect(m_downButton, &QPushButton::clicked, this, [this] { move(1); });
    connect(m_list, &QTreeWidget::itemDoubleClicked, this, &IpBlacklistDialog::edit);
    connect(m_list, &QTreeWidget::itemSelectionChanged, this, &IpBlacklistDialog::updateButtons);
    connect(m_list, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item, int col) {
        const int i = m_list->indexOfTopLevelItem(item);
        if (col == ColName && i >= 0 && i < m_rules.size())
            m_rules[i].enabled = item->checkState(ColName) == Qt::Checked;
    });

    resize(700, 440);
    rebuild(0);
}

IpBlacklist IpBlacklistDialog::blacklist() const
{
    IpBlacklist bl;
    bl.enabled = m_enabled->isChecked();
    bl.rules = m_rules;
    return bl;
}

void IpBlacklistDialog::rebuild(int select)
{
    m_list->blockSignals(true);
    m_list->clear();
    for (const IpBlockRule &r : m_rules) {
        const QStringList items = ipblock::splitList(r.addresses);
        QStringList bad;
        for (const QString &item : items) {
            IpFilterEntry entry;
            if (!ipblock::parseEntry(item, &entry))
                bad << item;
        }
        auto *item = new QTreeWidgetItem(m_list, {r.name, actionText(r.action), ipblock::joinList(items), directionText(r.direction)});
        item->setIcon(ColAction, r.action == IpRuleAction::Allow ? icons::direct() : icons::block());
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(ColName, r.enabled ? Qt::Checked : Qt::Unchecked);
        QString tip = tr("%1 item(s)").arg(items.size()) + u'\n' + r.addresses.trimmed();
        if (!bad.isEmpty()) {   // only from a hand-edited WinRoute.ini
            item->setForeground(ColAddresses, QColor(200, 40, 40));
            tip += u'\n' + tr("Ignored, not valid: %1").arg(bad.join(QStringLiteral(", ")));
        }
        item->setToolTip(ColAddresses, tip);
        item->setToolTip(ColName, r.name);
    }
    m_list->blockSignals(false);
    if (QTreeWidgetItem *item = m_list->topLevelItem(qMin(select, m_list->topLevelItemCount() - 1)))
        m_list->setCurrentItem(item);
    updateButtons();
}

void IpBlacklistDialog::updateButtons()
{
    const qsizetype n = m_list->selectedItems().size();
    m_editButton->setEnabled(n == 1);
    m_cloneButton->setEnabled(n == 1);
    m_removeButton->setEnabled(n > 0);
    const int i = n == 1 ? m_list->indexOfTopLevelItem(m_list->selectedItems().first()) : -1;
    m_upButton->setEnabled(i > 0);
    m_downButton->setEnabled(i >= 0 && i < m_rules.size() - 1);
}

void IpBlacklistDialog::move(int delta)
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    const int j = i + delta;
    if (i < 0 || j < 0 || j >= m_rules.size())
        return;
    m_rules.swapItemsAt(i, j);
    rebuild(j);
}

void IpBlacklistDialog::add()
{
    IpBlockRule r;
    r.name = tr("New");
    if (!editRule(&r))
        return;
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    int at = sel.size() == 1 ? m_list->indexOfTopLevelItem(sel.first()) : -1;
    if (at < 0)
        at = int(m_rules.size());
    m_rules.insert(at, r);
    rebuild(at);
}

void IpBlacklistDialog::edit()
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    if (i < 0 || i >= m_rules.size())
        return;
    IpBlockRule r = m_rules[i];
    if (!editRule(&r))
        return;
    m_rules[i] = r;
    rebuild(i);
}

void IpBlacklistDialog::clone()
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    if (i < 0 || i >= m_rules.size())
        return;
    IpBlockRule r = m_rules[i];
    r.name += tr(" (copy)");
    m_rules.insert(i + 1, r);
    rebuild(i + 1);
}

void IpBlacklistDialog::remove()
{
    QList<int> rows;
    for (QTreeWidgetItem *item : m_list->selectedItems())
        rows << m_list->indexOfTopLevelItem(item);
    if (rows.isEmpty())
        return;
    std::sort(rows.begin(), rows.end(), std::greater<int>());
    for (int r : rows)
        if (r >= 0 && r < m_rules.size())
            m_rules.removeAt(r);
    rebuild(rows.last());
}

bool IpBlacklistDialog::editRule(IpBlockRule *rule)
{
    QDialog dlg(this);
    dlg.setWindowTitle(tr("IP Filter Rule"));
    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout;

    auto *name = new QLineEdit(rule->name, &dlg);
    form->addRow(tr("Name:"), name);
    auto *addresses = new QPlainTextEdit(rule->addresses, &dlg);
    addresses->setPlaceholderText(QStringLiteral("203.0.113.7\n198.51.100.0/24:443:tcp; 192.0.2.10-192.0.2.50:53\n[2001:db8::/32]:8000-9000:udp   # comment"));
    addresses->setTabChangesFocus(true);
    form->addRow(tr("Addresses:"), addresses);
    auto *hint = new QLabel(tr("Any number of entries, separated by semicolons, commas, spaces or new lines. An entry is "
                               "an address, CIDR block or range, optionally followed by :port or :port range and :tcp, :udp "
                               "or :all, such as 10.0.0.0/8:443:tcp; leaving them out means every port and protocol. "
                               "Put IPv6 in brackets before a port: [2001:db8::1]:443. Text after # on a line is a "
                               "comment."),
                            &dlg);
    hint->setWordWrap(true);
    hint->setEnabled(false);
    form->addRow(QString(), hint);
    auto *action = new QComboBox(&dlg);
    for (IpRuleAction a : {IpRuleAction::Block, IpRuleAction::Allow})
        action->addItem(a == IpRuleAction::Allow ? icons::direct() : icons::block(), actionText(a), int(a));
    action->setCurrentIndex(qMax(0, action->findData(int(rule->action))));
    action->setToolTip(tr("Block refuses the traffic. Allow lets it through, exempting it from the Block rules below."));
    form->addRow(tr("Action:"), action);
    auto *direction = new QComboBox(&dlg);
    for (BlockDirection d : {BlockDirection::Both, BlockDirection::Outbound, BlockDirection::Inbound})
        direction->addItem(directionText(d), int(d));
    direction->setCurrentIndex(qMax(0, direction->findData(int(rule->direction))));
    direction->setToolTip(tr("Outbound: traffic this computer starts (connections it opens, datagrams it sends).\n"
                             "Inbound: traffic started from outside (connections to this computer, datagrams it "
                             "receives first)."));
    form->addRow(tr("Direction:"), direction);
    layout->addLayout(form);

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(box, &QDialogButtonBox::accepted, &dlg, [&] {
        if (name->text().trimmed().isEmpty()) {
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("Please enter the rule name."));
            name->setFocus();
            return;
        }
        const QStringList items = ipblock::splitList(addresses->toPlainText());
        QStringList bad;
        for (const QString &item : items) {
            IpFilterEntry entry;
            if (!ipblock::parseEntry(item, &entry))
                bad << item;
        }
        if (!bad.isEmpty()) {
            QStringList shown = bad.mid(0, 10);
            if (bad.size() > 10)
                shown << QStringLiteral("...");
            QMessageBox::warning(&dlg, dlg.windowTitle(),
                                 tr("These are not valid entries:\n\n%1").arg(shown.join(u'\n')));
            addresses->setFocus();
            return;
        }
        if (items.isEmpty()) {
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("Please enter at least one entry, such as an address."));
            addresses->setFocus();
            return;
        }
        dlg.accept();
    });
    dlg.resize(500, 380);
    if (dlg.exec() != QDialog::Accepted)
        return false;
    rule->name = name->text().trimmed();
    rule->addresses = addresses->toPlainText().trimmed();   // kept as typed, comments included
    rule->direction = BlockDirection(direction->currentData().toInt());
    rule->action = IpRuleAction(action->currentData().toInt());
    return true;
}
