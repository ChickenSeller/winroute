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

enum { ColAddress, ColDirection, ColNote };

QString IpBlacklistDialog::directionText(BlockDirection d)
{
    switch (d) {
    case BlockDirection::Outbound: return tr("Outbound only");
    case BlockDirection::Inbound: return tr("Inbound only");
    case BlockDirection::Both: break;
    }
    return tr("Inbound and outbound");
}

IpBlacklistDialog::IpBlacklistDialog(const IpBlacklist &blacklist, QWidget *parent)
    : QDialog(parent), m_entries(blacklist.entries)
{
    setWindowTitle(tr("IP Blacklist"));
    setWindowIcon(icons::ipBlacklist());
    auto *layout = new QVBoxLayout(this);

    // The master switch. The list stays editable while it is off.
    m_enabled = new QCheckBox(tr("Enable the IP &blacklist"), this);
    QFont bold = m_enabled->font();
    bold.setBold(true);
    m_enabled->setFont(bold);
    m_enabled->setChecked(blacklist.enabled);
    layout->addWidget(m_enabled);

    auto *intro = new QLabel(tr("Traffic to and from the addresses below is dropped by the network driver, before any "
                                "rule or proxy applies, WinRoute's own connections and the proxy gateway included. An "
                                "entry is a single address, a CIDR block (10.0.0.0/8) or a range (1.2.3.4-1.2.3.200), "
                                "IPv4 or IPv6. It matches the remote end of the traffic: the destination when "
                                "outbound, the source when inbound."),
                             this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto *row = new QHBoxLayout;
    m_list = new QTreeWidget(this);
    m_list->setColumnCount(3);
    m_list->setHeaderLabels({tr("Address"), tr("Direction"), tr("Comment")});
    m_list->setRootIsDecorated(false);
    m_list->setAllColumnsShowFocus(true);
    m_list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_list->header()->resizeSection(ColAddress, 240);
    m_list->header()->resizeSection(ColDirection, 150);
    row->addWidget(m_list, 1);

    auto *side = new QVBoxLayout;
    auto *addButton = new QPushButton(tr("&Add..."), this);
    m_editButton = new QPushButton(tr("&Edit..."), this);
    m_removeButton = new QPushButton(tr("&Remove"), this);
    side->addWidget(addButton);
    side->addWidget(m_editButton);
    side->addWidget(m_removeButton);
    side->addStretch(1);
    row->addLayout(side);
    layout->addLayout(row, 1);

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);

    connect(addButton, &QPushButton::clicked, this, &IpBlacklistDialog::add);
    connect(m_editButton, &QPushButton::clicked, this, &IpBlacklistDialog::edit);
    connect(m_removeButton, &QPushButton::clicked, this, &IpBlacklistDialog::remove);
    connect(m_list, &QTreeWidget::itemDoubleClicked, this, &IpBlacklistDialog::edit);
    connect(m_list, &QTreeWidget::itemSelectionChanged, this, &IpBlacklistDialog::updateButtons);
    connect(m_list, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item, int col) {
        const int i = m_list->indexOfTopLevelItem(item);
        if (col == ColAddress && i >= 0 && i < m_entries.size())
            m_entries[i].enabled = item->checkState(ColAddress) == Qt::Checked;
    });

    resize(660, 440);
    rebuild(0);
}

IpBlacklist IpBlacklistDialog::blacklist() const
{
    IpBlacklist bl;
    bl.enabled = m_enabled->isChecked();
    bl.entries = m_entries;
    return bl;
}

void IpBlacklistDialog::rebuild(int select)
{
    m_list->blockSignals(true);
    m_list->clear();
    for (const IpBlockEntry &e : m_entries) {
        auto *item = new QTreeWidgetItem(m_list, {e.address, directionText(e.direction), e.note});
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(ColAddress, e.enabled ? Qt::Checked : Qt::Unchecked);
        QHostAddress first, last;
        if (ipblock::parse(e.address, &first, &last)) {
            item->setToolTip(ColAddress, first == last ? first.toString()
                                                       : tr("%1 to %2").arg(first.toString(), last.toString()));
        } else {   // only from a hand-edited WinRoute.ini
            item->setForeground(ColAddress, QColor(200, 40, 40));
            item->setToolTip(ColAddress, tr("Not a valid address, CIDR block or range; this entry is ignored."));
        }
        if (!e.note.isEmpty())
            item->setToolTip(ColNote, e.note);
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
    m_removeButton->setEnabled(n > 0);
}

void IpBlacklistDialog::add()
{
    QList<IpBlockEntry> added;
    if (!editEntries(&added, true))
        return;
    const int at = int(m_entries.size());
    m_entries += added;
    rebuild(at);
}

void IpBlacklistDialog::edit()
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    if (i < 0 || i >= m_entries.size())
        return;
    QList<IpBlockEntry> one{m_entries[i]};
    if (!editEntries(&one, false) || one.isEmpty())
        return;
    m_entries[i] = one.first();
    rebuild(i);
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
        if (r >= 0 && r < m_entries.size())
            m_entries.removeAt(r);
    rebuild(rows.last());
}

bool IpBlacklistDialog::editEntries(QList<IpBlockEntry> *entries, bool adding)
{
    QDialog dlg(this);
    dlg.setWindowTitle(adding ? tr("Add to the IP Blacklist") : tr("Edit IP Blacklist Entry"));
    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout;
    const IpBlockEntry base = adding || entries->isEmpty() ? IpBlockEntry{} : entries->first();

    QPlainTextEdit *multi = nullptr;
    QLineEdit *single = nullptr;
    if (adding) {
        multi = new QPlainTextEdit(&dlg);
        multi->setPlaceholderText(QStringLiteral("203.0.113.7\n198.51.100.0/24\n192.0.2.10-192.0.2.50   # note\n2001:db8::/32"));
        multi->setTabChangesFocus(true);
        form->addRow(tr("Addresses:"), multi);
        auto *hint = new QLabel(tr("One per line: an address, a CIDR block or a range. Text after # on a line becomes "
                                   "that entry's note."),
                                &dlg);
        hint->setWordWrap(true);
        hint->setEnabled(false);
        form->addRow(QString(), hint);
    } else {
        single = new QLineEdit(base.address, &dlg);
        form->addRow(tr("Address:"), single);
    }
    auto *direction = new QComboBox(&dlg);
    for (BlockDirection d : {BlockDirection::Both, BlockDirection::Outbound, BlockDirection::Inbound})
        direction->addItem(directionText(d), int(d));
    direction->setCurrentIndex(qMax(0, direction->findData(int(base.direction))));
    form->addRow(tr("Block:"), direction);
    auto *note = new QLineEdit(base.note, &dlg);
    form->addRow(tr("Comment:"), note);
    layout->addLayout(form);

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    QList<IpBlockEntry> result;
    connect(box, &QDialogButtonBox::accepted, &dlg, [&] {
        result.clear();
        QStringList bad;
        const QStringList lines = adding ? multi->toPlainText().split(u'\n') : QStringList{single->text()};
        for (const QString &raw : lines) {
            QString line = raw, comment;
            const qsizetype hash = line.indexOf(u'#');
            if (hash >= 0) {
                comment = line.mid(hash + 1).trimmed();
                line.truncate(hash);
            }
            line = line.trimmed();
            if (line.isEmpty())
                continue;
            QHostAddress first, last;
            if (!ipblock::parse(line, &first, &last)) {
                bad << line;
                continue;
            }
            IpBlockEntry e = base;   // keeps an edited entry's on/off state
            e.address = line;
            e.direction = BlockDirection(direction->currentData().toInt());
            e.note = !comment.isEmpty() ? comment : note->text().trimmed();
            result << e;
        }
        if (!bad.isEmpty()) {
            QStringList shown = bad.mid(0, 10);
            if (bad.size() > 10)
                shown << QStringLiteral("...");
            QMessageBox::warning(&dlg, dlg.windowTitle(),
                                 tr("These are not valid addresses, CIDR blocks or ranges:\n\n%1").arg(shown.join(u'\n')));
            return;
        }
        if (result.isEmpty()) {
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("Please enter an address, a CIDR block or a range."));
            return;
        }
        dlg.accept();
    });
    dlg.resize(480, adding ? 360 : dlg.sizeHint().height());
    if (dlg.exec() != QDialog::Accepted)
        return false;
    *entries = result;
    return true;
}
